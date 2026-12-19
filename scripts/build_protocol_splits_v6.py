"""Build and freeze protocol_splits_v6.csv combining v5 + v6_benign + v6_malware.

Enforces all v5 quarantine/fold invariants plus frozen v6_ext_v1 isolation:
- Keeps external_test_v6 (`split='external_test_v6'`, `cv_fold=-1`) strictly untouched.
- Deduplicates SHAs across sp5, v6_benign_manifest, and v6_malware_manifest.
- Assigns v6_cv benign vendors (balancing x64/older_or_other) and v6_cv malware families
  (balancing x64) across CV folds 0..4 with zero vendor/family/CobaltStrike leakage.
"""
from __future__ import annotations

import json
import random
import re
import sys
from pathlib import Path
from typing import Dict

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

MANIFESTS = PROJECT_ROOT / "data_v3" / "manifests"
VALID_STATUSES = {"SUCCESS", "REUSED_NORM_T_DR_T"}
SEED = 42


def _norm_fam(val: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(val or "").lower())


def _assign_group_folds(
    df: pd.DataFrame,
    *,
    group_col: str,
    existing_map: Dict[str, int],
    fold_load: Dict[int, int],
    is_family: bool = False,
) -> pd.Series:
    key_fn = _norm_fam if is_family else (lambda v: str(v or "").strip().lower())
    keys = df[group_col].map(key_fn)
    assign: Dict[str, int] = {}
    new_keys = []
    for k in sorted(keys.unique()):
        if k in existing_map:
            assign[k] = int(existing_map[k])
            fold_load[assign[k]] += int(((keys == k) & (df["architecture"] == "x64")).sum())
        else:
            new_keys.append(k)

    rng = random.Random(SEED)
    rng.shuffle(new_keys)
    sizes = {k: int(((keys == k) & (df["architecture"] == "x64")).sum()) for k in new_keys}
    for k in sorted(new_keys, key=lambda x: (-sizes[x], x)):
        f_best = min(fold_load, key=fold_load.get)
        assign[k] = f_best
        fold_load[f_best] += max(1, sizes[k])
    return keys.map(assign)


def build_v6_splits(manifests_dir: Path = MANIFESTS) -> pd.DataFrame:
    schema = json.loads((manifests_dir / "protocol_splits_v3_schema.json").read_text(encoding="utf-8"))
    cols = schema["columns"]
    fold_to_split = {0: "test", 1: "val", 2: "train", 3: "train", 4: "train"}

    sp5 = pd.read_csv(manifests_dir / "protocol_splits_v5.csv", low_memory=False)
    sp5["sha256"] = sp5["sha256"].astype(str).str.lower()
    seen = set(sp5["sha256"])

    ben6 = pd.read_csv(manifests_dir / "v6_benign_manifest.csv", low_memory=False)
    ben6["sha256"] = ben6["sha256"].astype(str).str.lower()
    ben6 = ben6[ben6["extraction_status"].isin({"SUCCESS", "TIMEOUT"}) & ~ben6["sha256"].isin(seen)].copy()
    if "num_nodes" in ben6.columns:
        empty_mask = (ben6["extraction_status"] == "SUCCESS") & (ben6["num_nodes"].fillna(0).astype(int) <= 0)
        if empty_mask.any():
            ben6.loc[empty_mask, "extraction_status"] = "EMPTY_CFG"
    ben6["v3_cohort"] = "v6_benign_2026"
    seen.update(ben6["sha256"])

    mal6 = pd.read_csv(manifests_dir / "v6_malware_manifest.csv", low_memory=False)
    mal6["sha256"] = mal6["sha256"].astype(str).str.lower()
    mal6 = mal6[mal6["extraction_status"].isin({"SUCCESS", "TIMEOUT"}) & ~mal6["sha256"].isin(seen)].copy()
    if "num_nodes" in mal6.columns:
        empty_mask = (mal6["extraction_status"] == "SUCCESS") & (mal6["num_nodes"].fillna(0).astype(int) <= 0)
        if empty_mask.any():
            mal6.loc[empty_mask, "extraction_status"] = "EMPTY_CFG"
    mal6["source"] = "MalwareBazaar_v6_2026"
    mal6["v3_cohort"] = "v6_malware_2026"
    mal6["is_packed_guess"] = False
    mal6["label_confidence"] = 1.0
    mal6["cell_weight"] = 1.0
    mal6["report_bucket"] = mal6["v6_partition"].map(
        lambda p: "EXTERNAL_TEST_V6" if p == "external_test_v6" else "V6_MALWARE_CV"
    )
    mal6_cs = mal6["family"].map(_norm_fam) == "cobaltstrike"
    if mal6_cs.any():
        mal6.loc[mal6_cs, "extraction_status"] = "EXCLUDED_COBALTSTRIKE"

    cv5_ok = sp5[sp5["split"].isin(["train", "val", "test"]) & sp5["extraction_status"].isin(VALID_STATUSES)]

    # Existing benign vendor_group -> fold mapping (keep MSYS2/shared suites aligned with sp5)
    ben5_cv = cv5_ok[(cv5_ok["label"] == 0) & (cv5_ok["vendor_group"] != "vendor:microsoft")]
    ben_vendor_map = (
        ben5_cv.assign(vk=ben5_cv["vendor_group"].astype(str).str.lower())
        .drop_duplicates("vk")
        .set_index("vk")["cv_fold"]
        .astype(int)
        .to_dict()
    )
    ben_fold_x64 = {f: int(((ben5_cv["cv_fold"] == f) & (ben5_cv["architecture"] == "x64")).sum()) for f in range(5)}

    ben6_cv_mask = ben6["v6_partition"] == "v6_cv"
    ben6.loc[ben6_cv_mask, "cv_fold"] = _assign_group_folds(
        ben6[ben6_cv_mask], group_col="vendor_group", existing_map=ben_vendor_map, fold_load=ben_fold_x64
    )
    ben6.loc[ben6_cv_mask, "split"] = ben6.loc[ben6_cv_mask, "cv_fold"].map(lambda f: fold_to_split[int(f)])
    ben6.loc[~ben6_cv_mask, "cv_fold"] = -1
    ben6.loc[~ben6_cv_mask, "split"] = "external_test_v6"
    ben6.loc[~ben6_cv_mask, "report_bucket"] = "EXTERNAL_TEST_V6"

    # Existing malware family -> fold mapping (strictly exclude CobaltStrike)
    mal5_cv = cv5_ok[cv5_ok["label"] == 1]
    mal_fam_map = (
        mal5_cv.assign(fk=mal5_cv["family"].map(_norm_fam))
        .drop_duplicates("fk")
        .set_index("fk")["cv_fold"]
        .astype(int)
        .to_dict()
    )
    mal_fold_x64 = {f: int(((mal5_cv["cv_fold"] == f) & (mal5_cv["architecture"] == "x64")).sum()) for f in range(5)}

    mal6_cv_mask = mal6["v6_partition"] == "v6_cv"
    mal6.loc[mal6_cv_mask, "cv_fold"] = _assign_group_folds(
        mal6[mal6_cv_mask], group_col="family", existing_map=mal_fam_map, fold_load=mal_fold_x64, is_family=True
    )
    mal6.loc[mal6_cv_mask, "split"] = mal6.loc[mal6_cv_mask, "cv_fold"].map(lambda f: fold_to_split[int(f)])
    mal6.loc[~mal6_cv_mask, "cv_fold"] = -1
    mal6.loc[~mal6_cv_mask, "split"] = "external_test_v6"

    out = pd.concat([sp5[cols], ben6[cols], mal6[cols]], ignore_index=True)
    assert out["sha256"].is_unique, "Duplicate sha256 in protocol_splits_v6"

    cv_mask = out["split"].isin(["train", "val", "test"])
    valid_cv = out[cv_mask & out["extraction_status"].isin(VALID_STATUSES)]
    mal_cv = valid_cv[valid_cv["label"] == 1]
    ben_3p_cv = valid_cv[(valid_cv["label"] == 0) & (valid_cv["vendor_group"] != "vendor:microsoft")]
    assert not any(g["cv_fold"].nunique() > 1 for _, g in mal_cv.groupby(mal_cv["family"].map(_norm_fam))), "Malware family crossed folds"
    assert not any(g["cv_fold"].nunique() > 1 for _, g in ben_3p_cv.groupby(ben_3p_cv["vendor_group"].astype(str).str.lower())), "3P vendor crossed folds"
    assert not any(g["cv_fold"].nunique() > 1 for _, g in valid_cv[valid_cv["label"] == 0].groupby("group_id")), "Benign group_id crossed folds"

    quar_splits = [
        "holdout_x64_benign_fpr", "holdout_v2_third_party", "holdout_v3_toolchain",
        "holdout_v4_third_party", "sealed_benign", "sealed_malware", "external_test_v6",
    ]
    quar = out[out["split"].isin(quar_splits)]
    assert not (set(out.loc[cv_mask, "sha256"]) & set(quar["sha256"])), "CV/quarantine SHA overlap"
    assert not (set(mal_cv["family"].map(_norm_fam)) & set(out.loc[out["split"].isin(["sealed_malware", "external_test_v6"]), "family"].map(_norm_fam))), "Malware family leak into sealed/external_test_v6"

    cv_3p = set(ben_3p_cv["vendor_group"].astype(str).str.lower())
    quar_3p = set(
        out.loc[
            out["split"].isin(["holdout_v2_third_party", "holdout_v3_toolchain", "holdout_v4_third_party", "sealed_benign", "external_test_v6"]),
            "vendor_group",
        ].astype(str).str.lower()
    )
    assert not (cv_3p & quar_3p), f"3P vendor overlap between CV and holdouts/external_test_v6: {cv_3p & quar_3p}"

    cs_valid = out[(out["family"].map(_norm_fam) == "cobaltstrike") & out["extraction_status"].isin(VALID_STATUSES)]
    assert set(cs_valid["cv_fold"].unique()) == {2}, f"CobaltStrike leaked out of fold 2: {cs_valid['cv_fold'].unique()}"

    out_csv = manifests_dir / "protocol_splits_v6.csv"
    out.to_csv(out_csv, index=False)
    return out


def main() -> None:
    out = build_v6_splits()
    ok = out[out["extraction_status"].isin(VALID_STATUSES)]
    print(f"Wrote {len(out)} rows ({len(ok)} uniform CFGs) -> protocol_splits_v6.csv")
    print("CFGs by label & split:\n", ok.groupby(["label", "split"]).size())
    cv_ok = ok[ok["split"].isin(["train", "val", "test"])]
    print("\nCV x86/x64 by fold & label:\n", cv_ok.groupby(["cv_fold", "label", "architecture"]).size().unstack(fill_value=0))
    ext_ok = ok[ok["split"] == "external_test_v6"]
    print(f"\nexternal_test_v6 untouched CFGs: {len(ext_ok)} ({ext_ok['label'].value_counts().to_dict()})")


if __name__ == "__main__":
    main()
