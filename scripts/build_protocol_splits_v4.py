"""Build and freeze protocol_splits_v4.csv combining v3 + v4 benign + v4 malware expansions.

Preserves all v3 holdouts/sealed sets untouched, adds holdout_v4_third_party, and
enforces 0 multi-fold malware families, 0 multi-fold non-MS third-party vendors,
and 0 holdout/sealed leakage across CV folds.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

MANIFESTS = PROJECT_ROOT / "data_v3" / "manifests"
VALID_STATUSES = {"SUCCESS", "REUSED_NORM_T_DR_T"}


def build_v4_splits(manifests_dir: Path = MANIFESTS) -> pd.DataFrame:
    schema = json.loads((manifests_dir / "protocol_splits_v3_schema.json").read_text(encoding="utf-8"))
    cols = schema["columns"]

    sp3 = pd.read_csv(manifests_dir / "protocol_splits_v3.csv")
    sp3["sha256"] = sp3["sha256"].str.lower()

    ben4 = pd.read_csv(manifests_dir / "v4_benign_expansion_manifest.csv")
    ben4["sha256"] = ben4["sha256"].str.lower()
    ben4["v3_cohort"] = "v4_benign_expansion_2026"

    mal4 = pd.read_csv(manifests_dir / "v4_malware_expansion_manifest.csv")
    mal4["sha256"] = mal4["sha256"].str.lower()
    mal4 = mal4[mal4["extraction_status"].isin({"SUCCESS", "TIMEOUT", "EMPTY_CFG"})].copy()
    if "source" not in mal4.columns:
        mal4["source"] = "MalwareBazaar_v4_2026"
    mal4["v3_cohort"] = "v4_malware_expansion_2026"

    # Consolidate any v4 malware family case-insensitively with existing v3 CV folds
    cv3_mal = sp3[sp3["split"].isin(["train", "val", "test"]) & (sp3["label"] == 1)]
    fam_fold_map = (
        cv3_mal.assign(fam_l=cv3_mal["family"].astype(str).str.lower())
        .drop_duplicates("fam_l")
        .set_index("fam_l")["cv_fold"]
        .to_dict()
    )
    fold_to_split = {0: "test", 1: "val", 2: "train", 3: "train", 4: "train"}
    mal4_fams = mal4["family"].astype(str).str.lower()
    for fam_l, fold_val in fam_fold_map.items():
        m = mal4_fams == fam_l
        if m.any():
            mal4.loc[m, "cv_fold"] = int(fold_val)
            mal4.loc[m, "split"] = fold_to_split[int(fold_val)]

    # Deduplicate SHAs safely (sp3 takes precedence if ever seen)
    seen = set(sp3["sha256"])
    ben4 = ben4[~ben4["sha256"].isin(seen)].copy()
    seen.update(ben4["sha256"])
    mal4 = mal4[~mal4["sha256"].isin(seen)].copy()
    seen.update(mal4["sha256"])

    frames = [sp3[cols], ben4[cols], mal4[cols]]
    ds_ben_p = manifests_dir / "dataset_benign_v4_manifest.csv"
    if ds_ben_p.exists():
        ds_ben = pd.read_csv(ds_ben_p)
        if not ds_ben.empty:
            ds_ben["sha256"] = ds_ben["sha256"].astype(str).str.lower()
            ds_ben["v3_cohort"] = "dataset_benign_v4_2018"
            if "extraction_status" in ds_ben.columns:
                ds_ben = ds_ben[~ds_ben["sha256"].isin(seen)].copy()
                frames.append(ds_ben[cols])

    out = pd.concat(frames, ignore_index=True)
    assert out["sha256"].is_unique, "Duplicate sha256 in protocol_splits_v4"

    cv_mask = out["split"].isin(["train", "val", "test"])
    out.loc[cv_mask, "split"] = out.loc[cv_mask, "cv_fold"].map(lambda f: fold_to_split[int(f)])

    # Strict quarantine & fold assertions
    mal_cv = out[cv_mask & (out["label"] == 1)]
    ben_3p_cv = out[cv_mask & (out["label"] == 0) & (out["vendor_group"] != "vendor:microsoft")]
    assert not any(g["cv_fold"].nunique() > 1 for _, g in mal_cv.groupby(mal_cv["family"].str.lower())), "Malware family crossed folds"
    assert not any(g["cv_fold"].nunique() > 1 for _, g in ben_3p_cv.groupby("vendor_group")), "3P benign vendor crossed folds"
    assert not any(g["cv_fold"].nunique() > 1 for _, g in out[cv_mask & (out["label"] == 0)].groupby("group_id")), "Benign group_id crossed folds"

    holdout_splits = ["holdout_x64_benign_fpr", "holdout_v2_third_party", "holdout_v3_toolchain", "holdout_v4_third_party"]
    sealed_splits = ["sealed_benign", "sealed_malware"]
    quar = out[out["split"].isin(holdout_splits + sealed_splits)]
    assert not (set(out.loc[cv_mask, "sha256"]) & set(quar["sha256"])), "CV/quarantine SHA overlap"
    assert not (set(mal_cv["family"].str.lower()) & set(out.loc[out["split"] == "sealed_malware", "family"].str.lower())), "Sealed malware family leak"
    assert set(out.loc[out["family"].str.lower() == "cobaltstrike", "cv_fold"].unique()) == {2}, "CobaltStrike must remain in fold 2 only"

    cv_v3_4_3p = set(ben_3p_cv["vendor_group"].astype(str).str.lower())
    quar_3p = set(out.loc[out["split"].isin(["holdout_v2_third_party", "holdout_v3_toolchain", "holdout_v4_third_party", "sealed_benign"]), "vendor_group"].astype(str).str.lower())
    assert not (cv_v3_4_3p & quar_3p), f"3P vendor overlap between CV and holdouts: {cv_v3_4_3p & quar_3p}"

    out_csv = manifests_dir / "protocol_splits_v4.csv"
    out.to_csv(out_csv, index=False)
    return out


def main() -> None:
    out = build_v4_splits()
    ok = out[out["extraction_status"].isin(VALID_STATUSES)]
    print(f"Wrote {len(out)} rows ({len(ok)} uniform CFGs) -> protocol_splits_v4.csv")
    print("By cohort & extraction_status:\n", out.groupby(["v3_cohort", "extraction_status"]).size())
    print("\nCFGs by label & split:\n", ok.groupby(["label", "split"]).size())
    print("\nCV CFGs linker 14.x vs older:\n", ok[ok["split"].isin(["train", "val", "test"])].assign(l14=lambda d: d["linker_ver"].astype(str).str.startswith("14.")).groupby(["label", "l14"]).size())
    non_cs_go = ok[ok["split"].isin(["train", "val", "test"]) & (ok["label"] == 1) & ok["toolchain_tag"].isin(["go_buildinfo", "gcc_mingw"]) & (ok["family"].str.lower() != "cobaltstrike")]
    print(f"\nCV non-CS Go/MinGW malware CFGs: {len(non_cs_go)} across {non_cs_go['family'].nunique()} families")


if __name__ == "__main__":
    main()
