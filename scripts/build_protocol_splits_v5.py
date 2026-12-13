"""Build and freeze protocol_splits_v5.csv combining v4 + v5_gorust benign + v5_x64 malware.

Enforces all v4 quarantine/fold invariants, normalizes malware family names
(so e.g. 'Cobalt Strike' matches 'CobaltStrike'), excludes the 5 Fold-0 'Cobalt Strike'
rows from v4_malware and the Cobalt Strike rows from v5_x64 to keep Fold-2 zero-shot
CobaltStrike (n=119) pure, and balances new v5 x64 families evenly across CV folds.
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


def build_v5_splits(manifests_dir: Path = MANIFESTS) -> pd.DataFrame:
    schema = json.loads((manifests_dir / "protocol_splits_v3_schema.json").read_text(encoding="utf-8"))
    cols = schema["columns"]
    fold_to_split = {0: "test", 1: "val", 2: "train", 3: "train", 4: "train"}

    sp4 = pd.read_csv(manifests_dir / "protocol_splits_v4.csv")
    sp4["sha256"] = sp4["sha256"].astype(str).str.lower()

    # Keep Fold-2 CobaltStrike (n=119) exact; exclude the 5 v4 Fold-0 'Cobalt Strike' leak rows
    v4_cs_leak = (sp4["label"] == 1) & (sp4["family"].map(_norm_fam) == "cobaltstrike") & (sp4["cv_fold"] != 2)
    if v4_cs_leak.any():
        sp4.loc[v4_cs_leak, "extraction_status"] = "EXCLUDED_COBALTSTRIKE"

    ben5 = pd.read_csv(manifests_dir / "v5_gorust_benign_manifest.csv")
    ben5["sha256"] = ben5["sha256"].astype(str).str.lower()
    ben5["v3_cohort"] = "v5_gorust_benign_2026"
    ben5 = ben5[ben5["extraction_status"].isin({"SUCCESS", "TIMEOUT"})].copy()

    mal5 = pd.read_csv(manifests_dir / "v5_x64_malware_manifest.csv")
    mal5["sha256"] = mal5["sha256"].astype(str).str.lower()
    mal5["source"] = "MalwareBazaar_v5_x64_2026"
    mal5["v3_cohort"] = "v5_x64_malware_2026"
    mal5_cs = mal5["family"].map(_norm_fam) == "cobaltstrike"
    if mal5_cs.any():
        mal5.loc[mal5_cs, "extraction_status"] = "EXCLUDED_COBALTSTRIKE"
    mal5 = mal5[mal5["extraction_status"].isin({"SUCCESS", "TIMEOUT"})].copy()

    # Deduplicate SHAs safely (sp4 takes precedence)
    seen = set(sp4["sha256"])
    ben5 = ben5[~ben5["sha256"].isin(seen)].copy()
    seen.update(ben5["sha256"])
    mal5 = mal5[~mal5["sha256"].isin(seen)].copy()

    # Pin shared malware families (normalized alphanumerically) to their exact sp4 CV fold
    cv4_mal = sp4[sp4["split"].isin(["train", "val", "test"]) & (sp4["label"] == 1) & sp4["extraction_status"].isin(VALID_STATUSES)]
    fam_fold_map: Dict[str, int] = (
        cv4_mal.assign(fam_n=cv4_mal["family"].map(_norm_fam))
        .drop_duplicates("fam_n")
        .set_index("fam_n")["cv_fold"]
        .astype(int)
        .to_dict()
    )

    # Track total x64 malware per fold so brand-new v5 families balance x64 malware evenly across folds 0..4
    fold_x64_counts: Dict[int, int] = {
        f: int(((cv4_mal["cv_fold"] == f) & (cv4_mal["architecture"] == "x64")).sum())
        for f in range(5)
    }
    mal5_fam_n = mal5["family"].map(_norm_fam)
    new_fams = []
    for fn in sorted(mal5_fam_n.unique()):
        if fn in fam_fold_map:
            f_val = fam_fold_map[fn]
            fold_x64_counts[f_val] += int(((mal5_fam_n == fn) & (mal5["extraction_status"] == "SUCCESS")).sum())
        else:
            new_fams.append(fn)

    rng = random.Random(SEED)
    rng.shuffle(new_fams)
    new_fam_size = {
        fn: int(((mal5_fam_n == fn) & (mal5["extraction_status"] == "SUCCESS")).sum())
        for fn in new_fams
    }
    for fn in sorted(new_fams, key=lambda k: (-new_fam_size[k], k)):
        f_best = min(fold_x64_counts, key=fold_x64_counts.get)
        fam_fold_map[fn] = f_best
        fold_x64_counts[f_best] += new_fam_size[fn]

    mal5["cv_fold"] = mal5_fam_n.map(lambda fn: fam_fold_map[fn])
    mal5["split"] = mal5["cv_fold"].map(lambda f: fold_to_split[int(f)])

    out = pd.concat([sp4[cols], ben5[cols], mal5[cols]], ignore_index=True)
    assert out["sha256"].is_unique, "Duplicate sha256 in protocol_splits_v5"

    cv_mask = out["split"].isin(["train", "val", "test"])
    out.loc[cv_mask, "split"] = out.loc[cv_mask, "cv_fold"].map(lambda f: fold_to_split[int(f)])

    valid_cv = out[cv_mask & out["extraction_status"].isin(VALID_STATUSES)]
    mal_cv = valid_cv[valid_cv["label"] == 1]
    ben_3p_cv = valid_cv[(valid_cv["label"] == 0) & (valid_cv["vendor_group"] != "vendor:microsoft")]
    assert not any(g["cv_fold"].nunique() > 1 for _, g in mal_cv.groupby(mal_cv["family"].map(_norm_fam))), "Malware family crossed folds"
    assert not any(g["cv_fold"].nunique() > 1 for _, g in ben_3p_cv.groupby("vendor_group")), "3P benign vendor crossed folds"
    assert not any(g["cv_fold"].nunique() > 1 for _, g in valid_cv[valid_cv["label"] == 0].groupby("group_id")), "Benign group_id crossed folds"

    holdout_splits = ["holdout_x64_benign_fpr", "holdout_v2_third_party", "holdout_v3_toolchain", "holdout_v4_third_party"]
    sealed_splits = ["sealed_benign", "sealed_malware"]
    quar = out[out["split"].isin(holdout_splits + sealed_splits)]
    assert not (set(out.loc[cv_mask, "sha256"]) & set(quar["sha256"])), "CV/quarantine SHA overlap"
    assert not (set(mal_cv["family"].map(_norm_fam)) & set(out.loc[out["split"] == "sealed_malware", "family"].map(_norm_fam))), "Sealed malware family leak"
    cs_valid = out[(out["family"].map(_norm_fam) == "cobaltstrike") & out["extraction_status"].isin(VALID_STATUSES)]
    assert set(cs_valid["cv_fold"].unique()) == {2}, f"CobaltStrike must remain in fold 2 only, got {cs_valid['cv_fold'].unique()}"

    cv_3p = set(ben_3p_cv["vendor_group"].astype(str).str.lower())
    quar_3p = set(out.loc[out["split"].isin(["holdout_v2_third_party", "holdout_v3_toolchain", "holdout_v4_third_party", "sealed_benign"]), "vendor_group"].astype(str).str.lower())
    assert not (cv_3p & quar_3p), f"3P vendor overlap between CV and holdouts: {cv_3p & quar_3p}"

    out_csv = manifests_dir / "protocol_splits_v5.csv"
    out.to_csv(out_csv, index=False)
    return out


def main() -> None:
    out = build_v5_splits()
    ok = out[out["extraction_status"].isin(VALID_STATUSES)]
    print(f"Wrote {len(out)} rows ({len(ok)} uniform CFGs) -> protocol_splits_v5.csv")
    print("CFGs by label & split:\n", ok.groupby(["label", "split"]).size())
    cv_ok = ok[ok["split"].isin(["train", "val", "test"])]
    print("\nCV x86/x64 by fold & label:\n", cv_ok.groupby(["cv_fold", "label", "architecture"]).size().unstack(fill_value=0))
    non_cs_go = cv_ok[(cv_ok["label"] == 1) & cv_ok["toolchain_tag"].isin(["go_buildinfo", "gcc_mingw"]) & (cv_ok["family"].map(_norm_fam) != "cobaltstrike")]
    print(f"\nCV non-CS Go/MinGW malware CFGs: {len(non_cs_go)} across {non_cs_go['family'].nunique()} families")


if __name__ == "__main__":
    main()
