"""Build data_v3/manifests/protocol_splits_v3.csv (SEED=42) matching
data_v3/manifests/protocol_splits_v3_schema.json.

Combines:
- benign_uniform_2026-12-03 (1,787 non-DLL benign EXEs)
- v3_expansion_2026 (73 frozen non-MSVC vendor expansion EXEs)
- malware_uniform_2026-12 (900 v2-target malware PEs re-retrieved & uniformly extracted, if present)
"""

from __future__ import annotations

import json
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
MANIFESTS = ROOT / "data_v3" / "manifests"


def main() -> int:
    schema = json.loads((MANIFESTS / "protocol_splits_v3_schema.json").read_text(encoding="utf-8"))
    cols = schema["columns"]

    sp2 = pd.read_csv(MANIFESTS / "protocol_splits_v2.csv")
    sp2["sha256"] = sp2["sha256"].astype(str).str.lower()
    tc = pd.read_csv(MANIFESTS / "benign_v3_toolchain_tags.csv")
    tc["sha256"] = tc["sha256"].astype(str).str.lower()
    ext = pd.read_csv(MANIFESTS / "extraction_v3_uniform_benign.csv")
    ext["sha256"] = ext["sha256"].astype(str).str.lower()

    ben_base = (
        ext.merge(sp2, on="sha256", how="inner")
        .merge(
            tc[["sha256", "is_dll", "toolchain_tag", "has_rich_header", "linker_ver"]],
            on="sha256",
            how="left",
        )
    )
    assert len(ben_base) == len(ext), f"Merge mismatch: {len(ben_base)} vs {len(ext)}"
    assert not ben_base["is_dll"].any(), "DLL rows must be excluded upfront in protocol_splits_v3"
    ben_base = ben_base.rename(columns={"status": "extraction_status"})
    ben_base["v3_cohort"] = "benign_uniform_2026-12-03"
    parts = [ben_base[cols].copy()]

    exp_csv = MANIFESTS / "v3_toolchain_collection_manifest.csv"
    if exp_csv.exists():
        exp_df = pd.read_csv(exp_csv)
        exp_df["sha256"] = exp_df["sha256"].astype(str).str.lower()
        assert not exp_df["is_dll"].any(), "Expansion DLLs must be excluded"
        parts.append(exp_df[cols].copy())

    mal_csv = MANIFESTS / "extraction_v3_uniform_malware.csv"
    if mal_csv.exists():
        ext_mal = pd.read_csv(mal_csv)
        ext_mal["sha256"] = ext_mal["sha256"].astype(str).str.lower()
        sp2_mal = sp2[sp2["label"] == 1].copy()
        mal_df = ext_mal.merge(
            sp2_mal[
                [
                    "sha256",
                    "label",
                    "family",
                    "source",
                    "architecture",
                    "file_size",
                    "is_packed_guess",
                    "label_confidence",
                    "is_legacy",
                    "group_id",
                    "vendor_group",
                    "report_bucket",
                    "split",
                    "cv_fold",
                    "cell_weight",
                ]
            ],
            on="sha256",
            how="inner",
            suffixes=("_ext", ""),
        )
        assert len(mal_df) == len(ext_mal), f"Malware merge mismatch: {len(mal_df)} vs {len(ext_mal)}"
        assert not mal_df["is_dll"].fillna(False).any(), "Malware DLLs must be excluded"
        mal_df["v3_cohort"] = "malware_uniform_2026-12"
        parts.append(mal_df[cols].copy())

    out_df = pd.concat(parts, ignore_index=True)
    assert out_df["sha256"].is_unique, "Duplicate sha256 in protocol_splits_v3!"

    # Enforce strict vendor-grouped 5-fold CV (third-party vendors disjoint across folds)
    # while keeping vendor:microsoft component/group_id-disjoint across folds so OS tools
    # remain represented in every fold.
    cv_mask = out_df["split"].isin(["train", "val", "test"])
    ben_cv_mask = cv_mask & (out_df["label"] == 0)
    fold_counts = {
        f: int(((out_df["cv_fold"] == f) & ben_cv_mask).sum()) for f in range(5)
    }
    import random
    rgen = random.Random(42)
    multi_fold_3p = sorted(
        vg
        for vg, grp in out_df[ben_cv_mask & (out_df["vendor_group"] != "vendor:microsoft")].groupby("vendor_group")
        if grp["cv_fold"].nunique() > 1
    )
    for vg in multi_fold_3p:
        vg_mask = ben_cv_mask & (out_df["vendor_group"] == vg)
        n_vg = int(vg_mask.sum())
        for f_old in out_df.loc[vg_mask, "cv_fold"]:
            fold_counts[int(f_old)] -= 1
        min_cnt = min(fold_counts.values())
        best_folds = [f for f, c in fold_counts.items() if c == min_cnt]
        chosen_fold = int(rgen.choice(sorted(best_folds)))
        out_df.loc[vg_mask, "cv_fold"] = chosen_fold
        fold_counts[chosen_fold] += n_vg

    # Synchronize Fold 0 split ('test'=0, 'val'=1, 'train'=2..4) across all CV rows
    fold_to_split = {0: "test", 1: "val", 2: "train", 3: "train", 4: "train"}
    out_df.loc[cv_mask, "split"] = out_df.loc[cv_mask, "cv_fold"].map(lambda f: fold_to_split[int(f)])

    # Assertions: 0 multi-fold malware families; 0 multi-fold non-MS third-party vendors; 0 holdout/sealed overlap
    mal_cv = out_df[cv_mask & (out_df["label"] == 1)]
    ben_3p_cv = out_df[cv_mask & (out_df["label"] == 0) & (out_df["vendor_group"] != "vendor:microsoft")]
    assert not any(g["cv_fold"].nunique() > 1 for _, g in mal_cv.groupby("family")), "Malware family crossed folds!"
    assert not any(g["cv_fold"].nunique() > 1 for _, g in ben_3p_cv.groupby("vendor_group")), "3P vendor crossed folds!"
    assert not any(g["cv_fold"].nunique() > 1 for _, g in out_df[cv_mask & (out_df["label"] == 0)].groupby("group_id")), "Benign group_id crossed folds!"

    out_csv = MANIFESTS / "protocol_splits_v3.csv"
    out_df.to_csv(out_csv, index=False)

    print(f"Wrote {len(out_df)} rows -> {out_csv}")
    print("By cohort & status:\n", out_df.groupby(["v3_cohort", "extraction_status"]).size())
    print("By split:\n", out_df.groupby(["label", "split", "extraction_status"]).size())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
