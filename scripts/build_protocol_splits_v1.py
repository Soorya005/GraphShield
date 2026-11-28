"""
Build Protocol Splits v1 (Frozen Protocol Section 4-8)
======================================================
Single source of truth for eligibility, group IDs, quarantine, x64 benign
subsampling, 5-fold StratifiedGroupKFold CV splits, and arch x label cell weights.

Outputs:
  data_v3/manifests/protocol_splits_v1.csv
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

SEED = 42
X64_SYS_SUBSAMPLE_TARGET = 450  # Section 7: ~400-500 stratified System/Native x64 benign

ROOT = Path(__file__).resolve().parents[1]
MANIFESTS = ROOT / "data_v3" / "manifests"
CFGS_DIR = ROOT / "data_v3" / "processed" / "cfgs_pcc"

LEGACY_FAMILIES = {"winwebsec", "zbot", "mediyes", "locker", "zeroaccess"}
SYS_SOURCE_PREFIXES = ("Windows System", "Windows Native", "WinSxS", "windows_system32")
_EXE_RE = re.compile(r"\(([^()]+\.(?:exe|dll|sys))\)", re.IGNORECASE)


def _benign_group_id(sha: str, source: str, audit_entry: dict | None) -> str:
    if audit_entry:
        grp = (audit_entry.get("group") or "").strip().lower()
        if grp and grp != "|":
            return f"ben:{grp}"
    m = _EXE_RE.search(str(source or ""))
    if m:
        return f"ben_exe:{m.group(1).lower()}"
    return f"ben_sha:{sha[:12]}"


def _is_zero_node_cfg(cfg_path: Path) -> bool:
    # Fast check: real non-empty CFGs are well above 2 KB; only parse tiny JSONs.
    if cfg_path.stat().st_size > 2048:
        return False
    data = json.loads(cfg_path.read_text(encoding="utf-8", errors="ignore"))
    nodes = data.get("nodes") or data.get("cfg", {}).get("nodes") or []
    return len(nodes) == 0


def main() -> None:
    df = pd.read_csv(MANIFESTS / "dataset_manifest.csv")
    audit = json.loads((MANIFESTS / "pe_audit_cache.json").read_text(encoding="utf-8"))
    sealed_cohort = pd.read_csv(MANIFESTS / "sealed_test_cohort.csv")
    sealed_redraw = pd.read_csv(MANIFESTS / "sealed_malware_redraw.csv")

    sealed_ben_shas = set(sealed_cohort.loc[sealed_cohort["label"] == 0, "sha256"].str.lower())
    sealed_mal_shas = set(sealed_redraw["sha256"].str.lower())
    sealed_mal_fams = set(sealed_redraw["family"].str.lower())

    cfg_map = {p.stem.removesuffix("_cfg").lower(): p for p in CFGS_DIR.glob("*_cfg.json")}

    df["sha256_l"] = df["sha256"].str.lower()
    df["family_l"] = df["family"].fillna("unknown").astype(str).str.strip().str.lower()
    df["extracted"] = df["sha256_l"].isin(cfg_map)

    # Zero-node check on extracted CFGs
    zero_node_shas = {sha for sha, p in cfg_map.items() if _is_zero_node_cfg(p)}
    df["zero_node"] = df["sha256_l"].isin(zero_node_shas)

    # Legacy tag
    df["is_legacy"] = (df["source"].astype(str) == "legacy_corpus") | df["family_l"].isin(LEGACY_FAMILIES)

    # Unified group_id across both architectures
    group_ids = []
    for row in df.itertuples(index=False):
        if row.label == 0:
            group_ids.append(_benign_group_id(row.sha256_l, row.source, audit.get(row.sha256_l)))
        else:
            group_ids.append(f"mal:{row.family_l}")
    df["group_id"] = group_ids

    # Groups appearing in sealed_benign (extracted, valid arch, N>0, unpacked)
    sealed_ben_rows = df[
        df["sha256_l"].isin(sealed_ben_shas)
        & df["extracted"]
        & (~df["zero_node"])
        & df["architecture"].isin(["x86", "x64"])
        & (df["is_packed_guess"] == False)
    ]
    sealed_ben_groups = set(sealed_ben_rows["group_id"])

    # Assign status / split bucket
    splits = []
    for row in df.itertuples(index=False):
        sha = row.sha256_l
        if not row.extracted:
            splits.append("not_extracted")
        elif row.zero_node:
            splits.append("abstain_zero_node")
        elif row.architecture not in ("x86", "x64"):
            splits.append("abstain_unsupported_arch")
        elif bool(row.is_packed_guess):
            splits.append("abstain_packed")
        elif row.is_legacy:
            splits.append("legacy_ablation")
        elif sha in sealed_ben_shas:
            splits.append("sealed_benign")
        elif sha in sealed_mal_shas:
            splits.append("sealed_malware")
        elif row.label == 1 and row.family_l in sealed_mal_fams:
            splits.append("excluded_sealed_family")
        elif row.label == 0 and row.group_id in sealed_ben_groups:
            splits.append("excluded_sealed_group")
        elif str(row.source) == "pilot":
            splits.append("excluded_pilot")
        elif float(row.label_confidence or 0.0) < 0.85:
            splits.append("excluded_low_conf")
        elif float(row.file_size or 0) > 10 * 1024 * 1024:
            splits.append("excluded_oversize")
        else:
            splits.append("headline_pool")

    df["split"] = splits
    df["cv_fold"] = -1

    # --- x64 benign subsampling (Section 7): keep all non-System + ~450 group-disjoint System/Native/WinSxS ---
    headline_mask = df["split"] == "headline_pool"
    x64_ben_mask = headline_mask & (df["label"] == 0) & (df["architecture"] == "x64")
    is_sys = df["source"].astype(str).str.startswith(SYS_SOURCE_PREFIXES)

    # Groups present in non-System x64 benign or in x86 headline benign MUST stay in headline_pool (not holdout)
    protected_ben_groups = set(
        df.loc[headline_mask & (df["label"] == 0) & ((df["architecture"] == "x86") | (~is_sys)), "group_id"]
    )
    x64_sys = df.loc[x64_ben_mask & is_sys].copy()
    x64_sys_cand = x64_sys[~x64_sys["group_id"].isin(protected_ben_groups)].copy()

    # Sample whole groups stratified by median group file_size quartile
    grp_sizes = (
        x64_sys_cand.groupby("group_id")
        .agg(n=("sha256_l", "size"), med_size=("file_size", "median"))
        .reset_index()
        .sort_values("group_id")
    )
    grp_sizes["size_bin"] = pd.qcut(grp_sizes["med_size"].rank(method="first"), q=4, labels=False)

    rng = np.random.default_rng(SEED)
    kept_sys_groups = set()
    # Target proportional groups per size quartile to reach ~X64_SYS_SUBSAMPLE_TARGET rows
    per_bin_target = X64_SYS_SUBSAMPLE_TARGET / 4.0
    for b in sorted(grp_sizes["size_bin"].unique()):
        sub_g = grp_sizes[grp_sizes["size_bin"] == b]["group_id"].tolist()
        perm = rng.permutation(len(sub_g))
        count = 0
        for idx in perm:
            g = sub_g[idx]
            kept_sys_groups.add(g)
            count += int(grp_sizes.loc[grp_sizes["group_id"] == g, "n"].iloc[0])
            if count >= per_bin_target:
                break

    holdout_mask = x64_ben_mask & is_sys & (~df["group_id"].isin(protected_ben_groups)) & (~df["group_id"].isin(kept_sys_groups))
    df.loc[holdout_mask, "split"] = "holdout_x64_benign_fpr"

    # --- 5-fold StratifiedGroupKFold on remaining headline_pool ---
    pool_idx = df.index[df["split"] == "headline_pool"].to_numpy()
    strat_y = (df.loc[pool_idx, "label"].astype(str) + "_" + df.loc[pool_idx, "architecture"].astype(str)).to_numpy()
    groups = df.loc[pool_idx, "group_id"].to_numpy()

    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
    for fold, (_, val_pos) in enumerate(sgkf.split(pool_idx, strat_y, groups)):
        df.loc[pool_idx[val_pos], "cv_fold"] = fold

    # Canonical train/val/test assignment from folds: fold 0 = test, fold 1 = val, folds 2..4 = train
    df.loc[(df["split"] == "headline_pool") & (df["cv_fold"] == 0), "split"] = "test"
    df.loc[(df["split"] == "headline_pool") & (df["cv_fold"] == 1), "split"] = "val"
    df.loc[(df["split"] == "headline_pool") & (df["cv_fold"] >= 2), "split"] = "train"

    # --- Cell weights (arch x label on headline pool, P(malware|arch) = 0.5) ---
    headline_final = df[df["split"].isin(["train", "val", "test"])]
    cell_counts = headline_final.groupby(["architecture", "label"]).size().to_dict()
    cell_weights = {}
    for arch in ("x86", "x64"):
        n_b = cell_counts.get((arch, 0), 1)
        n_m = cell_counts.get((arch, 1), 1)
        tot = n_b + n_m
        cell_weights[(arch, 0)] = tot / (2.0 * n_b)
        cell_weights[(arch, 1)] = tot / (2.0 * n_m)

    df["cell_weight"] = [
        round(cell_weights[(r.architecture, r.label)], 6)
        if r.split in ("train", "val", "test")
        else 1.0
        for r in df.itertuples(index=False)
    ]

    # --- Strict Invariant Assertions ---
    tr_g = set(df.loc[df["split"] == "train", "group_id"])
    va_g = set(df.loc[df["split"] == "val", "group_id"])
    te_g = set(df.loc[df["split"] == "test", "group_id"])
    sb_g = set(df.loc[df["split"] == "sealed_benign", "group_id"])
    sm_g = set(df.loc[df["split"] == "sealed_malware", "group_id"])
    ho_g = set(df.loc[df["split"] == "holdout_x64_benign_fpr", "group_id"])

    assert not (tr_g & va_g), f"Group leak train-val: {len(tr_g & va_g)}"
    assert not (tr_g & te_g), f"Group leak train-test: {len(tr_g & te_g)}"
    assert not (va_g & te_g), f"Group leak val-test: {len(va_g & te_g)}"
    assert not ((tr_g | va_g | te_g) & sb_g), "Group leak with sealed_benign"
    assert not ((tr_g | va_g | te_g) & sm_g), "Group leak with sealed_malware"
    assert not ((tr_g | va_g | te_g | sb_g) & ho_g), "Group leak with holdout_x64_benign_fpr"
    assert not df.loc[df["split"].isin(["train", "val", "test", "sealed_benign", "sealed_malware"]), "is_legacy"].any()
    assert not df.loc[df["split"].isin(["train", "val", "test", "sealed_benign", "sealed_malware"]), "is_packed_guess"].any()

    out_cols = [
        "sha256", "label", "family", "source", "architecture", "file_size",
        "is_packed_guess", "label_confidence", "is_legacy", "group_id",
        "split", "cv_fold", "cell_weight",
    ]
    out_path = MANIFESTS / "protocol_splits_v1.csv"
    df[out_cols].to_csv(out_path, index=False)

    print("=== Protocol Splits v1 Summary ===")
    print(df["split"].value_counts().to_string())
    print("\n=== Headline arch x label x split ===")
    print(
        headline_final.groupby(["architecture", "label", "split"])
        .size()
        .unstack(fill_value=0)
        .to_string()
    )
    print("\n=== Cell weights (train+val+test) ===")
    for k, w in sorted(cell_weights.items()):
        print(f"  {k}: n={cell_counts.get(k, 0):4d}, weight={w:.4f}")
    print(f"\nSaved -> {out_path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
