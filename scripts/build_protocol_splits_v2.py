"""Build Protocol Splits v2 (Vendor-Grouped Third-Party Expansion + Fresh Holdout)
================================================================================
Reads data_v3/manifests/protocol_splits_v1.csv, benign_v2_extraction_outcomes.csv,
v2_extraction_candidates.csv, and v2_bundle_sibling_audit.csv to produce:
  data_v3/manifests/protocol_splits_v2.csv

Invariants enforced:
1. All v1 OS x64 benign (732) and v1 holdout_x64_benign_fpr (1,436) stay unchanged.
2. Bundle/twin fixes:
   - 53 MSYS2/MinGW/GCC siblings -> suite:msys2_git_cygwin (374 total)
   - 6 Steam blank-vendor driver/fossilize tools -> vendor:valve_steam
   - 6 VPN/TAP blank-vendor tools -> vendor:innovative connecting pte. lim
   - 4 Microsoft-built OpenJDK tools -> vendor:oracle_openjdk_java
   - ospprearm.exe -> suite:ms_office
3. Seeded draw (SEED=42) assigns 8 of 16 high-confidence non-MS/non-MSYS2 vendors
   to holdout_v2_third_party (<=6 per vendor per arch, x86 twins join holdout,
   excess logged as unused_over_cap).
4. suite:msys2_git_cygwin goes entirely to CV as 1 group, capped at 36 x64
   (9 per node-count quartile, SEED=42), excess logged as unused_over_cap.
5. Suite-level CV groups (no single vendor:microsoft mega-group); staying v1
   samples retain their exact v1 cv_fold; new v2 groups are balanced by SEED=42.
6. Report buckets stored explicitly: OS, MS_3P, MSYS2, NON_MS_3P.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd

SEED = 42
ROOT = Path(__file__).resolve().parents[1]
MANIFESTS = ROOT / "data_v3" / "manifests"
CFGS_DIR = ROOT / "data_v3" / "processed" / "cfgs_pcc"

SYS_PREFIXES = ("Windows System", "Windows Native", "WinSxS", "windows_system32", "windows_syswow64")

STEAM_EXTRA_SHAS_BY_GID = {
    "ben_exe:fossilize-replay.exe",
    "ben_exe:fossilize-replay64.exe",
    "ben_exe:gldriverquery.exe",
    "ben_exe:gldriverquery64.exe",
    "ben_exe:vulkandriverquery.exe",
    "ben_exe:vulkandriverquery64.exe",
}
VPN_EXTRA_SHAS_BY_GID = {
    "ben_exe:installtapx64.exe",
    "ben_exe:ipsec.exe",
    "ben_exe:tap-windows.exe",
    "ben_exe:ssr.exe",
    "ben_exe:ssrxray.exe",
    "ben_exe:xpntroj.exe",
}
OPENJDK_EXTRA_GIDS = {
    "ben:openjdk platform 17.0.20.1|jconsole.exe",
    "ben:openjdk platform 17.0.20.1|jmap.exe",
    "ben:openjdk platform 17.0.20.1|jshell.exe",
    "ben:openjdk platform 17.0.20.1|kinit.exe",
}


def main() -> None:
    sp1 = pd.read_csv(MANIFESTS / "protocol_splits_v1.csv").fillna("")
    man = pd.read_csv(MANIFESTS / "dataset_manifest.csv").fillna("")
    tp = pd.read_csv(MANIFESTS / "v2_third_party_vendor_map_preview.csv").fillna("")
    hdf = pd.read_csv(MANIFESTS / "v2_bundle_sibling_audit.csv").fillna("")
    cand = pd.read_csv(MANIFESTS / "v2_extraction_candidates.csv").fillna("")
    out_v2 = pd.read_csv(MANIFESTS / "benign_v2_extraction_outcomes.csv").fillna("")

    sp1["sha256_l"] = sp1["sha256"].str.lower()
    man["sha256_l"] = man["sha256"].str.lower()

    # Apply Fix 1 corrections to third-party vendor_group table
    msys_shas = set(hdf.loc[hdf["is_msys_sibling"], "sha256"])
    corr = tp["vendor_group"].copy()
    corr = np.where(tp["sha256"].isin(msys_shas), "suite:msys2_git_cygwin", corr)
    corr = np.where(tp["group_id"].isin(STEAM_EXTRA_SHAS_BY_GID), "vendor:valve_steam", corr)
    corr = np.where(tp["group_id"].isin(VPN_EXTRA_SHAS_BY_GID), "vendor:innovative connecting pte. lim", corr)
    corr = np.where(tp["group_id"].isin(OPENJDK_EXTRA_GIDS), "vendor:oracle_openjdk_java", corr)
    tp["corr_group"] = corr

    # 1. Seeded holdout draw (SEED=42) on 16 high-confidence named non-MS, non-MSYS2 vendors
    rem = tp[~tp["corr_group"].isin(["vendor:microsoft", "suite:msys2_git_cygwin"])].copy()
    hc_vendors = sorted([g for g in rem["corr_group"].unique() if not g.startswith("gid:")])
    rng = np.random.default_rng(SEED)
    perm = list(rng.permutation(hc_vendors))
    hold_vendors = set(perm[:8])

    hold_shas: set[str] = set()
    unused_cap_shas: set[str] = set()
    hold_table_rows = []
    for v in sorted(hold_vendors):
        sub = rem[rem["corr_group"] == v].sort_values(["architecture", "sha256"])
        for arch in ("x64", "x86"):
            sa = sub[sub["architecture"] == arch]
            if len(sa) == 0:
                continue
            if len(sa) > 6:
                pick = sa.sample(n=6, random_state=SEED)
                over = set(sa["sha256"]) - set(pick["sha256"])
                hold_shas.update(pick["sha256"])
                unused_cap_shas.update(over)
            else:
                over = set()
                hold_shas.update(sa["sha256"])
            hold_table_rows.append({
                "vendor_group": v,
                "arch": arch,
                "available": len(sa),
                "holdout_kept": min(len(sa), 6),
                "unused_over_cap": len(over),
            })

    # 2. MSYS2 single CV group: 36 x64 stratified by node quartiles (9/quartile, SEED=42)
    msys_all = tp[tp["corr_group"] == "suite:msys2_git_cygwin"].copy()
    msys_64 = msys_all[msys_all["architecture"] == "x64"].copy()
    msys_64["num_nodes"] = [
        int(json.loads((CFGS_DIR / f"{s}_cfg.json").read_text(encoding="utf-8", errors="ignore")).get("num_nodes") or 0)
        for s in msys_64["sha256"]
    ]
    msys_64["q"] = pd.qcut(msys_64["num_nodes"].rank(method="first"), q=4, labels=False)
    msys_keep = pd.concat(
        [msys_64[msys_64["q"] == q].sample(n=9, random_state=SEED + q) for q in range(4)],
        ignore_index=True,
    )
    msys_keep_shas = set(msys_keep["sha256"])
    unused_cap_shas.update(set(msys_all["sha256"]) - msys_keep_shas)

    # 3. Assign CV folds: staying v1 non-MSYS2 keep exact v1 cv_fold; new v2 + single MSYS2 balanced by SEED
    v1_hl = sp1[sp1["split"].isin(["train", "val", "test"])].copy()
    stay_no_msys = v1_hl[~v1_hl["sha256_l"].isin(hold_shas | unused_cap_shas | msys_keep_shas)].copy()
    gid_fold_map = stay_no_msys.groupby("group_id")["cv_fold"].first().to_dict()

    v2_success_shas = set(out_v2.loc[out_v2["status"] == "SUCCESS", "sha256"].str.lower())
    cand_suite = cand.set_index("sha256")["suite"].to_dict()

    new_v2 = tp[
        (tp["origin"] == "v2")
        & (~tp["sha256"].isin(hold_shas | unused_cap_shas))
        & (tp["corr_group"] != "suite:msys2_git_cygwin")
    ].copy()

    def _new_cv_group(r) -> str:
        if r.group_id in gid_fold_map:
            return f"v1gid:{r.group_id}"
        if r.group_id == "ben_exe:ospprearm.exe":
            return "suite:ms_office"
        if r.corr_group == "vendor:microsoft":
            return f"suite:{cand_suite.get(r.sha256, 'ms_other')}"
        return r.corr_group

    new_v2["cv_grp"] = [_new_cv_group(r) for r in new_v2.itertuples(index=False)]

    fold_x64_ben = [
        int(((stay_no_msys["cv_fold"] == f) & (stay_no_msys["architecture"] == "x64") & (stay_no_msys["label"] == 0)).sum())
        for f in range(5)
    ]
    fold_x86_ben = [
        int(((stay_no_msys["cv_fold"] == f) & (stay_no_msys["architecture"] == "x86") & (stay_no_msys["label"] == 0)).sum())
        for f in range(5)
    ]

    min_c = min(fold_x64_ben)
    msys_fold = int(rng.choice([f for f in range(5) if fold_x64_ben[f] == min_c]))
    fold_x64_ben[msys_fold] += len(msys_keep_shas)

    grp_assigned: dict[str, int] = {}
    new_items_unassigned = []
    for grp, gdf in new_v2.groupby("cv_grp"):
        if grp.startswith("v1gid:"):
            f = int(gid_fold_map[grp[6:]])
            grp_assigned[grp] = f
            fold_x64_ben[f] += int((gdf["architecture"] == "x64").sum())
            fold_x86_ben[f] += int((gdf["architecture"] == "x86").sum())
        else:
            new_items_unassigned.append((grp, gdf))

    rng.shuffle(new_items_unassigned)
    new_items_unassigned.sort(key=lambda kv: -len(kv[1]))
    for grp, gdf in new_items_unassigned:
        n64 = int((gdf["architecture"] == "x64").sum())
        n86 = int((gdf["architecture"] == "x86").sum())
        if n64 >= n86:
            min_v = min(fold_x64_ben)
            f = int(rng.choice([k for k in range(5) if fold_x64_ben[k] == min_v]))
        else:
            min_v = min(fold_x86_ben)
            f = int(rng.choice([k for k in range(5) if fold_x86_ben[k] == min_v]))
        grp_assigned[grp] = f
        fold_x64_ben[f] += n64
        fold_x86_ben[f] += n86

    new_fold_map = dict(zip(new_v2["sha256"], new_v2["cv_grp"].map(grp_assigned)))
    for s in msys_keep_shas:
        new_fold_map[s] = msys_fold

    # 4. Build full v2 splits table aligned to dataset_manifest / protocol_splits_v1 rows
    sp2 = sp1.copy()
    corr_map = tp.set_index("sha256")["corr_group"].to_dict()
    new_grp_map = new_v2.set_index("sha256")["cv_grp"].to_dict()

    splits_v2, folds_v2, groups_v2, buckets_v2 = [], [], [], []
    for r in sp2.itertuples(index=False):
        sha = r.sha256_l
        orig_sp = r.split
        if sha in hold_shas:
            splits_v2.append("holdout_v2_third_party")
            folds_v2.append(-1)
            groups_v2.append(corr_map[sha])
            buckets_v2.append("HOLDOUT_V2_3P")
        elif sha in unused_cap_shas:
            splits_v2.append("unused_over_cap")
            folds_v2.append(-1)
            groups_v2.append(corr_map[sha])
            buckets_v2.append("UNUSED_OVER_CAP")
        elif sha in msys_keep_shas:
            f = msys_fold
            splits_v2.append("test" if f == 0 else ("val" if f == 1 else "train"))
            folds_v2.append(f)
            groups_v2.append("suite:msys2_git_cygwin")
            buckets_v2.append("MSYS2")
        elif sha in new_fold_map:
            f = int(new_fold_map[sha])
            splits_v2.append("test" if f == 0 else ("val" if f == 1 else "train"))
            folds_v2.append(f)
            cg = corr_map[sha]
            if r.group_id == "ben_exe:ospprearm.exe":
                cg = "vendor:microsoft"
            groups_v2.append(new_grp_map[sha].replace("v1gid:", "") if sha in new_grp_map else r.group_id)
            buckets_v2.append("MS_3P" if cg == "vendor:microsoft" else "NON_MS_3P")
        elif orig_sp in ("train", "val", "test"):
            splits_v2.append(orig_sp)
            folds_v2.append(int(r.cv_fold))
            groups_v2.append(r.group_id)
            if r.label == 1:
                buckets_v2.append("MALWARE")
            elif str(r.source).startswith(SYS_PREFIXES):
                buckets_v2.append("OS")
            elif corr_map.get(sha, "") == "vendor:microsoft":
                buckets_v2.append("MS_3P")
            else:
                buckets_v2.append("NON_MS_3P")
        else:
            splits_v2.append(orig_sp)
            folds_v2.append(-1)
            groups_v2.append(r.group_id)
            buckets_v2.append(orig_sp.upper())

    sp2["split"] = splits_v2
    sp2["cv_fold"] = folds_v2
    sp2["group_id"] = groups_v2
    sp2["vendor_group"] = [corr_map.get(s, g) for s, g in zip(sp2["sha256_l"], sp2["group_id"])]
    sp2["report_bucket"] = buckets_v2

    # Recompute cell weights across headline CV (train/val/test)
    hl = sp2[sp2["split"].isin(["train", "val", "test"])]
    cell_counts = hl.groupby(["architecture", "label"]).size().to_dict()
    cell_weights = {}
    for arch in ("x86", "x64"):
        n_b = cell_counts[(arch, 0)]
        n_m = cell_counts[(arch, 1)]
        tot = n_b + n_m
        cell_weights[(arch, 0)] = tot / (2.0 * n_b)
        cell_weights[(arch, 1)] = tot / (2.0 * n_m)

    sp2["cell_weight"] = [
        round(cell_weights[(r.architecture, r.label)], 6)
        if r.split in ("train", "val", "test")
        else 1.0
        for r in sp2.itertuples(index=False)
    ]

    # Strict invariant checks
    cv_df = sp2[sp2["split"].isin(["train", "val", "test"])]
    hold_df = sp2[sp2["split"] == "holdout_v2_third_party"]
    sealed_df = sp2[sp2["split"].isin(["sealed_benign", "sealed_malware"])]
    assert not (set(cv_df["vendor_group"]) & set(hold_df["vendor_group"])), "Vendor leak CV <-> Holdout"
    assert not (set(cv_df["group_id"]) & set(hold_df["group_id"])), "Group leak CV <-> Holdout"
    assert not (set(cv_df["group_id"]) & set(sealed_df["group_id"])), "Group leak CV <-> Sealed"
    # Verify all MSYS2 kept samples live in one fold only
    assert cv_df.loc[cv_df["report_bucket"] == "MSYS2", "cv_fold"].nunique() == 1, "MSYS2 split across folds!"
    # Verify no holdout vendor leaks across folds or into sealed
    assert not (set(hold_df["vendor_group"]) & set(sealed_df["vendor_group"])), "Vendor leak Holdout <-> Sealed"

    out_cols = [
        "sha256", "label", "family", "source", "architecture", "file_size",
        "is_packed_guess", "label_confidence", "is_legacy", "group_id",
        "vendor_group", "report_bucket", "split", "cv_fold", "cell_weight",
    ]
    out_path = MANIFESTS / "protocol_splits_v2.csv"
    sp2[out_cols].to_csv(out_path, index=False)

    print("=== Holdout Table (SEED=42, <=6/vendor/arch, x86 twins joined) ===")
    print(pd.DataFrame(hold_table_rows).to_string(index=False))
    print(f"Holdout totals: {len(hold_df)} ({hold_df['architecture'].value_counts().to_dict()}) across {hold_df['vendor_group'].nunique()} vendors")
    print(f"unused_over_cap total: {(sp2['split']=='unused_over_cap').sum()}")

    print("\n=== v2 CV Per-Fold Counts (OS / MS_3P / MSYS2 / NON_MS_3P / MALWARE) ===")
    for f in range(5):
        sub = cv_df[cv_df["cv_fold"] == f]
        x86_b = sub[(sub["architecture"] == "x86") & (sub["label"] == 0)]
        x86_m = sub[(sub["architecture"] == "x86") & (sub["label"] == 1)]
        x64_b = sub[(sub["architecture"] == "x64") & (sub["label"] == 0)]
        x64_m = sub[(sub["architecture"] == "x64") & (sub["label"] == 1)]
        b64 = x64_b["report_bucket"].value_counts().to_dict()
        b86 = x86_b["report_bucket"].value_counts().to_dict()
        print(
            f"  Fold {f}: tot={len(sub):3d} | "
            f"x86 ben={len(x86_b):3d} (OS={b86.get('OS',0):3d}, MS_3P={b86.get('MS_3P',0):2d}, nonMS_3P={b86.get('NON_MS_3P',0):2d}) mal={len(x86_m):3d} | "
            f"x64 ben={len(x64_b):3d} (OS={b64.get('OS',0):3d}, MS_3P={b64.get('MS_3P',0):2d}, MSYS2={b64.get('MSYS2',0):2d}, nonMS_3P={b64.get('NON_MS_3P',0):2d}) mal={len(x64_m):3d}"
        )

    print("\n=== v2 Cell Weights ===")
    for (arch, lbl), w in sorted(cell_weights.items()):
        print(f"  {arch} label={lbl}: n={cell_counts[(arch,lbl)]:4d}, weight={w:.4f}")
    print(f"\nSaved -> {out_path}")


if __name__ == "__main__":
    main()
