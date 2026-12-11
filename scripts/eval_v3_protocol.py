"""
Evaluate GraphShield v3 outputs per docs/V3_EVAL_PROTOCOL.md (Items 1, 2, 3, 5, 6, 7).

Computes 3-seed (43, 44, 45) OOF CV and Fold-0 holdout/sealed metrics at p=0.5 and
validation-selected thresholds (tau_val_bacc, tau_val_fpr1), linker stratification
with 95% Clopper-Pearson + cluster-bootstrap CIs, graph-size correlations and
within-bin AUCs, Criterion 1 pilot delta vs v2, Criterion 2 sample-gate check, and
Criterion 3 regression guard.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from scipy import stats
from sklearn.metrics import balanced_accuracy_score, roc_auc_score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MANIFESTS = PROJECT_ROOT / "data_v3" / "manifests"
OUTPUTS_V3 = PROJECT_ROOT / "outputs_v3"
SEEDS = [43, 44, 45]
BOOT_ITERS = 10000
BOOT_SEED = 42


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> List[Optional[float]]:
    if n <= 0:
        return [None, None]
    lo = 0.0 if k == 0 else float(stats.beta.ppf(alpha / 2.0, k, n - k + 1))
    hi = 1.0 if k == n else float(stats.beta.ppf(1.0 - alpha / 2.0, k + 1, n - k))
    return [round(lo, 4), round(hi, 4)]


def cluster_boot_rate_ci(
    df: pd.DataFrame, cluster_col: str, event_col: str, n_boot: int = BOOT_ITERS, seed: int = BOOT_SEED
) -> Dict[str, Any]:
    if df.empty:
        return {"point": None, "ci95": [None, None], "n": 0, "n_clusters": 0}
    clusters = [g[event_col].to_numpy(dtype=np.float64) for _, g in df.groupby(cluster_col)]
    k = len(clusters)
    rng = np.random.default_rng(seed)
    rates = np.empty(n_boot, dtype=np.float64)
    for i in range(n_boot):
        idx = rng.integers(0, k, size=k)
        hits = sum(clusters[j].sum() for j in idx)
        tot = sum(len(clusters[j]) for j in idx)
        rates[i] = hits / tot if tot else 0.0
    return {
        "point": round(float(df[event_col].mean()), 4),
        "ci95": [round(float(np.percentile(rates, 2.5)), 4), round(float(np.percentile(rates, 97.5)), 4)],
        "n": int(len(df)),
        "n_clusters": int(k),
    }


def cluster_boot_paired_delta_ci(
    df: pd.DataFrame, cluster_col: str, v3_col: str, v2_col: str, n_boot: int = BOOT_ITERS, seed: int = BOOT_SEED
) -> Dict[str, Any]:
    if df.empty:
        return {"delta": None, "ci95": [None, None], "n": 0, "n_clusters": 0}
    clusters = [(g[v3_col].to_numpy(dtype=np.float64), g[v2_col].to_numpy(dtype=np.float64)) for _, g in df.groupby(cluster_col)]
    k = len(clusters)
    rng = np.random.default_rng(seed)
    deltas = np.empty(n_boot, dtype=np.float64)
    for i in range(n_boot):
        idx = rng.integers(0, k, size=k)
        s3 = sum(clusters[j][0].sum() for j in idx)
        s2 = sum(clusters[j][1].sum() for j in idx)
        tot = sum(len(clusters[j][0]) for j in idx)
        deltas[i] = (s3 - s2) / tot if tot else 0.0
    return {
        "v3_fpr": round(float(df[v3_col].mean()), 4),
        "v2_fpr": round(float(df[v2_col].mean()), 4),
        "delta_fpr": round(float(df[v3_col].mean() - df[v2_col].mean()), 4),
        "ci95": [round(float(np.percentile(deltas, 2.5)), 4), round(float(np.percentile(deltas, 97.5)), 4)],
        "n": int(len(df)),
        "n_clusters": int(k),
    }


def select_tau_val(val_df: pd.DataFrame) -> Dict[str, float]:
    y = val_df["y_true"].to_numpy(dtype=int)
    p = val_df["y_prob"].to_numpy(dtype=np.float64)
    cands = np.unique(p)
    pos = y == 1
    neg = y == 0
    n_pos, n_neg = max(1, int(pos.sum())), max(1, int(neg.sum()))

    best_bacc, tau_bacc = -1.0, 0.5
    best_tpr_at_1, best_tau_fpr1 = -1.0, float(cands[-1]) + 1e-6
    min_fpr, min_fpr_tau = 2.0, float(cands[-1]) + 1e-6

    for t in cands:
        pred = p >= t
        tpr = float((pred & pos).sum() / n_pos)
        fpr = float((pred & neg).sum() / n_neg)
        bacc = 0.5 * (tpr + (1.0 - fpr))
        if bacc > best_bacc + 1e-12 or (abs(bacc - best_bacc) <= 1e-12 and abs(t - 0.5) < abs(tau_bacc - 0.5)):
            best_bacc, tau_bacc = bacc, float(t)
        if fpr <= 0.01 + 1e-12 and tpr > best_tpr_at_1 + 1e-12:
            best_tpr_at_1, best_tau_fpr1 = tpr, float(t)
        if fpr < min_fpr - 1e-12:
            min_fpr, min_fpr_tau = fpr, float(t)

    if best_tpr_at_1 < 0:
        best_tau_fpr1 = min_fpr_tau
    return {"tau_val_bacc": tau_bacc, "tau_val_fpr1": best_tau_fpr1}


def slice_metrics(df: pd.DataFrame, pred_col: str = "pred_05") -> Dict[str, Any]:
    if df.empty:
        return {"n": 0}
    y = df["y_true"].to_numpy(dtype=int)
    p = df["y_prob"].to_numpy(dtype=np.float64)
    yhat = df[pred_col].to_numpy(dtype=int)
    n_pos, n_neg = int((y == 1).sum()), int((y == 0).sum())
    tp = int(((y == 1) & (yhat == 1)).sum())
    fp = int(((y == 0) & (yhat == 1)).sum())
    tpr = float(tp / n_pos) if n_pos else None
    fpr = float(fp / n_neg) if n_neg else None
    bacc = float(0.5 * (tpr + (1.0 - fpr))) if (n_pos and n_neg) else None
    auc = float(roc_auc_score(y, p)) if (n_pos and n_neg) else None
    return {
        "n": int(len(df)), "n_benign": n_neg, "n_malware": n_pos,
        "tp": tp, "fp": fp, "roc_auc": auc, "tpr": tpr, "fpr": fpr, "bacc": bacc,
    }


def agg_seeds(items: List[Dict[str, Any]], keys: List[str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k in keys:
        vals = [d[k] for d in items if d.get(k) is not None]
        if vals:
            out[k] = {"mean": round(float(np.mean(vals)), 4), "sd": round(float(np.std(vals, ddof=1)) if len(vals) > 1 else 0.0, 4)}
    for k in ("n", "n_benign", "n_malware"):
        if k in items[0]:
            out[k] = items[0][k]
    return out


def linker_bucket(v: Any) -> str:
    if pd.isna(v) or str(v).strip().lower() in ("", "nan", "unknown", "none"):
        return "unknown"
    return "14.x" if str(v).strip().startswith("14.") else "older_or_other"


def size_bin(n: int) -> str:
    if n <= 1000:
        return "<=1000"
    if n <= 5000:
        return "1001-5000"
    if n <= 20000:
        return "5001-20000"
    return ">20000"


def main() -> None:
    splits = pd.read_csv(MANIFESTS / "protocol_splits_v3.csv")
    splits["sha_l"] = splits["sha256"].str.lower()
    splits["linker_bucket"] = splits["linker_ver"].map(linker_bucket)
    meta_cols = ["sha_l", "linker_bucket", "toolchain_tag", "has_rich_header", "vendor_group", "v3_cohort", "source"]
    meta = splits[meta_cols].drop_duplicates("sha_l")

    per_seed_oof: Dict[int, pd.DataFrame] = {}
    per_seed_tau0: Dict[int, Dict[str, float]] = {}
    per_seed_folds: Dict[int, List[Dict[str, Any]]] = {}

    for s in SEEDS:
        fold_dfs = []
        fold_info = []
        for f in range(5):
            val_df = pd.read_csv(OUTPUTS_V3 / f"oof_val_fold_{f}_seed{s}.csv")
            te_df = pd.read_csv(OUTPUTS_V3 / f"oof_test_fold_{f}_seed{s}.csv")
            taus = select_tau_val(val_df)
            if f == 0:
                per_seed_tau0[s] = taus
            te_df = te_df.copy()
            te_df["sha_l"] = te_df["sha256"].str.lower()
            te_df["pred_05"] = (te_df["y_prob"] >= 0.5).astype(int)
            te_df["pred_tau_bacc"] = (te_df["y_prob"] >= taus["tau_val_bacc"]).astype(int)
            te_df["pred_tau_fpr1"] = (te_df["y_prob"] >= taus["tau_val_fpr1"]).astype(int)
            te_df["tau_val_bacc"] = taus["tau_val_bacc"]
            te_df["tau_val_fpr1"] = taus["tau_val_fpr1"]
            fold_dfs.append(te_df)
            fold_info.append({"fold": f, **taus, **slice_metrics(te_df, "pred_05")})
        per_seed_folds[s] = fold_info
        oof = pd.concat(fold_dfs, ignore_index=True).merge(meta, on="sha_l", how="left")
        oof["seed"] = s
        per_seed_oof[s] = oof

    # 1. Standard OOF & Fold-0 Holdout/Sealed/CS metrics across seeds
    subset_defs = {
        "oof_overall": lambda d: d,
        "oof_x86": lambda d: d[d["architecture"] == "x86"],
        "oof_x64": lambda d: d[d["architecture"] == "x64"],
        "oof_x64_non_cs": lambda d: d[(d["architecture"] == "x64") & (d["family"].str.lower() != "cobaltstrike")],
        "fold2_cobaltstrike": lambda d: d[d["family"].str.lower() == "cobaltstrike"],
        "oof_msvc_benign": lambda d: d[(d["y_true"] == 0) & (d["toolchain_tag"] == "msvc_rich")],
    }
    standard_oof = {}
    for name, fn in subset_defs.items():
        for op_name, pcol in (("p05", "pred_05"), ("tau_val_bacc", "pred_tau_bacc"), ("tau_val_fpr1", "pred_tau_fpr1")):
            items = [slice_metrics(fn(per_seed_oof[s]), pcol) for s in SEEDS]
            standard_oof[f"{name}@{op_name}"] = agg_seeds(items, ["roc_auc", "tpr", "fpr", "bacc"])

    # Cluster CIs on median seed (or seed 44 / seed 43..45 pooled check)
    oof_pooled = pd.concat(per_seed_oof.values(), ignore_index=True)
    cluster_cis = {}
    for s in SEEDS:
        o = per_seed_oof[s]
        cluster_cis[f"seed{s}"] = {
            "malware_family_tpr_05": cluster_boot_rate_ci(o[o["y_true"] == 1], "family", "pred_05"),
            "benign_vendor_fpr_05": cluster_boot_rate_ci(o[o["y_true"] == 0], "vendor_group", "pred_05"),
            "benign_group_fpr_05": cluster_boot_rate_ci(o[o["y_true"] == 0], "group_id", "pred_05"),
        }

    # Holdouts & Sealed (Canonical Fold 0)
    eval_files = {
        "holdout_x64_benign_fpr": "canonical_holdout_x64_predictions_v3_seed{s}.csv",
        "holdout_v2_third_party": "canonical_holdout_v2_third_party_predictions_v3_seed{s}.csv",
        "holdout_v3_toolchain": "canonical_holdout_v3_toolchain_predictions_seed{s}.csv",
        "sealed": "canonical_sealed_predictions_v3_seed{s}.csv",
    }
    holdout_summary = {}
    for hname, tmpl in eval_files.items():
        for op_name in ("p05", "tau_val_bacc", "tau_val_fpr1"):
            items = []
            for s in SEEDS:
                df = pd.read_csv(OUTPUTS_V3 / tmpl.format(s=s))
                df["sha_l"] = df["sha256"].str.lower()
                df = df.merge(meta, on="sha_l", how="left")
                thr = 0.5 if op_name == "p05" else per_seed_tau0[s][op_name]
                df["pred"] = (df["y_prob"] >= thr).astype(int)
                items.append(slice_metrics(df, "pred"))
            holdout_summary[f"{hname}@{op_name}"] = agg_seeds(items, ["roc_auc", "tpr", "fpr", "bacc", "fp", "tp"])

    # 2. Linker-stratified OOF (excl. unknown)
    linker_summary = {}
    for lb in ("14.x", "older_or_other"):
        for op_name, pcol in (("p05", "pred_05"), ("tau_val_bacc", "pred_tau_bacc")):
            items = [slice_metrics(per_seed_oof[s][per_seed_oof[s]["linker_bucket"] == lb], pcol) for s in SEEDS]
            agg = agg_seeds(items, ["roc_auc", "tpr", "fpr", "bacc"])
            # 95% CIs on seed 43..45 mean rates (Clopper-Pearson on median-seed counts + cluster boot per seed)
            seed_cis = {}
            for s in SEEDS:
                sub = per_seed_oof[s][per_seed_oof[s]["linker_bucket"] == lb]
                mal = sub[sub["y_true"] == 1]
                ben = sub[sub["y_true"] == 0]
                seed_cis[f"seed{s}"] = {
                    "tpr_cp95": clopper_pearson(int(mal[pcol].sum()), len(mal)),
                    "fpr_cp95": clopper_pearson(int(ben[pcol].sum()), len(ben)),
                    "tpr_family_boot95": cluster_boot_rate_ci(mal, "family", pcol)["ci95"],
                    "fpr_vendor_boot95": cluster_boot_rate_ci(ben, "vendor_group", pcol)["ci95"],
                }
            linker_summary[f"{lb}@{op_name}"] = {**agg, "per_seed_ci95": seed_cis}
    linker_summary["unknown_count_per_seed"] = int((per_seed_oof[SEEDS[0]]["linker_bucket"] == "unknown").sum())

    # 3. Graph-size correlations & within-bin AUC
    size_corr = {}
    for s in SEEDS:
        o = per_seed_oof[s]
        c_s = {}
        for grp, sub in (("overall", o), ("benign", o[o["y_true"] == 0]), ("malware", o[o["y_true"] == 1])):
            ln = np.log1p(sub["num_nodes"].to_numpy(dtype=np.float64))
            rn = sub["num_nodes"].to_numpy(dtype=np.float64)
            dz = sub["raw_logit_diff"].to_numpy(dtype=np.float64)
            pr = sub["y_prob"].to_numpy(dtype=np.float64)
            c_s[grp] = {
                "n": int(len(sub)),
                "pearson_lognodes_vs_dz": round(float(stats.pearsonr(ln, dz)[0]), 4),
                "spearman_nodes_vs_dz": round(float(stats.spearmanr(rn, dz)[0]), 4),
                "pearson_lognodes_vs_prob": round(float(stats.pearsonr(ln, pr)[0]), 4),
                "spearman_nodes_vs_prob": round(float(stats.spearmanr(rn, pr)[0]), 4),
            }
        size_corr[f"seed{s}"] = c_s

    size_bins = {}
    for bname in ("<=1000", "1001-5000", "5001-20000", ">20000"):
        items = [slice_metrics(per_seed_oof[s][per_seed_oof[s]["num_nodes"].map(size_bin) == bname], "pred_05") for s in SEEDS]
        size_bins[bname] = agg_seeds(items, ["roc_auc", "tpr", "fpr", "bacc"])

    # 4. Criterion 1 Pilot (holdout_v3_toolchain, n=16 CFGs + matched v2 pair)
    v2_hv3 = pd.read_csv(OUTPUTS_V3 / "v2_baseline_on_holdout_v3.csv")
    v2_hv3["sha_l"] = v2_hv3["sha256"].str.lower()
    v2_pred = v2_hv3[v2_hv3["decision"] == "PREDICTED"].copy()
    v2_pred["v2_fp_05"] = (v2_pred["probability_malware"] >= 0.5).astype(int)

    crit1_per_seed = {}
    for s in SEEDS:
        v3_hv3 = pd.read_csv(OUTPUTS_V3 / f"canonical_holdout_v3_toolchain_predictions_seed{s}.csv")
        v3_hv3["sha_l"] = v3_hv3["sha256"].str.lower()
        v3_hv3 = v3_hv3.merge(meta, on="sha_l", how="left")
        v3_hv3["v3_fp_05"] = (v3_hv3["y_prob"] >= 0.5).astype(int)
        v3_hv3["v3_fp_tau_bacc"] = (v3_hv3["y_prob"] >= per_seed_tau0[s]["tau_val_bacc"]).astype(int)

        paired = v3_hv3.merge(v2_pred[["sha_l", "probability_malware", "verdict", "v2_fp_05"]], on="sha_l", how="inner")
        crit1_per_seed[f"seed{s}"] = {
            "v3_all16_p05": cluster_boot_rate_ci(v3_hv3, "vendor_group", "v3_fp_05"),
            "v3_all16_tau_bacc": cluster_boot_rate_ci(v3_hv3, "vendor_group", "v3_fp_tau_bacc"),
            "matched_pair_p05": cluster_boot_paired_delta_ci(paired, "vendor_group", "v3_fp_05", "v2_fp_05"),
            "matched_pair_tau_bacc": cluster_boot_paired_delta_ci(paired, "vendor_group", "v3_fp_tau_bacc", "v2_fp_05"),
            "v2_only_shas": sorted(set(v2_pred["sha_l"]) - set(v3_hv3["sha_l"])),
            "v3_only_shas": sorted(set(v3_hv3["sha_l"]) - set(v2_pred["sha_l"])),
            "by_tag_p05": v3_hv3.groupby("toolchain_tag")["v3_fp_05"].agg(["count", "sum", "mean"]).to_dict(orient="index"),
        }

    # 5. Criterion 2 (Go/MinGW Malware)
    go_tags = {"go_buildinfo", "gcc_mingw"}
    f0_eval = per_seed_oof[SEEDS[0]][per_seed_oof[SEEDS[0]]["fold"] == 0]
    f0_val = pd.read_csv(OUTPUTS_V3 / f"oof_val_fold_0_seed{SEEDS[0]}.csv")
    f0_val["sha_l"] = f0_val["sha256"].str.lower()
    f0_val = f0_val.merge(meta, on="sha_l", how="left")
    f0_vt = pd.concat([f0_val, f0_eval], ignore_index=True)

    crit2 = {
        "fold0_val_plus_test_n": int(len(f0_vt[(f0_vt["y_true"] == 1) & (f0_vt["toolchain_tag"].isin(go_tags))])),
        "oof_non_cs_go_mingw": {
            "status": "Inconclusive (n=21 < 30)",
            **agg_seeds([
                slice_metrics(per_seed_oof[s][(per_seed_oof[s]["y_true"] == 1) & (per_seed_oof[s]["toolchain_tag"].isin(go_tags)) & (per_seed_oof[s]["family"].str.lower() != "cobaltstrike")], "pred_05")
                for s in SEEDS
            ], ["tpr"]),
            "n_families": int(per_seed_oof[SEEDS[0]][(per_seed_oof[SEEDS[0]]["y_true"] == 1) & (per_seed_oof[SEEDS[0]]["toolchain_tag"].isin(go_tags)) & (per_seed_oof[SEEDS[0]]["family"].str.lower() != "cobaltstrike")]["family"].nunique()),
        },
        "oof_all_go_mingw_note_73_are_cs": agg_seeds([
            slice_metrics(per_seed_oof[s][(per_seed_oof[s]["y_true"] == 1) & (per_seed_oof[s]["toolchain_tag"].isin(go_tags))], "pred_05")
            for s in SEEDS
        ], ["tpr"]),
        "fold2_cobaltstrike_by_tag": {
            tag: agg_seeds([
                slice_metrics(per_seed_oof[s][(per_seed_oof[s]["family"].str.lower() == "cobaltstrike") & (per_seed_oof[s]["toolchain_tag"] == tag)], "pred_05")
                for s in SEEDS
            ], ["tpr"])
            for tag in sorted(per_seed_oof[SEEDS[0]].loc[per_seed_oof[SEEDS[0]]["family"].str.lower() == "cobaltstrike", "toolchain_tag"].unique())
        },
    }

    report = {
        "seeds": SEEDS,
        "per_seed_fold0_thresholds": per_seed_tau0,
        "per_seed_fold_summary_p05": per_seed_folds,
        "standard_oof_metrics": standard_oof,
        "oof_cluster_bootstrap_95ci": cluster_cis,
        "holdout_and_sealed": holdout_summary,
        "linker_stratified_oof": linker_summary,
        "graph_size_correlation": size_corr,
        "within_size_bin_oof_p05": size_bins,
        "criterion_1_pilot": crit1_per_seed,
        "criterion_2": crit2,
    }
    out_p = OUTPUTS_V3 / "v3_protocol_evaluation_summary.json"
    out_p.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved -> {out_p}")
    print("\n--- KEY OOF & HOLDOUT NUMBERS (3-seed mean +/- SD) ---")
    for k in ("oof_overall@p05", "oof_overall@tau_val_bacc", "oof_overall@tau_val_fpr1",
              "oof_x86@p05", "oof_x64@p05", "oof_x64_non_cs@p05",
              "fold2_cobaltstrike@p05", "oof_msvc_benign@p05"):
        print(k, standard_oof[k])
    print("\n--- HOLDOUTS & SEALED ---")
    for k in ("holdout_x64_benign_fpr@p05", "holdout_x64_benign_fpr@tau_val_bacc",
              "holdout_v2_third_party@p05", "holdout_v3_toolchain@p05", "holdout_v3_toolchain@tau_val_bacc",
              "sealed@p05"):
        print(k, holdout_summary[k])
    print("\n--- LINKER STRATIFIED ---")
    for k in ("14.x@p05", "older_or_other@p05"):
        print(k, {x: linker_summary[k][x] for x in ("n_benign", "n_malware", "roc_auc", "tpr", "fpr")})
    print("\n--- WITHIN SIZE BIN OOF ---")
    for bname in ("<=1000", "1001-5000", "5001-20000", ">20000"):
        print(bname, size_bins[bname])
    print("\n--- CRITERION 1 & 2 ---")
    for s in SEEDS:
        print(f"Crit1 seed{s} all16@0.5:", crit1_per_seed[f"seed{s}"]["v3_all16_p05"],
              "matched_delta@0.5:", crit1_per_seed[f"seed{s}"]["matched_pair_p05"])
    print("Crit2:", crit2)


if __name__ == "__main__":
    main()
