"""
scripts/analyze_ablation_v2.py
==============================
Post-ablation light CPU analysis:
(1) x64 non-CS AUC, pAUC@5%, TPR@1%FPR, TPR@5%FPR excluding MSYS2 per variant + full v2;
    MSYS2 (n=36) raw_logit_diff distribution comparison.
(2) Paired family-cluster bootstrap 95% CIs (n_boot=10000, SEED=42) of each variant
    vs full v2 model on x86, x64_non_cs (all & excl. MSYS2), and CS zero-shot (Fold 2).
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score, roc_curve

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FULL_V2_CSV = PROJECT_ROOT / "outputs_v2" / "oof_v2_gnn_vs_baselines.csv"
ABLATION_DIR = PROJECT_ROOT / "outputs_ablation_v2"
VARIANTS = ["struct12", "svd32", "shuffled_edges", "topo9"]
SEED = 42
N_BOOT = 10000


def _tpr_at_fpr(y_true: np.ndarray, y_prob: np.ndarray, max_fpr: float) -> float:
    fpr, tpr, _ = roc_curve(y_true, y_prob)
    idx = np.where(fpr <= max_fpr)[0]
    return float(tpr[idx[-1]]) if len(idx) else 0.0


def _metrics_dict(y_true: np.ndarray, y_prob: np.ndarray) -> Dict[str, Any]:
    y_pred = (y_prob >= 0.5).astype(int)
    n_pos = int((y_true == 1).sum())
    n_neg = int((y_true == 0).sum())
    fp = int(((y_pred == 1) & (y_true == 0)).sum())
    return {
        "n_benign": n_neg,
        "n_malware": n_pos,
        "roc_auc": float(roc_auc_score(y_true, y_prob)),
        "pauc_5pct": float(roc_auc_score(y_true, y_prob, max_fpr=0.05)),
        "tpr_1pct": _tpr_at_fpr(y_true, y_prob, 0.01),
        "tpr_5pct": _tpr_at_fpr(y_true, y_prob, 0.05),
        "fpr_at_0.5": float(fp / n_neg) if n_neg else 0.0,
    }


def paired_cluster_bootstrap(
    y_true: np.ndarray,
    prob_var: np.ndarray,
    prob_full: np.ndarray,
    clusters: np.ndarray,
    n_boot: int = N_BOOT,
    seed: int = SEED,
) -> Dict[str, Any]:
    """Stratified cluster bootstrap keeping benign and malware clusters non-empty."""
    rng = np.random.default_rng(seed)

    # Separate clusters by label (every boot_cluster is purely benign or purely malware)
    pos_groups: List[np.ndarray] = []
    neg_groups: List[np.ndarray] = []
    for c in np.unique(clusters):
        idx = np.where(clusters == c)[0]
        if (y_true[idx] == 1).any():
            pos_groups.append(idx)
        else:
            neg_groups.append(idx)

    k_pos, k_neg = len(pos_groups), len(neg_groups)
    d_auc = np.empty(n_boot, dtype=np.float64)
    d_tpr1 = np.empty(n_boot, dtype=np.float64)
    auc_v_arr = np.empty(n_boot, dtype=np.float64)

    for b in range(n_boot):
        p_pick = rng.integers(0, k_pos, size=k_pos)
        n_pick = rng.integers(0, k_neg, size=k_neg)
        b_idx = np.concatenate([pos_groups[i] for i in p_pick] + [neg_groups[i] for i in n_pick])
        yb = y_true[b_idx]
        pv = prob_var[b_idx]
        pf = prob_full[b_idx]
        av = float(roc_auc_score(yb, pv))
        af = float(roc_auc_score(yb, pf))
        auc_v_arr[b] = av
        d_auc[b] = av - af
        d_tpr1[b] = _tpr_at_fpr(yb, pv, 0.01) - _tpr_at_fpr(yb, pf, 0.01)

    pt_auc_v = float(roc_auc_score(y_true, prob_var))
    pt_auc_f = float(roc_auc_score(y_true, prob_full))
    pt_tpr1_v = _tpr_at_fpr(y_true, prob_var, 0.01)
    pt_tpr1_f = _tpr_at_fpr(y_true, prob_full, 0.01)

    return {
        "n_pos_clusters": k_pos,
        "n_neg_clusters": k_neg,
        "var_auc": round(pt_auc_v, 4),
        "full_auc": round(pt_auc_f, 4),
        "delta_auc": round(pt_auc_v - pt_auc_f, 4),
        "delta_auc_ci95": [round(float(np.percentile(d_auc, 2.5)), 4), round(float(np.percentile(d_auc, 97.5)), 4)],
        "var_tpr_1pct": round(pt_tpr1_v, 4),
        "full_tpr_1pct": round(pt_tpr1_f, 4),
        "delta_tpr_1pct": round(pt_tpr1_v - pt_tpr1_f, 4),
        "delta_tpr_1pct_ci95": [round(float(np.percentile(d_tpr1, 2.5)), 4), round(float(np.percentile(d_tpr1, 97.5)), 4)],
    }


def main():
    full_df = pd.read_csv(FULL_V2_CSV)
    full_df["sha256"] = full_df["sha256"].str.lower()
    full_df = full_df.sort_values("sha256").reset_index(drop=True)

    models: Dict[str, pd.DataFrame] = {"full_v2": full_df}
    for v in VARIANTS:
        vdf = pd.read_csv(ABLATION_DIR / v / "oof_predictions.csv")
        vdf["sha256"] = vdf["sha256"].str.lower()
        # Align exact row order and carry boot_cluster from full_df
        vdf = full_df[["sha256", "boot_cluster"]].merge(vdf, on="sha256", how="inner")
        assert len(vdf) == len(full_df), f"Row mismatch for {v}: {len(vdf)} vs {len(full_df)}"
        models[v] = vdf

    # 1. x64 non-CS excl MSYS2
    x64_excl_msys2: Dict[str, Any] = {}
    mask_x64_no_msys = (
        (full_df["architecture"] == "x64")
        & (full_df["family"].str.lower() != "cobaltstrike")
        & (full_df["report_bucket"] != "MSYS2")
    )
    for name, mdf in models.items():
        sub = mdf[mask_x64_no_msys]
        x64_excl_msys2[name] = _metrics_dict(sub["y_true"].to_numpy(), sub["y_prob"].to_numpy())

    # 2. MSYS2 raw_logit_diff distribution
    mask_msys = full_df["report_bucket"] == "MSYS2"
    msys_stats: Dict[str, Any] = {}
    for name, mdf in models.items():
        z = mdf.loc[mask_msys, "raw_logit_diff"].to_numpy()
        p = mdf.loc[mask_msys, "y_prob"].to_numpy()
        msys_stats[name] = {
            "n": int(len(z)),
            "fp_at_p0.5": int((p >= 0.5).sum()),
            "raw_ge_0": int((z >= 0.0).sum()),
            "raw_ge_1": int((z >= 1.0).sum()),
            "min": round(float(np.min(z)), 3),
            "q25": round(float(np.percentile(z, 25)), 3),
            "median": round(float(np.median(z)), 3),
            "mean": round(float(np.mean(z)), 3),
            "std": round(float(np.std(z)), 3),
            "q75": round(float(np.percentile(z, 75)), 3),
            "max": round(float(np.max(z)), 3),
        }

    # 3. Paired family-cluster bootstrap CIs (variant vs full_v2)
    slices = {
        "x86": full_df["architecture"] == "x86",
        "x64_non_cs_all": (full_df["architecture"] == "x64") & (full_df["family"].str.lower() != "cobaltstrike"),
        "x64_non_cs_excl_msys2": mask_x64_no_msys,
        "cs_zero_shot_fold2": (
            (full_df["architecture"] == "x64")
            & (full_df["fold"] == 2)
            & ((full_df["family"].str.lower() == "cobaltstrike") | (full_df["y_true"] == 0))
        ),
    }

    paired_cis: Dict[str, Dict[str, Any]] = {}
    y_all = full_df["y_true"].to_numpy()
    p_full_all = full_df["y_prob"].to_numpy()
    cl_all = full_df["boot_cluster"].astype(str).to_numpy()

    for v in VARIANTS:
        paired_cis[v] = {}
        p_var_all = models[v]["y_prob"].to_numpy()
        for sname, smask in slices.items():
            idx = smask.to_numpy()
            paired_cis[v][sname] = paired_cluster_bootstrap(
                y_all[idx], p_var_all[idx], p_full_all[idx], cl_all[idx], n_boot=N_BOOT, seed=SEED
            )

    out = {
        "x64_non_cs_excl_msys2": x64_excl_msys2,
        "msys2_logit_diff_distributions": msys_stats,
        "paired_cluster_bootstrap_vs_full_v2": paired_cis,
    }
    out_path = ABLATION_DIR / "ablation_paired_analysis.json"
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")

    print("=== 1. x64 non-CS (excl. MSYS2, n_benign=913, n_malware=88 -> wait check) ===")
    for name, m in x64_excl_msys2.items():
        print(
            f"  {name:15s} | nB={m['n_benign']} nM={m['n_malware']} | "
            f"AUC={m['roc_auc']:.4f} | pAUC@5%={m['pauc_5pct']:.4f} | "
            f"TPR@1%={m['tpr_1pct']:.4f} | TPR@5%={m['tpr_5pct']:.4f} | FPR@0.5={m['fpr_at_0.5']:.4f}"
        )

    print("\n=== 2. MSYS2 raw_logit_diff distributions (n=36) ===")
    for name, s in msys_stats.items():
        print(
            f"  {name:15s} | FP@0.5={s['fp_at_p0.5']:2d}/36 | raw>=0:{s['raw_ge_0']:2d} | "
            f"min={s['min']:6.2f} q25={s['q25']:6.2f} med={s['median']:6.2f} "
            f"mean={s['mean']:6.2f}±{s['std']:4.2f} q75={s['q75']:6.2f} max={s['max']:6.2f}"
        )

    print("\n=== 3. Paired Family-Cluster Bootstrap CIs (Variant - Full v2, n_boot=10000) ===")
    for sname in slices:
        print(f"\n-- Slice: {sname} --")
        for v in VARIANTS:
            r = paired_cis[v][sname]
            print(
                f"  {v:15s} | dAUC={r['delta_auc']:+.4f} {r['delta_auc_ci95']} | "
                f"dTPR@1%={r['delta_tpr_1pct']:+.4f} {r['delta_tpr_1pct_ci95']}"
            )


if __name__ == "__main__":
    main()
