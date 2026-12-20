"""
5-fold cross-validated evaluation of the pure-graph 91D GBDT + 3-hop GNN hybrid on v6 CV.

Strictly OOF over the 3,106 v6_cv CFGs (zero access to external_test_v6 or holdouts/sealed).
Uses the exact fold splits recorded in outputs_v6/oof_{val,test}_fold_{f}_seed43.csv so there is
no train/val/test leakage when training HistGradientBoostingClassifier on pure-graph features
(log1p(nodes), log1p(edges), edge/node ratio + 88D mean||max node pool; Ground Rule 4 compliant).

Reports:
  - Per-fold GNN vs GBDT vs Hybrid (val-tuned blend weight w per fold) AUC & p=0.5 FPR/TPR
  - Full 5-fold OOF metrics (overall, x86, x64) at p=0.5 and under cross-fitted 3-zone triage
    (accepted FPR <= 2.0%, accepted TPR >= 95.0%) with 1,000-resample cluster-bootstrap 95% CIs
  - CPU training/inference timing and serialized GBDT model size (for PC deployment check)
Writes outputs_v6/v6_hybrid_5fold_oof_eval.json and outputs_v6/oof_hybrid_v6_predictions.csv.
"""
from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import balanced_accuracy_score, roc_auc_score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.train_production_v3 as tp3  # noqa: E402
from scripts.benchmark_v6_stronger_gnn import _pure_graph_features  # noqa: E402
from scripts.eval_v6_oof_and_external import (  # noqa: E402
    crossfit_operating_point,
    load_v6_oof_ensemble,
)
from scripts.train_v4_uniform import _install_v4_training_cap, cap_ms_os_recs  # noqa: E402
from scripts.train_v6_uniform import (  # noqa: E402
    OUTPUTS_V6_DIR,
    SPLITS_V6,
    SVD_V6_PATH,
    _assert_v6_protocol_and_quarantine,
    _bind_v6_stage1_dir,
)

SEEDS = [43, 44, 45]
OUT_JSON = OUTPUTS_V6_DIR / "v6_hybrid_5fold_oof_eval.json"
OUT_CSV = OUTPUTS_V6_DIR / "oof_hybrid_v6_predictions.csv"


def _p05_metrics(df: pd.DataFrame, score_col: str) -> Dict[str, Any]:
    y = df["y_true"].to_numpy(dtype=int)
    s = df[score_col].to_numpy(dtype=np.float64)
    pred = (s >= 0.0).astype(int)
    ben, mal = y == 0, y == 1
    out: Dict[str, Any] = {
        "n": int(len(df)),
        "roc_auc": round(float(roc_auc_score(y, s)), 4),
        "bacc_at_0": round(float(balanced_accuracy_score(y, pred)), 4),
        "fpr_at_0": round(float(((pred == 1) & ben).sum() / max(1, int(ben.sum()))), 4),
        "tpr_at_0": round(float(((pred == 1) & mal).sum() / max(1, int(mal.sum()))), 4),
    }
    for arch in ("x86", "x64"):
        m = (df["architecture"] == arch).to_numpy()
        if m.any() and len(np.unique(y[m])) == 2:
            out[f"{arch}_auc"] = round(float(roc_auc_score(y[m], s[m])), 4)
            out[f"{arch}_fpr_0"] = round(float(((pred == 1) & ben & m).sum() / max(1, int((ben & m).sum()))), 4)
            out[f"{arch}_tpr_0"] = round(float(((pred == 1) & mal & m).sum() / max(1, int((mal & m).sum()))), 4)
    return out


def _select_blend_weight(y_val: np.ndarray, dz_gnn: np.ndarray, dz_gbdt: np.ndarray) -> float:
    best_w, best_auc = 1.0, -1.0
    for w in np.linspace(0.0, 1.0, 21):
        auc = float(roc_auc_score(y_val, w * dz_gnn + (1.0 - w) * dz_gbdt))
        if auc > best_auc:
            best_auc, best_w = auc, float(w)
    return round(best_w, 2)


def main() -> None:
    _bind_v6_stage1_dir()
    splits_df = pd.read_csv(SPLITS_V6, low_memory=False)
    splits_df["sha256"] = splits_df["sha256"].astype(str).str.lower()
    valid = _assert_v6_protocol_and_quarantine(splits_df)
    _install_v4_training_cap(valid, 280)

    cv_df = valid[valid["split"].isin(["train", "val", "test"])].copy()
    cv_recs = cv_df.to_dict(orient="records")
    quar_shas = set(splits_df.loc[~splits_df["split"].isin(["train", "val", "test"]), "sha256"])
    assert not (set(cv_df["sha256"]) & quar_shas), "Quarantine leakage in cv_df"

    oof_gnn = load_v6_oof_ensemble(splits_df)
    assert len(oof_gnn) == len(cv_df), f"Row mismatch: oof={len(oof_gnn)} vs cv={len(cv_df)}"
    assert not (set(oof_gnn["sha_l"]) & quar_shas), "Quarantine leakage in OOF"

    svd = joblib.load(SVD_V6_PATH)
    t_feat = time.perf_counter()
    X_all, _ = _pure_graph_features(cv_recs, svd)
    feat_extract_s = round(time.perf_counter() - t_feat, 2)
    sha_to_idx = {str(r["sha256"]).lower(): i for i, r in enumerate(cv_recs)}
    rec_by_sha = {str(r["sha256"]).lower(): r for r in cv_recs}
    all_cv_shas = set(sha_to_idx.keys())

    # Fold-level predictions aligned strictly to saved val/test splits for each seed
    oof_gbdt_by_seed: Dict[int, Dict[str, float]] = {s: {} for s in SEEDS}
    oof_hyb_by_seed: Dict[int, Dict[str, float]] = {s: {} for s in SEEDS}
    fold_reports: List[Dict[str, Any]] = []
    fit_times: List[float] = []
    infer_ms_per_sample: List[float] = []
    model_size_kb: List[float] = []

    for f in range(5):
        val_seed_dfs = {}
        te_seed_dfs = {}
        for s in SEEDS:
            vdf = pd.read_csv(OUTPUTS_V6_DIR / f"oof_val_fold_{f}_seed{s}.csv")
            tdf = pd.read_csv(OUTPUTS_V6_DIR / f"oof_test_fold_{f}_seed{s}.csv")
            vdf["sha_l"] = vdf["sha256"].astype(str).str.lower()
            tdf["sha_l"] = tdf["sha256"].astype(str).str.lower()
            val_seed_dfs[s] = vdf
            te_seed_dfs[s] = tdf

        val_shas = set(val_seed_dfs[43]["sha_l"])
        test_shas = set(te_seed_dfs[43]["sha_l"])
        assert not (val_shas & test_shas), f"Fold {f} val/test overlap"
        assert not ((val_shas | test_shas) & quar_shas), f"Fold {f} quarantine leak"
        tr_base_shas = sorted(all_cv_shas - val_shas - test_shas)
        assert tr_base_shas and not (set(tr_base_shas) & (val_shas | test_shas))

        val_shas_list = list(val_seed_dfs[43]["sha_l"])
        test_shas_list = list(te_seed_dfs[43]["sha_l"])
        X_va = X_all[[sha_to_idx[h] for h in val_shas_list]]
        X_te = X_all[[sha_to_idx[h] for h in test_shas_list]]

        fold_weights = []
        for s in SEEDS:
            tr_recs = [rec_by_sha[h] for h in tr_base_shas]
            tr_recs = cap_ms_os_recs(tp3._cap_cobaltstrike_recs(tr_recs, 60, seed=s), 280, seed=s)
            X_tr = X_all[[sha_to_idx[str(r["sha256"]).lower()] for r in tr_recs]]
            y_tr = np.asarray([int(r["label"]) for r in tr_recs], dtype=int)
            cell_w = tp3._compute_cell_weights_recs(tr_recs)
            w_tr = np.asarray(
                [cell_w.get((str(r["architecture"]), int(r["label"])), 1.0) for r in tr_recs],
                dtype=np.float32,
            )

            t0 = time.perf_counter()
            gbdt = HistGradientBoostingClassifier(
                max_iter=250, learning_rate=0.05, max_leaf_nodes=31, min_samples_leaf=20, random_state=s
            )
            gbdt.fit(X_tr, y_tr, sample_weight=w_tr)
            fit_times.append(time.perf_counter() - t0)

            ti = time.perf_counter()
            p_va = np.clip(gbdt.predict_proba(X_va)[:, 1], 1e-6, 1.0 - 1e-6)
            p_te = np.clip(gbdt.predict_proba(X_te)[:, 1], 1e-6, 1.0 - 1e-6)
            infer_ms_per_sample.append(((time.perf_counter() - ti) * 1000.0) / max(1, len(X_va) + len(X_te)))

            if f == 0 and s == 43:
                with tempfile.NamedTemporaryFile(suffix=".joblib") as tmp:
                    joblib.dump(gbdt, tmp.name, compress=3)
                    model_size_kb.append(Path(tmp.name).stat().st_size / 1024.0)

            dz_va_g = np.log(p_va / (1.0 - p_va))
            dz_te_g = np.log(p_te / (1.0 - p_te))

            vdf = val_seed_dfs[s]
            tdf = te_seed_dfs[s]
            va_g_map = dict(zip(val_shas_list, dz_va_g))
            te_g_map = dict(zip(test_shas_list, dz_te_g))
            va_g_aligned = np.asarray([va_g_map[h] for h in vdf["sha_l"]], dtype=np.float64)
            te_g_aligned = np.asarray([te_g_map[h] for h in tdf["sha_l"]], dtype=np.float64)

            va_gnn = vdf["raw_logit_diff"].to_numpy(dtype=np.float64)
            te_gnn = tdf["raw_logit_diff"].to_numpy(dtype=np.float64)
            w_gnn = _select_blend_weight(vdf["y_true"].to_numpy(dtype=int), va_gnn, va_g_aligned)
            fold_weights.append(w_gnn)

            te_hyb = w_gnn * te_gnn + (1.0 - w_gnn) * te_g_aligned
            for h, zg, zh in zip(tdf["sha_l"], te_g_aligned, te_hyb):
                oof_gbdt_by_seed[s][h] = float(zg)
                oof_hyb_by_seed[s][h] = float(zh)

        te_f = oof_gnn[oof_gnn["sha_l"].isin(test_shas)].copy()
        te_f["gbdt_dz"] = te_f["sha_l"].map(lambda h: float(np.mean([oof_gbdt_by_seed[s][h] for s in SEEDS])))
        te_f["hyb_dz"] = te_f["sha_l"].map(lambda h: float(np.mean([oof_hyb_by_seed[s][h] for s in SEEDS])))
        fold_reports.append({
            "fold": f,
            "n_test": int(len(te_f)),
            "val_gnn_weights": fold_weights,
            "gnn_auc": _p05_metrics(te_f, "mean_dz")["roc_auc"],
            "gbdt_auc": _p05_metrics(te_f, "gbdt_dz")["roc_auc"],
            "hybrid_auc": _p05_metrics(te_f, "hyb_dz")["roc_auc"],
            "gnn_x64_auc": _p05_metrics(te_f, "mean_dz").get("x64_auc"),
            "hybrid_x64_auc": _p05_metrics(te_f, "hyb_dz").get("x64_auc"),
        })

    # Build 3-seed OOF tables for GNN, pure-graph GBDT, and Hybrid
    ens = oof_gnn.copy()
    for s in SEEDS:
        ens[f"gbdt_dz_{s}"] = ens["sha_l"].map(oof_gbdt_by_seed[s])
        ens[f"hyb_dz_{s}"] = ens["sha_l"].map(oof_hyb_by_seed[s])
    assert ens[[f"hyb_dz_{s}" for s in SEEDS]].notna().all().all(), "Missing OOF hybrid predictions"

    gbdt_mat = ens[[f"gbdt_dz_{s}" for s in SEEDS]].to_numpy(dtype=np.float64)
    hyb_mat = ens[[f"hyb_dz_{s}" for s in SEEDS]].to_numpy(dtype=np.float64)
    ens["gbdt_mean_dz"] = gbdt_mat.mean(axis=1)
    ens["gbdt_seed_spread"] = gbdt_mat.max(axis=1) - gbdt_mat.min(axis=1)
    ens["hyb_mean_dz"] = hyb_mat.mean(axis=1)
    ens["hyb_seed_spread"] = hyb_mat.max(axis=1) - hyb_mat.min(axis=1)

    ens_gbdt = ens.copy()
    ens_gbdt["mean_dz"] = ens_gbdt["gbdt_mean_dz"]
    ens_gbdt["seed_spread"] = ens_gbdt["gbdt_seed_spread"]

    ens_hyb = ens.copy()
    ens_hyb["mean_dz"] = ens_hyb["hyb_mean_dz"]
    ens_hyb["seed_spread"] = ens_hyb["hyb_seed_spread"]

    gnn_cf = crossfit_operating_point(oof_gnn)
    gbdt_cf = crossfit_operating_point(ens_gbdt)
    hyb_cf = crossfit_operating_point(ens_hyb)

    ens[[
        "sha_l", "fold", "y_true", "architecture", "family", "vendor_group", "toolchain_tag",
        "mean_dz", "seed_spread", "gbdt_mean_dz", "hyb_mean_dz", "hyb_seed_spread",
    ]].rename(columns={"sha_l": "sha256", "mean_dz": "gnn_mean_dz", "seed_spread": "gnn_seed_spread"}).to_csv(
        OUT_CSV, index=False
    )

    x64_hyb_cf_cov = hyb_cf["x64"]["crossfit_oof"]["coverage"]
    x64_hyb_full_cov = hyb_cf["x64"]["full_oof_with_ci"]["coverage"]
    report = {
        "n_oof": int(len(ens)),
        "quarantine_external_test_v6_touched": False,
        "ground_rule_4_compliant": True,
        "runtime_profile": {
            "feature_extract_3106_s": feat_extract_s,
            "gbdt_mean_fit_s": round(float(np.mean(fit_times)), 2),
            "gbdt_mean_infer_ms_per_graph": round(float(np.mean(infer_ms_per_sample)), 4),
            "gbdt_compressed_size_kb": round(float(model_size_kb[0]), 1) if model_size_kb else None,
        },
        "fold_summary": fold_reports,
        "mean_val_gnn_weight": round(float(np.mean([w for r in fold_reports for w in r["val_gnn_weights"]])), 3),
        "p05_comparison": {
            "v6_3hop_gnn": _p05_metrics(oof_gnn, "mean_dz"),
            "pure_graph_gbdt_91d": _p05_metrics(ens, "gbdt_mean_dz"),
            "hybrid_v6_3hop_plus_gbdt": _p05_metrics(ens, "hyb_mean_dz"),
        },
        "crossfit_3zone_comparison": {
            "v6_3hop_gnn": gnn_cf,
            "pure_graph_gbdt_91d": gbdt_cf,
            "hybrid_v6_3hop_plus_gbdt": hyb_cf,
        },
        "promotion_gate_x64_cov_ge_40pct": {
            "gnn_crossfit_x64_cov": gnn_cf["x64"]["crossfit_oof"]["coverage"],
            "hybrid_crossfit_x64_cov": x64_hyb_cf_cov,
            "hybrid_full_oof_x64_cov": x64_hyb_full_cov,
            "clears_40pct_crossfit": bool(x64_hyb_cf_cov >= 0.40),
            "clears_40pct_full_oof": bool(x64_hyb_full_cov >= 0.40),
        },
    }
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({
        "n_oof": report["n_oof"],
        "runtime_profile": report["runtime_profile"],
        "mean_val_gnn_weight": report["mean_val_gnn_weight"],
        "p05_comparison": report["p05_comparison"],
        "promotion_gate_x64_cov_ge_40pct": report["promotion_gate_x64_cov_ge_40pct"],
    }, indent=2), flush=True)


if __name__ == "__main__":
    main()
