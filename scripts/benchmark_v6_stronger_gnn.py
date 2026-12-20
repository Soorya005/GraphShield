"""
Benchmark stronger graph representations on v6 Fold 0 (train/val/test only, seed 43).

Compares against saved v6 baseline (3-hop ImprovedGraphShield):
  1. graph_gbdt_pure_91d: HistGradientBoosting over pure graph features only
     (log1p(nodes), log1p(edges), edge/node ratio + 88D mean||max node pool; Ground Rule 4 compliant).
  2. hybrid_v6_3hop_plus_gbdt: validation-tuned blend of 3-hop GNN logits + pure graph GBDT logits.
  3. Optional --with-4hop: 4-hop ImprovedGraphShield(num_layers=4) trained identically on v6 Fold 0.
Writes outputs_v6/v6_stronger_gnn_fold0.json without touching external_test_v6.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
import torch
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import balanced_accuracy_score, roc_auc_score
from torch_geometric.loader import DataLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.benchmark_public_models_v5 as bpm  # noqa: E402
import scripts.train_production_v3 as tp3  # noqa: E402
from scripts.train_v4_uniform import _install_v4_training_cap, cap_ms_os_recs  # noqa: E402
from scripts.train_v6_uniform import (  # noqa: E402
    OUTPUTS_V6_DIR,
    SPLITS_V6,
    STAGE2_V6_DIR,
    SVD_V6_PATH,
    _assert_v6_protocol_and_quarantine,
    _bind_v6_stage1_dir,
)
from src.models.improved_graphsage import ImprovedGraphShield  # noqa: E402

OUT_JSON = OUTPUTS_V6_DIR / "v6_stronger_gnn_fold0.json"


def _pure_graph_features(recs: List[Dict[str, Any]], svd: Any) -> Tuple[np.ndarray, np.ndarray]:
    """91-dim pure graph features only (zero PE size/arch/header inputs)."""
    ds = tp3.GraphDiskDataset(recs, STAGE2_V6_DIR, svd=svd)
    rows, nnodes = [], []
    for i in range(len(recs)):
        d = ds[i]
        n = int(d.x.shape[0])
        e = int(d.edge_index.shape[1])
        stat = np.array([np.log1p(n), np.log1p(e), float(e) / max(1, n)], dtype=np.float32)
        if n > 0:
            pool88 = np.concatenate([d.x.mean(dim=0).numpy(), d.x.max(dim=0).values.numpy()], axis=0)
        else:
            pool88 = np.zeros(88, dtype=np.float32)
        rows.append(np.concatenate([stat, pool88], axis=0))
        nnodes.append(n)
    return np.asarray(rows, dtype=np.float32), np.asarray(nnodes, dtype=np.int64)


def _eval_scores(df: pd.DataFrame, scores: np.ndarray) -> Dict[str, Any]:
    y = df["y_true"].to_numpy(dtype=int)
    pred = (scores >= 0.0).astype(int)
    ben = y == 0
    mal = y == 1
    out: Dict[str, Any] = {
        "n": int(len(df)),
        "roc_auc": round(float(roc_auc_score(y, scores)), 4),
        "bacc_at_0": round(float(balanced_accuracy_score(y, pred)), 4),
        "fpr_at_0": round(float(((pred == 1) & ben).sum() / max(1, int(ben.sum()))), 4),
        "tpr_at_0": round(float(((pred == 1) & mal).sum() / max(1, int(mal.sum()))), 4),
    }
    for arch in ("x86", "x64"):
        m = (df["architecture"] == arch).to_numpy()
        if m.any() and len(np.unique(y[m])) == 2:
            out[f"{arch}_auc"] = round(float(roc_auc_score(y[m], scores[m])), 4)
            out[f"{arch}_fpr_0"] = round(float(((pred == 1) & (y == 0) & m).sum() / max(1, int(((y == 0) & m).sum()))), 4)
            out[f"{arch}_tpr_0"] = round(float(((pred == 1) & (y == 1) & m).sum() / max(1, int(((y == 1) & m).sum()))), 4)
    big = (df["num_nodes"].to_numpy(dtype=int) > 20000)
    if big.any() and len(np.unique(y[big])) == 2:
        out["gt20k_n"] = int(big.sum())
        out["gt20k_auc"] = round(float(roc_auc_score(y[big], scores[big])), 4)
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--with-4hop", action="store_true")
    parser.add_argument("--epochs", type=int, default=20)
    args = parser.parse_args()

    _bind_v6_stage1_dir()
    splits_df = pd.read_csv(SPLITS_V6, low_memory=False)
    splits_df["sha256"] = splits_df["sha256"].astype(str).str.lower()
    valid = _assert_v6_protocol_and_quarantine(splits_df)
    _install_v4_training_cap(valid, 280)

    recs = valid[valid["split"].isin(["train", "val", "test"])].to_dict(orient="records")
    tr = cap_ms_os_recs(tp3._cap_cobaltstrike_recs([r for r in recs if r["split"] == "train"], 60, seed=43), 280, seed=43)
    va = [r for r in recs if r["split"] == "val"]
    te = [r for r in recs if r["split"] == "test"]
    svd = joblib.load(SVD_V6_PATH)

    val_base = pd.read_csv(OUTPUTS_V6_DIR / "oof_val_fold_0_seed43.csv")
    te_base = pd.read_csv(OUTPUTS_V6_DIR / "oof_test_fold_0_seed43.csv")
    val_base["sha_l"] = val_base["sha256"].astype(str).str.lower()
    te_base["sha_l"] = te_base["sha256"].astype(str).str.lower()

    X_tr, _ = _pure_graph_features(tr, svd)
    X_va, _ = _pure_graph_features(va, svd)
    X_te, _ = _pure_graph_features(te, svd)

    cell_w = tp3._compute_cell_weights_recs(tr)
    y_tr = np.asarray([int(r["label"]) for r in tr], dtype=int)
    w_tr = np.asarray([cell_w.get((str(r["architecture"]), int(r["label"])), 1.0) for r in tr], dtype=np.float32)

    t0 = time.perf_counter()
    gbdt = HistGradientBoostingClassifier(max_iter=250, learning_rate=0.05, max_leaf_nodes=31, min_samples_leaf=20, random_state=43)
    gbdt.fit(X_tr, y_tr, sample_weight=w_tr)
    p_va_gbdt = np.clip(gbdt.predict_proba(X_va)[:, 1], 1e-6, 1.0 - 1.0e-6)
    p_te_gbdt = np.clip(gbdt.predict_proba(X_te)[:, 1], 1e-6, 1.0 - 1.0e-6)
    dz_va_gbdt = np.log(p_va_gbdt / (1.0 - p_va_gbdt))
    dz_te_gbdt = np.log(p_te_gbdt / (1.0 - p_te_gbdt))

    va_map_gbdt = {str(r["sha256"]).lower(): float(z) for r, z in zip(va, dz_va_gbdt)}
    te_map_gbdt = {str(r["sha256"]).lower(): float(z) for r, z in zip(te, dz_te_gbdt)}
    va_gbdt_aligned = np.asarray([va_map_gbdt[s] for s in val_base["sha_l"]], dtype=np.float64)
    te_gbdt_aligned = np.asarray([te_map_gbdt[s] for s in te_base["sha_l"]], dtype=np.float64)

    va_gnn = val_base["raw_logit_diff"].to_numpy(dtype=np.float64)
    te_gnn = te_base["raw_logit_diff"].to_numpy(dtype=np.float64)

    # Validation-selected blend weight
    best_w, best_val_auc = 1.0, -1.0
    for w in np.linspace(0.0, 1.0, 21):
        sc = w * va_gnn + (1.0 - w) * va_gbdt_aligned
        auc = float(roc_auc_score(val_base["y_true"], sc))
        if auc > best_val_auc:
            best_val_auc, best_w = auc, float(w)

    report: Dict[str, Any] = {
        "fold": 0,
        "seed": 43,
        "gbdt_fit_s": round(time.perf_counter() - t0, 2),
        "val_best_gnn_weight": round(best_w, 2),
        "v6_baseline_3hop": _eval_scores(te_base, te_gnn),
        "graph_gbdt_pure_91d": _eval_scores(te_base, te_gbdt_aligned),
        "hybrid_v6_3hop_plus_gbdt": _eval_scores(te_base, best_w * te_gnn + (1.0 - best_w) * te_gbdt_aligned),
    }

    if args.with_4hop:
        tp3._set_seed(43)
        cell_w = tp3._compute_cell_weights_recs(tr)
        for r in tr:
            r["_sample_weight"] = cell_w.get((str(r["architecture"]), int(r["label"])), 1.0)
        tr_loader = DataLoader(tp3.GraphDiskDataset(tr, STAGE2_V6_DIR, svd=svd), batch_size=8, shuffle=True, num_workers=0)
        va_loader = DataLoader(tp3.GraphDiskDataset(va, STAGE2_V6_DIR, svd=svd), batch_size=8, shuffle=False, num_workers=0)
        te_loader = DataLoader(tp3.GraphDiskDataset(te, STAGE2_V6_DIR, svd=svd), batch_size=8, shuffle=False, num_workers=0)
        m4 = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=4, dropout=0.5)
        m4, sc4, info4 = bpm._train_gnn_model(m4, tr_loader, va_loader, epochs=args.epochs, lr=tp3.LR, batch_size=8, grad_accum=4, patience=6, device=torch.device("cpu"))
        p4_te = tp3.predict_loader(m4, sc4, te_loader, torch.device("cpu"))
        p4_te["sha_l"] = p4_te["sha256"].astype(str).str.lower()
        m_map = dict(zip(p4_te["sha_l"], p4_te["raw_logit_diff"]))
        te_4hop = np.asarray([float(m_map[s]) for s in te_base["sha_l"]], dtype=np.float64)
        report["v6_4hop_residual_sage"] = {**info4, **_eval_scores(te_base, te_4hop)}

    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
