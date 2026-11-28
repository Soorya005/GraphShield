"""
Baselines Runner (Protocol Freeze v1, Section 11)
=================================================
Evaluates all 4 non-GNN baselines on the exact same 5-fold group-disjoint
splits (data_v3/manifests/protocol_splits_v1.csv) before GNN training:
  1. arch_only: predict malware iff architecture == x86
  2. size_only_per_arch: LogReg on [log1p(file_size), log1p(N), log1p(E)] per arch
  3. manifest_plus_cfg_summary: HistGradientBoosting on [log1p(file_size), log1p(N), log1p(E), log1p(sum_instr), is_x86]
  4. no_message_passing_mlp: 2-layer MLP on global (mean || max) pool of 44D node features
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any, Dict

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
import torch
import torch.nn as nn
import torch.nn.functional as F

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))
sys.path.insert(0, str(PROJECT_ROOT))

from scripts.build_graph_features_v3 import build_pyg_graphs_from_stage1, fit_svd_from_stage1
from scripts.train_production_v3 import _attach_dynamic_cell_weights, _cap_cobaltstrike, compute_sliced_metrics

SEED = 42
DATA_V3 = PROJECT_ROOT / "data_v3"
MANIFESTS = DATA_V3 / "manifests"
OUTPUTS = PROJECT_ROOT / "outputs"


class PoolMLP(nn.Module):
    """2-layer MLP over global mean+max pooled 44D node features (zero message passing)."""

    def __init__(self, in_dim: int = 88, hidden: int = 64):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(in_dim, hidden),
            nn.LayerNorm(hidden),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(hidden, 2),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x)


def _eval_no_mp_oof(headline_df: pd.DataFrame, epochs: int = 30) -> pd.DataFrame:
    torch.manual_seed(SEED)
    recs = headline_df.to_dict(orient="records")
    oof_parts = []
    for te_fold in range(5):
        va_fold = (te_fold + 1) % 5
        tr_recs = [r for r in recs if int(r["cv_fold"]) not in (te_fold, va_fold)]
        va_recs = [r for r in recs if int(r["cv_fold"]) == va_fold]
        te_recs = [r for r in recs if int(r["cv_fold"]) == te_fold]

        svd_f = fit_svd_from_stage1([r["sha256"] for r in tr_recs], max_nodes_per_graph=500)
        f_cache = build_pyg_graphs_from_stage1(tr_recs + va_recs + te_recs, svd_f)

        def _pool_vec(g):
            return torch.cat([g.x.mean(dim=0), g.x.max(dim=0).values], dim=0)

        tr_g = _cap_cobaltstrike([f_cache[r["sha256"]] for r in tr_recs if r["sha256"] in f_cache], 60, SEED)
        _attach_dynamic_cell_weights(tr_g)
        X_tr = torch.stack([_pool_vec(g) for g in tr_g])
        y_tr = torch.tensor([int(g.y.item()) for g in tr_g], dtype=torch.long)
        w_tr = torch.tensor([float(g.sample_weight.item()) for g in tr_g], dtype=torch.float32)

        te_g = [f_cache[r["sha256"]] for r in te_recs if r["sha256"] in f_cache]
        X_te = torch.stack([_pool_vec(g) for g in te_g])

        model = PoolMLP(in_dim=88, hidden=64)
        opt = torch.optim.AdamW(model.parameters(), lr=1e-3, weight_decay=1e-4)
        for _ in range(epochs):
            model.train()
            opt.zero_grad()
            loss = (F.cross_entropy(model(X_tr), y_tr, reduction="none") * w_tr).mean()
            loss.backward()
            opt.step()

        model.eval()
        with torch.no_grad():
            probs = F.softmax(model(X_te), dim=1)[:, 1].numpy()
        for g, p in zip(te_g, probs):
            oof_parts.append({
                "sha256": g.sha256,
                "y_true": int(g.y.item()),
                "y_prob": float(p),
                "y_pred": int(p >= 0.5),
                "architecture": g.architecture,
                "family": g.family,
                "num_nodes": int(g.x.size(0)),
            })
    return pd.DataFrame(oof_parts)


def main() -> None:
    OUTPUTS.mkdir(parents=True, exist_ok=True)
    splits = pd.read_csv(MANIFESTS / "protocol_splits_v1.csv")
    stats = pd.read_csv(MANIFESTS / "cfg_summary_stats.csv")
    splits["sha256"] = splits["sha256"].str.lower()
    stats["sha256"] = stats["sha256"].str.lower()

    hl = splits[splits["split"].isin(["train", "val", "test"])].merge(stats, on="sha256", how="inner")
    assert len(hl) > 0, "No headline rows matched cfg_summary_stats.csv"

    results: Dict[str, Any] = {"n_headline": len(hl)}

    # 1. Arch-only floor
    arch_df = pd.DataFrame({
        "sha256": hl["sha256"],
        "y_true": hl["label"],
        "y_prob": (hl["architecture"] == "x86").astype(float),
        "y_pred": (hl["architecture"] == "x86").astype(int),
        "architecture": hl["architecture"],
        "family": hl["family"],
        "num_nodes": hl["num_nodes"],
    })
    results["1_arch_only"] = compute_sliced_metrics(arch_df)

    # 2. Size-only per arch (5-fold OOF)
    size_cols = ["log_fsize", "log_n", "log_e"]
    hl["log_fsize"] = np.log1p(hl["file_size"].clip(lower=0))
    hl["log_n"] = np.log1p(hl["num_nodes"].clip(lower=0))
    hl["log_e"] = np.log1p(hl["num_edges"].clip(lower=0))
    hl["log_instr"] = np.log1p(hl["sum_instr"].clip(lower=0))
    hl["is_x86"] = (hl["architecture"] == "x86").astype(float)

    size_oof = np.zeros(len(hl), dtype=np.float64)
    for arch in ("x86", "x64"):
        amask = hl["architecture"] == arch
        for fold in range(5):
            tr = amask & (hl["cv_fold"] != fold)
            te = amask & (hl["cv_fold"] == fold)
            scaler = StandardScaler()
            X_tr = scaler.fit_transform(hl.loc[tr, size_cols])
            X_te = scaler.transform(hl.loc[te, size_cols])
            clf = LogisticRegression(class_weight="balanced", max_iter=1000, random_state=SEED)
            clf.fit(X_tr, hl.loc[tr, "label"])
            size_oof[te.to_numpy()] = clf.predict_proba(X_te)[:, 1]

    size_df = pd.DataFrame({
        "sha256": hl["sha256"],
        "y_true": hl["label"],
        "y_prob": size_oof,
        "y_pred": (size_oof >= 0.5).astype(int),
        "architecture": hl["architecture"],
        "family": hl["family"],
        "num_nodes": hl["num_nodes"],
    })
    results["2_size_only_per_arch"] = compute_sliced_metrics(size_df)

    # 3. Manifest + CFG summary stats (5-fold OOF HistGradientBoosting with cell weights)
    sum_cols = ["log_fsize", "log_n", "log_e", "log_instr", "is_x86"]
    sum_oof = np.zeros(len(hl), dtype=np.float64)
    for fold in range(5):
        tr = hl["cv_fold"] != fold
        te = hl["cv_fold"] == fold
        clf = HistGradientBoostingClassifier(max_iter=200, max_depth=4, random_state=SEED)
        clf.fit(hl.loc[tr, sum_cols], hl.loc[tr, "label"], sample_weight=hl.loc[tr, "cell_weight"])
        sum_oof[te.to_numpy()] = clf.predict_proba(hl.loc[te, sum_cols])[:, 1]

    sum_df = pd.DataFrame({
        "sha256": hl["sha256"],
        "y_true": hl["label"],
        "y_prob": sum_oof,
        "y_pred": (sum_oof >= 0.5).astype(int),
        "architecture": hl["architecture"],
        "family": hl["family"],
        "num_nodes": hl["num_nodes"],
    })
    results["3_manifest_plus_cfg_summary"] = compute_sliced_metrics(sum_df)

    # 4. No-message-passing MLP (5-fold OOF on pooled 44D features)
    if (DATA_V3 / "stage1_cache").exists():
        nomp_df = _eval_no_mp_oof(hl)
        results["4_no_message_passing_mlp"] = compute_sliced_metrics(nomp_df)

    out_path = OUTPUTS / "baselines_v1_report.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print("=== Baselines v1 OOF Summary (ROC-AUC / TPR / FPR) ===")
    for name in ("1_arch_only", "2_size_only_per_arch", "3_manifest_plus_cfg_summary", "4_no_message_passing_mlp"):
        if name not in results:
            continue
        x86 = results[name].get("x86", {})
        x64 = results[name].get("x64", {})
        print(
            f"  {name:30s} | x86 AUC={x86.get('roc_auc') or 0:.3f} TPR={x86.get('tpr',0):.3f} FPR={x86.get('fpr',0):.3f}"
            f" | x64 AUC={x64.get('roc_auc') or 0:.3f} TPR={x64.get('tpr',0):.3f} FPR={x64.get('fpr',0):.3f}"
        )
    print(f"\nSaved -> {out_path}")


if __name__ == "__main__":
    main()
