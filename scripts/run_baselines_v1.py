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

import argparse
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

from scripts.build_graph_features_v3 import STAGE1_DIR, _load_stage1_csr, fit_svd_from_stage1
from scripts.train_production_v3 import compute_sliced_metrics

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


def _stream_pooled_vectors(recs: list[dict], svd) -> tuple[torch.Tensor, list[dict]]:
    vecs, kept = [], []
    for r in recs:
        npz_path = STAGE1_DIR / f"{r['sha256']}.npz"
        if not npz_path.exists():
            continue
        struct_feats, tok_csr, _ = _load_stage1_csr(npz_path)
        if struct_feats.shape[0] == 0:
            continue
        x = np.hstack([struct_feats, svd.transform(tok_csr).astype(np.float32)]).astype(np.float32, copy=False)
        xt = torch.from_numpy(x)
        vecs.append(torch.cat([xt.mean(dim=0), xt.max(dim=0).values], dim=0))
        kept.append(r)
    return torch.stack(vecs), kept


def _eval_no_mp_oof(headline_df: pd.DataFrame, epochs: int = 30) -> pd.DataFrame:
    torch.manual_seed(SEED)
    rng = np.random.default_rng(SEED)
    recs = headline_df.to_dict(orient="records")
    oof_parts = []
    for te_fold in range(5):
        va_fold = (te_fold + 1) % 5
        tr_recs = [r for r in recs if int(r["cv_fold"]) not in (te_fold, va_fold)]
        te_recs = [r for r in recs if int(r["cv_fold"]) == te_fold]

        # Cap CobaltStrike in training at 60
        cs = [r for r in tr_recs if int(r["label"]) == 1 and r["architecture"] == "x64" and str(r["family"]).lower() == "cobaltstrike"]
        if len(cs) > 60:
            keep_cs = set(rng.choice([r["sha256"] for r in cs], size=60, replace=False))
            tr_recs = [r for r in tr_recs if r not in cs or r["sha256"] in keep_cs]

        svd_f = fit_svd_from_stage1([r["sha256"] for r in tr_recs], max_nodes_per_graph=500)
        X_tr, tr_kept = _stream_pooled_vectors(tr_recs, svd_f)
        X_te, te_kept = _stream_pooled_vectors(te_recs, svd_f)

        # Dynamic arch x label cell weights
        from collections import Counter
        cnt = Counter((r["architecture"], int(r["label"])) for r in tr_kept)
        cw = {}
        for arch in ("x86", "x64"):
            nb, nm = cnt.get((arch, 0), 0), cnt.get((arch, 1), 0)
            cw[(arch, 0)] = (nb + nm) / (2.0 * nb) if nb and nm else 1.0
            cw[(arch, 1)] = (nb + nm) / (2.0 * nm) if nb and nm else 1.0

        y_tr = torch.tensor([int(r["label"]) for r in tr_kept], dtype=torch.long)
        w_tr = torch.tensor([cw[(r["architecture"], int(r["label"]))] for r in tr_kept], dtype=torch.float32)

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
        for r, p in zip(te_kept, probs):
            oof_parts.append({
                "sha256": r["sha256"],
                "y_true": int(r["label"]),
                "y_prob": float(p),
                "y_pred": int(p >= 0.5),
                "architecture": r["architecture"],
                "family": r["family"],
                "num_nodes": int(r["num_nodes"]),
            })
    return pd.DataFrame(oof_parts)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--splits_csv", type=Path, default=MANIFESTS / "protocol_splits_v1.csv")
    parser.add_argument("--out_json", type=Path, default=OUTPUTS / "baselines_v1_report.json")
    args = parser.parse_args()

    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    splits = pd.read_csv(args.splits_csv)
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

    out_path = args.out_json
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
