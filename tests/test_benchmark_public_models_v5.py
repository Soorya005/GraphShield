"""Tests for scripts/benchmark_public_models_v5.py."""
from __future__ import annotations

import pandas as pd
import torch

from scripts.benchmark_public_models_v5 import build_gnn_baseline, summarize_eval_predictions


def test_public_gnn_backbones_forward_and_params() -> None:
    x = torch.randn(10, 44)
    edge_index = torch.tensor([[0, 1, 2, 5, 6, 7], [1, 2, 0, 6, 7, 5]], dtype=torch.long)
    batch = torch.tensor([0, 0, 0, 0, 0, 1, 1, 1, 1, 1], dtype=torch.long)
    for name in ("gcn", "gin", "gat", "vanilla_sage"):
        m = build_gnn_baseline(name, in_channels=44, hidden_channels=64)
        out = m(x, edge_index, batch)
        assert out.shape == (2, 2), f"{name} bad shape {out.shape}"
        assert sum(p.numel() for p in m.parameters()) > 0


def test_summarize_eval_predictions_keys() -> None:
    def _df(n: int, y_true_vals: list[int], probs: list[float]) -> pd.DataFrame:
        return pd.DataFrame({
            "sha256": [f"{i:064x}" for i in range(n)],
            "y_true": y_true_vals,
            "y_prob": probs,
            "y_pred": [int(p >= 0.5) for p in probs],
            "architecture": ["x86" if i % 2 == 0 else "x64" for i in range(n)],
            "family": ["famA" if y == 1 else "ben" for y in y_true_vals],
            "num_nodes": [25000 if i == 0 else 500 for i in range(n)],
        })

    split_dfs = {
        "canonical_test": _df(4, [0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9]),
        "holdout_x64_benign_fpr": _df(2, [0, 0], [0.1, 0.6]),
        "holdout_v2_third_party": _df(2, [0, 0], [0.2, 0.3]),
        "holdout_v3_toolchain": _df(2, [0, 0], [0.7, 0.2]),
        "holdout_v4_third_party": _df(2, [0, 0], [0.1, 0.2]),
        "sealed": _df(4, [0, 0, 1, 1], [0.1, 0.3, 0.9, 0.8]),
    }
    meta = pd.DataFrame({
        "sha256": [f"{i:064x}" for i in range(4)],
        "linker_bucket": ["older_or_other", "14.x", "older_or_other", "14.x"],
    })
    res = summarize_eval_predictions(split_dfs, meta)
    assert res["test_auc"] == 1.0
    assert res["sealed_auc"] == 1.0
    assert res["holdout_x64_benign_fpr_fp"] == "1/2"
