"""Unit tests for APIGraphShield forward pass and PyG batching."""

from __future__ import annotations

import torch
from torch_geometric.data import Data
from torch_geometric.loader import DataLoader

from scripts.run_phase2_api_pilot import APIGraphShield
from src.features.api_ontology import GRAPH_API_DIM, NUM_API_BUCKETS


def test_api_graphshield_batching_and_forward():
    d1 = Data(
        x=torch.randn(5, 44 + NUM_API_BUCKETS),
        edge_index=torch.tensor([[0, 1, 2], [1, 2, 3]], dtype=torch.long),
        api_summary=torch.rand(1, GRAPH_API_DIM),
        y=torch.tensor([0]),
    )
    d2 = Data(
        x=torch.randn(7, 44 + NUM_API_BUCKETS),
        edge_index=torch.tensor([[0, 2, 4], [1, 3, 5]], dtype=torch.long),
        api_summary=torch.rand(1, GRAPH_API_DIM),
        y=torch.tensor([1]),
    )
    batch = next(iter(DataLoader([d1, d2], batch_size=2)))
    assert batch.api_summary.shape == (2, GRAPH_API_DIM)

    model = APIGraphShield()
    out = model(batch.x, batch.edge_index, batch.batch, batch.api_summary)
    assert out.shape == (2, 2)
    assert torch.isfinite(out).all()
