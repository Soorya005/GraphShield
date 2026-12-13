"""Unit tests for APIGraphShield forward pass and PyG batching."""

from __future__ import annotations

import torch
from torch_geometric.data import Data
from torch_geometric.loader import DataLoader

from scripts.run_phase2_api_pilot import APIGraphShield
from src.features.api_ontology import GRAPH_API_DIM, NUM_API_BUCKETS
from src.models.improved_graphsage import ImprovedGraphShield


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


def test_node_only_62_improved_graphshield_forward_unscaled():
    x = torch.cat([torch.randn(6, 44), torch.tensor([[0.0] * 18, [1.0] + [0.0] * 17, [0.0] * 18, [0.0] * 18, [0.0] * 5 + [1.0] + [0.0] * 12, [0.0] * 18])], dim=1)
    assert set(x[:, 44:].unique().tolist()).issubset({0.0, 1.0})
    ei = torch.tensor([[0, 1, 2, 3], [1, 2, 3, 4]], dtype=torch.long)
    batch = torch.zeros(6, dtype=torch.long)
    model = ImprovedGraphShield(in_channels=44 + NUM_API_BUCKETS, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
    out = model(x, ei, batch)
    assert out.shape == (1, 2)
    assert torch.isfinite(out).all()
