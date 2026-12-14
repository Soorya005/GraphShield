"""
GraphShield Phase 5 / R2 -- Enhanced Graph Neural Network Architecture
========================================================================

Implements ImprovedGraphShield incorporating:
1. Deep Residual SAGE blocks with GraphNorm and skip connections.
2. Multi-Hop basic block receptive field (default k=3).
3. Hybrid Readout with Attentional Pooling, Mean Pooling, and Size-Invariant Max Pooling.
4. Normalized Classification MLP Head with LayerNorm and Dropout.
5. Strict interface conformance:
   model(x: Tensor, edge_index: Tensor, batch: Tensor) -> logits: Tensor [B, 2]
"""

from __future__ import annotations

import math
from typing import Optional, Tuple, Union

import torch
import torch.nn as nn
import torch.nn.functional as F

try:
    from torch_geometric.nn import (
        GraphNorm,
        SAGEConv,
        global_add_pool,
        global_max_pool,
        global_mean_pool,
    )
except ImportError:
    SAGEConv = None
    GraphNorm = None
    global_mean_pool = None
    global_max_pool = None
    global_add_pool = None

try:
    from torch_geometric.nn.aggr import AttentionalAggregation
except ImportError:
    AttentionalAggregation = None

try:
    from torch_geometric.nn import GlobalAttention
except ImportError:
    GlobalAttention = None


class ResidualSAGEBlock(nn.Module):
    """Residual GraphSAGE block with Graph Normalization and skip connection.

    Computes:
        out = ReLU(GraphNorm(SAGEConv(h, edge_index), batch)) + h
    """

    def __init__(self, hidden_dim: int, aggr: str = "mean"):
        super().__init__()
        if SAGEConv is None or GraphNorm is None:
            raise ImportError("PyTorch Geometric is required for ResidualSAGEBlock.")
        self.hidden_dim = hidden_dim
        self.conv = SAGEConv(hidden_dim, hidden_dim, aggr=aggr)
        self.norm = GraphNorm(hidden_dim)

    def forward(
        self,
        h: torch.Tensor,
        edge_index: torch.Tensor,
        batch: Optional[torch.Tensor] = None,
    ) -> torch.Tensor:
        if batch is None:
            batch = torch.zeros(h.size(0), dtype=torch.long, device=h.device)

        identity = h
        out = self.conv(h, edge_index)
        out = self.norm(out, batch)
        out = F.relu(out)
        return out + identity


class AttentionalGraphReadout(nn.Module):
    """Attentional graph readout using learnable basic block gating network.

    Dynamically weights security-critical basic block clusters over uninformative
    compiler runtime boilerplate.
    """

    def __init__(self, hidden_dim: int):
        super().__init__()
        gate_nn = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.LeakyReLU(0.2),
            nn.Linear(hidden_dim // 2, 1),
        )

        if AttentionalAggregation is not None:
            self.attention_pool = AttentionalAggregation(gate_nn=gate_nn)
            self._is_aggr = True
        elif GlobalAttention is not None:
            self.attention_pool = GlobalAttention(gate_nn=gate_nn)
            self._is_aggr = False
        else:
            raise ImportError(
                "PyTorch Geometric AttentionalAggregation or GlobalAttention is required."
            )

    def forward(self, h: torch.Tensor, batch: torch.Tensor) -> torch.Tensor:
        if self._is_aggr:
            return self.attention_pool(h, index=batch)
        return self.attention_pool(h, batch)


class SizeInvariantPooling(nn.Module):
    """Calibrated maximum pooling that normalizes against graph order growth.

    Standard global_max_pool exhibits O(sqrt(2 * ln(N))) asymptotic magnitude drift
    under extreme value theory, inducing an artificial graph-size shortcut (r = -0.560).
    SizeInvariantPooling scales max activations by 1 / sqrt(ln(N + e)) to preserve
    scale invariance across varying graph sizes.
    """

    def __init__(self, hidden_dim: Optional[int] = None):
        super().__init__()
        self.hidden_dim = hidden_dim

    def forward(self, h: torch.Tensor, batch: torch.Tensor) -> torch.Tensor:
        if global_max_pool is None or global_add_pool is None:
            raise ImportError("PyTorch Geometric pooling operators required.")

        h_max = global_max_pool(h, batch)  # [B, hidden_dim]

        # Compute per-graph node count via global_add_pool on indicator tensor
        ones = torch.ones(h.size(0), 1, device=h.device, dtype=h.dtype)
        node_counts = global_add_pool(ones, batch).squeeze(-1)  # [B]

        # Denominator scaling factor: sqrt(ln(N + e))
        e_const = math.e
        scale = torch.sqrt(torch.log(node_counts + e_const)).unsqueeze(1)  # [B, 1]

        return h_max / scale


class ImprovedGraphShield(nn.Module):
    """Enhanced GraphShield Graph Neural Network Architecture.

    Architecture Details
    --------------------
    1. Input Projection: Linear(in_channels, hidden_channels) -> LayerNorm -> ReLU
    2. Deep Residual Backbone: k ResidualSAGEBlocks with GraphNorm & skip connections
    3. Multi-Head Readout:
       - Attentional Graph Readout (GlobalAttention / AttentionalAggregation) [hidden_channels]
       - Global Mean Pooling [hidden_channels]
       - Size-Invariant Calibrated Max Pooling [hidden_channels]
       - Concatenation -> [hidden_channels * 3]
    4. Normalized MLP Classification Head:
       - LayerNorm(hidden_channels * 3) -> Linear -> ReLU -> Dropout(0.5) -> Linear(hidden_channels, num_classes)
    """

    def __init__(
        self,
        in_channels: int = 44,
        hidden_channels: int = 64,
        num_classes: int = 2,
        num_layers: int = 3,
        dropout: float = 0.5,
    ):
        super().__init__()

        if SAGEConv is None:
            raise ImportError("PyTorch Geometric is required for ImprovedGraphShield.")

        self.in_channels = in_channels
        self.hidden_channels = hidden_channels
        self.num_classes = num_classes
        self.num_layers = num_layers
        self.dropout_prob = dropout

        # 1. Input projection and normalization
        self.input_proj = nn.Linear(in_channels, hidden_channels)
        self.input_norm = nn.LayerNorm(hidden_channels)

        # 2. Residual message-passing backbone (k layers)
        self.blocks = nn.ModuleList(
            [ResidualSAGEBlock(hidden_channels) for _ in range(num_layers)]
        )

        # 3. Hybrid readout modules
        self.att_readout = AttentionalGraphReadout(hidden_channels)
        self.size_pool = SizeInvariantPooling(hidden_channels)

        # Total graph representation dimension: att (64) + mean (64) + norm_max (64) = 192
        readout_dim = hidden_channels * 3

        # 4. Normalized MLP Classification Head
        self.classifier = nn.Sequential(
            nn.LayerNorm(readout_dim),
            nn.Linear(readout_dim, hidden_channels),
            nn.ReLU(),
            nn.Dropout(p=dropout),
            nn.Linear(hidden_channels, num_classes),
        )

    def get_embeddings(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor,
        batch: Optional[torch.Tensor] = None,
    ) -> torch.Tensor:
        """Extract multi-head pooled graph embeddings of shape [B, hidden_channels * 3]."""
        if batch is None:
            batch = torch.zeros(x.size(0), dtype=torch.long, device=x.device)

        # 1. Project and normalize input features
        h = self.input_proj(x)
        h = self.input_norm(h)
        h = F.relu(h)

        # 2. Pass through residual backbone
        for block in self.blocks:
            h = block(h, edge_index, batch)

        # 3. Multi-head pooling
        h_att = self.att_readout(h, batch)
        h_mean = global_mean_pool(h, batch)
        h_norm_max = self.size_pool(h, batch)

        h_graph = torch.cat([h_att, h_mean, h_norm_max], dim=1)
        return h_graph

    def forward(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor,
        batch: Optional[torch.Tensor] = None,
        return_embeddings: bool = False,
    ) -> Union[torch.Tensor, Tuple[torch.Tensor, torch.Tensor]]:
        """Forward pass.

        Args:
            x: [N, in_channels] node feature tensor
            edge_index: [2, E] control-flow graph edge tensor
            batch: [N] graph assignment vector mapping each node to a graph in the batch
            return_embeddings: if True, returns (logits, h_graph)

        Returns:
            logits: [B, num_classes] unnormalized classification logits
            (optional) h_graph: [B, hidden_channels * 3] pooled graph embeddings
        """
        if batch is None:
            batch = torch.zeros(x.size(0), dtype=torch.long, device=x.device)

        h_graph = self.get_embeddings(x, edge_index, batch)
        logits = self.classifier(h_graph)

        if return_embeddings:
            return logits, h_graph
        return logits
