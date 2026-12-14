"""
GraphShield Phase 4 -- GraphSAGE Model Architecture
=====================================================

Implements the requested GraphSAGE architecture for CFG classification.

Architecture Details
--------------------
Node Encoder:
  - SAGEConv(44, 64) -> ReLU
  - SAGEConv(64, 64) -> ReLU

Graph Pooling (Readout):
  - global_mean_pool (64-D)
  - global_max_pool (64-D)
  - Concatenation -> 128-D

Classifier (MLP):
  - Linear(128, 64) -> ReLU -> Dropout(0.5)
  - Linear(64, 2)
"""

import torch
import torch.nn as nn
import torch.nn.functional as F
try:
    from torch_geometric.nn import SAGEConv, global_mean_pool, global_max_pool
except ImportError:
    SAGEConv = None
    global_mean_pool = None
    global_max_pool = None

class MalwareGraphSAGE(nn.Module):
    def __init__(self, in_channels: int = 44, hidden_channels: int = 64, num_classes: int = 2):
        super(MalwareGraphSAGE, self).__init__()
        
        if SAGEConv is None:
            raise ImportError("PyTorch Geometric is required for GraphSAGE")
            
        # 1. Node Encoders (GraphSAGE layers)
        self.conv1 = SAGEConv(in_channels, hidden_channels)
        self.conv2 = SAGEConv(hidden_channels, hidden_channels)
        
        # 2. MLP Classifier
        self.classifier = nn.Sequential(
            nn.Linear(hidden_channels * 2, hidden_channels),
            nn.ReLU(),
            nn.Dropout(p=0.5),
            nn.Linear(hidden_channels, num_classes)
        )
        
    def forward(self, x, edge_index, batch):
        """
        Forward pass.
        
        x: [N, 44]
        edge_index: [2, E]
        batch: [N] mapping nodes to graphs in the batch
        """
        # Node embeddings
        h = self.conv1(x, edge_index)
        h = F.relu(h)
        
        h = self.conv2(h, edge_index)
        h = F.relu(h)
        
        # Graph pooling (mean + max concatenated)
        h_mean = global_mean_pool(h, batch) # [batch_size, 64]
        h_max = global_max_pool(h, batch)   # [batch_size, 64]
        
        h_graph = torch.cat([h_mean, h_max], dim=1) # [batch_size, 128]
        
        # Classification
        out = self.classifier(h_graph) # [batch_size, 2]
        
        return out


# Re-export enhanced Phase 5 / R2 models and components
try:
    from .improved_graphsage import (
        ImprovedGraphShield,
        ResidualSAGEBlock,
        AttentionalGraphReadout,
        SizeInvariantPooling,
    )
except (ImportError, ValueError):
    try:
        from models.improved_graphsage import (
            ImprovedGraphShield,
            ResidualSAGEBlock,
            AttentionalGraphReadout,
            SizeInvariantPooling,
        )
    except (ImportError, ValueError):
        from src.models.improved_graphsage import (
            ImprovedGraphShield,
            ResidualSAGEBlock,
            AttentionalGraphReadout,
            SizeInvariantPooling,
        )

__all__ = [
    "MalwareGraphSAGE",
    "ImprovedGraphShield",
    "ResidualSAGEBlock",
    "AttentionalGraphReadout",
    "SizeInvariantPooling",
]
