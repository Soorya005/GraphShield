"""
GraphShield Phase 4 -- PyTorch Geometric Model Tests
======================================================
"""

import os
import sys
import pytest
import numpy as np

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

try:
    import torch
    from torch_geometric.data import Data, Batch
    PYG_AVAILABLE = True
except ImportError:
    PYG_AVAILABLE = False

if PYG_AVAILABLE:
    from models.graphsage import MalwareGraphSAGE

@pytest.mark.skipif(not PYG_AVAILABLE, reason="PyTorch Geometric not installed")
def test_model_forward_pass_shape():
    model = MalwareGraphSAGE(in_channels=44, hidden_channels=64, num_classes=2)
    
    # Create mock batch of 3 graphs
    # Graph 1: 5 nodes
    # Graph 2: 3 nodes
    # Graph 3: 4 nodes
    total_nodes = 12
    x = torch.randn((total_nodes, 44))
    
    # Create simple edge indices
    ei1 = torch.tensor([[0, 1, 2], [1, 2, 3]], dtype=torch.long)
    ei2 = torch.tensor([[5, 6], [6, 7]], dtype=torch.long)
    ei3 = torch.tensor([[8, 9, 10], [9, 10, 11]], dtype=torch.long)
    edge_index = torch.cat([ei1, ei2, ei3], dim=1)
    
    batch = torch.tensor([0,0,0,0,0, 1,1,1, 2,2,2,2], dtype=torch.long)
    
    out = model(x, edge_index, batch)
    
    # Check shape: [batch_size, num_classes] -> [3, 2]
    assert list(out.shape) == [3, 2]

@pytest.mark.skipif(not PYG_AVAILABLE, reason="PyTorch Geometric not installed")
def test_model_backward_pass():
    model = MalwareGraphSAGE()
    optimizer = torch.optim.Adam(model.parameters(), lr=0.01)
    criterion = torch.nn.CrossEntropyLoss()
    
    x = torch.randn((4, 44))
    edge_index = torch.tensor([[0, 1], [1, 2]], dtype=torch.long)
    batch = torch.tensor([0,0,0,0], dtype=torch.long)
    y = torch.tensor([1], dtype=torch.long)
    
    model.train()
    out = model(x, edge_index, batch)
    loss = criterion(out, y)
    
    optimizer.zero_grad()
    loss.backward()
    
    # Check gradients exist
    for name, param in model.named_parameters():
        assert param.grad is not None, f"No gradient for {name}"
        
    optimizer.step()
