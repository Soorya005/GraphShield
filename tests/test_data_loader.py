"""
GraphShield Phase 4 -- PyTorch Geometric Data Loader Tests
===========================================================
"""

import os
import sys
import tempfile
import numpy as np
import pytest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

try:
    import torch
    from torch_geometric.data import Data
    from torch_geometric.loader import DataLoader
    PYG_AVAILABLE = True
except ImportError:
    PYG_AVAILABLE = False

from features.extractor import GraphData, save_graph_npz
from data.graph_dataset import MalwareGraphDataset, build_datasets

@pytest.fixture
def mock_npz_files(tmp_path):
    # Create mock directories
    feat_dir = tmp_path / "features"
    o_benign = feat_dir / "original" / "benign"
    o_malware = feat_dir / "original" / "malware"
    r_benign = feat_dir / "reduced" / "benign"
    r_malware = feat_dir / "reduced" / "malware"
    
    for d in [o_benign, o_malware, r_benign, r_malware]:
        d.mkdir(parents=True)
        
    def _create(arm, l_str, stem, split, label, empty=False):
        N = 0 if empty else 5
        E = 0 if empty else 4
        x = np.random.rand(N, 44).astype(np.float32)
        ei = np.array([[0,1,2,3], [1,2,3,4]], dtype=np.int64) if not empty else np.zeros((2,0), dtype=np.int64)
        gd = GraphData(
            filename=f"{stem}.exe",
            label=label,
            split=split,
            family=l_str,
            is_reduced=(arm=="reduced"),
            is_empty=empty,
            x=x,
            edge_index=ei,
            node_addrs=np.arange(N, dtype=np.int64),
            y=label,
            orig_N=N,
            orig_E=E
        )
        path = feat_dir / arm / l_str / f"{stem}.npz"
        save_graph_npz(gd, str(path))
        
    # Valid normal files
    _create("original", "benign", "A", "train", 0)
    _create("reduced", "benign", "A", "train", 0)
    
    _create("original", "malware", "B", "test", 1)
    _create("reduced", "malware", "B", "test", 1)
    
    # Zero node files
    _create("original", "benign", "Z", "train", 0, empty=True)
    _create("reduced", "benign", "Z", "train", 0, empty=True)
    
    return str(feat_dir)

@pytest.mark.skipif(not PYG_AVAILABLE, reason="PyTorch Geometric not installed")
def test_dataset_loading_and_shapes(mock_npz_files):
    datasets, zc = build_datasets(mock_npz_files, skip_zero_node=True)
    
    train_ds = datasets['original_train']
    assert len(train_ds) == 1
    
    data = train_ds[0]
    assert data.x.shape == (5, 44)
    assert data.edge_index.shape == (2, 4)
    assert data.y.item() == 0

@pytest.mark.skipif(not PYG_AVAILABLE, reason="PyTorch Geometric not installed")
def test_metadata_preservation(mock_npz_files):
    datasets, zc = build_datasets(mock_npz_files, skip_zero_node=True)
    
    test_ds = datasets['original_test']
    assert len(test_ds) == 1
    
    data = test_ds[0]
    assert data.filename == "B.exe"
    assert data.split == "test"
    assert data.family == "malware"
    assert data.is_reduced is False
    assert data.is_empty is False

@pytest.mark.skipif(not PYG_AVAILABLE, reason="PyTorch Geometric not installed")
def test_split_isolation(mock_npz_files):
    datasets, zc = build_datasets(mock_npz_files, skip_zero_node=True)
    
    train_ids = [d.filename for d in datasets['original_train']]
    test_ids = [d.filename for d in datasets['original_test']]
    
    assert "A.exe" in train_ids
    assert "B.exe" in test_ids
    assert len(set(train_ids).intersection(test_ids)) == 0

@pytest.mark.skipif(not PYG_AVAILABLE, reason="PyTorch Geometric not installed")
def test_zero_node_handling(mock_npz_files):
    # With skip_zero_node=True, they should be excluded from dataset, but counted
    datasets, zc = build_datasets(mock_npz_files, skip_zero_node=True)
    
    # We had 1 benign zero-node (Z.exe) in train
    assert zc['original']['benign'] == 1
    assert zc['reduced']['benign'] == 1
    
    # Train set should only have A.exe, not Z.exe
    assert len(datasets['original_train']) == 1
    
    # With skip_zero_node=False, they should be included
    datasets_with_zero, _ = build_datasets(mock_npz_files, skip_zero_node=False)
    assert len(datasets_with_zero['original_train']) == 2

@pytest.mark.skipif(not PYG_AVAILABLE, reason="PyTorch Geometric not installed")
def test_batching(mock_npz_files):
    datasets, zc = build_datasets(mock_npz_files, skip_zero_node=True)
    
    # Put multiple graphs in a loader
    ds = datasets['original_train']
    # Artificially duplicate for batching test
    ds.npz_paths = ds.npz_paths * 3
    
    loader = DataLoader(ds, batch_size=2)
    batch = next(iter(loader))
    
    assert batch.num_graphs == 2
    assert batch.x.shape == (10, 44)
    assert batch.edge_index.shape == (2, 8)
    assert batch.batch.shape == (10,)
