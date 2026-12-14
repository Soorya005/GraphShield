"""
GraphShield Phase 4 -- PyTorch Geometric Dataset Loader
=========================================================

Reads .npz feature files generated in Phase 3 and yields PyG Data objects.

Responsibilities
----------------
- Load single .npz file and convert exactly to PyG Data(x, edge_index, y).
- Preserve all metadata (filename, label, split, family, is_reduced, is_empty).
- Isolate test and train splits.
- Isolate original and reduced arms.
- Handle zero-node graphs explicitly.

Zero-Node Policy
----------------
PyTorch Geometric does not support message passing on 0 nodes.
Zero-node graphs are loaded, accurately documented in metadata, but
the typical PyG DataLoader usage will exclude them via a filter function.
They are NOT silently discarded or converted to 1-node graphs.
"""

import os
from typing import List, Callable, Optional
import numpy as np

try:
    import torch
    from torch_geometric.data import Data, Dataset
except ImportError:
    torch = None
    Data = None
    Dataset = object

from features.extractor import load_graph_npz, GraphData

class MalwareGraphDataset(Dataset):
    def __init__(self, npz_paths: List[str], arm: str, split: str, 
                 transform: Optional[Callable] = None, 
                 pre_transform: Optional[Callable] = None):
        """
        Parameters
        ----------
        npz_paths : List[str]
            Absolute paths to the .npz files for this dataset partition.
        arm : str
            "original" or "reduced". Used for validation.
        split : str
            "train" or "test". Used for validation.
        """
        super().__init__(None, transform, pre_transform)
        self.npz_paths = sorted(npz_paths) # deterministic
        self.arm = arm
        self.split = split
        
    def len(self) -> int:
        return len(self.npz_paths)
        
    def get(self, idx: int):
        path = self.npz_paths[idx]
        gdata = load_graph_npz(path)
        
        # Validation
        expected_is_reduced = (self.arm == "reduced")
        if gdata.is_reduced != expected_is_reduced:
            raise ValueError(f"Arm mismatch for {gdata.filename}: Expected is_reduced={expected_is_reduced}, got {gdata.is_reduced}")
            
        if gdata.split != self.split:
            raise ValueError(f"Split mismatch for {gdata.filename}: Expected {self.split}, got {gdata.split}")
        
        # Convert to PyG Data
        x = torch.from_numpy(gdata.x)
        edge_index = torch.from_numpy(gdata.edge_index)
        y = torch.tensor([gdata.y], dtype=torch.long)
        
        data = Data(x=x, edge_index=edge_index, y=y)
        
        # Preserve metadata exactly
        data.filename = gdata.filename
        data.family = gdata.family
        data.split = gdata.split
        data.is_reduced = gdata.is_reduced
        data.is_empty = gdata.is_empty
        data.orig_N = gdata.orig_N
        data.orig_E = gdata.orig_E
        
        return data

def build_datasets(features_dir: str, skip_zero_node: bool = True):
    """
    Scans the features directory and returns (train_orig, test_orig, train_red, test_red).
    
    If skip_zero_node is True, zero-node graphs are excluded from the PyG Dataset
    (but their counts are logged).
    """
    datasets = {
        'original': {'train': [], 'test': []},
        'reduced': {'train': [], 'test': []}
    }
    
    zero_node_counts = {
        'original': {'benign': 0, 'malware': 0},
        'reduced': {'benign': 0, 'malware': 0}
    }
    
    # We rely on the filenames matching exactly across arms
    # Iterate over original files to define the universe of identities
    orig_dir = os.path.join(features_dir, 'original')
    red_dir = os.path.join(features_dir, 'reduced')
    
    for l_str in ['benign', 'malware']:
        odir = os.path.join(orig_dir, l_str)
        if not os.path.exists(odir):
            continue
            
        for f in os.listdir(odir):
            if not f.endswith('.npz'): continue
            
            orig_path = os.path.join(odir, f)
            red_path = os.path.join(red_dir, l_str, f)
            
            if not os.path.exists(red_path):
                raise FileNotFoundError(f"Missing corresponding reduced graph for {orig_path}")
            
            # Load metadata just to check split and zero-node status
            g_orig = load_graph_npz(orig_path)
            g_red = load_graph_npz(red_path)
            
            # Alignment Check
            assert g_orig.label == g_red.label
            assert g_orig.split == g_red.split
            assert g_orig.family == g_red.family
            assert g_orig.filename == g_red.filename
            
            split = g_orig.split
            
            # Handle Zero Nodes
            if g_orig.is_empty:
                zero_node_counts['original'][l_str] += 1
            if g_red.is_empty:
                zero_node_counts['reduced'][l_str] += 1
                
            include_orig = not (skip_zero_node and g_orig.is_empty)
            include_red = not (skip_zero_node and g_red.is_empty)
            
            # Note: A graph might be zero-node in reduced but not in original (or vice versa, though unlikely).
            # We typically want exact alignment of the dataset size if comparing directly,
            # but for PyG DataLoader batching, empty graphs crash the scatter operations.
            
            if include_orig: datasets['original'][split].append(orig_path)
            if include_red: datasets['reduced'][split].append(red_path)

    # Instantiate datasets
    out = {}
    for arm in ['original', 'reduced']:
        for split in ['train', 'test']:
            out[f"{arm}_{split}"] = MalwareGraphDataset(datasets[arm][split], arm=arm, split=split)
            
    return out, zero_node_counts
