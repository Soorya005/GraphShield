"""
GraphShield Phase 3 -- 6-Graph Small Scale Validation
======================================================
"""

import os
import sys
import pandas as pd
import numpy as np
import time

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

from features.cfg_parser import load_cfg
from features.fit_svd import fit_svd
from features.extractor import build_graph_data

def main():
    print("Loading manifest...")
    manifest_path = os.path.join(PROJECT_ROOT, "data", "processed", "manifest.csv")
    df = pd.read_csv(manifest_path)
    suc = df[df['status'] == 'success']
    
    bt = suc[(suc['label']==0)&(suc['official_split']=='train')].head(2)
    mt = suc[(suc['label']==1)&(suc['official_split']=='train')].head(2)
    be = suc[(suc['label']==0)&(suc['official_split']=='test')].head(1)
    me = suc[(suc['label']==1)&(suc['official_split']=='test')].head(1)
    
    validation_set = pd.concat([bt, mt, be, me])
    
    # 1. Fit SVD on just these train samples (for the sake of this small validation test)
    # The actual full corpus would fit on all 6,013 training graphs.
    print("Fitting SVD on the 4 train samples for validation...")
    train_paths = []
    for _, row in pd.concat([bt, mt]).iterrows():
        l_str = "malware" if row['label'] == 1 else "benign"
        p = os.path.join(PROJECT_ROOT, "data", "processed", l_str, row['filename'].replace(".exe", "_cfg.json"))
        train_paths.append(p)
    
    svd_path = os.path.join(PROJECT_ROOT, "data", "processed", "svd_transform_validation.joblib")
    vec, svd = fit_svd(train_paths, svd_path, verbose=False)
    
    print("\n--- Processing 6 Validation Samples ---")
    
    for _, row in validation_set.iterrows():
        fname = row['filename']
        l_str = "malware" if row['label'] == 1 else "benign"
        stem = fname.replace(".exe", "")
        
        orig_path = os.path.join(PROJECT_ROOT, "data", "processed", l_str, f"{stem}_cfg.json")
        red_path = os.path.join(PROJECT_ROOT, "data", "processed", "reduced", l_str, f"{stem}_cfg_reduced.json")
        
        for path, is_reduced in [(orig_path, False), (red_path, True)]:
            arm = "reduced" if is_reduced else "original"
            print(f"\nGraph: {fname} | Label: {l_str} | Split: {row['official_split']} | Arm: {arm}")
            
            t0 = time.time()
            graph = load_cfg(path)
            data = build_graph_data(
                graph, vec, svd,
                label=row['label'], split=row['official_split'], family=row['family'],
                is_reduced=is_reduced, orig_N=graph.N, orig_E=graph.E
            )
            t1 = time.time()
            
            nan_count = np.isnan(data.x).sum() if not data.is_empty else 0
            inf_count = np.isinf(data.x).sum() if not data.is_empty else 0
            
            invalid_edges = 0
            if not data.is_empty and data.edge_index.size > 0:
                invalid_edges = np.sum((data.edge_index < 0) | (data.edge_index >= graph.N))
            
            print(f"  N: {graph.N}, E: {graph.E}")
            print(f"  x.shape: {data.x.shape}")
            print(f"  edge_index.shape: {data.edge_index.shape}")
            print(f"  x.dtype: {data.x.dtype}")
            print(f"  edge_index.dtype: {data.edge_index.dtype}")
            print(f"  NaN count: {nan_count}")
            print(f"  Inf count: {inf_count}")
            print(f"  invalid edge count: {invalid_edges}")
            print(f"  Processing time: {t1-t0:.4f}s")
            
            if data.is_empty:
                print("  [WARNING] Zero-node graph detected!")

if __name__ == '__main__':
    main()
