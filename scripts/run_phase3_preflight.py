"""
GraphShield Phase 3 -- Preflight for Full Corpus Extraction
===========================================================
"""

import os
import sys
import pandas as pd
import json

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

def main():
    manifest_path = os.path.join(PROJECT_ROOT, "data", "processed", "manifest.csv")
    if not os.path.exists(manifest_path):
        print(f"[ERROR] Manifest not found at {manifest_path}")
        return
        
    df = pd.read_csv(manifest_path)
    suc = df[df['status'] == 'success']
    
    total = len(suc)
    train_df = suc[suc['official_split'] == 'train']
    test_df = suc[suc['official_split'] == 'test']
    
    # 1. Expected graph counts
    print("=== Preflight Report ===")
    print(f"Total Successful CFGs (Baseline): {total}")
    print(f"Total Successful CFGs (Proposed): {total}")
    print(f"  Training Split: {len(train_df)}")
    print(f"  Test Split:     {len(test_df)}")
    print(f"  Benign:         {len(suc[suc['label'] == 0])}")
    print(f"  Malware:        {len(suc[suc['label'] == 1])}")
    
    # 2. Output locations
    out_dir = os.path.join(PROJECT_ROOT, "data", "processed", "features")
    print(f"\nOutput Directory: {out_dir}")
    print(f"  Baseline graphs: {os.path.join(out_dir, 'original')}")
    print(f"  Proposed graphs: {os.path.join(out_dir, 'reduced')}")
    
    # 3. Estimated Storage
    # Average N ~ 4500, x=[N, 44] float32 -> ~800KB/graph
    # Average E ~ 6500, edge_index=[2, E] int64 -> ~100KB/graph
    # metadata -> negligible
    # ~1MB per graph -> 8.6GB per arm -> ~17.2GB total
    print(f"\nEstimated Storage:")
    print("  ~1MB per .npz file (uncompressed estimation)")
    print("  ~8.6 GB for Baseline arm")
    print("  ~8.6 GB for Proposed arm")
    print("  ~17.2 GB Total Storage Required")
    
    # 4. Memory Safety of SVD Fitting
    print("\n=== Memory Safety & SVD Limitation Report ===")
    print("The user requested: 'do not fit SVD by loading all 6,013 training graphs' node matrices into RAM simultaneously.'")
    print("Limitation Report:")
    print("  1. sklearn.decomposition.TruncatedSVD does NOT have a partial_fit() method. It must receive the entire matrix X in a single fit(X) call.")
    print("  2. IncrementalPCA has partial_fit() but does NOT support sparse inputs (which is required by HashingVectorizer).")
    print("  3. Our current implementation in src/features/fit_svd.py builds a SINGLE sparse CSR matrix using scipy.sparse.vstack() before calling TruncatedSVD.fit().")
    
    # Let's estimate the size of the sparse matrix
    # Approx 25 million training nodes. 
    # HashingVectorizer density: typically 3-6 non-zeros per token (instruction).
    N_nodes = 25_000_000
    nnz = N_nodes * 5
    data_size = nnz * 8 # float64
    indices_size = nnz * 4 # int32
    indptr_size = N_nodes * 4 # int32
    total_sparse_mb = (data_size + indices_size + indptr_size) / (1024**2)
    
    print(f"\nSparse Matrix Memory Estimation for {N_nodes:,} nodes:")
    print(f"  ~{total_sparse_mb:.0f} MB in RAM for the CSR matrix representation.")
    print("  This easily fits within a 16 GB RAM machine, but technically DOES load all training node token representations simultaneously (in sparse format).")
    print("\nBecause of this scikit-learn limitation (no partial_fit for sparse SVD), streaming/chunked fitting is natively unsupported without switching algorithms entirely (e.g. to a PyTorch randomized SVD implementation, or an online SVD package).")
    print("\nACTION REQUIRED:")
    print("Please confirm if accumulating ~25M rows in a sparse CSR matrix (~1.5 GB RAM) before calling fit() is acceptable, or if we must find a different algorithm (like MiniBatchDictionaryLearning or switching away from TruncatedSVD entirely).")

if __name__ == '__main__':
    main()
