"""
GraphShield Phase 3 -- Full Corpus Feature Extraction
======================================================
"""

import os
import sys
import pandas as pd
import numpy as np
import time
import json
import traceback

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

from features.cfg_parser import load_cfg
from features.fit_svd import fit_svd, load_svd, _make_vectorizer
from features.extractor import build_graph_data, save_graph_npz

# Configuration
MANIFEST_PATH = os.path.join(PROJECT_ROOT, "data", "processed", "manifest.csv")
SVD_PATH      = os.path.join(PROJECT_ROOT, "data", "processed", "svd_transform.joblib")
OUT_DIR       = os.path.join(PROJECT_ROOT, "data", "processed", "features")
REPORT_PATH   = os.path.join(PROJECT_ROOT, "data", "reports", "phase3_extraction_report.txt")
FAILURE_PATH  = os.path.join(PROJECT_ROOT, "data", "reports", "phase3_failures.csv")

def format_time(seconds: float) -> str:
    m, s = divmod(seconds, 60)
    h, m = divmod(m, 60)
    return f"{int(h):02d}:{int(m):02d}:{s:05.2f}"

def main():
    start_time = time.time()
    
    # 1. Load authoritative manifest
    print(f"Loading manifest from {MANIFEST_PATH}...")
    df = pd.read_csv(MANIFEST_PATH)
    suc = df[df['status'] == 'success']
    train_df = suc[suc['official_split'] == 'train']
    
    print(f"Found {len(suc)} successful extraction records.")
    
    # 2. Fit SVD (Train only)
    if not os.path.exists(SVD_PATH):
        print(f"\n[Phase 3] SVD not found at {SVD_PATH}. Fitting now on {len(train_df)} training graphs...")
        train_paths = []
        for _, row in train_df.iterrows():
            l_str = "malware" if row['label'] == 1 else "benign"
            fname_stem = row['filename'].replace(".exe", "")
            p = os.path.join(PROJECT_ROOT, "data", "processed", l_str, f"{fname_stem}_cfg.json")
            train_paths.append(p)
            
        t0 = time.time()
        vec, svd = fit_svd(train_paths, SVD_PATH, progress_every=500, verbose=True)
        print(f"SVD fitting completed in {format_time(time.time() - t0)}.")
    else:
        print(f"\n[Phase 3] SVD already exists at {SVD_PATH}. Loading...")
        vec, svd = load_svd(SVD_PATH)
        print("SVD loaded successfully.")
        
    # Ensure stateless vectorizer is properly instantiated if fit_svd wasn't called right here
    if 'vec' not in locals():
        vec = _make_vectorizer()

    # 3. Process Full Corpus
    print(f"\n[Phase 3] Starting extraction for {len(suc)} graphs (both arms)...")
    
    stats = {
        'total': len(suc) * 2,
        'processed': 0,
        'skipped': 0,
        'failed': 0,
        'zero_node': 0
    }
    failures = []
    
    # Create deterministic ordering
    sorted_df = suc.sort_values(by='filename').reset_index(drop=True)
    
    for idx, row in sorted_df.iterrows():
        fname = row['filename']
        if fname.lower().endswith('.exe'):
            stem = fname[:-4]
        else:
            stem = fname
            
        label_int = row['label']
        l_str = "malware" if label_int == 1 else "benign"
        split = row['official_split']
        family = row['family']
        
        orig_json = os.path.join(PROJECT_ROOT, "data", "processed", l_str, f"{stem}_cfg.json")
        red_json = os.path.join(PROJECT_ROOT, "data", "processed", "reduced", l_str, f"{stem}_cfg_reduced.json")
        
        orig_out = os.path.join(OUT_DIR, "original", l_str, f"{stem}.npz")
        red_out = os.path.join(OUT_DIR, "reduced", l_str, f"{stem}.npz")
        
        tasks = [
            (orig_json, orig_out, False),
            (red_json, red_out, True)
        ]
        
        for in_path, out_path, is_reduced in tasks:
            arm_str = "reduced" if is_reduced else "original"
            if os.path.exists(out_path):
                stats['skipped'] += 1
                stats['processed'] += 1
                continue
                
            try:
                graph = load_cfg(in_path)
                data = build_graph_data(
                    graph, vec, svd,
                    label=label_int, split=split, family=family,
                    is_reduced=is_reduced, orig_N=graph.N, orig_E=graph.E
                )
                save_graph_npz(data, out_path)
                
                if data.is_empty:
                    stats['zero_node'] += 1
                    
                stats['processed'] += 1
            except Exception as e:
                stats['failed'] += 1
                failures.append({
                    'filename': fname,
                    'arm': arm_str,
                    'error': str(e),
                    'traceback': traceback.format_exc()
                })
                print(f"\n[ERROR] Failed to process {fname} ({arm_str}): {e}")
                
        if (idx + 1) % 500 == 0:
            elapsed = time.time() - start_time
            print(f"Processed {idx + 1}/{len(suc)} binaries (both arms). Elapsed: {format_time(elapsed)}")
            
    # 4. Reporting
    total_time = time.time() - start_time
    print(f"\n[Phase 3] Extraction Completed in {format_time(total_time)}.")
    
    with open(REPORT_PATH, "w") as f:
        f.write("GraphShield Phase 3 Extraction Report\n")
        f.write("======================================\n")
        f.write(f"Total binaries processed: {len(suc)}\n")
        f.write(f"Total graphs attempted (both arms): {stats['total']}\n")
        f.write(f"Successfully processed: {stats['processed'] - stats['failed']}\n")
        f.write(f"Skipped (already exists): {stats['skipped']}\n")
        f.write(f"Failed: {stats['failed']}\n")
        f.write(f"Zero-node graphs: {stats['zero_node']}\n")
        f.write(f"Elapsed Time: {format_time(total_time)}\n")
        f.write("\nConfiguration:\n")
        f.write("  Structural features: 12\n")
        f.write("  Text features: 32 (HashingVectorizer + TruncatedSVD)\n")
        f.write("  Total features: 44\n")
    
    if failures:
        fail_df = pd.DataFrame(failures)
        fail_df.to_csv(FAILURE_PATH, index=False)
        print(f"Failures saved to {FAILURE_PATH}")

if __name__ == '__main__':
    main()
