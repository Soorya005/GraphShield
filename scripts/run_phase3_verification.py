"""
GraphShield Phase 3 -- Post-Extraction Verification
===================================================
"""

import os
import sys
import pandas as pd
import numpy as np

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))
from features.extractor import load_graph_npz

def main():
    manifest_path = os.path.join(PROJECT_ROOT, "data", "processed", "manifest.csv")
    df = pd.read_csv(manifest_path)
    suc = df[df['status'] == 'success']
    
    out_dir = os.path.join(PROJECT_ROOT, "data", "processed", "features")
    
    expected_count = len(suc)
    print(f"Verifying {expected_count} binaries (2 arms each)...")
    
    errors = []
    
    # Track counts for both arms
    counts = {'original': 0, 'reduced': 0}
    
    for idx, row in suc.iterrows():
        fname = row['filename']
        if fname.lower().endswith('.exe'):
            stem = fname[:-4]
        else:
            stem = fname
            
        label_int = row['label']
        l_str = "malware" if label_int == 1 else "benign"
        
        orig_out = os.path.join(out_dir, "original", l_str, f"{stem}.npz")
        red_out = os.path.join(out_dir, "reduced", l_str, f"{stem}.npz")
        
        tasks = [
            (orig_out, False, arm) for arm, orig_out in zip(['original', 'reduced'], [orig_out, red_out])
        ]
        
        for path, is_reduced, arm_str in tasks:
            if not os.path.exists(path):
                errors.append(f"Missing output for {fname} in {arm_str}")
                continue
                
            counts[arm_str] += 1
            
            # Load and verify
            try:
                data = load_graph_npz(path)
                
                # Check shapes and bounds
                if not data.is_empty:
                    if data.x.shape[1] != 44:
                        errors.append(f"Bad x shape {data.x.shape} for {fname} in {arm_str}")
                    if data.edge_index.shape[0] != 2:
                        errors.append(f"Bad edge_index shape {data.edge_index.shape} for {fname} in {arm_str}")
                    if data.edge_index.size > 0:
                        if data.edge_index.min() < 0 or data.edge_index.max() >= data.x.shape[0]:
                            errors.append(f"Out of bounds edge index for {fname} in {arm_str}")
                
                # Check NaN/Inf
                if np.isnan(data.x).any() or np.isinf(data.x).any():
                    errors.append(f"NaN/Inf found in {fname} in {arm_str}")
                    
                # Check metadata matches manifest
                if data.label != label_int or data.y != label_int:
                    errors.append(f"Label mismatch for {fname} in {arm_str}")
                if data.split != row['official_split']:
                    errors.append(f"Split mismatch for {fname} in {arm_str}")
                    
            except Exception as e:
                errors.append(f"Failed to verify {fname} in {arm_str}: {e}")
                
    print("\n=== Verification Report ===")
    print(f"Original graphs found: {counts['original']} / {expected_count}")
    print(f"Reduced graphs found: {counts['reduced']} / {expected_count}")
    
    if errors:
        print("\nERRORS FOUND:")
        for e in errors[:50]:
            print(f"  - {e}")
        if len(errors) > 50:
            print(f"  ... and {len(errors) - 50} more")
    else:
        print("\nAll verification checks passed!")

if __name__ == '__main__':
    main()
