"""
GraphShield Phase 4 -- PyTorch Geometric Smoke Test
=====================================================

Performs a full pipeline smoke test verifying dataset loading, alignment,
metadata isolation, batching, and model forward/backward passes.
Writes a comprehensive report to data/reports/phase4_dataset_smoke_test.txt.
"""

import os
import sys
import time
import random
import traceback
from collections import defaultdict
import numpy as np

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

try:
    import torch
    from torch_geometric.loader import DataLoader
    PYG_AVAILABLE = True
except ImportError:
    PYG_AVAILABLE = False

from data.graph_dataset import build_datasets
from models.graphsage import MalwareGraphSAGE

REPORT_PATH = os.path.join(PROJECT_ROOT, "data", "reports", "phase4_dataset_smoke_test.txt")

def set_seed(seed=42):
    random.seed(seed)
    np.random.seed(seed)
    if PYG_AVAILABLE:
        torch.manual_seed(seed)
        torch.cuda.manual_seed_all(seed)

def compute_stats(dataset):
    node_counts = []
    edge_counts = []
    for data in dataset:
        node_counts.append(data.x.shape[0])
        edge_counts.append(data.edge_index.shape[1])
    if not node_counts:
        return 0, 0, 0, 0, 0, 0
    return (
        np.min(node_counts), np.median(node_counts), np.max(node_counts),
        np.min(edge_counts), np.median(edge_counts), np.max(edge_counts)
    )

def main():
    set_seed(42)
    report_lines = []
    def log(msg=""):
        print(msg)
        report_lines.append(msg)
        
    log("GraphShield Phase 4 Dataset & Model Smoke Test")
    log("==============================================")
    
    # 1. Dependency Status
    log("\n[1] Environment/Dependency Status")
    log(f"  PyTorch Available: {PYG_AVAILABLE}")
    if PYG_AVAILABLE:
        log(f"  PyTorch Version: {torch.__version__}")
        import torch_geometric
        log(f"  PyG Version: {torch_geometric.__version__}")
        device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        log(f"  Device Used: {device}")
    else:
        log("  [ERROR] PyTorch Geometric is NOT installed.")
        with open(REPORT_PATH, "w") as f:
            f.write("\n".join(report_lines))
        return
        
    features_dir = os.path.join(PROJECT_ROOT, "data", "processed", "features")
    
    try:
        t0 = time.time()
        # Build datasets excluding zero-node graphs from PyG DataLoaders
        datasets, zero_counts = build_datasets(features_dir, skip_zero_node=True)
        t1 = time.time()
        log(f"\nDatasets built in {t1-t0:.2f}s")
        
        orig_train = datasets['original_train']
        orig_test = datasets['original_test']
        red_train = datasets['reduced_train']
        red_test = datasets['reduced_test']
        
        # 2-4. Counts
        log("\n[2-4] Graph Counts")
        log(f"  Original Train: {len(orig_train)}")
        log(f"  Original Test:  {len(orig_test)}")
        log(f"  Reduced Train:  {len(red_train)}")
        log(f"  Reduced Test:   {len(red_test)}")
        
        total_orig = len(orig_train) + len(orig_test)
        total_red = len(red_train) + len(red_test)
        
        # 5. Zero-node counts
        log("\n[5] Zero-Node Graph Statistics (Excluded from Loader)")
        for arm in ['original', 'reduced']:
            benign_zeros = zero_counts[arm]['benign']
            malware_zeros = zero_counts[arm]['malware']
            total_zeros = benign_zeros + malware_zeros
            log(f"  {arm.capitalize()} Arm -> Total: {total_zeros}, Benign: {benign_zeros}, Malware: {malware_zeros}")
        
        # 6. Statistics
        log("\n[6] Node/Edge Statistics (Train Split)")
        o_nmin, o_nmed, o_nmax, o_emin, o_emed, o_emax = compute_stats(orig_train)
        r_nmin, r_nmed, r_nmax, r_emin, r_emed, r_emax = compute_stats(red_train)
        
        log("  Original Arm:")
        log(f"    Nodes: min={o_nmin}, median={o_nmed:.1f}, max={o_nmax}")
        log(f"    Edges: min={o_emin}, median={o_emed:.1f}, max={o_emax}")
        log("  Reduced Arm:")
        log(f"    Nodes: min={r_nmin}, median={r_nmed:.1f}, max={r_nmax}")
        log(f"    Edges: min={r_emin}, median={r_emed:.1f}, max={r_emax}")
        
        # 7. Metadata Alignment Check
        log("\n[7] Metadata Alignment Result")
        alignment_passed = True
        
        orig_dict = {data.filename: data for data in orig_train}
        orig_dict.update({data.filename: data for data in orig_test})
        red_dict = {data.filename: data for data in red_train}
        red_dict.update({data.filename: data for data in red_test})
        
        mismatches = []
        for fname, orig_data in orig_dict.items():
            if fname not in red_dict: continue
            red_data = red_dict[fname]
            if orig_data.y.item() != red_data.y.item() or orig_data.family != red_data.family or orig_data.split != red_data.split:
                alignment_passed = False
                mismatches.append(fname)
        
        if alignment_passed and len(orig_dict) == len(red_dict):
            log("  PASS: Exact metadata alignment between Original and Reduced arms.")
        else:
            log(f"  FAIL: Found {len(mismatches)} mismatches or size discrepancies.")
            
        # 8. Split Isolation Result
        log("\n[8] Split Isolation Result")
        train_ids = set(data.filename for data in orig_train)
        test_ids = set(data.filename for data in orig_test)
        intersection = train_ids.intersection(test_ids)
        if len(intersection) == 0:
            log("  PASS: No identity overlaps between train and test splits.")
        else:
            log(f"  FAIL: Found {len(intersection)} overlapping identities.")
            
        # 9. Batching Result
        log("\n[9] Batching Result (DataLoader Test)")
        batch_size = 4
        orig_loader = DataLoader(orig_train, batch_size=batch_size, shuffle=True)
        red_loader = DataLoader(red_train, batch_size=batch_size, shuffle=True)
        
        batch = next(iter(orig_loader))
        log(f"  Sample Original Batch:")
        log(f"    Number of graphs: {batch.num_graphs}")
        log(f"    x.shape: {batch.x.shape}")
        log(f"    edge_index.shape: {batch.edge_index.shape}")
        log(f"    batch vector shape: {batch.batch.shape}")
        
        # Validate edge_index is within bounds of batch.x
        max_idx = batch.x.shape[0] - 1
        if batch.edge_index.numel() > 0:
            valid_edges = (batch.edge_index.min() >= 0) and (batch.edge_index.max() <= max_idx)
        else:
            valid_edges = True
        log(f"    Edges within bounds: {valid_edges}")
        
        # 10. Architecture
        log("\n[10] GraphSAGE Architecture")
        model = MalwareGraphSAGE(in_channels=44, hidden_channels=64, num_classes=2).to(device)
        log(str(model))
        
        # 11-15. Forward/Backward Pass Smoke Tests
        log("\n[11-15] Model Forward/Backward Pass Results")
        optimizer = torch.optim.Adam(model.parameters(), lr=0.01)
        criterion = torch.nn.CrossEntropyLoss()
        
        def test_arm_pass(loader, arm_name):
            try:
                batch = next(iter(loader)).to(device)
                
                # 11. Forward Pass
                model.train()
                out = model(batch.x, batch.edge_index, batch.batch)
                log(f"  {arm_name} Forward Output Shape: {list(out.shape)}")
                assert list(out.shape) == [batch.num_graphs, 2], "Forward shape mismatch"
                
                # 15. Check NaN/Inf
                if torch.isnan(out).any() or torch.isinf(out).any():
                    log(f"  {arm_name} Output contains NaN or Inf!")
                    return False
                
                loss = criterion(out, batch.y.squeeze(-1) if batch.y.dim() > 1 else batch.y)
                
                # 12. Backward Pass
                optimizer.zero_grad()
                loss.backward()
                log(f"  {arm_name} Backward Pass: SUCCESS. Loss = {loss.item():.4f}")
                
                # 13. Gradients Check
                grads_exist = all(p.grad is not None for p in model.parameters() if p.requires_grad)
                log(f"  {arm_name} Gradients Computed: {grads_exist}")
                
                # 14. Optimizer Step
                params_before = {name: p.clone() for name, p in model.named_parameters()}
                optimizer.step()
                
                step_successful = False
                for name, p in model.named_parameters():
                    if not torch.equal(p, params_before[name]):
                        step_successful = True
                        break
                log(f"  {arm_name} Optimizer Step Applied: {step_successful}")
                
                return True
                
            except Exception as e:
                log(f"  [ERROR] {arm_name} Pass Failed: {str(e)}")
                log(traceback.format_exc())
                return False

        orig_pass = test_arm_pass(orig_loader, "Original Arm")
        red_pass = test_arm_pass(red_loader, "Reduced Arm")
        
        # 16. Complete Result
        log("\n[16] Complete Test Result")
        if alignment_passed and len(intersection) == 0 and valid_edges and orig_pass and red_pass:
            log("  STATUS: ALL SMOKE TESTS PASSED.")
            log("  CONFIRMATION: Full dataset training was NOT started.")
        else:
            log("  STATUS: FAILED. Check logs above.")
            
    except Exception as e:
        log(f"\n[FATAL ERROR] {str(e)}")
        log(traceback.format_exc())
        
    with open(REPORT_PATH, "w") as f:
        f.write("\n".join(report_lines))
        
if __name__ == '__main__':
    main()
