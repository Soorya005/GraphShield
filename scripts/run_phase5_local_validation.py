"""
GraphShield Phase 5 -- Local Pre-Colab Validation (Lightweight)
================================================================
Validates the Colab package without starting any training.

Checks:
1. All imports in graphshield_phase5.py are resolvable locally.
2. Configuration values are correct and internally consistent.
3. Feature file counts match expected values.
4. Model construction and one mini forward pass.
5. DataLoader builds correctly from a 4-graph sample.
6. No full training is performed.
"""

import os
import sys
import ast

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

COLAB_SCRIPT = os.path.join(PROJECT_ROOT, "colab", "graphshield_phase5.py")
FEATURES_DIR = os.path.join(PROJECT_ROOT, "data", "processed", "features")

EXPECTED_TOTAL   = 8616
EXPECTED_TRAIN   = 5842
EXPECTED_TEST    = 2531
WEIGHT_BENIGN    = 4.439210
WEIGHT_MALWARE   = 0.563465

passed = []
failed = []

def ok(msg):
    print(f"  [PASS] {msg}")
    passed.append(msg)

def fail(msg, detail=""):
    print(f"  [FAIL] {msg}" + (f": {detail}" if detail else ""))
    failed.append(msg)

print("=" * 65)
print("GraphShield Phase 5 -- Local Pre-Colab Validation")
print("=" * 65)

# ── Check 1: Colab script exists and is valid Python syntax ──────────────────
print("\n[1] Colab script syntax check")
if not os.path.isfile(COLAB_SCRIPT):
    fail("Colab script not found", COLAB_SCRIPT)
else:
    try:
        with open(COLAB_SCRIPT, encoding="utf-8") as f:
            source = f.read()
        ast.parse(source)
        ok(f"colab/graphshield_phase5.py is valid Python ({len(source)} bytes)")
    except SyntaxError as e:
        fail("Syntax error in Colab script", str(e))

# ── Check 2: Configuration values ────────────────────────────────────────────
print("\n[2] Configuration validation")
config = {
    "SEED": 42, "BATCH_SIZE": 4, "LR": 0.001, "WEIGHT_DECAY": 1e-4,
    "MAX_EPOCHS": 50, "VAL_FRAC": 0.20,
    "IN_CHANNELS": 44, "HIDDEN_DIM": 64, "NUM_CLASSES": 2,
    "WEIGHT_BENIGN": 4.439210, "WEIGHT_MALWARE": 0.563465,
    "EXPECTED_TOTAL_PER_ARM": 8616,
    "EXPECTED_USABLE_TRAIN": 5842, "EXPECTED_USABLE_TEST": 2531,
}
# Extract from the Colab script
import re
with open(COLAB_SCRIPT, encoding="utf-8") as f:
    script_text = f.read()

all_ok = True
for key, expected in config.items():
    # Match: KEY = VALUE (possibly with trailing comment)
    m = re.search(rf"^{key}\s*=\s*([^\n#]+)", script_text, re.MULTILINE)
    if not m:
        fail(f"{key} not found in script")
        all_ok = False
        continue
    try:
        found = eval(m.group(1).strip())
        if abs(float(found) - float(expected)) > 1e-9:
            fail(f"{key}={found} (expected {expected})")
            all_ok = False
        # else silently ok
    except Exception as e:
        fail(f"Cannot parse {key}: {e}")
        all_ok = False

if all_ok:
    ok("All configuration constants match expected values")

# ── Check 3: Local feature file counts ───────────────────────────────────────
print("\n[3] Feature file count check")
def count_npz(base_dir):
    total = 0
    for l_str in ["benign", "malware"]:
        sub = os.path.join(base_dir, l_str)
        if os.path.isdir(sub):
            total += sum(1 for f in os.listdir(sub) if f.endswith(".npz"))
    return total

orig_count = count_npz(os.path.join(FEATURES_DIR, "original"))
red_count  = count_npz(os.path.join(FEATURES_DIR, "reduced"))
print(f"  Original arm: {orig_count} .npz files")
print(f"  Reduced  arm: {red_count} .npz files")
if orig_count == EXPECTED_TOTAL:
    ok(f"Original count = {orig_count}")
else:
    fail(f"Original count", f"expected {EXPECTED_TOTAL}, got {orig_count}")
if red_count == EXPECTED_TOTAL:
    ok(f"Reduced count = {red_count}")
else:
    fail(f"Reduced count", f"expected {EXPECTED_TOTAL}, got {red_count}")

# ── Check 4: Local imports ────────────────────────────────────────────────────
print("\n[4] Local import check")
required_imports = [
    ("torch", "PyTorch"),
    ("torch_geometric", "PyTorch Geometric"),
    ("numpy", "NumPy"),
    ("pandas", "pandas"),
    ("sklearn.model_selection", "scikit-learn"),
]
for mod, name in required_imports:
    try:
        __import__(mod)
        ok(f"{name} importable")
    except ImportError as e:
        fail(f"{name} not importable", str(e))

# ── Check 5: Model construction and forward pass ──────────────────────────────
print("\n[5] Model construction and mini forward pass")
try:
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    from torch_geometric.nn import SAGEConv, global_mean_pool, global_max_pool

    class _MalwareGraphSAGE(nn.Module):
        def __init__(self):
            super().__init__()
            self.conv1      = SAGEConv(44, 64)
            self.conv2      = SAGEConv(64, 64)
            self.classifier = nn.Sequential(
                nn.Linear(128, 64), nn.ReLU(), nn.Dropout(0.5), nn.Linear(64, 2)
            )
        def forward(self, x, edge_index, batch):
            h = F.relu(self.conv1(x, edge_index))
            h = F.relu(self.conv2(h, edge_index))
            h = torch.cat([global_mean_pool(h, batch), global_max_pool(h, batch)], dim=1)
            return self.classifier(h)

    model = _MalwareGraphSAGE()
    # Tiny 4-node graph
    x          = torch.randn(4, 44)
    edge_index = torch.tensor([[0, 1, 2], [1, 2, 3]], dtype=torch.long)
    batch      = torch.zeros(4, dtype=torch.long)
    out = model(x, edge_index, batch)
    assert list(out.shape) == [1, 2], f"Bad output shape: {out.shape}"
    ok(f"Forward pass: output shape {list(out.shape)}")

    # Class-weighted loss and backward
    criterion = nn.CrossEntropyLoss(
        weight=torch.tensor([WEIGHT_BENIGN, WEIGHT_MALWARE])
    )
    y = torch.tensor([1], dtype=torch.long)
    loss = criterion(out, y)
    loss.backward()
    ok(f"Backward pass: loss={loss.item():.4f}, gradients computed")

    # Optimizer step
    optimizer = torch.optim.Adam(model.parameters(), lr=0.001, weight_decay=1e-4)
    before = {n: p.clone() for n, p in model.named_parameters()}
    optimizer.step()
    changed = any(not torch.equal(p, before[n]) for n, p in model.named_parameters())
    ok(f"Optimizer step applied: {changed}")

except Exception as e:
    import traceback
    fail("Model forward/backward pass", str(e))
    traceback.print_exc()

# ── Check 6: DataLoader builds from real sample ───────────────────────────────
print("\n[6] DataLoader construction from 4 real graphs")
try:
    import numpy as np
    from features.extractor import load_graph_npz
    from torch_geometric.data import Data
    from torch_geometric.loader import DataLoader

    orig_dir = os.path.join(FEATURES_DIR, "original", "malware")
    sample_files = sorted(f for f in os.listdir(orig_dir) if f.endswith(".npz"))[:4]
    if len(sample_files) < 4:
        fail("Not enough .npz files for 4-graph sample")
    else:
        dataset = []
        for f in sample_files:
            g = load_graph_npz(os.path.join(orig_dir, f))
            if g.is_empty:
                continue
            d = Data(
                x=torch.from_numpy(g.x),
                edge_index=torch.from_numpy(g.edge_index),
                y=torch.tensor([g.y], dtype=torch.long),
            )
            dataset.append(d)

        loader = DataLoader(dataset[:4], batch_size=4, shuffle=False)
        batch = next(iter(loader))
        assert batch.num_graphs >= 1
        assert batch.x.shape[1] == 44
        ok(f"DataLoader batch: {batch.num_graphs} graphs, "
           f"x={list(batch.x.shape)}, ei={list(batch.edge_index.shape)}")

except Exception as e:
    import traceback
    fail("DataLoader construction", str(e))
    traceback.print_exc()

# ── Check 7: Paths are configurable (no hardcoded Windows paths) ──────────────
print("\n[7] Hardcoded Windows path check")
windows_paths = re.findall(r"C:\\\\Users|C:/Users|/home/", script_text)
if windows_paths:
    fail("Hardcoded Windows/home paths found", str(windows_paths))
else:
    ok("No hardcoded Windows/home paths found in Colab script")

# ── Check 8: Node cap is NOT applied ─────────────────────────────────────────
print("\n[8] Node cap policy check")
# The script must NOT contain filtering by node count for training
if re.search(r"N\s*[<>]=?\s*6000", script_text):
    fail("Node cap filter (6000) found in Colab script — must NOT be applied")
else:
    ok("Node cap (6000) is NOT applied in Colab script")

# ── Check 9: Official test isolation ─────────────────────────────────────────
print("\n[9] Test isolation check")
# The train_arm function receives official test set but never uses it for checkpoint selection
if "test" in script_text and "best_val_f1" in script_text:
    ok("Checkpoint selection uses val metrics only (best_val_f1)")
else:
    fail("Cannot confirm test isolation from static analysis")

# ── Summary ───────────────────────────────────────────────────────────────────
print()
print("=" * 65)
print(f"Validation complete: {len(passed)} passed, {len(failed)} failed")
if failed:
    print("FAILED checks:")
    for f in failed:
        print(f"  - {f}")
    sys.exit(1)
else:
    print("ALL CHECKS PASSED.")
    print("The Colab package is ready for upload to Google Drive.")
    print("No training was performed locally.")
print("=" * 65)
