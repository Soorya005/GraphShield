"""
GraphShield Phase 5 -- GraphSAGE Training Script for Google Colab
==================================================================
MEMORY-SAFE VERSION: Uses lazy/on-demand .npz loading so only
batch_size graphs are in RAM at any time.

Research Question:
  Can CFG reduction via structure-preserving chain compression reduce
  computational cost while retaining classification performance?

Primary A/B Experiment:
  Arm A: Original CFG  -> 44-D node features -> GraphSAGE -> malware/benign
  Arm B: Reduced CFG   -> 44-D node features -> GraphSAGE -> malware/benign
  The ONLY intended difference is graph structure.

Architecture (LOCKED):
  SAGEConv(44, 64) -> ReLU
  SAGEConv(64, 64) -> ReLU
  global_mean_pool + global_max_pool -> concat(128)
  Linear(128, 64) -> ReLU -> Dropout(0.5) -> Linear(64, 2)

Training Configuration (LOCKED):
  Optimizer:     Adam, lr=0.001, weight_decay=1e-4
  Loss:          Weighted CrossEntropyLoss
  Class weights: benign=4.439210, malware=0.563465
  Batch size:    4
  Max epochs:    50
  Seed:          42
  Node cap:      NOT APPLIED
  Internal split: 80% train / 20% val (stratified by label, seed=42)

RELIABILITY IMPROVEMENTS (Stage 1):
  - Checkpoint resume from latest checkpoint without repeating epochs.
  - Two separate checkpoints per arm:
      {arm}_best.pt   -- saved whenever best val-F1 is achieved
      {arm}_latest.pt -- saved atomically after every completed epoch
  - Atomic checkpoint saves: write to .tmp then os.replace().
  - Per-arm JSON result written immediately after each arm test eval,
    independent of whether the other arm has run.
  - GRAPHSHIELD_EPOCHS env-var: overrides MAX_EPOCHS for a one-epoch
    benchmark without editing locked constants. Validated strictly.
  - Optional Drive->local /content/ cache (USE_LOCAL_CACHE=True):
    reuses existing cache or copies from Drive; verifies counts.
  - OOM guard: RuntimeError in a training batch is re-raised immediately;
    incomplete epochs are never silently marked as complete.
"""

# =============================================================================
# SECTION 0 -- CONFIGURATION (edit this section only)
# =============================================================================

DATA_ROOT   = "/content/drive/MyDrive/GraphShield"
OUTPUT_ROOT = "/content/drive/MyDrive/GraphShield/outputs"

# Set True to copy features to /content/features/<arm>/ before training.
# Speeds up epoch I/O on Colab (~10x). Outputs stay on Drive.
USE_LOCAL_CACHE  = False
LOCAL_CACHE_ROOT = "/content/features"

# Training hyperparameters (LOCKED)
SEED         = 42
BATCH_SIZE   = 4
LR           = 0.001
WEIGHT_DECAY = 1e-4
MAX_EPOCHS   = 50
VAL_FRAC     = 0.20
IN_CHANNELS  = 44
HIDDEN_DIM   = 64
NUM_CLASSES  = 2

# Class weights from Phase 4.5 audit
WEIGHT_BENIGN  = 4.439210
WEIGHT_MALWARE = 0.563465

# Expected counts (script STOPS if these differ)
EXPECTED_TOTAL_PER_ARM = 8616
EXPECTED_USABLE_TRAIN  = 5842
EXPECTED_USABLE_TEST   = 2531

# =============================================================================
# SECTION 0.5 -- EPOCH COUNT OVERRIDE (env-var only; does not touch locks)
# =============================================================================
# Set GRAPHSHIELD_EPOCHS=1 before running for a one-epoch CPU benchmark.
# Only reduces epochs for benchmarking; cannot exceed MAX_EPOCHS.
# Other training settings are unaffected.

import os as _os


def _resolve_max_epochs(locked_value: int) -> int:
    raw = _os.environ.get("GRAPHSHIELD_EPOCHS", "").strip()
    if not raw:
        return locked_value
    try:
        n = int(raw)
    except ValueError:
        raise ValueError(
            f"GRAPHSHIELD_EPOCHS={raw!r} is not a valid integer. "
            f"Provide a positive integer <= {locked_value}."
        )
    if n <= 0:
        raise ValueError(
            f"GRAPHSHIELD_EPOCHS={n} must be a positive integer."
        )
    if n > locked_value:
        raise ValueError(
            f"GRAPHSHIELD_EPOCHS={n} exceeds locked MAX_EPOCHS={locked_value}. "
            f"The override may only reduce the epoch count for benchmarking."
        )
    return n


_EFFECTIVE_EPOCHS = _resolve_max_epochs(MAX_EPOCHS)

# =============================================================================
# SECTION 1 -- ENVIRONMENT SETUP
# =============================================================================

import subprocess
import sys


def pip_install(pkg):
    subprocess.check_call([sys.executable, "-m", "pip", "install", "-q", pkg])


print("=" * 70)
print("GraphShield Phase 5 -- Environment Setup (Memory-Safe)")
print("=" * 70)

try:
    import torch_geometric
    print("torch_geometric already installed:", torch_geometric.__version__)
except ImportError:
    print("Installing torch_geometric ...")
    pip_install("torch_geometric")

import torch
import torch_geometric
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
)

print(f"\nPython version:            {sys.version}")
print(f"PyTorch version:           {torch.__version__}")
print(f"PyTorch Geometric version: {torch_geometric.__version__}")

cuda_available = torch.cuda.is_available()
print(f"CUDA available:            {cuda_available}")
if cuda_available:
    print(f"CUDA version:              {torch.version.cuda}")
    print(f"GPU name:                  {torch.cuda.get_device_name(0)}")

DEVICE = torch.device("cuda" if cuda_available else "cpu")
print(f"Device selected:           {DEVICE}")

if _EFFECTIVE_EPOCHS != MAX_EPOCHS:
    print(
        f"\n[OVERRIDE] GRAPHSHIELD_EPOCHS={_EFFECTIVE_EPOCHS} "
        f"(locked MAX_EPOCHS={MAX_EPOCHS}). "
        f"Benchmark run -- results NOT comparable to full experiment."
    )
else:
    print(f"Epochs: {MAX_EPOCHS} (locked default)")
print()

# =============================================================================
# SECTION 2 -- REPRODUCIBILITY
# =============================================================================

import random


def set_seed(seed):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


set_seed(SEED)
print(f"Seed set: Python={SEED}, NumPy={SEED}, PyTorch={SEED}")

# =============================================================================
# SECTION 3 -- GOOGLE DRIVE MOUNT
# =============================================================================

try:
    from google.colab import drive
    drive.mount("/content/drive")
    print("Google Drive mounted.")
except ImportError:
    print("Not running in Colab. DATA_ROOT must be accessible directly.")

# =============================================================================
# SECTION 3.1 -- OPTIONAL DRIVE -> LOCAL CACHE
# =============================================================================

import shutil as _shutil


def _count_npz_dir(base: str) -> int:
    total = 0
    for sub in ("benign", "malware"):
        d = _os.path.join(base, sub)
        if _os.path.isdir(d):
            total += sum(1 for f in _os.listdir(d) if f.endswith(".npz"))
    return total


def _build_local_cache(arm_name: str, drive_arm_dir: str, local_arm_dir: str) -> str:
    """
    Ensure local copy of arm features exists at local_arm_dir.
    Reuses existing valid cache; rebuilds from Drive otherwise.
    Returns local_arm_dir.
    """
    existing = _count_npz_dir(local_arm_dir)
    if existing == EXPECTED_TOTAL_PER_ARM:
        print(
            f"  [cache] Reusing local cache for '{arm_name}': "
            f"{local_arm_dir} ({existing} files)"
        )
        return local_arm_dir

    if _os.path.exists(local_arm_dir):
        print(
            f"  [cache] Stale cache for '{arm_name}' "
            f"({existing} != {EXPECTED_TOTAL_PER_ARM}). Rebuilding ..."
        )
        _shutil.rmtree(local_arm_dir)

    print(f"  [cache] Copying '{arm_name}' from Drive ...")
    _shutil.copytree(drive_arm_dir, local_arm_dir)

    copied = _count_npz_dir(local_arm_dir)
    if copied != EXPECTED_TOTAL_PER_ARM:
        raise RuntimeError(
            f"STOP: After copying '{arm_name}', expected "
            f"{EXPECTED_TOTAL_PER_ARM} files but found {copied}."
        )
    print(f"  [cache] '{arm_name}' ready: {copied} files at {local_arm_dir}")
    return local_arm_dir

# =============================================================================
# SECTION 4 -- DATA INTEGRITY CHECK (counts only, no array loading)
# =============================================================================

print("\n" + "=" * 70)
print("Section 4: Data Integrity Check")
print("=" * 70)

import os

FEATURES_DIR = os.path.join(DATA_ROOT, "features")

if not os.path.isdir(os.path.join(FEATURES_DIR, "original")):
    candidate = os.path.join(FEATURES_DIR, "features")
    if os.path.isdir(os.path.join(candidate, "original")):
        print(f"  Detected nested layout: using {candidate}")
        FEATURES_DIR = candidate
    else:
        raise RuntimeError(
            f"STOP: Cannot find features/original/ under {DATA_ROOT}. "
            f"Check your Google Drive structure."
        )

ORIG_DRIVE_DIR = os.path.join(FEATURES_DIR, "original")
RED_DRIVE_DIR  = os.path.join(FEATURES_DIR, "reduced")


def count_npz(base_dir):
    total = 0
    for l_str in ["benign", "malware"]:
        sub = os.path.join(base_dir, l_str)
        if os.path.isdir(sub):
            total += sum(1 for f in os.listdir(sub) if f.endswith(".npz"))
    return total


orig_count = count_npz(ORIG_DRIVE_DIR)
red_count  = count_npz(RED_DRIVE_DIR)
print(f"Original feature files: {orig_count}")
print(f"Reduced  feature files: {red_count}")

if orig_count != EXPECTED_TOTAL_PER_ARM:
    raise RuntimeError(
        f"STOP: Expected {EXPECTED_TOTAL_PER_ARM} original feature files, "
        f"found {orig_count}. Check your Drive upload."
    )
if red_count != EXPECTED_TOTAL_PER_ARM:
    raise RuntimeError(
        f"STOP: Expected {EXPECTED_TOTAL_PER_ARM} reduced feature files, "
        f"found {red_count}. Check your Drive upload."
    )
print("Feature file counts: PASS")

# =============================================================================
# SECTION 5 -- LIGHTWEIGHT METADATA SCAN (scalars only, NO arrays in RAM)
# =============================================================================

print("\n" + "=" * 70)
print("Section 5: Lightweight Metadata Scan (no arrays loaded into RAM)")
print("=" * 70)


def scan_metadata(base_dir, arm_name):
    """Scan .npz files; return scalar metadata only (no x/edge_index arrays)."""
    records = []
    for l_str in ["benign", "malware"]:
        sub = os.path.join(base_dir, l_str)
        if not os.path.isdir(sub):
            continue
        for fname in sorted(os.listdir(sub)):
            if not fname.endswith(".npz"):
                continue
            path = os.path.join(sub, fname)
            with np.load(path, allow_pickle=True) as z:
                is_empty = bool(z["is_empty"][0])
                N = int(z["x"].shape[0])
                E = int(z["edge_index"].shape[1])
                records.append({
                    "path":       path,
                    "filename":   str(z["filename"][0]),
                    "label":      int(z["label"][0]),
                    "split":      str(z["split"][0]),
                    "family":     str(z["family"][0]),
                    "is_reduced": bool(z["is_reduced"][0]),
                    "is_empty":   is_empty,
                    "N":          N,
                    "E":          E,
                })
    print(f"  {arm_name}: scanned {len(records)} metadata records "
          f"(arrays NOT loaded)")
    return records


print("Scanning original arm metadata ...")
orig_meta = scan_metadata(ORIG_DRIVE_DIR, "original")
print("Scanning reduced arm metadata ...")
red_meta  = scan_metadata(RED_DRIVE_DIR, "reduced")

orig_by_name = {r["filename"]: r for r in orig_meta}
red_by_name  = {r["filename"]: r for r in red_meta}
mismatches = []
for fname, o in orig_by_name.items():
    if fname not in red_by_name:
        mismatches.append(f"MISSING in reduced: {fname}")
        continue
    r = red_by_name[fname]
    if o["label"] != r["label"]:
        mismatches.append(f"Label mismatch: {fname}")
    if o["split"] != r["split"]:
        mismatches.append(f"Split mismatch: {fname}")
    if o["family"] != r["family"]:
        mismatches.append(f"Family mismatch: {fname}")
if mismatches:
    raise RuntimeError("STOP: Arm alignment FAILED:\n" + "\n".join(mismatches[:20]))
print(f"  Alignment: PASS (0 mismatches, {len(orig_by_name)} identities)")

orig_usable     = [r for r in orig_meta if not r["is_empty"]]
red_usable      = [r for r in red_meta  if not r["is_empty"]]
zero_count      = sum(1 for r in orig_meta if r["is_empty"])

orig_train_pool = [r for r in orig_usable if r["split"] == "train"]
orig_test_pool  = [r for r in orig_usable if r["split"] == "test"]
red_train_pool  = [r for r in red_usable  if r["split"] == "train"]
red_test_pool   = [r for r in red_usable  if r["split"] == "test"]

print(f"  Zero-node graphs excluded: {zero_count}")
print(f"  Usable train: {len(orig_train_pool)}")
print(f"  Usable test:  {len(orig_test_pool)}")

if len(orig_train_pool) != EXPECTED_USABLE_TRAIN:
    raise RuntimeError(
        f"STOP: Expected {EXPECTED_USABLE_TRAIN} train, got {len(orig_train_pool)}"
    )
if len(orig_test_pool) != EXPECTED_USABLE_TEST:
    raise RuntimeError(
        f"STOP: Expected {EXPECTED_USABLE_TEST} test, got {len(orig_test_pool)}"
    )

train_ids = set(r["filename"] for r in orig_train_pool)
test_ids  = set(r["filename"] for r in orig_test_pool)
if train_ids & test_ids:
    raise RuntimeError(
        f"STOP: Train/test overlap: {len(train_ids & test_ids)} identities"
    )
print("  Train/test overlap: 0")
print("  All integrity checks: PASS")

print("\n  Running sample integrity check (first 20 graphs each arm)...")


def check_sample(meta_list, arm_name, n=20):
    errors = []
    for r in meta_list[:n]:
        with np.load(r["path"], allow_pickle=True) as z:
            x  = z["x"].astype(np.float32)
            ei = z["edge_index"].astype(np.int64)
        if x.shape[1] != IN_CHANNELS:
            errors.append(f"{r['filename']}: x dim={x.shape[1]}")
        if np.isnan(x).any():
            errors.append(f"{r['filename']}: NaN")
        if np.isinf(x).any():
            errors.append(f"{r['filename']}: Inf")
        if x.shape[0] > 0 and ei.size > 0:
            if ei.min() < 0 or ei.max() >= x.shape[0]:
                errors.append(f"{r['filename']}: edge out of bounds")
        del x, ei
    if errors:
        raise RuntimeError(f"{arm_name} sample check FAILED:\n" + "\n".join(errors))
    print(f"  {arm_name}: sample integrity PASS (first {n} graphs)")


check_sample(orig_usable, "original")
check_sample(red_usable, "reduced")
print()

# =============================================================================
# SECTION 6 -- INTERNAL TRAIN/VALIDATION SPLIT
# =============================================================================

print("=" * 70)
print("Section 6: Internal 80/20 Train/Val Split (stratified, seed=42)")
print("=" * 70)


def make_internal_split(pool, val_frac=0.20, seed=42):
    labels = [r["label"] for r in pool]
    idx    = list(range(len(pool)))
    tr_idx, val_idx = train_test_split(
        idx, test_size=val_frac, stratify=labels, random_state=seed
    )
    return [pool[i] for i in tr_idx], [pool[i] for i in val_idx]


orig_int_train, orig_int_val = make_internal_split(orig_train_pool)
red_int_train,  red_int_val  = make_internal_split(red_train_pool)

print(f"Original: int_train={len(orig_int_train)}, int_val={len(orig_int_val)}")
print(f"Reduced:  int_train={len(red_int_train)},  int_val={len(red_int_val)}")
print()

# =============================================================================
# SECTION 7 -- LAZY PyG DATASET (loads one graph at a time from disk)
# =============================================================================

from torch_geometric.data import Dataset, Data
from torch_geometric.loader import DataLoader as PyGDataLoader


class LazyNpzDataset(Dataset):
    """Memory-safe PyG Dataset. Loads arrays from disk on demand."""

    def __init__(self, meta_records):
        super().__init__(root=None)
        self._paths    = [r["path"]       for r in meta_records]
        self._labels   = [r["label"]      for r in meta_records]
        self._families = [r["family"]     for r in meta_records]
        self._splits   = [r["split"]      for r in meta_records]
        self._fnames   = [r["filename"]   for r in meta_records]
        self._reduced  = [r["is_reduced"] for r in meta_records]

    def len(self):
        return len(self._paths)

    def get(self, idx):
        with np.load(self._paths[idx], allow_pickle=True) as z:
            x  = torch.from_numpy(z["x"].astype(np.float32))
            ei = torch.from_numpy(z["edge_index"].astype(np.int64))
        y = torch.tensor([self._labels[idx]], dtype=torch.long)
        d = Data(x=x, edge_index=ei, y=y)
        d.filename   = self._fnames[idx]
        d.family     = self._families[idx]
        d.split      = self._splits[idx]
        d.is_reduced = self._reduced[idx]
        return d


def make_loader(meta_records, shuffle=False):
    ds = LazyNpzDataset(meta_records)
    return PyGDataLoader(
        ds, batch_size=BATCH_SIZE, shuffle=shuffle,
        num_workers=0, pin_memory=cuda_available
    )

# =============================================================================
# SECTION 8 -- MODEL
# =============================================================================

import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import SAGEConv, global_mean_pool, global_max_pool


class MalwareGraphSAGE(nn.Module):
    def __init__(self, in_channels=IN_CHANNELS, hidden=HIDDEN_DIM,
                 num_classes=NUM_CLASSES):
        super().__init__()
        self.conv1      = SAGEConv(in_channels, hidden)
        self.conv2      = SAGEConv(hidden, hidden)
        self.classifier = nn.Sequential(
            nn.Linear(hidden * 2, hidden),
            nn.ReLU(),
            nn.Dropout(p=0.5),
            nn.Linear(hidden, num_classes),
        )

    def forward(self, x, edge_index, batch):
        h = F.relu(self.conv1(x, edge_index))
        h = F.relu(self.conv2(h, edge_index))
        h = torch.cat(
            [global_mean_pool(h, batch), global_max_pool(h, batch)], dim=1
        )
        return self.classifier(h)

# =============================================================================
# SECTION 9 -- TRAINING UTILITIES
# =============================================================================

import time
import csv as _csv

CLASS_WEIGHTS = torch.tensor([WEIGHT_BENIGN, WEIGHT_MALWARE], dtype=torch.float32)


def train_epoch(model, loader, optimizer, criterion, device):
    model.train()
    total_loss, all_preds, all_labels = 0.0, [], []
    for batch in loader:
        batch = batch.to(device)
        optimizer.zero_grad()
        try:
            out = model(batch.x, batch.edge_index, batch.batch)
        except RuntimeError as exc:
            # OOM or other forward-pass error: re-raise immediately.
            # Never silently skip a batch; an incomplete epoch must not
            # be recorded as completed.
            raise RuntimeError(
                f"Forward pass failed (possible OOM). "
                f"Batch: {batch.num_graphs} graphs, "
                f"{batch.x.shape[0]} nodes. "
                f"Original: {exc}"
            ) from exc
        y    = batch.y.squeeze(-1) if batch.y.dim() > 1 else batch.y
        loss = criterion(out, y)
        loss.backward()
        optimizer.step()
        total_loss += loss.item() * batch.num_graphs
        all_preds.extend(out.argmax(1).cpu().tolist())
        all_labels.extend(y.cpu().tolist())
    n = len(all_labels)
    return (
        total_loss / n if n else 0.0,
        accuracy_score(all_labels, all_preds),
        f1_score(all_labels, all_preds, average="macro", zero_division=0),
    )


@torch.no_grad()
def eval_epoch(model, loader, criterion, device):
    model.eval()
    total_loss, all_preds, all_probs, all_labels = 0.0, [], [], []
    for batch in loader:
        batch = batch.to(device)
        out   = model(batch.x, batch.edge_index, batch.batch)
        y     = batch.y.squeeze(-1) if batch.y.dim() > 1 else batch.y
        loss  = criterion(out, y)
        total_loss += loss.item() * batch.num_graphs
        all_probs.extend(torch.softmax(out, 1)[:, 1].cpu().tolist())
        all_preds.extend(out.argmax(1).cpu().tolist())
        all_labels.extend(y.cpu().tolist())
    n = len(all_labels)
    try:
        auc = roc_auc_score(all_labels, all_probs)
    except Exception:
        auc = float("nan")
    return (
        total_loss / n if n else 0.0,
        accuracy_score(all_labels, all_preds),
        f1_score(all_labels, all_preds, average="macro", zero_division=0),
        auc, all_labels, all_preds, all_probs,
    )

# =============================================================================
# SECTION 9.5 -- CHECKPOINT HELPERS
# =============================================================================


def _atomic_save(obj: dict, path: str) -> None:
    """Write checkpoint to .tmp then rename -- prevents partial writes."""
    tmp = path + ".tmp"
    torch.save(obj, tmp)
    os.replace(tmp, path)  # atomic on POSIX; best-effort on FUSE/Windows


def _validate_ckpt_compat(ckpt: dict, arm_name: str) -> None:
    """Raise ValueError if checkpoint config mismatches locked constants."""
    checks = [
        ("arm",         arm_name),
        ("seed",        SEED),
        ("in_channels", IN_CHANNELS),
        ("hidden_dim",  HIDDEN_DIM),
        ("num_classes", NUM_CLASSES),
        ("lr",          LR),
        ("weight_decay",WEIGHT_DECAY),
        ("expected_train", EXPECTED_USABLE_TRAIN),
    ]
    errors = []
    for key, expected in checks:
        found = ckpt.get(key)
        if found != expected:
            errors.append(f"  {key}: saved={found!r}, current={expected!r}")
    saved_cw = ckpt.get("class_weights", [None, None])
    if (abs(saved_cw[0] - WEIGHT_BENIGN)  > 1e-6 or
            abs(saved_cw[1] - WEIGHT_MALWARE) > 1e-6):
        errors.append(
            f"  class_weights: saved={saved_cw}, "
            f"current=[{WEIGHT_BENIGN}, {WEIGHT_MALWARE}]"
        )
    if errors:
        raise ValueError(
            f"Checkpoint for '{arm_name}' incompatible with current config:\n"
            + "\n".join(errors)
            + "\nDelete the checkpoint and restart from scratch."
        )


def _try_load_latest(latest_path: str, arm_name: str, device):
    """
    Load latest checkpoint for resume.
    Returns checkpoint dict or None if absent/invalid.
    """
    if not os.path.isfile(latest_path):
        return None
    try:
        ckpt = torch.load(latest_path, map_location=device)
    except Exception as exc:
        print(f"  [resume] WARNING: Could not load latest checkpoint ({exc}). "
              f"Starting from epoch 1.")
        return None
    try:
        _validate_ckpt_compat(ckpt, arm_name)
    except ValueError as exc:
        print(f"  [resume] WARNING: Incompatible checkpoint: {exc}. "
              f"Starting from epoch 1.")
        return None
    return ckpt

# =============================================================================
# SECTION 10 -- TRAINING LOOP
# =============================================================================

import json as _json
import datetime as _datetime


def train_arm(arm_name, int_train, int_val, test_pool):
    print("\n" + "=" * 70)
    print(f"Training Arm: {arm_name.upper()}")
    print("=" * 70)
    set_seed(SEED)

    os.makedirs(OUTPUT_ROOT, exist_ok=True)

    prefix = "benchmark_" if _EFFECTIVE_EPOCHS < MAX_EPOCHS else ""
    best_ckpt_path   = os.path.join(OUTPUT_ROOT, f"{prefix}{arm_name}_best.pt")
    latest_ckpt_path = os.path.join(OUTPUT_ROOT, f"{prefix}{arm_name}_latest.pt")
    history_path     = os.path.join(OUTPUT_ROOT,
                                    f"{prefix}phase5_training_history_{arm_name}.csv")
    result_path      = os.path.join(OUTPUT_ROOT,
                                    f"{prefix}phase5_result_{arm_name}.json")

    # -- Optional local cache --
    effective_train = int_train
    effective_val   = int_val
    effective_test  = test_pool
    if USE_LOCAL_CACHE:
        print(f"  [cache] Building local cache for arm '{arm_name}' ...")
        drive_arm_dir = (ORIG_DRIVE_DIR if arm_name == "original"
                         else RED_DRIVE_DIR)
        local_arm_dir = os.path.join(LOCAL_CACHE_ROOT, arm_name)
        _build_local_cache(arm_name, drive_arm_dir, local_arm_dir)

        def _remap(records):
            return [
                {**r, "path": os.path.join(
                    local_arm_dir,
                    os.path.relpath(r["path"], drive_arm_dir)
                )}
                for r in records
            ]

        effective_train = _remap(int_train)
        effective_val   = _remap(int_val)
        effective_test  = _remap(test_pool)
        print("  [cache] Path remapping done.")

    criterion    = nn.CrossEntropyLoss(weight=CLASS_WEIGHTS.to(DEVICE))
    train_loader = make_loader(effective_train, shuffle=True)
    val_loader   = make_loader(effective_val,   shuffle=False)
    test_loader  = make_loader(effective_test,  shuffle=False)

    model     = MalwareGraphSAGE().to(DEVICE)
    optimizer = torch.optim.Adam(model.parameters(), lr=LR,
                                 weight_decay=WEIGHT_DECAY)

    start_epoch  = 1
    best_val_f1  = -1.0
    best_val_auc = -1.0
    best_epoch   = -1
    history      = []

    # -- Checkpoint resume --
    resume = _try_load_latest(latest_ckpt_path, arm_name, DEVICE)
    if resume is not None:
        model.load_state_dict(resume["model_state"])
        optimizer.load_state_dict(resume["optimizer_state"])
        start_epoch  = resume["completed_epoch"] + 1
        best_val_f1  = resume["best_val_f1"]
        best_val_auc = resume["best_val_auc"]
        best_epoch   = resume["best_epoch"]
        history      = resume.get("history", [])
        print(
            f"  [resume] Resuming from epoch {start_epoch} "
            f"(best so far: epoch={best_epoch}  "
            f"val_f1={best_val_f1:.4f}  val_auc={best_val_auc:.4f})"
        )
    else:
        print("  [resume] No valid latest checkpoint found. Starting from epoch 1.")

    already_done = (start_epoch > _EFFECTIVE_EPOCHS)
    if already_done:
        print(
            f"  [resume] Training already complete "
            f"(completed={start_epoch - 1} >= effective={_EFFECTIVE_EPOCHS})."
        )

    print(
        f"  int_train={len(int_train)}  int_val={len(int_val)}  "
        f"test={len(test_pool)}"
    )
    print(
        f"  batch_size={BATCH_SIZE}  lr={LR}  wd={WEIGHT_DECAY}  "
        f"epochs={_EFFECTIVE_EPOCHS}  device={DEVICE}"
    )

    if not already_done:
        for epoch in range(start_epoch, _EFFECTIVE_EPOCHS + 1):
            t0 = time.time()
            # OOM/forward errors propagate immediately; epoch is not recorded.
            tr_loss, tr_acc, tr_f1 = train_epoch(
                model, train_loader, optimizer, criterion, DEVICE
            )
            vl_loss, vl_acc, vl_f1, vl_auc, _, _, _ = eval_epoch(
                model, val_loader, criterion, DEVICE
            )
            elapsed = time.time() - t0

            row = dict(
                epoch=epoch,
                train_loss=round(tr_loss, 6),
                train_accuracy=round(tr_acc, 6),
                train_macro_f1=round(tr_f1, 6),
                validation_loss=round(vl_loss, 6),
                validation_accuracy=round(vl_acc, 6),
                validation_macro_f1=round(vl_f1, 6),
                validation_roc_auc=round(vl_auc, 6),
                epoch_time_s=round(elapsed, 3),
            )
            history.append(row)

            is_best = (vl_f1 > best_val_f1) or (
                vl_f1 == best_val_f1 and vl_auc > best_val_auc
            )
            if is_best:
                best_val_f1  = vl_f1
                best_val_auc = vl_auc
                best_epoch   = epoch
                _atomic_save(
                    dict(
                        arm=arm_name, epoch=epoch, seed=SEED,
                        in_channels=IN_CHANNELS, hidden_dim=HIDDEN_DIM,
                        num_classes=NUM_CLASSES,
                        class_weights=[WEIGHT_BENIGN, WEIGHT_MALWARE],
                        lr=LR, weight_decay=WEIGHT_DECAY,
                        expected_train=EXPECTED_USABLE_TRAIN,
                        val_macro_f1=vl_f1, val_roc_auc=vl_auc,
                        model_state=model.state_dict(),
                        optimizer_state=optimizer.state_dict(),
                    ),
                    best_ckpt_path,
                )

            # Always save latest checkpoint after every completed epoch.
            _atomic_save(
                dict(
                    arm=arm_name,
                    completed_epoch=epoch,
                    seed=SEED,
                    in_channels=IN_CHANNELS,
                    hidden_dim=HIDDEN_DIM,
                    num_classes=NUM_CLASSES,
                    class_weights=[WEIGHT_BENIGN, WEIGHT_MALWARE],
                    lr=LR, weight_decay=WEIGHT_DECAY,
                    expected_train=EXPECTED_USABLE_TRAIN,
                    best_val_f1=best_val_f1,
                    best_val_auc=best_val_auc,
                    best_epoch=best_epoch,
                    model_state=model.state_dict(),
                    optimizer_state=optimizer.state_dict(),
                    history=history,
                ),
                latest_ckpt_path,
            )

            marker = "  [BEST]" if is_best else ""
            print(
                f"  Ep {epoch:3d}/{_EFFECTIVE_EPOCHS}  "
                f"tr_loss={tr_loss:.4f} tr_f1={tr_f1:.4f}  "
                f"val_loss={vl_loss:.4f} val_f1={vl_f1:.4f} "
                f"val_auc={vl_auc:.4f}{marker}  ({elapsed:.1f}s)"
            )

    # Save history CSV
    if history:
        with open(history_path, "w", newline="") as fh:
            w = _csv.DictWriter(fh, fieldnames=history[0].keys())
            w.writeheader()
            w.writerows(history)
        print(
            f"\n  Best: epoch={best_epoch}  val_f1={best_val_f1:.4f}  "
            f"val_auc={best_val_auc:.4f}"
        )

    # -- Official test evaluation (one-shot) --
    if _EFFECTIVE_EPOCHS < MAX_EPOCHS:
        print(f"\n  === Benchmark Mode ({arm_name}) ===")
        print("  Training completed successfully. Skipping official test set evaluation.")
        
        mem_gb = None
        if torch.cuda.is_available():
            mem_gb = torch.cuda.max_memory_allocated() / 1e9
            print(f"  Peak GPU Memory: {mem_gb:.2f} GB")
            
        bench_result_path = os.path.join(OUTPUT_ROOT, f"benchmark_result_{arm_name}.json")
        arm_result = dict(
            arm=arm_name,
            best_epoch=best_epoch,
            best_val_f1=best_val_f1,
            best_val_auc=best_val_auc,
            ckpt_path=best_ckpt_path,
            history_path=history_path,
            peak_gpu_memory_gb=mem_gb,
            generated_at=_datetime.datetime.now().isoformat(),
            effective_epochs=_EFFECTIVE_EPOCHS,
            is_benchmark_run=True,
        )
        with open(bench_result_path, "w", encoding="utf-8") as fh:
            _json.dump(arm_result, fh, indent=2)
        print(f"  Benchmark result persisted -> {bench_result_path}")
        return arm_result

    if not os.path.isfile(best_ckpt_path):
        raise RuntimeError(
            f"STOP: No best checkpoint at {best_ckpt_path}. "
            f"Training has not completed at least one epoch."
        )
    print("  Loading best checkpoint for official test evaluation ...")
    ckpt = torch.load(best_ckpt_path, map_location=DEVICE)
    _validate_ckpt_compat(ckpt, arm_name)
    model.load_state_dict(ckpt["model_state"])

    t_start = time.time()
    _, te_acc, te_f1_macro, te_auc, te_labels, te_preds, te_probs = eval_epoch(
        model, test_loader, criterion, DEVICE
    )
    t_infer = time.time() - t_start

    te_prec  = precision_score(te_labels, te_preds, average="macro",  zero_division=0)
    te_rec   = recall_score(te_labels, te_preds,   average="macro",  zero_division=0)
    te_prec1 = precision_score(te_labels, te_preds, pos_label=1,     zero_division=0)
    te_rec1  = recall_score(te_labels, te_preds,   pos_label=1,     zero_division=0)
    te_f1_1  = f1_score(te_labels, te_preds,       pos_label=1,     zero_division=0)
    te_cm    = confusion_matrix(te_labels, te_preds)

    print(f"\n  === Official Test ({arm_name}) ===")
    print(f"  Accuracy:          {te_acc:.4f}")
    print(f"  Macro-F1:          {te_f1_macro:.4f}")
    print(f"  Macro-Precision:   {te_prec:.4f}")
    print(f"  Macro-Recall:      {te_rec:.4f}")
    print(f"  ROC-AUC:           {te_auc:.4f}")
    print(f"  Malware Precision: {te_prec1:.4f}")
    print(f"  Malware Recall:    {te_rec1:.4f}")
    print(f"  Malware F1:        {te_f1_1:.4f}")
    print(f"  TN={te_cm[0,0]} FP={te_cm[0,1]} | FN={te_cm[1,0]} TP={te_cm[1,1]}")
    print(
        f"  Inference time: {t_infer:.2f}s total, "
        f"{t_infer / len(test_pool) * 1000:.2f}ms/graph"
    )

    families = ["Locker", "Mediyes", "Winwebsec", "Zbot", "Zeroaccess"]
    fam_results = {}
    tagged = list(zip(
        [r["family"] for r in test_pool], te_labels, te_preds, te_probs
    ))
    print(f"\n  === Family-wise ({arm_name}) ===")
    for fam in families:
        rows = [(l, p, pr) for (f, l, p, pr) in tagged if f == fam]
        if not rows:
            continue
        fl, fp, fpr = zip(*rows)
        fam_f1  = f1_score(fl, fp, pos_label=1, zero_division=0)
        fam_rec = recall_score(fl, fp, pos_label=1, zero_division=0)
        try:
            fam_auc = roc_auc_score(fl, fpr)
        except Exception:
            fam_auc = float("nan")
        fam_results[fam] = dict(n=len(fl), recall=fam_rec, f1=fam_f1, auc=fam_auc)
        print(
            f"  {fam:15s}: n={len(fl):4d}  "
            f"recall={fam_rec:.4f}  f1={fam_f1:.4f}  auc={fam_auc:.4f}"
        )

    reduction_stats = None
    if arm_name == "reduced":
        nreds, ereds = [], []
        for r in test_pool:
            o = orig_by_name.get(r["filename"])
            if o and o["N"] > 0:
                nreds.append(100 * (o["N"] - r["N"]) / o["N"])
            if o and o["E"] > 0:
                ereds.append(100 * (o["E"] - r["E"]) / o["E"])
        if nreds:
            reduction_stats = dict(
                node_mean=float(np.mean(nreds)),
                node_median=float(np.median(nreds)),
                node_p25=float(np.percentile(nreds, 25)),
                node_p75=float(np.percentile(nreds, 75)),
                node_p95=float(np.percentile(nreds, 95)),
                nodes_decreased=sum(1 for x in nreds if x > 0),
                nodes_unchanged=sum(1 for x in nreds if x == 0),
                edge_mean=float(np.mean(ereds)),
                edge_median=float(np.median(ereds)),
                edges_decreased=sum(1 for x in ereds if x > 0),
                edges_unchanged=sum(1 for x in ereds if x == 0),
            )
            print(
                f"\n  Reduction (test): "
                f"nodes {reduction_stats['node_mean']:.2f}% mean, "
                f"{reduction_stats['node_median']:.2f}% median | "
                f"edges {reduction_stats['edge_mean']:.2f}% mean"
            )

    arm_result = dict(
        arm=arm_name,
        best_epoch=best_epoch,
        best_val_f1=best_val_f1,
        best_val_auc=best_val_auc,
        test_accuracy=te_acc,
        test_macro_f1=te_f1_macro,
        test_macro_prec=te_prec,
        test_macro_rec=te_rec,
        test_roc_auc=te_auc,
        test_mal_prec=te_prec1,
        test_mal_rec=te_rec1,
        test_mal_f1=te_f1_1,
        confusion_matrix=te_cm.tolist(),
        infer_time_s=t_infer,
        infer_ms_per_graph=t_infer / len(test_pool) * 1000,
        total_nodes=sum(r["N"] for r in test_pool),
        total_edges=sum(r["E"] for r in test_pool),
        mean_nodes=float(np.mean([r["N"] for r in test_pool])),
        mean_edges=float(np.mean([r["E"] for r in test_pool])),
        family_results=fam_results,
        reduction_stats=reduction_stats,
        ckpt_path=best_ckpt_path,
        history_path=history_path,
        generated_at=_datetime.datetime.now().isoformat(),
        effective_epochs=_EFFECTIVE_EPOCHS,
        is_benchmark_run=False,
    )

    # Persist immediately -- independent of the other arm.
    with open(result_path, "w", encoding="utf-8") as fh:
        _json.dump(arm_result, fh, indent=2)
    print(f"\n  Per-arm result persisted -> {result_path}")

    return arm_result

# =============================================================================
# SECTION 11 -- RUN BOTH ARMS
# =============================================================================

print("\n" + "=" * 70)
print("Section 11: Running Primary A/B Experiment")
print("=" * 70)

res_orig = train_arm("original", orig_int_train, orig_int_val, orig_test_pool)
res_red  = train_arm("reduced",  red_int_train,  red_int_val,  red_test_pool)

# =============================================================================
# SECTION 12 -- FINAL REPORT
# =============================================================================

import datetime

report_path  = os.path.join(OUTPUT_ROOT, "phase5_training_report.txt")
metrics_path = os.path.join(OUTPUT_ROOT, "phase5_metrics.csv")


def write_report(orig, red, path):
    lines = []

    def log(s=""):
        lines.append(s)

    log("=" * 70)
    log("GraphShield Phase 5 -- Final Training Report")
    log(f"Generated: {datetime.datetime.now().isoformat()}")
    if _EFFECTIVE_EPOCHS < MAX_EPOCHS:
        log(
            f"*** BENCHMARK RUN: GRAPHSHIELD_EPOCHS={_EFFECTIVE_EPOCHS} "
            f"(locked={MAX_EPOCHS}). Results NOT the full experiment. ***"
        )
    log("=" * 70)

    log("\n1. Environment")
    log(f"   PyTorch: {torch.__version__}  PyG: {torch_geometric.__version__}")
    log(f"   CUDA: {cuda_available}  Device: {DEVICE}")
    if cuda_available:
        log(f"   GPU: {torch.cuda.get_device_name(0)}")

    log("\n2. Dataset Integrity")
    log(f"   Original: {orig_count}  Reduced: {red_count}  Zero-node: {zero_count}")
    log(f"   Usable train: {len(orig_train_pool)}  Usable test: {len(orig_test_pool)}")
    log("   Alignment: PASS  NaN/Inf: PASS  Train-test overlap: 0")

    log("\n3. Training Configuration")
    log(f"   Seed={SEED}  Optimizer=Adam  lr={LR}  wd={WEIGHT_DECAY}")
    log(
        f"   Batch={BATCH_SIZE}  Max_Epochs={MAX_EPOCHS}  "
        f"Effective_Epochs={_EFFECTIVE_EPOCHS}  Node cap=NOT APPLIED"
    )
    log(
        f"   Loss=Weighted CrossEntropy  w_benign={WEIGHT_BENIGN}  "
        f"w_malware={WEIGHT_MALWARE}"
    )
    log(f"   Internal val={VAL_FRAC} stratified  Best ckpt=val Macro-F1")

    log("\n4. Internal Split Counts")
    log(f"   orig: int_train={len(orig_int_train)}  int_val={len(orig_int_val)}")
    log(f"   red:  int_train={len(red_int_train)}   int_val={len(red_int_val)}")

    for i, (label, res) in enumerate([("Original", orig), ("Reduced", red)], 5):
        log(f"\n{i}. {label} Arm")
        log(
            f"   Best epoch: {res['best_epoch']}  "
            f"val_f1={res['best_val_f1']:.6f}  "
            f"val_auc={res['best_val_auc']:.6f}"
        )
        log(f"   Checkpoint: {res['ckpt_path']}")

    log("\n7. Official Test Results")
    for label, res in [("Original", orig), ("Reduced", red)]:
        log(f"\n   {label}:")
        log(
            f"      Accuracy={res['test_accuracy']:.6f}  "
            f"Macro-F1={res['test_macro_f1']:.6f}"
        )
        log(
            f"      Macro-Prec={res['test_macro_prec']:.6f}  "
            f"Macro-Rec={res['test_macro_rec']:.6f}"
        )
        log(f"      ROC-AUC={res['test_roc_auc']:.6f}")
        log(
            f"      Malware: Prec={res['test_mal_prec']:.6f}  "
            f"Rec={res['test_mal_rec']:.6f}  F1={res['test_mal_f1']:.6f}"
        )

    log("\n8. Confusion Matrices")
    for label, res in [("Original", orig), ("Reduced", red)]:
        cm = res["confusion_matrix"]
        log(f"   {label}: TN={cm[0][0]} FP={cm[0][1]} | FN={cm[1][0]} TP={cm[1][1]}")

    log("\n9. Family-wise Test Results")
    for label, res in [("Original", orig), ("Reduced", red)]:
        log(f"   {label}:")
        for fam, fres in res["family_results"].items():
            log(
                f"      {fam:15s}: n={fres['n']:4d}  "
                f"recall={fres['recall']:.4f}  f1={fres['f1']:.4f}  "
                f"auc={fres['auc']:.4f}"
            )

    log("\n10. Graph Reduction Statistics (test set, reduced arm)")
    rs = red.get("reduction_stats")
    if rs:
        log(
            f"    Node: mean={rs['node_mean']:.2f}%  "
            f"median={rs['node_median']:.2f}%  "
            f"P25={rs['node_p25']:.2f}%  P75={rs['node_p75']:.2f}%  "
            f"P95={rs['node_p95']:.2f}%"
        )
        log(
            f"    Edge: mean={rs['edge_mean']:.2f}%  "
            f"median={rs['edge_median']:.2f}%"
        )
        log(
            f"    Graphs decreased: nodes={rs['nodes_decreased']}  "
            f"edges={rs['edges_decreased']}"
        )
        log(
            f"    Graphs unchanged: nodes={rs['nodes_unchanged']}  "
            f"edges={rs['edges_unchanged']}"
        )

    log("\n11. Inference-Time Comparison")
    for label, res in [("Original", orig), ("Reduced", red)]:
        log(
            f"   {label}: total={res['infer_time_s']:.2f}s  "
            f"mean={res['infer_ms_per_graph']:.2f}ms/graph  "
            f"nodes={res['total_nodes']:,}  edges={res['total_edges']:,}"
        )

    log("\n12. GPU Memory")
    if cuda_available:
        log(f"   Peak allocated: {torch.cuda.max_memory_allocated() / 1e9:.2f} GB")
    else:
        log("   CPU only -- GPU memory not applicable")

    log("\n13. Checkpoints")
    for label, res in [("Original", orig), ("Reduced", red)]:
        log(f"   {label} best:   {res['ckpt_path']}")
        log(
            f"   {label} latest: "
            f"{os.path.join(OUTPUT_ROOT, res['arm'] + '_latest.pt')}"
        )

    log("\n14. Reproducibility")
    log(f"   Seed={SEED} (Python/NumPy/PyTorch)  DataLoader shuffle=True(train)")
    log(f"   Internal split: stratified test_size={VAL_FRAC} random_state={SEED}")
    log("   Note: bit-level determinism not guaranteed on CUDA.")

    log("\n" + "=" * 70)
    log("END OF REPORT")
    log("=" * 70)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    print(f"Report -> {path}")


write_report(res_orig, res_red, report_path)

with open(metrics_path, "w", newline="") as fh:
    fields = [
        "arm", "best_epoch", "best_val_f1", "best_val_auc",
        "test_accuracy", "test_macro_f1", "test_macro_prec", "test_macro_rec",
        "test_roc_auc", "test_mal_prec", "test_mal_rec", "test_mal_f1",
        "infer_time_s", "infer_ms_per_graph",
    ]
    w = _csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    w.writerows([res_orig, res_red])
print(f"Metrics CSV -> {metrics_path}")

print("\n" + "=" * 70)
print("GraphShield Phase 5 -- COMPLETE")
print(f"Original Macro-F1: {res_orig['test_macro_f1']:.4f}")
print(f"Reduced  Macro-F1: {res_red['test_macro_f1']:.4f}")
print("=" * 70)
