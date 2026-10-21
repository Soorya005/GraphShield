"""
GraphShield Phase 5 -- Reduced-Arm Only Training Script
========================================================
Trains ONLY Arm B (Protected Chain Compression-reduced CFGs).

This script is identical in architecture, hyperparameters, class
weights, and evaluation protocol to graphshield_phase5.py, but:
  - Runs only the Reduced arm (skips Original arm entirely).
  - Uses independent checkpoint filenames (reduced_best.pt,
    reduced_latest.pt) so it can run after or independently of
    the Original arm.
  - Writes phase5_result_reduced.json immediately after test eval.
  - The combined A/B report can be assembled afterwards using
    scripts/compare_phase5_results.py once both arms have results.

All architectural decisions (no node cap, same model, same seed,
same class weights, same official split) are preserved.

HOW TO RUN:
  1. Upload data/processed/features/ to Google Drive under GraphShield/
  2. Enable GPU: Runtime -> Change runtime type -> T4 GPU
  3. Paste or run this script in Google Colab
  4. If Original arm has already been trained, its checkpoint is
     available; this script runs fully independently regardless.
"""

# =============================================================================
# SECTION 0 -- CONFIGURATION (edit this section only)
# =============================================================================

DATA_ROOT   = "/content/drive/MyDrive/GraphShield"
OUTPUT_ROOT = "/content/drive/MyDrive/GraphShield/outputs"

USE_LOCAL_CACHE  = False
LOCAL_CACHE_ROOT = "/content/features"

# Training hyperparameters (LOCKED -- must match graphshield_phase5.py)
SEED         = 42
BATCH_SIZE   = 4
LR           = 0.001
WEIGHT_DECAY = 1e-4
MAX_EPOCHS   = 50
VAL_FRAC     = 0.20
IN_CHANNELS  = 44
HIDDEN_DIM   = 64
NUM_CLASSES  = 2

WEIGHT_BENIGN  = 4.439210
WEIGHT_MALWARE = 0.563465

EXPECTED_TOTAL_PER_ARM = 8616
EXPECTED_USABLE_TRAIN  = 5842
EXPECTED_USABLE_TEST   = 2531

# =============================================================================
# SECTION 0.5 -- EPOCH COUNT OVERRIDE
# =============================================================================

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
        raise ValueError(f"GRAPHSHIELD_EPOCHS={n} must be a positive integer.")
    if n > locked_value:
        raise ValueError(
            f"GRAPHSHIELD_EPOCHS={n} exceeds locked MAX_EPOCHS={locked_value}."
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
print("GraphShield Phase 5 (Reduced Arm Only) -- Environment Setup")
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

cuda_available = torch.cuda.is_available()
DEVICE = torch.device("cuda" if cuda_available else "cpu")

print(f"PyTorch:  {torch.__version__}  PyG: {torch_geometric.__version__}")
print(f"CUDA: {cuda_available}  Device: {DEVICE}")
if _EFFECTIVE_EPOCHS != MAX_EPOCHS:
    print(
        f"[OVERRIDE] GRAPHSHIELD_EPOCHS={_EFFECTIVE_EPOCHS} "
        f"(locked={MAX_EPOCHS}). Benchmark run."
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
    existing = _count_npz_dir(local_arm_dir)
    if existing == EXPECTED_TOTAL_PER_ARM:
        print(f"  [cache] Reusing local cache: {local_arm_dir} ({existing} files)")
        return local_arm_dir
    if _os.path.exists(local_arm_dir):
        print(f"  [cache] Stale ({existing} != {EXPECTED_TOTAL_PER_ARM}). Rebuilding ...")
        _shutil.rmtree(local_arm_dir)
    print(f"  [cache] Copying from Drive ...")
    _shutil.copytree(drive_arm_dir, local_arm_dir)
    copied = _count_npz_dir(local_arm_dir)
    if copied != EXPECTED_TOTAL_PER_ARM:
        raise RuntimeError(
            f"STOP: After copy expected {EXPECTED_TOTAL_PER_ARM}, got {copied}."
        )
    print(f"  [cache] Ready: {copied} files at {local_arm_dir}")
    return local_arm_dir

# =============================================================================
# SECTION 4 -- DATA INTEGRITY CHECK (reduced arm only)
# =============================================================================

print("\n" + "=" * 70)
print("Section 4: Data Integrity Check (Reduced Arm)")
print("=" * 70)

import os

FEATURES_DIR = os.path.join(DATA_ROOT, "features")
if not os.path.isdir(os.path.join(FEATURES_DIR, "reduced")):
    candidate = os.path.join(FEATURES_DIR, "features")
    if os.path.isdir(os.path.join(candidate, "reduced")):
        FEATURES_DIR = candidate
    else:
        raise RuntimeError(
            f"STOP: Cannot find features/reduced/ under {DATA_ROOT}."
        )

RED_DRIVE_DIR  = os.path.join(FEATURES_DIR, "reduced")
ORIG_DRIVE_DIR = os.path.join(FEATURES_DIR, "original")  # for reduction stats


def count_npz(base_dir):
    total = 0
    for l_str in ["benign", "malware"]:
        sub = os.path.join(base_dir, l_str)
        if os.path.isdir(sub):
            total += sum(1 for f in os.listdir(sub) if f.endswith(".npz"))
    return total


red_count = count_npz(RED_DRIVE_DIR)
print(f"Reduced feature files: {red_count}")
if red_count != EXPECTED_TOTAL_PER_ARM:
    raise RuntimeError(
        f"STOP: Expected {EXPECTED_TOTAL_PER_ARM} reduced files, found {red_count}."
    )
print("Feature file count: PASS")

# =============================================================================
# SECTION 5 -- METADATA SCAN (reduced arm only; orig for stats if present)
# =============================================================================

print("\n" + "=" * 70)
print("Section 5: Lightweight Metadata Scan")
print("=" * 70)


def scan_metadata(base_dir, arm_name):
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
                    "N": N, "E": E,
                })
    print(f"  {arm_name}: {len(records)} metadata records")
    return records


print("Scanning reduced arm metadata ...")
red_meta = scan_metadata(RED_DRIVE_DIR, "reduced")

# Scan original for reduction stats (optional; skip if absent)
orig_by_name = {}
if os.path.isdir(ORIG_DRIVE_DIR):
    try:
        print("Scanning original arm metadata (for reduction stats) ...")
        orig_meta = scan_metadata(ORIG_DRIVE_DIR, "original")
        orig_by_name = {r["filename"]: r for r in orig_meta}
    except Exception as e:
        print(f"  [warning] Could not scan original arm: {e}")

red_by_name = {r["filename"]: r for r in red_meta}

red_usable    = [r for r in red_meta if not r["is_empty"]]
zero_count    = sum(1 for r in red_meta if r["is_empty"])
red_train_pool = [r for r in red_usable if r["split"] == "train"]
red_test_pool  = [r for r in red_usable if r["split"] == "test"]

print(f"  Zero-node excluded: {zero_count}")
print(f"  Usable train: {len(red_train_pool)}")
print(f"  Usable test:  {len(red_test_pool)}")

if len(red_train_pool) != EXPECTED_USABLE_TRAIN:
    raise RuntimeError(
        f"STOP: Expected {EXPECTED_USABLE_TRAIN} usable train, "
        f"got {len(red_train_pool)}"
    )
if len(red_test_pool) != EXPECTED_USABLE_TEST:
    raise RuntimeError(
        f"STOP: Expected {EXPECTED_USABLE_TEST} usable test, "
        f"got {len(red_test_pool)}"
    )

train_ids = set(r["filename"] for r in red_train_pool)
test_ids  = set(r["filename"] for r in red_test_pool)
if train_ids & test_ids:
    raise RuntimeError(f"STOP: Train/test overlap.")
print("  Train/test overlap: 0")
print("  All integrity checks: PASS")

# Sample check (first 20)
print("\n  Sample integrity check ...")


def check_sample(meta, arm, n=20):
    errors = []
    for r in meta[:n]:
        with np.load(r["path"], allow_pickle=True) as z:
            x  = z["x"].astype(np.float32)
            ei = z["edge_index"].astype(np.int64)
        if x.shape[1] != IN_CHANNELS:
            errors.append(f"{r['filename']}: dim={x.shape[1]}")
        if np.isnan(x).any():
            errors.append(f"{r['filename']}: NaN")
        if np.isinf(x).any():
            errors.append(f"{r['filename']}: Inf")
        del x, ei
    if errors:
        raise RuntimeError(f"{arm} sample check FAILED:\n" + "\n".join(errors))
    print(f"  {arm}: sample PASS (first {n} graphs)")


check_sample(red_usable, "reduced")
print()

# =============================================================================
# SECTION 6 -- INTERNAL TRAIN/VALIDATION SPLIT
# =============================================================================

print("=" * 70)
print("Section 6: Internal 80/20 Train/Val Split")
print("=" * 70)


def make_internal_split(pool, val_frac=0.20, seed=42):
    labels = [r["label"] for r in pool]
    idx    = list(range(len(pool)))
    tr_idx, val_idx = train_test_split(
        idx, test_size=val_frac, stratify=labels, random_state=seed
    )
    return [pool[i] for i in tr_idx], [pool[i] for i in val_idx]


red_int_train, red_int_val = make_internal_split(red_train_pool)
print(f"Reduced: int_train={len(red_int_train)}, int_val={len(red_int_val)}")
print()

# =============================================================================
# SECTION 7 -- LAZY DATASET
# =============================================================================

from torch_geometric.data import Dataset, Data
from torch_geometric.loader import DataLoader as PyGDataLoader


class LazyNpzDataset(Dataset):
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
            raise RuntimeError(
                f"Forward pass failed (possible OOM). "
                f"Batch: {batch.num_graphs} graphs, {batch.x.shape[0]} nodes. "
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
# SECTION 9.5 -- CHECKPOINT HELPERS (identical to main script)
# =============================================================================


def _atomic_save(obj: dict, path: str) -> None:
    tmp = path + ".tmp"
    torch.save(obj, tmp)
    os.replace(tmp, path)


def _validate_ckpt_compat(ckpt: dict, arm_name: str) -> None:
    checks = [
        ("arm", arm_name), ("seed", SEED),
        ("in_channels", IN_CHANNELS), ("hidden_dim", HIDDEN_DIM),
        ("num_classes", NUM_CLASSES),
        ("lr", LR), ("weight_decay", WEIGHT_DECAY),
        ("expected_train", EXPECTED_USABLE_TRAIN),
    ]
    errors = []
    for key, expected in checks:
        if ckpt.get(key) != expected:
            errors.append(f"  {key}: saved={ckpt.get(key)!r}, current={expected!r}")
    saved_cw = ckpt.get("class_weights", [None, None])
    if (abs(saved_cw[0] - WEIGHT_BENIGN)  > 1e-6 or
            abs(saved_cw[1] - WEIGHT_MALWARE) > 1e-6):
        errors.append(f"  class_weights mismatch: saved={saved_cw}")
    if errors:
        raise ValueError(
            f"Checkpoint for '{arm_name}' incompatible:\n"
            + "\n".join(errors)
            + "\nDelete checkpoint and restart."
        )


def _try_load_latest(latest_path: str, arm_name: str, device):
    if not os.path.isfile(latest_path):
        return None
    try:
        ckpt = torch.load(latest_path, map_location=device)
    except Exception as exc:
        print(f"  [resume] WARNING: {exc}. Starting from epoch 1.")
        return None
    try:
        _validate_ckpt_compat(ckpt, arm_name)
    except ValueError as exc:
        print(f"  [resume] WARNING: {exc}. Starting from epoch 1.")
        return None
    return ckpt

# =============================================================================
# SECTION 10 -- TRAINING (reduced arm only)
# =============================================================================

import json as _json
import datetime as _datetime


def train_arm(arm_name, int_train, int_val, test_pool):
    assert arm_name == "reduced", f"This script only trains the reduced arm."
    print("\n" + "=" * 70)
    print("Training Arm: REDUCED")
    print("=" * 70)
    set_seed(SEED)

    os.makedirs(OUTPUT_ROOT, exist_ok=True)

    prefix = "benchmark_" if _EFFECTIVE_EPOCHS < MAX_EPOCHS else ""
    best_ckpt_path   = os.path.join(OUTPUT_ROOT, f"{prefix}reduced_best.pt")
    latest_ckpt_path = os.path.join(OUTPUT_ROOT, f"{prefix}reduced_latest.pt")
    history_path     = os.path.join(OUTPUT_ROOT, f"{prefix}phase5_training_history_reduced.csv")
    result_path      = os.path.join(OUTPUT_ROOT, f"{prefix}phase5_result_reduced.json")

    effective_train = int_train
    effective_val   = int_val
    effective_test  = test_pool
    if USE_LOCAL_CACHE:
        local_arm_dir = os.path.join(LOCAL_CACHE_ROOT, "reduced")
        _build_local_cache("reduced", RED_DRIVE_DIR, local_arm_dir)

        def _remap(records):
            return [
                {**r, "path": os.path.join(
                    local_arm_dir,
                    os.path.relpath(r["path"], RED_DRIVE_DIR)
                )}
                for r in records
            ]

        effective_train = _remap(int_train)
        effective_val   = _remap(int_val)
        effective_test  = _remap(test_pool)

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

    resume = _try_load_latest(latest_ckpt_path, "reduced", DEVICE)
    if resume is not None:
        model.load_state_dict(resume["model_state"])
        optimizer.load_state_dict(resume["optimizer_state"])
        start_epoch  = resume["completed_epoch"] + 1
        best_val_f1  = resume["best_val_f1"]
        best_val_auc = resume["best_val_auc"]
        best_epoch   = resume["best_epoch"]
        history      = resume.get("history", [])
        print(f"  [resume] Resuming from epoch {start_epoch}")
    else:
        print("  [resume] Starting from epoch 1.")

    already_done = (start_epoch > _EFFECTIVE_EPOCHS)
    if already_done:
        print(f"  [resume] Training already complete.")

    print(f"  train={len(int_train)}  val={len(int_val)}  test={len(test_pool)}")
    print(f"  batch_size={BATCH_SIZE}  epochs={_EFFECTIVE_EPOCHS}  device={DEVICE}")

    if not already_done:
        for epoch in range(start_epoch, _EFFECTIVE_EPOCHS + 1):
            t0 = time.time()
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
                _atomic_save(dict(
                    arm="reduced", epoch=epoch, seed=SEED,
                    in_channels=IN_CHANNELS, hidden_dim=HIDDEN_DIM,
                    num_classes=NUM_CLASSES,
                    class_weights=[WEIGHT_BENIGN, WEIGHT_MALWARE],
                    lr=LR, weight_decay=WEIGHT_DECAY,
                    expected_train=EXPECTED_USABLE_TRAIN,
                    val_macro_f1=vl_f1, val_roc_auc=vl_auc,
                    model_state=model.state_dict(),
                    optimizer_state=optimizer.state_dict(),
                ), best_ckpt_path)

            _atomic_save(dict(
                arm="reduced",
                completed_epoch=epoch, seed=SEED,
                in_channels=IN_CHANNELS, hidden_dim=HIDDEN_DIM,
                num_classes=NUM_CLASSES,
                class_weights=[WEIGHT_BENIGN, WEIGHT_MALWARE],
                lr=LR, weight_decay=WEIGHT_DECAY,
                expected_train=EXPECTED_USABLE_TRAIN,
                best_val_f1=best_val_f1, best_val_auc=best_val_auc,
                best_epoch=best_epoch,
                model_state=model.state_dict(),
                optimizer_state=optimizer.state_dict(),
                history=history,
            ), latest_ckpt_path)

            marker = "  [BEST]" if is_best else ""
            print(
                f"  Ep {epoch:3d}/{_EFFECTIVE_EPOCHS}  "
                f"tr_f1={tr_f1:.4f}  val_f1={vl_f1:.4f} "
                f"val_auc={vl_auc:.4f}{marker}  ({elapsed:.1f}s)"
            )

    if history:
        with open(history_path, "w", newline="") as fh:
            w = _csv.DictWriter(fh, fieldnames=history[0].keys())
            w.writeheader()
            w.writerows(history)
        print(f"\n  Best: epoch={best_epoch}  val_f1={best_val_f1:.4f}")

    if _EFFECTIVE_EPOCHS < MAX_EPOCHS:
        print(f"\n  === Benchmark Mode (reduced) ===")
        print("  Training completed successfully. Skipping official test set evaluation.")
        
        mem_gb = None
        if torch.cuda.is_available():
            mem_gb = torch.cuda.max_memory_allocated() / 1e9
            print(f"  Peak GPU Memory: {mem_gb:.2f} GB")
            
        bench_result_path = os.path.join(OUTPUT_ROOT, f"benchmark_result_reduced.json")
        arm_result = dict(
            arm="reduced",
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
        raise RuntimeError(f"STOP: No best checkpoint at {best_ckpt_path}.")
    ckpt = torch.load(best_ckpt_path, map_location=DEVICE)
    _validate_ckpt_compat(ckpt, "reduced")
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

    print(f"\n  === Official Test (reduced) ===")
    print(f"  Accuracy: {te_acc:.4f}  Macro-F1: {te_f1_macro:.4f}  ROC-AUC: {te_auc:.4f}")

    families = ["Locker", "Mediyes", "Winwebsec", "Zbot", "Zeroaccess"]
    fam_results = {}
    tagged = list(zip(
        [r["family"] for r in test_pool], te_labels, te_preds, te_probs
    ))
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

    # Reduction stats from matched original metadata
    nreds, ereds = [], []
    for r in test_pool:
        o = orig_by_name.get(r["filename"])
        if o and o["N"] > 0:
            nreds.append(100 * (o["N"] - r["N"]) / o["N"])
        if o and o["E"] > 0:
            ereds.append(100 * (o["E"] - r["E"]) / o["E"])
    reduction_stats = None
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

    arm_result = dict(
        arm="reduced",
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

    with open(result_path, "w", encoding="utf-8") as fh:
        _json.dump(arm_result, fh, indent=2)
    print(f"\n  Per-arm result persisted -> {result_path}")
    return arm_result


# =============================================================================
# SECTION 11 -- RUN
# =============================================================================

print("\n" + "=" * 70)
print("GraphShield Phase 5 (Reduced Arm Only)")
print("=" * 70)

res_red = train_arm("reduced", red_int_train, red_int_val, red_test_pool)

print("\n" + "=" * 70)
print("Reduced Arm COMPLETE")
print(f"  Macro-F1: {res_red['test_macro_f1']:.4f}")
print(f"  ROC-AUC:  {res_red['test_roc_auc']:.4f}")
print("To generate the A/B comparison report, run:")
print("  python scripts/compare_phase5_results.py")
print("=" * 70)
