"""
GraphShield Phase 5 -- Local Windows Training & Evaluation Script
==================================================================
Portable, Windows-native implementation of the GraphShield GraphSAGE
training pipeline for Original CFG and Protected Chain Compression (PCC) CFG arms.

Features:
- Configurable local filesystem paths (no Google Colab / Drive mounts).
- Sequential CPU/GPU execution to respect 16 GB RAM constraint.
- Memory-safe LazyNpzDataset (only batch_size graphs in RAM at a time).
- Atomic checkpoint saving (.tmp -> os.replace).
- Checkpoint resume capability with strict compatibility verification.
- Output isolation: writes to unique timestamped run directories.
- Full parity with locked research parameters.
"""

from __future__ import annotations

import argparse
import csv
import datetime
import gc
import json
import os
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
import torch
import torch.nn as nn
import torch.nn.functional as F
import torch_geometric
from torch_geometric.data import Data, Dataset
from torch_geometric.loader import DataLoader
from torch_geometric.nn import SAGEConv, global_max_pool, global_mean_pool

# -----------------------------------------------------------------------------
# LOCKED RESEARCH CONFIGURATION (Do NOT modify for official A/B comparison)
# -----------------------------------------------------------------------------
SEED = 42
BATCH_SIZE = 4
LR = 0.001
WEIGHT_DECAY = 1e-4
MAX_EPOCHS = 50
VAL_FRAC = 0.20
IN_CHANNELS = 44
HIDDEN_DIM = 64
NUM_CLASSES = 2

# Exact class weights from Phase 4.5 audit
WEIGHT_BENIGN = 4.439210
WEIGHT_MALWARE = 0.563465
CLASS_WEIGHTS = torch.tensor([WEIGHT_BENIGN, WEIGHT_MALWARE], dtype=torch.float32)

# Authoritative dataset split counts
EXPECTED_TOTAL_PER_ARM = 8616
EXPECTED_USABLE_TRAIN = 5842
EXPECTED_USABLE_TEST = 2531


def set_seed(seed: int = SEED) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


# -----------------------------------------------------------------------------
# MODEL DEFINITION (LOCKED)
# -----------------------------------------------------------------------------
class MalwareGraphSAGE(nn.Module):
    """
    Two-layer GraphSAGE classifier with concatenated mean+max pooling and MLP head.
    Architecture:
      SAGEConv(44, 64) -> ReLU
      SAGEConv(64, 64) -> ReLU
      global_mean_pool + global_max_pool -> concat(128)
      Linear(128, 64) -> ReLU -> Dropout(0.5) -> Linear(64, 2)
    """
    def __init__(
        self,
        in_channels: int = IN_CHANNELS,
        hidden: int = HIDDEN_DIM,
        num_classes: int = NUM_CLASSES,
    ):
        super().__init__()
        self.conv1 = SAGEConv(in_channels, hidden)
        self.conv2 = SAGEConv(hidden, hidden)
        self.classifier = nn.Sequential(
            nn.Linear(hidden * 2, hidden),
            nn.ReLU(),
            nn.Dropout(p=0.5),
            nn.Linear(hidden, num_classes),
        )

    def forward(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor,
        batch: torch.Tensor,
    ) -> torch.Tensor:
        h = F.relu(self.conv1(x, edge_index))
        h = F.relu(self.conv2(h, edge_index))
        h = torch.cat(
            [global_mean_pool(h, batch), global_max_pool(h, batch)], dim=1
        )
        return self.classifier(h)


# -----------------------------------------------------------------------------
# LAZY DATASET
# -----------------------------------------------------------------------------
class LazyNpzDataset(Dataset):
    """Loads node feature matrices and edge indices on demand from .npz files."""
    def __init__(self, meta_records: List[Dict[str, Any]]):
        super().__init__(root=None)
        self._records = meta_records

    def len(self) -> int:
        return len(self._records)

    def get(self, idx: int) -> Data:
        r = self._records[idx]
        with np.load(r["path"], allow_pickle=True) as z:
            x = torch.from_numpy(z["x"].astype(np.float32))
            ei = torch.from_numpy(z["edge_index"].astype(np.int64))

        if x.ndim != 2 or x.shape[1] != IN_CHANNELS:
            raise ValueError(f"Bad feature shape for {r['filename']}: {tuple(x.shape)}")
        if not torch.isfinite(x).all():
            raise ValueError(f"Non-finite feature values in {r['filename']}")
        if ei.ndim != 2 or ei.shape[0] != 2:
            raise ValueError(f"Bad edge_index shape for {r['filename']}: {tuple(ei.shape)}")
        if ei.numel() and (ei.min().item() < 0 or ei.max().item() >= x.shape[0]):
            raise ValueError(f"Edge index out of bounds in {r['filename']}")

        y = torch.tensor([r["label"]], dtype=torch.long)
        d = Data(x=x, edge_index=ei, y=y)
        d.filename = r["filename"]
        d.family = r["family"]
        d.split = r["split"]
        d.is_reduced = r["is_reduced"]
        return d


def make_loader(meta_records: List[Dict[str, Any]], shuffle: bool = False, device: str = "cpu") -> DataLoader:
    ds = LazyNpzDataset(meta_records)
    return DataLoader(
        ds,
        batch_size=BATCH_SIZE,
        shuffle=shuffle,
        num_workers=0,
        pin_memory=(device != "cpu" and torch.cuda.is_available()),
    )


# -----------------------------------------------------------------------------
# METADATA SCAN & INTEGRITY
# -----------------------------------------------------------------------------
def scan_metadata(arm_dir: str, arm_name: str) -> List[Dict[str, Any]]:
    cache_path = os.path.join(arm_dir, ".metadata_cache.json")
    if os.path.exists(cache_path):
        try:
            with open(cache_path, "r", encoding="utf-8") as fh:
                records = json.load(fh)
            if len(records) == EXPECTED_TOTAL_PER_ARM:
                print(f"  Loaded {len(records)} cached records for {arm_name}.", flush=True)
                return records
        except Exception:
            pass

    records = []
    for l_str in ["benign", "malware"]:
        sub = os.path.join(arm_dir, l_str)
        if not os.path.isdir(sub):
            raise FileNotFoundError(f"Missing class directory: {sub}")
        for fname in sorted(os.listdir(sub)):
            if not fname.endswith(".npz"):
                continue
            path = os.path.join(sub, fname)
            with np.load(path, allow_pickle=True) as z:
                records.append({
                    "path": path,
                    "filename": str(z["filename"][0]),
                    "label": int(z["label"][0]),
                    "split": str(z["split"][0]),
                    "family": str(z["family"][0]),
                    "is_reduced": bool(z["is_reduced"][0]),
                    "is_empty": bool(z["is_empty"][0]),
                    "N": int(z["x"].shape[0]),
                    "E": int(z["edge_index"].shape[1]),
                })
    if len(records) != EXPECTED_TOTAL_PER_ARM:
        raise RuntimeError(
            f"Expected {EXPECTED_TOTAL_PER_ARM} {arm_name} files, found {len(records)}."
        )
    try:
        with open(cache_path, "w", encoding="utf-8") as fh:
            json.dump(records, fh)
    except Exception:
        pass
    print(f"  Scanned and cached {len(records)} records for {arm_name}.", flush=True)
    return records


def split_metadata(records: List[Dict[str, Any]], sample_limit: Optional[int] = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    usable = [r for r in records if not r["is_empty"]]
    train_pool = [r for r in usable if r["split"] == "train"]
    test_pool = [r for r in usable if r["split"] == "test"]

    if sample_limit is None:
        if len(train_pool) != EXPECTED_USABLE_TRAIN:
            raise RuntimeError(f"Expected {EXPECTED_USABLE_TRAIN} train graphs, got {len(train_pool)}")
        if len(test_pool) != EXPECTED_USABLE_TEST:
            raise RuntimeError(f"Expected {EXPECTED_USABLE_TEST} test graphs, got {len(test_pool)}")
    else:
        train_pool = train_pool[:sample_limit]
        test_pool = test_pool[:max(2, sample_limit // 2)]

    labels = [r["label"] for r in train_pool]
    idx = list(range(len(train_pool)))
    tr_idx, val_idx = train_test_split(
        idx, test_size=VAL_FRAC, stratify=labels, random_state=SEED
    )
    int_train = [train_pool[i] for i in tr_idx]
    int_val = [train_pool[i] for i in val_idx]
    return int_train, int_val, test_pool


# -----------------------------------------------------------------------------
# CHECKPOINT MANAGEMENT
# -----------------------------------------------------------------------------
def atomic_save(data: dict, dest_path: str) -> None:
    dest = Path(dest_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest.with_suffix(".tmp")
    torch.save(data, tmp_path)
    os.replace(tmp_path, dest)


def validate_ckpt_compat(ckpt: dict, arm_name: str) -> None:
    checks = [
        ("arm", arm_name),
        ("seed", SEED),
        ("in_channels", IN_CHANNELS),
        ("hidden_dim", HIDDEN_DIM),
        ("num_classes", NUM_CLASSES),
        ("lr", LR),
        ("weight_decay", WEIGHT_DECAY),
        ("expected_train", EXPECTED_USABLE_TRAIN),
    ]
    errors = []
    for key, expected in checks:
        found = ckpt.get(key)
        if found != expected:
            errors.append(f"  {key}: saved={found!r}, current={expected!r}")
    saved_cw = ckpt.get("class_weights", [None, None])
    if (abs(saved_cw[0] - WEIGHT_BENIGN) > 1e-6 or abs(saved_cw[1] - WEIGHT_MALWARE) > 1e-6):
        errors.append(f"  class_weights: saved={saved_cw}, current=[{WEIGHT_BENIGN}, {WEIGHT_MALWARE}]")
    if errors:
        raise ValueError(
            f"Checkpoint for '{arm_name}' incompatible with current config:\n"
            + "\n".join(errors)
        )


def try_load_latest(latest_path: str, arm_name: str, device: str) -> Optional[dict]:
    if not os.path.isfile(latest_path):
        return None
    try:
        ckpt = torch.load(latest_path, map_location=device, weights_only=False)
        validate_ckpt_compat(ckpt, arm_name)
        return ckpt
    except Exception as exc:
        print(f"  [resume] WARNING: Could not resume from {latest_path} ({exc}). Starting fresh.")
        return None


# -----------------------------------------------------------------------------
# TRAINING & EVALUATION FUNCTIONS
# -----------------------------------------------------------------------------
def train_epoch(model, loader, optimizer, criterion, device):
    model.train()
    total_loss, all_preds, all_labels = 0.0, [], []
    num_batches = len(loader)
    for b_idx, batch in enumerate(loader):
        batch = batch.to(device)
        optimizer.zero_grad()
        out = model(batch.x, batch.edge_index, batch.batch)
        y = batch.y.squeeze(-1) if batch.y.dim() > 1 else batch.y
        loss = criterion(out, y)
        loss.backward()
        optimizer.step()
        total_loss += loss.item() * batch.num_graphs
        all_preds.extend(out.argmax(1).cpu().tolist())
        all_labels.extend(y.cpu().tolist())
        if num_batches > 50 and ((b_idx + 1) % 200 == 0 or (b_idx + 1) == num_batches):
            print(f"    [batch {b_idx + 1:4d}/{num_batches}] Running batch loss={loss.item():.4f}", flush=True)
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
        out = model(batch.x, batch.edge_index, batch.batch)
        y = batch.y.squeeze(-1) if batch.y.dim() > 1 else batch.y
        loss = criterion(out, y)
        total_loss += loss.item() * batch.num_graphs
        all_probs.extend(torch.softmax(out, 1)[:, 1].cpu().tolist())
        all_preds.extend(out.argmax(1).cpu().tolist())
        all_labels.extend(y.cpu().tolist())
    n = len(all_labels)
    try:
        auc = roc_auc_score(all_labels, all_probs)
    except ValueError:
        auc = 0.0
    return (
        total_loss / n if n else 0.0,
        accuracy_score(all_labels, all_preds),
        f1_score(all_labels, all_preds, average="macro", zero_division=0),
        auc,
        all_labels,
        all_preds,
        all_probs,
    )


def train_arm(
    arm_name: str,
    int_train: List[Dict[str, Any]],
    int_val: List[Dict[str, Any]],
    test_pool: List[Dict[str, Any]],
    output_dir: str,
    device: str = "cpu",
    max_epochs: int = MAX_EPOCHS,
) -> Dict[str, Any]:
    print("\n" + "=" * 70)
    print(f"TRAINING ARM: {arm_name.upper()} ({device.upper()})")
    print("=" * 70)
    set_seed(SEED)

    os.makedirs(output_dir, exist_ok=True)
    best_ckpt_path = os.path.join(output_dir, f"{arm_name}_best.pt")
    latest_ckpt_path = os.path.join(output_dir, f"{arm_name}_latest.pt")
    history_path = os.path.join(output_dir, f"phase5_training_history_{arm_name}.csv")
    result_path = os.path.join(output_dir, f"phase5_result_{arm_name}.json")

    criterion = nn.CrossEntropyLoss(weight=CLASS_WEIGHTS.to(device))
    train_loader = make_loader(int_train, shuffle=True, device=device)
    val_loader = make_loader(int_val, shuffle=False, device=device)
    test_loader = make_loader(test_pool, shuffle=False, device=device)

    model = MalwareGraphSAGE().to(device)
    optimizer = torch.optim.Adam(model.parameters(), lr=LR, weight_decay=WEIGHT_DECAY)

    start_epoch = 1
    best_val_f1 = -1.0
    best_val_auc = -1.0
    best_epoch = -1
    history = []

    # Attempt resume
    resume = try_load_latest(latest_ckpt_path, arm_name, device)
    if resume is not None:
        model.load_state_dict(resume["model_state"])
        optimizer.load_state_dict(resume["optimizer_state"])
        start_epoch = resume["completed_epoch"] + 1
        best_val_f1 = resume["best_val_f1"]
        best_val_auc = resume["best_val_auc"]
        best_epoch = resume["best_epoch"]
        history = resume.get("history", [])
        print(f"  [resume] Resuming from epoch {start_epoch} (best: epoch={best_epoch}, F1={best_val_f1:.4f})")
    else:
        print("  [start] Initializing training from epoch 1.")

    if start_epoch <= max_epochs:
        for epoch in range(start_epoch, max_epochs + 1):
            t0 = time.time()
            tr_loss, tr_acc, tr_f1 = train_epoch(model, train_loader, optimizer, criterion, device)
            vl_loss, vl_acc, vl_f1, vl_auc, _, _, _ = eval_epoch(model, val_loader, criterion, device)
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

            is_best = (vl_f1 > best_val_f1) or (vl_f1 == best_val_f1 and vl_auc > best_val_auc)
            if is_best:
                best_val_f1 = vl_f1
                best_val_auc = vl_auc
                best_epoch = epoch
                atomic_save(
                    dict(
                        arm=arm_name,
                        epoch=epoch,
                        seed=SEED,
                        in_channels=IN_CHANNELS,
                        hidden_dim=HIDDEN_DIM,
                        num_classes=NUM_CLASSES,
                        class_weights=[WEIGHT_BENIGN, WEIGHT_MALWARE],
                        lr=LR,
                        weight_decay=WEIGHT_DECAY,
                        expected_train=EXPECTED_USABLE_TRAIN,
                        val_macro_f1=vl_f1,
                        val_roc_auc=vl_auc,
                        model_state=model.state_dict(),
                        optimizer_state=optimizer.state_dict(),
                    ),
                    best_ckpt_path,
                )

            # Atomic save of latest checkpoint after every completed epoch
            atomic_save(
                dict(
                    arm=arm_name,
                    completed_epoch=epoch,
                    seed=SEED,
                    in_channels=IN_CHANNELS,
                    hidden_dim=HIDDEN_DIM,
                    num_classes=NUM_CLASSES,
                    class_weights=[WEIGHT_BENIGN, WEIGHT_MALWARE],
                    lr=LR,
                    weight_decay=WEIGHT_DECAY,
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
                f"  Ep {epoch:2d}/{max_epochs:2d} | "
                f"TrLoss={tr_loss:.4f} TrF1={tr_f1:.4f} | "
                f"ValLoss={vl_loss:.4f} ValF1={vl_f1:.4f} ValAUC={vl_auc:.4f}{marker} "
                f"({elapsed:.1f}s)"
            )

    # Save epoch history CSV
    if history:
        with open(history_path, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(history[0].keys()))
            w.writeheader()
            w.writerows(history)

    # Load best checkpoint for official test evaluation
    if not os.path.isfile(best_ckpt_path):
        raise RuntimeError(f"No checkpoint found at {best_ckpt_path}")

    print(f"\n  Evaluating {arm_name} best checkpoint (epoch {best_epoch}) on official test set...")
    ckpt = torch.load(best_ckpt_path, map_location=device, weights_only=False)
    validate_ckpt_compat(ckpt, arm_name)
    model.load_state_dict(ckpt["model_state"])

    t_start = time.time()
    _, te_acc, te_f1_macro, te_auc, te_labels, te_preds, te_probs = eval_epoch(
        model, test_loader, criterion, device
    )
    t_infer = time.time() - t_start

    te_prec = precision_score(te_labels, te_preds, average="macro", zero_division=0)
    te_rec = recall_score(te_labels, te_preds, average="macro", zero_division=0)
    te_prec1 = precision_score(te_labels, te_preds, pos_label=1, zero_division=0)
    te_rec1 = recall_score(te_labels, te_preds, pos_label=1, zero_division=0)
    te_f1_1 = f1_score(te_labels, te_preds, pos_label=1, zero_division=0)
    te_cm = confusion_matrix(te_labels, te_preds, labels=[0, 1])

    total_test_nodes = sum(r["N"] for r in test_pool)
    total_test_edges = sum(r["E"] for r in test_pool)

    # Family breakdowns
    family_results = {}
    fams = sorted(set(r["family"] for r in test_pool))
    for fam in fams:
        f_idx = [i for i, r in enumerate(test_pool) if r["family"] == fam]
        flabs = [te_labels[i] for i in f_idx]
        fpreds = [te_preds[i] for i in f_idx]
        fprobs = [te_probs[i] for i in f_idx]
        try:
            fauc = roc_auc_score(flabs, fprobs) if len(set(flabs)) > 1 else 1.0
        except ValueError:
            fauc = 0.0
        family_results[fam] = {
            "n": len(f_idx),
            "accuracy": float(accuracy_score(flabs, fpreds)),
            "recall": float(recall_score(flabs, fpreds, pos_label=1, zero_division=0) if fam != "benign" else recall_score(flabs, fpreds, pos_label=0, zero_division=0)),
            "f1": float(f1_score(flabs, fpreds, pos_label=1, zero_division=0) if fam != "benign" else f1_score(flabs, fpreds, pos_label=0, zero_division=0)),
            "auc": float(fauc),
        }

    arm_result = {
        "arm": arm_name,
        "best_epoch": best_epoch,
        "best_val_f1": float(best_val_f1),
        "best_val_auc": float(best_val_auc),
        "test_accuracy": float(te_acc),
        "test_macro_f1": float(te_f1_macro),
        "test_macro_prec": float(te_prec),
        "test_macro_rec": float(te_rec),
        "test_roc_auc": float(te_auc),
        "test_mal_prec": float(te_prec1),
        "test_mal_rec": float(te_rec1),
        "test_mal_f1": float(te_f1_1),
        "confusion_matrix": te_cm.tolist(),
        "family_results": family_results,
        "infer_time_s": float(t_infer),
        "infer_ms_per_graph": float(t_infer / len(test_pool) * 1000.0),
        "total_nodes": total_test_nodes,
        "total_edges": total_test_edges,
        "ckpt_path": best_ckpt_path,
        "generated_at": datetime.datetime.now().isoformat(),
    }

    with open(result_path, "w", encoding="utf-8") as fh:
        json.dump(arm_result, fh, indent=2)

    print(f"\n  === {arm_name.upper()} OFFICIAL TEST RESULTS ===")
    print(f"  Accuracy:          {te_acc:.4f}")
    print(f"  Macro-F1:          {te_f1_macro:.4f}")
    print(f"  ROC-AUC:           {te_auc:.4f}")
    print(f"  Malware F1:        {te_f1_1:.4f}")
    print(f"  TN={te_cm[0,0]} FP={te_cm[0,1]} | FN={te_cm[1,0]} TP={te_cm[1,1]}")
    print(f"  Inference speed:   {t_infer / len(test_pool) * 1000.0:.2f} ms/graph")

    # Free memory
    del model, optimizer, train_loader, val_loader, test_loader
    gc.collect()
    return arm_result


def write_ab_report(orig: dict, red: dict, path: str) -> None:
    lines = []
    def log(s=""): lines.append(s)

    log("=" * 72)
    log("GraphShield Phase 5 -- Local Windows A/B Comparison Report")
    log(f"Generated: {datetime.datetime.now().isoformat()}")
    log("=" * 72)
    log("\n1. Research Invariants")
    log("   Architecture: 2x SAGEConv(64) -> Mean+Max Pool (128) -> MLP(64, 2)")
    log("   Batch size: 4 | Adam lr=0.001 wd=1e-4 | Epochs: 50 | Seed: 42")
    log("   Class weights: Benign=4.439210, Malware=0.563465")
    log("   Node cap: NOT APPLIED (Full 5,842 usable train corpus)")

    log("\n2. Performance Comparison")
    log(f"   {'Metric':<20} {'Original Arm':<18} {'Reduced Arm':<18} {'Diff (Red - Orig)':<18}")
    log("-" * 72)
    for k, name in [
        ("test_accuracy", "Accuracy"),
        ("test_macro_f1", "Macro-F1"),
        ("test_roc_auc", "ROC-AUC"),
        ("test_mal_f1", "Malware F1"),
        ("test_macro_prec", "Macro-Precision"),
        ("test_macro_rec", "Macro-Recall"),
    ]:
        v_o = orig[k]
        v_r = red[k]
        diff = v_r - v_o
        log(f"   {name:<20} {v_o:<18.4f} {v_r:<18.4f} {diff:+18.4f}")

    log("\n3. Computational Efficiency Comparison")
    log(f"   Original Test Nodes: {orig['total_nodes']:,} | Edges: {orig['total_edges']:,}")
    log(f"   Reduced  Test Nodes: {red['total_nodes']:,} | Edges: {red['total_edges']:,}")
    node_red = (orig['total_nodes'] - red['total_nodes']) / orig['total_nodes'] * 100.0
    edge_red = (orig['total_edges'] - red['total_edges']) / orig['total_edges'] * 100.0
    log(f"   Compression: {node_red:.2f}% nodes removed, {edge_red:.2f}% edges removed")
    log(f"   Original Inference Time: {orig['infer_time_s']:.2f}s ({orig['infer_ms_per_graph']:.2f} ms/graph)")
    log(f"   Reduced  Inference Time: {red['infer_time_s']:.2f}s ({red['infer_ms_per_graph']:.2f} ms/graph)")

    log("\n4. Confusion Matrices")
    cmo = orig["confusion_matrix"]
    cmr = red["confusion_matrix"]
    log(f"   Original: TN={cmo[0][0]:<4} FP={cmo[0][1]:<4} | FN={cmo[1][0]:<4} TP={cmo[1][1]:<4}")
    log(f"   Reduced:  TN={cmr[0][0]:<4} FP={cmr[0][1]:<4} | FN={cmr[1][0]:<4} TP={cmr[1][1]:<4}")

    log("\n" + "=" * 72)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"\nA/B Report written to {path}")


# -----------------------------------------------------------------------------
# MAIN CLI
# -----------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="GraphShield Local Windows Training & Evaluation")
    parser.add_argument(
        "--features-dir",
        default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "processed", "features"),
        help="Path containing original/ and reduced/ feature folders",
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Path where outputs and checkpoints will be stored",
    )
    parser.add_argument(
        "--arm",
        choices=["both", "original", "reduced"],
        default="both",
        help="Which experimental arm to train",
    )
    parser.add_argument(
        "--epochs",
        type=int,
        default=MAX_EPOCHS,
        help="Number of epochs to train (default 50)",
    )
    parser.add_argument(
        "--device",
        default="cpu",
        help="Device to use: cpu or cuda (default cpu)",
    )
    parser.add_argument(
        "--sample-limit",
        type=int,
        default=None,
        help="Optional limit on number of graphs for quick dry-run testing",
    )
    args = parser.parse_args()

    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    if args.output_dir is None:
        proj_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        output_dir = os.path.join(proj_root, "outputs", f"local_run_{ts}")
    else:
        output_dir = args.output_dir

    os.makedirs(output_dir, exist_ok=True)
    print("=" * 70)
    print("GraphShield Local Windows Training Runner")
    print(f"Features directory: {args.features_dir}")
    print(f"Output directory:   {output_dir}")
    print(f"Target arm:         {args.arm}")
    print(f"Max epochs:         {args.epochs}")
    print(f"Device:             {args.device}")
    if args.sample_limit:
        print(f"Sample limit:       {args.sample_limit} (DRY-RUN / SMOKE TEST)")
    print("=" * 70)

    orig_dir = os.path.join(args.features_dir, "original")
    red_dir = os.path.join(args.features_dir, "reduced")

    # Scan & split metadata
    orig_int_train, orig_int_val, orig_test = None, None, None
    red_int_train, red_int_val, red_test = None, None, None

    if args.arm in ["both", "original"]:
        print("\nScanning Original Arm...")
        orig_meta = scan_metadata(orig_dir, "original")
        orig_int_train, orig_int_val, orig_test = split_metadata(orig_meta, sample_limit=args.sample_limit)

    if args.arm in ["both", "reduced"]:
        print("\nScanning Reduced Arm...")
        red_meta = scan_metadata(red_dir, "reduced")
        red_int_train, red_int_val, red_test = split_metadata(red_meta, sample_limit=args.sample_limit)

    res_orig = None
    res_red = None

    if args.arm in ["both", "original"]:
        res_orig = train_arm(
            "original",
            orig_int_train,
            orig_int_val,
            orig_test,
            output_dir=os.path.join(output_dir, "original"),
            device=args.device,
            max_epochs=args.epochs,
        )

    if args.arm in ["both", "reduced"]:
        res_red = train_arm(
            "reduced",
            red_int_train,
            red_int_val,
            red_test,
            output_dir=os.path.join(output_dir, "reduced"),
            device=args.device,
            max_epochs=args.epochs,
        )

    if res_orig and res_red:
        report_path = os.path.join(output_dir, "phase5_comparison_report.txt")
        write_ab_report(res_orig, res_red, report_path)

        metrics_csv = os.path.join(output_dir, "phase5_metrics.csv")
        with open(metrics_csv, "w", newline="", encoding="utf-8") as fh:
            fields = [
                "arm", "best_epoch", "best_val_f1", "best_val_auc",
                "test_accuracy", "test_macro_f1", "test_macro_prec", "test_macro_rec",
                "test_roc_auc", "test_mal_prec", "test_mal_rec", "test_mal_f1",
                "infer_time_s", "infer_ms_per_graph",
            ]
            w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            w.writerows([res_orig, res_red])
        print(f"Metrics CSV -> {metrics_csv}")

    print("\nTraining execution complete.")


if __name__ == "__main__":
    main()
