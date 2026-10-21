"""
GraphShield Seed Variance Training & Evaluation Pipeline
==========================================================
Trains GraphShield GraphSAGE across multiple seeds (5 seeds x 2 arms)
on the existing locked split, evaluating on NATIVE test samples only.

Features:
- Checkpointing after every epoch (atomic saving to <arm>_latest.pt and <arm>_best.pt).
- Logs per-epoch training/validation loss, accuracy, macro-F1, ROC-AUC, and epoch_time_s.
- Isolated output directory for each run: outputs/seed_variance_evaluation/<arm>_seed<seed>/
- Native-only post-training test evaluation with per-sample predictions.
- Supports early stopping with patience to prevent wasted compute.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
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
from torch_geometric.data import Data, Dataset
from torch_geometric.loader import DataLoader
from torch_geometric.nn import SAGEConv, global_max_pool, global_mean_pool

# Locked research configuration
BATCH_SIZE = 4
LR = 0.001
WEIGHT_DECAY = 1e-4
MAX_EPOCHS_DEFAULT = 50
VAL_FRAC = 0.20
IN_CHANNELS = 44
HIDDEN_DIM = 64
NUM_CLASSES = 2

WEIGHT_BENIGN = 4.439210
WEIGHT_MALWARE = 0.563465
CLASS_WEIGHTS = torch.tensor([WEIGHT_BENIGN, WEIGHT_MALWARE], dtype=torch.float32)

EXPECTED_TOTAL_PER_ARM = 8616
EXPECTED_USABLE_TRAIN = 5842
EXPECTED_USABLE_TEST = 2531


def set_seed(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


class MalwareGraphSAGE(nn.Module):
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


class LazyNpzDataset(Dataset):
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
        y = torch.tensor([r["label"]], dtype=torch.long)
        d = Data(x=x, edge_index=ei, y=y)
        d.filename = r["filename"]
        d.family = r["family"]
        d.split = r["split"]
        d.is_reduced = r["is_reduced"]
        d.orig_nodes = r.get("N", x.shape[0])
        d.orig_edges = r.get("E", ei.shape[1])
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


def scan_metadata(arm_dir: str, arm_name: str) -> List[Dict[str, Any]]:
    cache_path = os.path.join(arm_dir, ".metadata_cache.json")
    if os.path.exists(cache_path):
        try:
            with open(cache_path, "r", encoding="utf-8") as fh:
                records = json.load(fh)
            if len(records) == EXPECTED_TOTAL_PER_ARM:
                return records
        except Exception:
            pass

    records = []
    for l_str in ["benign", "malware"]:
        sub = os.path.join(arm_dir, l_str)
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
    return records


def split_metadata(records: List[Dict[str, Any]], split_seed: int = 42) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    usable = [r for r in records if not r["is_empty"]]
    train_pool = [r for r in usable if r["split"] == "train"]
    test_pool = [r for r in usable if r["split"] == "test"]

    labels = [r["label"] for r in train_pool]
    idx = list(range(len(train_pool)))
    tr_idx, val_idx = train_test_split(
        idx, test_size=VAL_FRAC, stratify=labels, random_state=split_seed
    )
    int_train = [train_pool[i] for i in tr_idx]
    int_val = [train_pool[i] for i in val_idx]
    return int_train, int_val, test_pool


def atomic_save(data: dict, dest_path: str) -> None:
    dest = Path(dest_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest.with_suffix(".tmp")
    torch.save(data, tmp_path)
    os.replace(tmp_path, dest)


def train_epoch(model, loader, optimizer, criterion, device):
    model.train()
    total_loss, all_preds, all_labels = 0.0, [], []
    for batch in loader:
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


@torch.no_grad()
def evaluate_native_test(model, test_pool: List[Dict[str, Any]], master_lookup: Dict[str, Dict], device: str) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Evaluates on NATIVE test samples only (excluding 2-node stubs and .NET)."""
    model.eval()
    native_records = []
    for r in test_pool:
        # Exclude stubs: N <= 2 or is_dotnet_stub == True in master
        fn = r["filename"]
        m_info = master_lookup.get(fn, {})
        if r["N"] <= 2 or m_info.get("is_dotnet_stub", False):
            continue
        native_records.append(r)

    loader = make_loader(native_records, shuffle=False, device=device)
    all_filenames, all_labels, all_preds, all_probs, all_deltaz = [], [], [], [], []

    for batch in loader:
        batch = batch.to(device)
        out = model(batch.x, batch.edge_index, batch.batch)
        probs = torch.softmax(out, 1)[:, 1].cpu().tolist()
        deltaz = (out[:, 1] - out[:, 0]).cpu().tolist()
        preds = out.argmax(1).cpu().tolist()
        y = batch.y.squeeze(-1) if batch.y.dim() > 1 else batch.y
        
        all_probs.extend(probs)
        all_deltaz.extend(deltaz)
        all_preds.extend(preds)
        all_labels.extend(y.cpu().tolist())
        all_filenames.extend(batch.filename)

    df_preds = []
    for i, fn in enumerate(all_filenames):
        m_info = master_lookup.get(fn, {})
        df_preds.append({
            "filename": fn,
            "label": all_labels[i],
            "architecture": m_info.get("architecture", "unknown"),
            "family": m_info.get("family", "benign" if all_labels[i] == 0 else "unknown"),
            "nodes": native_records[i]["N"],
            "edges": native_records[i]["E"],
            "pred": all_preds[i],
            "prob": all_probs[i],
            "delta_z": all_deltaz[i],
            "is_correct": bool(all_preds[i] == all_labels[i]),
        })
    df_pred = pd.DataFrame(df_preds)

    y_t = np.array(all_labels)
    y_p = np.array(all_preds)
    b_mask = (y_t == 0)
    m_mask = (y_t == 1)

    metrics = {
        "native_test_samples": len(df_pred),
        "benign_count": int(b_mask.sum()),
        "malware_count": int(m_mask.sum()),
        "benign_recall": float((y_p[b_mask] == 0).sum() / b_mask.sum()),
        "malware_recall": float((y_p[m_mask] == 1).sum() / m_mask.sum()),
        "accuracy": float(accuracy_score(y_t, y_p)),
        "balanced_accuracy": float(balanced_accuracy_score(y_t, y_p)),
        "macro_f1": float(f1_score(y_t, y_p, average="macro", zero_division=0)),
        "roc_auc": float(roc_auc_score(y_t, all_probs)),
    }
    return df_pred, metrics


def train_single_seed(
    arm: str,
    seed: int,
    int_train: List[Dict[str, Any]],
    int_val: List[Dict[str, Any]],
    test_pool: List[Dict[str, Any]],
    master_lookup: Dict[str, Dict],
    out_dir: str,
    max_epochs: int = 50,
    patience: int = 7,
    device: str = "cpu",
) -> Dict[str, Any]:
    print("\n" + "=" * 70)
    print(f"RUN: {arm.upper()} | SEED={seed} | DEVICE={device.upper()}")
    print("=" * 70)

    set_seed(seed)
    os.makedirs(out_dir, exist_ok=True)

    best_ckpt = os.path.join(out_dir, f"{arm}_best.pt")
    latest_ckpt = os.path.join(out_dir, f"{arm}_latest.pt")
    history_csv = os.path.join(out_dir, f"training_history_{arm}.csv")
    metrics_json = os.path.join(out_dir, "metrics.json")
    preds_csv = os.path.join(out_dir, "native_test_predictions.csv")

    criterion = nn.CrossEntropyLoss(weight=CLASS_WEIGHTS.to(device))
    train_loader = make_loader(int_train, shuffle=True, device=device)
    val_loader = make_loader(int_val, shuffle=False, device=device)

    model = MalwareGraphSAGE().to(device)
    optimizer = torch.optim.Adam(model.parameters(), lr=LR, weight_decay=WEIGHT_DECAY)

    best_val_f1 = -1.0
    best_val_auc = -1.0
    best_epoch = -1
    epochs_no_improve = 0
    history = []

    for epoch in range(1, max_epochs + 1):
        t0 = time.time()
        tr_loss, tr_acc, tr_f1 = train_epoch(model, train_loader, optimizer, criterion, device)
        vl_loss, vl_acc, vl_f1, vl_auc, _, _, _ = eval_epoch(model, val_loader, criterion, device)
        elapsed = time.time() - t0

        row = {
            "epoch": epoch,
            "train_loss": round(tr_loss, 6),
            "train_accuracy": round(tr_acc, 6),
            "train_macro_f1": round(tr_f1, 6),
            "validation_loss": round(vl_loss, 6),
            "validation_accuracy": round(vl_acc, 6),
            "validation_macro_f1": round(vl_f1, 6),
            "validation_roc_auc": round(vl_auc, 6),
            "epoch_time_s": round(elapsed, 3),
        }
        history.append(row)
        pd.DataFrame(history).to_csv(history_csv, index=False)

        is_best = (vl_f1 > best_val_f1) or (vl_f1 == best_val_f1 and vl_auc > best_val_auc)
        if is_best:
            best_val_f1 = vl_f1
            best_val_auc = vl_auc
            best_epoch = epoch
            epochs_no_improve = 0
            atomic_save(
                {
                    "arm": arm,
                    "epoch": epoch,
                    "seed": seed,
                    "in_channels": IN_CHANNELS,
                    "hidden_dim": HIDDEN_DIM,
                    "num_classes": NUM_CLASSES,
                    "val_macro_f1": vl_f1,
                    "val_roc_auc": vl_auc,
                    "model_state": model.state_dict(),
                    "optimizer_state": optimizer.state_dict(),
                },
                best_ckpt,
            )
        else:
            epochs_no_improve += 1

        # Save latest
        atomic_save(
            {
                "arm": arm,
                "completed_epoch": epoch,
                "seed": seed,
                "best_val_f1": best_val_f1,
                "best_val_auc": best_val_auc,
                "best_epoch": best_epoch,
                "model_state": model.state_dict(),
            },
            latest_ckpt,
        )

        print(f"  [Epoch {epoch:2d}/{max_epochs}] Loss={tr_loss:.4f} TrF1={tr_f1:.4f} | ValLoss={vl_loss:.4f} ValF1={vl_f1:.4f} (best={best_val_f1:.4f} @ep{best_epoch}) | {elapsed:.1f}s", flush=True)

        if epochs_no_improve >= patience and epoch >= 15:
            print(f"  [Early Stopping] No improvement for {patience} epochs. Stopping at epoch {epoch}.")
            break

    # Load best model for native test evaluation
    best_data = torch.load(best_ckpt, map_location=device, weights_only=False)
    model.load_state_dict(best_data["model_state"])
    print(f"\nEvaluating Best Model (epoch {best_epoch}) on Native Test Samples...")
    df_pred, metrics = evaluate_native_test(model, test_pool, master_lookup, device)
    df_pred.to_csv(preds_csv, index=False)

    metrics["arm"] = arm
    metrics["seed"] = seed
    metrics["best_epoch"] = best_epoch
    metrics["best_val_f1"] = best_val_f1
    with open(metrics_json, "w") as f:
        json.dump(metrics, f, indent=2)

    print(f"  Native Metrics: Benign Rec={metrics['benign_recall']:.4f}, Mal Rec={metrics['malware_recall']:.4f}, Macro-F1={metrics['macro_f1']:.4f}")
    return metrics


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--arms", nargs="+", default=["original", "reduced"])
    parser.add_argument("--seeds", nargs="+", type=int, default=[1337, 2026, 7, 99])
    parser.add_argument("--max_epochs", type=int, default=50)
    parser.add_argument("--patience", type=int, default=7)
    parser.add_argument("--output_dir", type=str, default="outputs/seed_variance_evaluation")
    args = parser.parse_args()

    master_path = Path("outputs/independent_review_audit/per_sample_master_manifest.csv")
    df_master = pd.read_csv(master_path)
    master_lookup = df_master.drop_duplicates(subset=["filename"]).set_index("filename").to_dict(orient="index")

    all_results = []

    for arm in args.arms:
        arm_dir = f"data/processed/features/{arm}"
        records = scan_metadata(arm_dir, arm)
        int_train, int_val, test_pool = split_metadata(records, split_seed=42)

        for seed in args.seeds:
            run_dir = os.path.join(args.output_dir, f"{arm}_seed{seed}")
            metrics = train_single_seed(
                arm=arm,
                seed=seed,
                int_train=int_train,
                int_val=int_val,
                test_pool=test_pool,
                master_lookup=master_lookup,
                out_dir=run_dir,
                max_epochs=args.max_epochs,
                patience=args.patience,
                device="cpu",
            )
            all_results.append(metrics)

    print("\n" + "=" * 80)
    print("ALL SEEDS COMPLETED!")
    print("=" * 80)


if __name__ == "__main__":
    main()
