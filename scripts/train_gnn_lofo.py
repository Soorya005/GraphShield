"""
GNN Leave-One-Family-Out (LOFO) Evaluation Pipeline
====================================================
Evaluates GraphShield GraphSAGE across 5 folds where each fold leaves out
exactly one malware family as an unseen zero-day test distribution.

Folds:
- Fold 1: Zeroaccess (53 samples)
- Fold 2: Locker (237 samples)
- Fold 3: Zbot (1,430 samples)
- Fold 4: Mediyes (1,442 samples)
- Fold 5: Winwebsec (4,260 samples)

Benign Cohort:
- 800 deduplicated native benign samples (502 x64, 298 x86)
- 5-fold cross-validation stratified by architecture

Features:
- Checkpointing every epoch (atomic saving).
- Early stopping with patience=7 (minimum 15 epochs).
- Exact Clopper-Pearson 95% binomial confidence intervals.
- Stratified reporting for x86 vs x64 benign recall.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from scipy.stats import beta
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    f1_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, train_test_split
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.data import Data, Dataset
from torch_geometric.loader import DataLoader
from torch_geometric.nn import SAGEConv, global_max_pool, global_mean_pool

BATCH_SIZE = 4
LR = 0.001
WEIGHT_DECAY = 1e-4
VAL_FRAC = 0.20
IN_CHANNELS = 44
HIDDEN_DIM = 64
NUM_CLASSES = 2

WEIGHT_BENIGN = 4.439210
WEIGHT_MALWARE = 0.563465
CLASS_WEIGHTS = torch.tensor([WEIGHT_BENIGN, WEIGHT_MALWARE], dtype=torch.float32)


def set_seed(seed: int = 42) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> Tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    low = 0.0 if k == 0 else float(beta.ppf(alpha / 2, k, n - k + 1))
    high = 1.0 if k == n else float(beta.ppf(1 - alpha / 2, k + 1, n - k))
    return (low, high)


class MalwareGraphSAGE(nn.Module):
    def __init__(self, in_channels: int = IN_CHANNELS, hidden: int = HIDDEN_DIM, num_classes: int = NUM_CLASSES):
        super().__init__()
        self.conv1 = SAGEConv(in_channels, hidden)
        self.conv2 = SAGEConv(hidden, hidden)
        self.classifier = nn.Sequential(
            nn.Linear(hidden * 2, hidden),
            nn.ReLU(),
            nn.Dropout(p=0.5),
            nn.Linear(hidden, num_classes),
        )

    def forward(self, x: torch.Tensor, edge_index: torch.Tensor, batch: torch.Tensor) -> torch.Tensor:
        h = F.relu(self.conv1(x, edge_index))
        h = F.relu(self.conv2(h, edge_index))
        h = torch.cat([global_mean_pool(h, batch), global_max_pool(h, batch)], dim=1)
        return self.classifier(h)


class LazyNpzDataset(Dataset):
    def __init__(self, meta_records: List[Dict[str, Any]]):
        super().__init__(root=None)
        self._records = meta_records

    def len(self) -> int:
        return len(self._records)

    def get(self, idx: int) -> Data:
        r = self._records[idx]
        with np.load(r["npz_path"], allow_pickle=True) as z:
            x = torch.from_numpy(z["x"].astype(np.float32))
            ei = torch.from_numpy(z["edge_index"].astype(np.int64))
        y = torch.tensor([r["label"]], dtype=torch.long)
        d = Data(x=x, edge_index=ei, y=y)
        d.filename = r["filename"]
        d.family = r["family"]
        d.architecture = r["architecture"]
        d.nodes = int(x.shape[0])
        d.edges = int(ei.shape[1])
        return d


def make_loader(records: List[Dict[str, Any]], shuffle: bool = False, device: str = "cpu") -> DataLoader:
    ds = LazyNpzDataset(records)
    return DataLoader(
        ds,
        batch_size=BATCH_SIZE,
        shuffle=shuffle,
        num_workers=0,
        pin_memory=(device != "cpu" and torch.cuda.is_available()),
    )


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
    )


@torch.no_grad()
def evaluate_lofo_test(model, test_records: List[Dict[str, Any]], device: str = "cpu") -> Tuple[pd.DataFrame, Dict[str, Any]]:
    model.eval()
    loader = make_loader(test_records, shuffle=False, device=device)
    preds, probs, deltaz, filenames, labels, archs, families = [], [], [], [], [], [], []

    for batch in loader:
        batch = batch.to(device)
        out = model(batch.x, batch.edge_index, batch.batch)
        p = torch.softmax(out, 1)[:, 1].cpu().tolist()
        dz = (out[:, 1] - out[:, 0]).cpu().tolist()
        pr = out.argmax(1).cpu().tolist()
        y = (batch.y.squeeze(-1) if batch.y.dim() > 1 else batch.y).cpu().tolist()

        probs.extend(p)
        deltaz.extend(dz)
        preds.extend(pr)
        labels.extend(y)
        filenames.extend(batch.filename)
        archs.extend(batch.architecture)
        families.extend(batch.family)

    df = pd.DataFrame({
        "filename": filenames,
        "label": labels,
        "family": families,
        "architecture": archs,
        "pred": preds,
        "prob": probs,
        "delta_z": deltaz,
        "is_correct": [bool(pr == y) for pr, y in zip(preds, labels)],
    })

    y_t = np.array(labels)
    y_p = np.array(preds)
    b_mask = (y_t == 0)
    m_mask = (y_t == 1)

    n_mal = int(m_mask.sum())
    k_mal = int((y_p[m_mask] == 1).sum())
    mal_rec = k_mal / n_mal if n_mal > 0 else 0.0
    mal_ci = clopper_pearson(k_mal, n_mal)

    n_ben = int(b_mask.sum())
    k_ben = int((y_p[b_mask] == 0).sum())
    ben_rec = k_ben / n_ben if n_ben > 0 else 0.0
    ben_ci = clopper_pearson(k_ben, n_ben)

    # Benign x86 vs x64
    bx86_mask = b_mask & (np.array(archs) == "x86")
    n_bx86 = int(bx86_mask.sum())
    k_bx86 = int((y_p[bx86_mask] == 0).sum())
    bx86_rec = k_bx86 / n_bx86 if n_bx86 > 0 else 0.0
    bx86_ci = clopper_pearson(k_bx86, n_bx86)

    bx64_mask = b_mask & (np.array(archs) == "x64")
    n_bx64 = int(bx64_mask.sum())
    k_bx64 = int((y_p[bx64_mask] == 0).sum())
    bx64_rec = k_bx64 / n_bx64 if n_bx64 > 0 else 0.0
    bx64_ci = clopper_pearson(k_bx64, n_bx64)

    metrics = {
        "test_malware_count": n_mal,
        "malware_tp": k_mal,
        "malware_recall": mal_rec,
        "malware_recall_95ci": f"[{mal_ci[0]:.4f}, {mal_ci[1]:.4f}]",
        "test_benign_count": n_ben,
        "benign_tn": k_ben,
        "benign_recall": ben_rec,
        "benign_recall_95ci": f"[{ben_ci[0]:.4f}, {ben_ci[1]:.4f}]",
        "benign_x86_count": n_bx86,
        "benign_x86_tn": k_bx86,
        "benign_x86_recall": bx86_rec,
        "benign_x86_95ci": f"[{bx86_ci[0]:.4f}, {bx86_ci[1]:.4f}]",
        "benign_x64_count": n_bx64,
        "benign_x64_tn": k_bx64,
        "benign_x64_recall": bx64_rec,
        "benign_x64_95ci": f"[{bx64_ci[0]:.4f}, {bx64_ci[1]:.4f}]",
        "accuracy": float(accuracy_score(y_t, y_p)),
        "balanced_accuracy": float(balanced_accuracy_score(y_t, y_p)),
        "macro_f1": float(f1_score(y_t, y_p, average="macro", zero_division=0)),
        "roc_auc": float(roc_auc_score(y_t, probs)) if len(np.unique(y_t)) > 1 else 0.5,
    }
    return df, metrics


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--arm", type=str, default="reduced", choices=["original", "reduced"])
    parser.add_argument("--folds", nargs="+", type=int, default=[1, 2, 3, 4, 5])
    parser.add_argument("--max_epochs", type=int, default=50)
    parser.add_argument("--patience", type=int, default=7)
    parser.add_argument("--output_dir", type=str, default="outputs/gnn_lofo_evaluation")
    args = parser.parse_args()

    set_seed(42)
    base_out = Path(args.output_dir)
    base_out.mkdir(parents=True, exist_ok=True)
    out_dir = base_out / args.arm
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Load cohorts
    master_path = Path("outputs/independent_review_audit/per_sample_master_manifest.csv")
    df_master = pd.read_csv(master_path)

    malware = df_master[
        (df_master["label"] == 1)
        & (df_master["extraction_status"] == "success")
        & (df_master["cfg_nodes"] > 0)
        & (df_master["is_dotnet_stub"] == False)
    ].copy()

    benign = df_master[
        (df_master["label"] == 0)
        & (df_master["extraction_status"] == "success")
        & (df_master["cfg_nodes"] > 0)
        & (df_master["is_dotnet_stub"] == False)
    ].drop_duplicates(subset=["sha256"]).copy()

    # Pre-build record lists with npz paths
    arm = args.arm
    benign_records = []
    for _, row in benign.iterrows():
        base = os.path.splitext(row["filename"])[0]
        npz_p = f"data/processed/features/{arm}/benign/{base}.npz"
        benign_records.append({
            "filename": row["filename"],
            "sha256": row["sha256"],
            "label": 0,
            "family": "benign",
            "architecture": row["architecture"],
            "npz_path": npz_p,
        })

    malware_records = []
    for _, row in malware.iterrows():
        base = os.path.splitext(row["filename"])[0]
        npz_p = f"data/processed/features/{arm}/malware/{base}.npz"
        malware_records.append({
            "filename": row["filename"],
            "sha256": row["sha256"],
            "label": 1,
            "family": row["family"],
            "architecture": row["architecture"],
            "npz_path": npz_p,
        })

    # Benign 5-fold partition
    ben_arch = [r["architecture"] for r in benign_records]
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    benign_splits = list(skf.split(benign_records, ben_arch))

    families = ["Zeroaccess", "Locker", "Zbot", "Mediyes", "Winwebsec"]
    fold_summaries = []
    all_preds = []

    for fold_num in args.folds:
        f_idx = fold_num - 1
        left_out_fam = families[f_idx]
        run_name = f"fold{fold_num}_{left_out_fam.lower()}"
        run_dir = out_dir / run_name
        run_dir.mkdir(parents=True, exist_ok=True)

        metrics_file = run_dir / "metrics.json"
        pred_file = run_dir / "lofo_test_predictions.csv"
        if metrics_file.exists() and pred_file.exists():
            print(f"\n[GNN LOFO FOLD {fold_num}/5: '{left_out_fam}'] Found existing completed results. Loading...")
            with open(metrics_file, "r") as f:
                metrics = json.load(f)
            df_pred = pd.read_csv(pred_file)
            fold_summaries.append(metrics)
            all_preds.append(df_pred)
            continue

        print("\n" + "=" * 75)
        print(f"GNN LOFO FOLD {fold_num}/5: Leaving out '{left_out_fam}' ({arm.upper()} ARM)")
        print("=" * 75)

        # Malware partition
        test_mal = [r for r in malware_records if r["family"] == left_out_fam]
        train_mal = [r for r in malware_records if r["family"] != left_out_fam]

        # Benign partition
        tr_b_idx, te_b_idx = benign_splits[f_idx]
        train_ben = [benign_records[i] for i in tr_b_idx]
        test_ben = [benign_records[i] for i in te_b_idx]

        train_pool = train_mal + train_ben
        test_pool = test_mal + test_ben

        # Split train_pool into internal train and val (20% stratified by label)
        labels = [r["label"] for r in train_pool]
        tr_idx, val_idx = train_test_split(
            list(range(len(train_pool))),
            test_size=VAL_FRAC,
            stratify=labels,
            random_state=42,
        )
        int_train = [train_pool[i] for i in tr_idx]
        int_val = [train_pool[i] for i in val_idx]

        print(f"  Train: {len(int_train)} | Val: {len(int_val)} | Test: {len(test_pool)} (Mal={len(test_mal)}, Ben={len(test_ben)})")

        device = "cpu"
        model = MalwareGraphSAGE().to(device)
        optimizer = torch.optim.Adam(model.parameters(), lr=LR, weight_decay=WEIGHT_DECAY)
        criterion = nn.CrossEntropyLoss(weight=CLASS_WEIGHTS.to(device))

        train_loader = make_loader(int_train, shuffle=True, device=device)
        val_loader = make_loader(int_val, shuffle=False, device=device)

        best_ckpt = run_dir / f"lofo_{arm}_best.pt"
        latest_ckpt = run_dir / f"lofo_{arm}_latest.pt"
        hist_csv = run_dir / "training_history.csv"

        best_val_f1 = -1.0
        best_epoch = -1
        epochs_no_improve = 0
        history = []

        for epoch in range(1, args.max_epochs + 1):
            t0 = time.time()
            tr_loss, tr_acc, tr_f1 = train_epoch(model, train_loader, optimizer, criterion, device)
            vl_loss, vl_acc, vl_f1, vl_auc = eval_epoch(model, val_loader, criterion, device)
            elapsed = time.time() - t0

            row = {
                "epoch": epoch,
                "train_loss": round(tr_loss, 6),
                "train_macro_f1": round(tr_f1, 6),
                "validation_loss": round(vl_loss, 6),
                "validation_macro_f1": round(vl_f1, 6),
                "validation_roc_auc": round(vl_auc, 6),
                "epoch_time_s": round(elapsed, 2),
            }
            history.append(row)
            pd.DataFrame(history).to_csv(hist_csv, index=False)

            is_best = (vl_f1 > best_val_f1)
            if is_best:
                best_val_f1 = vl_f1
                best_epoch = epoch
                epochs_no_improve = 0
                atomic_save(
                    {"epoch": epoch, "val_macro_f1": vl_f1, "model_state": model.state_dict()},
                    str(best_ckpt),
                )
            else:
                epochs_no_improve += 1

            atomic_save(
                {"epoch": epoch, "best_val_f1": best_val_f1, "model_state": model.state_dict()},
                str(latest_ckpt),
            )

            print(f"  [Ep {epoch:2d}/{args.max_epochs}] TrLoss={tr_loss:.4f} TrF1={tr_f1:.4f} | ValF1={vl_f1:.4f} (best={best_val_f1:.4f} @ep{best_epoch}) | {elapsed:.1f}s", flush=True)

            if epochs_no_improve >= args.patience and epoch >= 15:
                print(f"  [Early Stop] No improvement for {args.patience} epochs. Stopping at epoch {epoch}.")
                break

        # Load best model for LOFO test evaluation
        best_data = torch.load(best_ckpt, map_location=device, weights_only=False)
        model.load_state_dict(best_data["model_state"])
        print(f"\nEvaluating Best Model (epoch {best_epoch}) on Unseen Family '{left_out_fam}' + Benign Test Slice...")
        df_pred, metrics = evaluate_lofo_test(model, test_pool, device)
        df_pred["fold"] = fold_num
        df_pred["left_out_family"] = left_out_fam
        df_pred.to_csv(run_dir / "lofo_test_predictions.csv", index=False)

        metrics["fold"] = fold_num
        metrics["left_out_family"] = left_out_fam
        metrics["best_epoch"] = best_epoch
        metrics["best_val_f1"] = best_val_f1
        with open(run_dir / "metrics.json", "w") as f:
            json.dump(metrics, f, indent=2)

        print(f"  -> Malware Recall ({left_out_fam}): {metrics['malware_recall']:.4f} {metrics['malware_recall_95ci']}")
        print(f"  -> Benign Recall: {metrics['benign_recall']:.4f} (x86: {metrics['benign_x86_recall']:.4f}, x64: {metrics['benign_x64_recall']:.4f})")
        print(f"  -> Balanced Acc: {metrics['balanced_accuracy']:.4f} | Macro-F1: {metrics['macro_f1']:.4f}")

        fold_summaries.append(metrics)
        all_preds.append(df_pred)

    df_summary = pd.DataFrame(fold_summaries)
    df_all_preds = pd.concat(all_preds, ignore_index=True)
    for p in [out_dir, base_out]:
        df_summary.to_csv(p / f"gnn_lofo_{arm}_summary.csv", index=False)
        df_all_preds.to_csv(p / f"gnn_lofo_{arm}_predictions.csv", index=False)

    print("\n" + "=" * 80)
    print("GNN LOFO EVALUATION COMPLETE!")
    print("=" * 80)


if __name__ == "__main__":
    main()
