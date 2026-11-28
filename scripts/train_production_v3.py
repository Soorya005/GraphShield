"""
scripts/train_production_v3.py
==============================
Protocol-v1 compliant CPU trainer and evaluator for ImprovedGraphShield.

Key protocol guarantees:
- Loads splits & groups from data_v3/manifests/protocol_splits_v1.csv.
- Quarantines sealed_test_cohort.csv (benign), sealed_malware_redraw.csv (9 unseen families),
  and holdout_x64_benign_fpr from train/val/test (with group-disjoint assertions).
- Excludes legacy_corpus from headline runs (optional --include_legacy ablation arm).
- Caps CobaltStrike in training split (--cobaltstrike_cap, default 60 <= 100).
- Uses arch x label cell weights computed dynamically on the post-cap training split
  (class_weight=None -- never stacked with global class weights).
- Supports single canonical split (default) or 5-fold group-disjoint CV (--cv) with
  fold-strict SVD refitting from Stage-1 cache and true OOF metric aggregation.
- Reports per-arch metrics (x86, x64, x64_non_cs), TPR@FPR=0.1%/1%, PPV at 1%/5%
  prevalence, family-cluster bootstrap CIs, sealed rule-of-three FPR, and CPU latency.
"""
from __future__ import annotations

import argparse
from collections import Counter
import copy
import gc
import json
from pathlib import Path
import random
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from scipy.stats import pearsonr
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    log_loss,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.optim.lr_scheduler import CosineAnnealingLR, LinearLR, SequentialLR
from torch_geometric.data import Data
from torch_geometric.loader import DataLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))
sys.path.insert(0, str(PROJECT_ROOT))

from scripts.build_graph_features_v3 import STAGE1_DIR, build_pyg_data_single, fit_svd_from_stage1
from src.data.augmentations import augment_graph_batch
from src.models.improved_graphsage import ImprovedGraphShield
from torch.utils.data import Dataset

SEED = 42
DATA_V3 = PROJECT_ROOT / "data_v3"
MANIFESTS = DATA_V3 / "manifests"
MODELS_DIR = PROJECT_ROOT / "models"
OUTPUTS_DIR = PROJECT_ROOT / "outputs"


def _set_seed(seed: int = SEED) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)


class TemperatureScaler(nn.Module):
    """Post-hoc temperature scaling for calibrated probability estimates."""

    def __init__(self):
        super().__init__()
        self.temperature = nn.Parameter(torch.ones(1) * 1.5)

    def forward(self, logits: torch.Tensor) -> torch.Tensor:
        temp = torch.clamp(self.temperature, min=0.05, max=10.0)
        return logits / temp

    def fit(self, val_logits: torch.Tensor, val_labels: torch.Tensor) -> float:
        optimizer = torch.optim.LBFGS([self.temperature], lr=0.01, max_iter=50)
        criterion = nn.CrossEntropyLoss()

        def eval_fn():
            optimizer.zero_grad()
            loss = criterion(self.forward(val_logits), val_labels)
            loss.backward()
            return loss

        optimizer.step(eval_fn)
        return float(self.temperature.item())


def _tpr_at_fpr(y_true: np.ndarray, y_prob: np.ndarray, max_fpr: float) -> Tuple[float, float]:
    """Return (TPR, achieved_FPR) at largest threshold with FPR <= max_fpr."""
    if len(np.unique(y_true)) < 2:
        return 0.0, 0.0
    fpr, tpr, _ = roc_curve(y_true, y_prob)
    idx = np.where(fpr <= max_fpr)[0]
    if len(idx) == 0:
        return 0.0, 0.0
    best = int(idx[-1])
    return float(tpr[best]), float(fpr[best])


def _ppv(tpr: float, fpr: float, prevalence: float) -> float:
    num = prevalence * tpr
    den = num + (1.0 - prevalence) * fpr
    return float(num / den) if den > 0 else 0.0


def compute_metrics(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    node_counts: Optional[np.ndarray] = None,
) -> Dict[str, Any]:
    if len(y_true) == 0:
        return {}
    y_pred = (y_prob >= 0.5).astype(int)
    n_pos = int((y_true == 1).sum())
    n_neg = int((y_true == 0).sum())
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    tpr = float(tp / n_pos) if n_pos else 0.0
    fpr = float(fp / n_neg) if n_neg else 0.0

    has_both = n_pos > 0 and n_neg > 0
    auc = float(roc_auc_score(y_true, y_prob)) if has_both else None
    tpr_01, fpr_01 = _tpr_at_fpr(y_true, y_prob, 0.001) if has_both else (None, None)
    tpr_1, fpr_1 = _tpr_at_fpr(y_true, y_prob, 0.01) if has_both else (None, None)

    r_shortcut, p_shortcut = (0.0, 1.0)
    if node_counts is not None and len(node_counts) >= 3 and np.std(node_counts) > 0 and np.std(y_prob) > 0:
        r_val, p_val = pearsonr(node_counts.astype(np.float64), y_prob.astype(np.float64))
        r_shortcut, p_shortcut = float(r_val), float(p_val)

    return {
        "n": int(len(y_true)),
        "n_benign": n_neg,
        "n_malware": n_pos,
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, y_pred)) if has_both else None,
        "macro_f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "tpr": tpr,
        "fpr": fpr,
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "roc_auc": auc,
        "tpr_at_fpr_0.1pct": tpr_01,
        "tpr_at_fpr_1pct": tpr_1,
        "ppv_1pct_prev_at_0.5": _ppv(tpr, fpr, 0.01),
        "ppv_5pct_prev_at_0.5": _ppv(tpr, fpr, 0.05),
        "ppv_1pct_prev_at_1pct_fpr": _ppv(tpr_1, fpr_1, 0.01) if tpr_1 is not None else None,
        "log_loss": float(log_loss(y_true, np.vstack([1 - y_prob, y_prob]).T, labels=[0, 1])),
        "brier_score": float(np.mean((y_prob - y_true) ** 2)),
        "shortcut_pearson_r": r_shortcut,
        "shortcut_p_value": p_shortcut,
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }


def compute_sliced_metrics(df_pred: pd.DataFrame) -> Dict[str, Any]:
    """Compute overall + per-arch (x86, x64, x64_non_cs) metrics from a prediction DataFrame."""
    out: Dict[str, Any] = {
        "overall": compute_metrics(df_pred["y_true"].to_numpy(), df_pred["y_prob"].to_numpy(), df_pred["num_nodes"].to_numpy())
    }
    for arch in ("x86", "x64"):
        sub = df_pred[df_pred["architecture"] == arch]
        if len(sub):
            out[arch] = compute_metrics(sub["y_true"].to_numpy(), sub["y_prob"].to_numpy(), sub["num_nodes"].to_numpy())
    sub_non_cs = df_pred[(df_pred["architecture"] == "x64") & (df_pred["family"].str.lower() != "cobaltstrike")]
    if len(sub_non_cs):
        out["x64_non_cs"] = compute_metrics(sub_non_cs["y_true"].to_numpy(), sub_non_cs["y_prob"].to_numpy(), sub_non_cs["num_nodes"].to_numpy())
    return out


def family_cluster_bootstrap_ci(
    df_pred: pd.DataFrame, n_boot: int = 10000, seed: int = SEED
) -> Dict[str, Any]:
    """Family/group-cluster bootstrap 95% CIs on x86 malware recall and benign FPR."""
    rng = np.random.default_rng(seed)
    x86_mal = df_pred[(df_pred["architecture"] == "x86") & (df_pred["y_true"] == 1)]
    x86_ben = df_pred[(df_pred["architecture"] == "x86") & (df_pred["y_true"] == 0)]

    def _boot_rate(sub: pd.DataFrame, group_col: str, target_pred: int) -> Optional[Dict[str, Any]]:
        if sub.empty:
            return None
        clusters = [g["y_pred"].to_numpy() == target_pred for _, g in sub.groupby(group_col)]
        k = len(clusters)
        rates = np.empty(n_boot, dtype=np.float64)
        for i in range(n_boot):
            idx = rng.integers(0, k, size=k)
            hits = sum(int(clusters[j].sum()) for j in idx)
            tot = sum(len(clusters[j]) for j in idx)
            rates[i] = hits / tot if tot else 0.0
        return {
            "point": float((sub["y_pred"] == target_pred).mean()),
            "ci95": [float(np.percentile(rates, 2.5)), float(np.percentile(rates, 97.5))],
            "n_clusters": k,
            "n_samples": len(sub),
        }

    top5_fams = x86_mal["family"].value_counts().head(5).index.tolist()
    per_top_fam = {}
    for fam in top5_fams:
        fsub = x86_mal[x86_mal["family"] == fam]
        vals = (fsub["y_pred"] == 1).to_numpy()
        p_idx = rng.integers(0, len(vals), size=(n_boot, len(vals)))
        boot_means = vals[p_idx].mean(axis=1)
        per_top_fam[fam] = {
            "n": len(vals),
            "recall": float(vals.mean()),
            "ci95": [float(np.percentile(boot_means, 2.5)), float(np.percentile(boot_means, 97.5))],
        }

    return {
        "x86_malware_cluster_tpr": _boot_rate(x86_mal, "family", 1),
        "x86_benign_cluster_fpr": _boot_rate(x86_ben, "group_id", 1),
        "x86_top5_families": per_top_fam,
    }


def eval_val_bacc_fast(
    model: nn.Module,
    loader: DataLoader,
    device: torch.device,
) -> float:
    """Fast validation balanced accuracy without slow batch.to_data_list()."""
    model.eval()
    ys, preds = [], []
    with torch.no_grad():
        for batch in loader:
            batch = batch.to(device)
            logits = model(batch.x, batch.edge_index, batch.batch)
            preds.append(logits.argmax(dim=1).cpu().numpy())
            ys.append(batch.y.cpu().numpy())
    return float(balanced_accuracy_score(np.concatenate(ys), np.concatenate(preds)))


def predict_loader(
    model: nn.Module,
    scaler: Optional[nn.Module],
    loader: DataLoader,
    device: torch.device,
) -> pd.DataFrame:
    model.eval()
    rows = []
    with torch.no_grad():
        for batch in loader:
            batch = batch.to(device)
            raw_logits = model(batch.x, batch.edge_index, batch.batch)
            scaled_logits = scaler(raw_logits) if scaler is not None else raw_logits
            probs = F.softmax(scaled_logits, dim=1)[:, 1].cpu().numpy()
            rl = raw_logits.cpu().numpy()
            shas = getattr(batch, "sha256", [""] * len(probs))
            archs = getattr(batch, "architecture", ["unknown"] * len(probs))
            fams = getattr(batch, "family", ["unknown"] * len(probs))
            grps = getattr(batch, "group_id", [""] * len(probs))
            ptr = batch.ptr.cpu().numpy() if hasattr(batch, "ptr") else None
            ys = batch.y.cpu().numpy()
            for i in range(len(probs)):
                p = float(probs[i])
                l0, l1 = float(rl[i, 0]), float(rl[i, 1])
                nnodes = int(ptr[i + 1] - ptr[i]) if ptr is not None else 0
                rows.append({
                    "sha256": str(shas[i]),
                    "y_true": int(ys[i]),
                    "raw_logit0": l0,
                    "raw_logit1": l1,
                    "raw_logit_diff": l1 - l0,
                    "y_prob": p,
                    "y_pred": int(p >= 0.5),
                    "architecture": str(archs[i]),
                    "family": str(fams[i]),
                    "group_id": str(grps[i]),
                    "num_nodes": nnodes,
                })
    return pd.DataFrame(rows)


class GraphDiskDataset(Dataset):
    """Memory-light per-graph disk dataset backed by stage2_cache/{sha}.pt (or Stage1+SVD)."""

    def __init__(
        self,
        records: List[Dict[str, Any]],
        cache_dir: Path,
        svd: Any = None,
        weights_map: Optional[Dict[Tuple[str, int], float]] = None,
    ):
        self.records = [
            r for r in records if (STAGE1_DIR / f"{str(r['sha256']).lower()}.npz").exists()
        ]
        self.cache_dir = cache_dir
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.svd = svd
        self.weights_map = weights_map or {}

    def __len__(self) -> int:
        return len(self.records)

    def __getitem__(self, idx: int) -> Data:
        rec = self.records[idx]
        sha = str(rec["sha256"]).lower()
        pt_path = self.cache_dir / f"{sha}.pt"
        if pt_path.exists():
            data: Data = torch.load(pt_path, map_location="cpu", weights_only=False)
        else:
            if self.svd is None:
                raise FileNotFoundError(f"Missing {pt_path} and no SVD provided.")
            data = build_pyg_data_single(rec, self.svd)
            torch.save(data, pt_path)
        w = self.weights_map.get((str(rec["architecture"]), int(rec["label"])), 1.0)
        data.sample_weight = torch.tensor([w], dtype=torch.float32)
        return data


def _cap_cobaltstrike_recs(records: List[Dict[str, Any]], cap: int, seed: int = SEED) -> List[Dict[str, Any]]:
    if cap <= 0:
        return records
    rng = random.Random(seed)
    cs = [r for r in records if int(r["label"]) == 1 and str(r["architecture"]) == "x64" and str(r["family"]).lower() == "cobaltstrike"]
    others = [r for r in records if r not in cs]
    if len(cs) > cap:
        cs = rng.sample(sorted(cs, key=lambda r: r["sha256"]), cap)
    out = others + cs
    rng.shuffle(out)
    return out


def _compute_cell_weights_recs(records: List[Dict[str, Any]]) -> Dict[Tuple[str, int], float]:
    counts = Counter((str(r["architecture"]), int(r["label"])) for r in records)
    weights: Dict[Tuple[str, int], float] = {}
    for arch in ("x86", "x64"):
        nb, nm = counts.get((arch, 0), 0), counts.get((arch, 1), 0)
        if nb > 0 and nm > 0:
            tot = nb + nm
            weights[(arch, 0)] = tot / (2.0 * nb)
            weights[(arch, 1)] = tot / (2.0 * nm)
        else:
            weights[(arch, 0)] = 1.0
            weights[(arch, 1)] = 1.0
    return weights


def train_one_split(
    train_recs: List[Dict[str, Any]],
    val_recs: List[Dict[str, Any]],
    cache_dir: Path,
    svd: Any,
    epochs: int,
    lr: float,
    batch_size: int,
    grad_accum: int,
    patience: int,
    cobaltstrike_cap: int,
    device: torch.device,
    ckpt_path: Optional[Path] = None,
) -> Tuple[ImprovedGraphShield, TemperatureScaler, Dict[str, Any]]:
    train_capped = _cap_cobaltstrike_recs(train_recs, cobaltstrike_cap, SEED)
    cell_weights = _compute_cell_weights_recs(train_capped)

    train_ds = GraphDiskDataset(train_capped, cache_dir, svd=svd, weights_map=cell_weights)
    val_ds = GraphDiskDataset(val_recs, cache_dir, svd=svd)
    train_loader = DataLoader(train_ds, batch_size=batch_size, shuffle=True, num_workers=0)
    val_loader = DataLoader(val_ds, batch_size=batch_size, shuffle=False, num_workers=0)

    model = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5).to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    criterion = nn.CrossEntropyLoss(reduction="none")
    warmup_epochs = min(3, max(1, epochs // 5))
    scheduler = SequentialLR(
        optimizer,
        schedulers=[
            LinearLR(optimizer, start_factor=0.1, total_iters=warmup_epochs),
            CosineAnnealingLR(optimizer, T_max=max(1, epochs - warmup_epochs), eta_min=1e-5),
        ],
        milestones=[warmup_epochs],
    )

    start_epoch, best_val_bacc, best_epoch, best_weights, no_improve = 1, -1.0, 0, None, 0
    history = []
    if ckpt_path is not None and ckpt_path.exists():
        ck = torch.load(ckpt_path, map_location="cpu", weights_only=False)
        model.load_state_dict(ck["model"])
        optimizer.load_state_dict(ck["optimizer"])
        scheduler.load_state_dict(ck["scheduler"])
        start_epoch = int(ck["epoch"]) + 1
        best_val_bacc = float(ck["best_val_bacc"])
        best_epoch = int(ck["best_epoch"])
        best_weights = ck["best_weights"]
        no_improve = int(ck.get("no_improve", 0))
        history = list(ck.get("history", []))
        print(f"  [Resume] {ckpt_path.name} at epoch {start_epoch}/{epochs} (best={best_val_bacc*100:.2f}% @ {best_epoch})", flush=True)

    for epoch in range(start_epoch, epochs + 1):
        ep_t0 = time.perf_counter()
        model.train()
        total_loss, n_batches = 0.0, 0
        optimizer.zero_grad()
        for step, batch in enumerate(train_loader, 1):
            aug = augment_graph_batch(batch, p_edge=0.10, p_mask=0.05, noise_std=0.01, training=True).to(device)
            sw = batch.sample_weight.to(device).view(-1)
            out = model(aug.x, aug.edge_index, aug.batch)
            loss_vec = criterion(out, aug.y)
            raw_loss = (loss_vec * sw).mean()
            (raw_loss / grad_accum).backward()
            if step % grad_accum == 0 or step == len(train_loader):
                torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=2.0)
                optimizer.step()
                optimizer.zero_grad()
            total_loss += float(raw_loss.item())
            n_batches += 1
        scheduler.step()

        val_bacc = eval_val_bacc_fast(model, val_loader, device)
        avg_loss = total_loss / max(1, n_batches)
        history.append({"epoch": epoch, "train_loss": round(avg_loss, 5), "val_bacc": round(val_bacc, 5)})
        if val_bacc > best_val_bacc:
            best_val_bacc, best_epoch = val_bacc, epoch
            best_weights = copy.deepcopy(model.state_dict())
            no_improve = 0
        else:
            no_improve += 1

        if ckpt_path is not None:
            tmp_ck = ckpt_path.with_suffix(".tmp")
            torch.save({
                "epoch": epoch,
                "model": model.state_dict(),
                "optimizer": optimizer.state_dict(),
                "scheduler": scheduler.state_dict(),
                "best_val_bacc": best_val_bacc,
                "best_epoch": best_epoch,
                "best_weights": best_weights,
                "no_improve": no_improve,
                "history": history,
            }, tmp_ck)
            tmp_ck.replace(ckpt_path)

        print(
            f"  Epoch {epoch:2d}/{epochs:2d} | Loss={avg_loss:.4f} | ValBAcc={val_bacc*100:.2f}% | "
            f"Best={best_val_bacc*100:.2f}% ({time.perf_counter()-ep_t0:.1f}s)",
            flush=True,
        )
        if patience > 0 and epoch >= max(8, warmup_epochs + 3) and no_improve >= patience:
            print(f"  [EarlyStop] No improvement for {patience} epochs (best={best_val_bacc*100:.2f}% @ ep {best_epoch})", flush=True)
            break

    if best_weights is not None:
        model.load_state_dict(best_weights)

    model.eval()
    val_logits, val_y = [], []
    with torch.no_grad():
        for batch in val_loader:
            batch = batch.to(device)
            val_logits.append(model(batch.x, batch.edge_index, batch.batch))
            val_y.append(batch.y)
    scaler = TemperatureScaler().to(device)
    temp = scaler.fit(torch.cat(val_logits, dim=0), torch.cat(val_y, dim=0))
    info = {
        "epochs": epochs,
        "train_n_capped": len(train_ds),
        "val_n": len(val_ds),
        "best_epoch": best_epoch,
        "best_val_bacc": best_val_bacc,
        "temperature": temp,
        "cell_weights": {f"{a}_{l}": round(w, 4) for (a, l), w in sorted(cell_weights.items())},
        "history": history,
    }
    return model, scaler, info


def _assert_quarantine_recs(
    splits_df: pd.DataFrame,
    train_recs: List[Dict[str, Any]],
    val_recs: List[Dict[str, Any]],
    test_recs: List[Dict[str, Any]],
    include_legacy: bool,
) -> None:
    sealed_cohort = set(pd.read_csv(MANIFESTS / "sealed_test_cohort.csv")["sha256"].str.lower())
    sealed_redraw = pd.read_csv(MANIFESTS / "sealed_malware_redraw.csv")
    sealed_mal_shas = set(sealed_redraw["sha256"].str.lower())
    sealed_mal_fams = set(sealed_redraw["family"].str.lower())
    holdout_shas = set(
        splits_df.loc[
            splits_df["split"].isin(["holdout_x64_benign_fpr", "holdout_v2_third_party", "unused_over_cap"]),
            "sha256",
        ].str.lower()
    )
    sealed_ben_groups = set(splits_df.loc[splits_df["split"] == "sealed_benign", "group_id"].astype(str))
    holdout_v2_vendors = (
        set(splits_df.loc[splits_df["split"] == "holdout_v2_third_party", "vendor_group"].astype(str))
        if "vendor_group" in splits_df.columns
        else set()
    )

    for name, recs in (("train", train_recs), ("val", val_recs), ("test", test_recs)):
        shas = {str(r["sha256"]).lower() for r in recs}
        grps = {str(r["group_id"]) for r in recs}
        fams = {str(r["family"]).lower() for r in recs if int(r["label"]) == 1}
        vgrps = {str(r["vendor_group"]) for r in recs if "vendor_group" in r}
        assert not (shas & sealed_cohort), f"Sealed cohort SHA leak in {name}"
        assert not (shas & sealed_mal_shas), f"Sealed redraw SHA leak in {name}"
        assert not (shas & holdout_shas), f"Holdout/unused SHA leak in {name}"
        assert not (fams & sealed_mal_fams), f"Sealed family leak in {name}: {fams & sealed_mal_fams}"
        assert not (grps & sealed_ben_groups), f"Sealed benign group leak in {name}"
        assert not (vgrps & holdout_v2_vendors), f"Holdout v2 vendor leak in {name}: {vgrps & holdout_v2_vendors}"
        assert all(str(r["architecture"]) in ("x86", "x64") for r in recs), f"Unsupported arch in {name}"
        if not include_legacy:
            assert not any(bool(r["is_legacy"]) for r in recs), f"Legacy row found in headline {name}"


def benchmark_cpu_latency(model: nn.Module, ds: GraphDiskDataset, max_graphs: int = 300) -> Dict[str, Any]:
    prev = torch.get_num_threads()
    torch.set_num_threads(1)
    model.eval()
    indices = random.Random(SEED).sample(range(len(ds)), min(max_graphs, len(ds)))
    all_ms, small_ms, large_ms = [], [], []
    with torch.no_grad():
        for i in indices[: min(10, len(indices))]:
            d = ds[i]
            b = torch.zeros(d.x.size(0), dtype=torch.long)
            _ = model(d.x, d.edge_index, b)
        for i in indices:
            d = ds[i]
            b = torch.zeros(d.x.size(0), dtype=torch.long)
            t0 = time.perf_counter()
            _ = model(d.x, d.edge_index, b)
            ms = (time.perf_counter() - t0) * 1000.0
            all_ms.append(ms)
            (small_ms if d.x.size(0) <= 1000 else large_ms).append(ms)
    torch.set_num_threads(prev)

    def _stats(v: List[float]) -> Optional[Dict[str, float]]:
        if not v:
            return None
        a = np.asarray(v, dtype=np.float64)
        return {"n": len(v), "median_ms": float(np.median(a)), "p90_ms": float(np.percentile(a, 90)), "mean_ms": float(a.mean())}

    return {"overall": _stats(all_ms), "n_le_1000": _stats(small_ms), "n_gt_1000": _stats(large_ms)}


def run_training(
    epochs: int = 20,
    lr: float = 1e-3,
    batch_size: int = 8,
    grad_accum: int = 4,
    patience: int = 6,
    cobaltstrike_cap: int = 60,
    include_legacy: bool = False,
    cv: bool = False,
    cv_epochs: Optional[int] = None,
    cv_only: bool = False,
    start_fold: int = 0,
    seed: int = SEED,
    bootstrap_iters: int = 10000,
    splits_csv: Optional[Path] = None,
    models_dir: Optional[Path] = None,
    outputs_dir: Optional[Path] = None,
    stage2_dir_override: Optional[Path] = None,
    svd_path_override: Optional[Path] = None,
) -> None:
    import joblib
    import shutil

    _set_seed(seed)
    models_out = models_dir or MODELS_DIR
    outputs_out = outputs_dir or OUTPUTS_DIR
    models_out.mkdir(parents=True, exist_ok=True)
    outputs_out.mkdir(parents=True, exist_ok=True)
    device = torch.device("cpu")

    splits_path = splits_csv or (MANIFESTS / "protocol_splits_v1.csv")
    splits_df = pd.read_csv(splits_path)
    splits_df["sha256"] = splits_df["sha256"].str.lower()

    stage2_dir = stage2_dir_override or (DATA_V3 / ("stage2_cache_with_legacy" if include_legacy else "stage2_cache"))
    svd_path = svd_path_override or (DATA_V3 / "models" / ("fitted_svd_32_with_legacy.joblib" if include_legacy else "fitted_svd_32.joblib"))
    svd = joblib.load(svd_path) if svd_path.exists() else None
    if not stage2_dir.exists() and svd is None:
        raise FileNotFoundError(f"Run build_graph_features_v3.py first: {stage2_dir}")

    all_recs = splits_df.to_dict(orient="records")
    tag = "_with_legacy" if include_legacy else ""
    seed_tag = f"_seed{seed}" if seed != SEED else ""
    report_path = outputs_out / f"production_v3_evaluation_report{tag}{seed_tag}.json"
    report: Dict[str, Any] = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else {}

    if not cv_only and not (report.get("canonical_test") and (outputs_out / f"canonical_test_predictions_v3{tag}{seed_tag}.csv").exists()):
        train_recs = [r for r in all_recs if r["split"] == "train" or (include_legacy and r["split"] == "legacy_ablation")]
        val_recs = [r for r in all_recs if r["split"] == "val"]
        test_recs = [r for r in all_recs if r["split"] == "test"]
        sealed_recs = [r for r in all_recs if r["split"] in ("sealed_benign", "sealed_malware")]
        holdout_recs = [r for r in all_recs if r["split"] == "holdout_x64_benign_fpr"]
        holdout_v2_recs = [r for r in all_recs if r["split"] == "holdout_v2_third_party"]

        _assert_quarantine_recs(splits_df, train_recs, val_recs, test_recs, include_legacy=include_legacy)
        print(f"[Canonical Split = Fold 0 seed={seed}] splits={splits_path.name} train={len(train_recs)} | val={len(val_recs)} | test={len(test_recs)} | sealed={len(sealed_recs)} | holdout_x64={len(holdout_recs)} | holdout_v2={len(holdout_v2_recs)} (CPU threads={torch.get_num_threads()})", flush=True)

        can_ckpt = models_out / f"_ckpt_canonical{tag}{seed_tag}.pt"
        model, scaler, train_info = train_one_split(
            train_recs, val_recs, stage2_dir, svd,
            epochs=epochs, lr=lr, batch_size=batch_size, grad_accum=grad_accum,
            patience=patience, cobaltstrike_cap=cobaltstrike_cap, device=device, ckpt_path=can_ckpt,
        )

        # Save canonical checkpoint immediately before evaluation / CV
        torch.save(model.state_dict(), models_out / f"best_production_graphshield_v3{tag}{seed_tag}.pt")
        torch.save(scaler.state_dict(), models_out / f"temperature_scaler_v3{tag}{seed_tag}.pt")

        val_ds = GraphDiskDataset(val_recs, stage2_dir, svd=svd)
        test_ds = GraphDiskDataset(test_recs, stage2_dir, svd=svd)
        sealed_ds = GraphDiskDataset(sealed_recs, stage2_dir, svd=svd)
        holdout_ds = GraphDiskDataset(holdout_recs, stage2_dir, svd=svd)

        val_df = predict_loader(model, scaler, DataLoader(val_ds, batch_size=batch_size, shuffle=False, num_workers=0), device)
        val_df["fold"] = 1
        test_df = predict_loader(model, scaler, DataLoader(test_ds, batch_size=batch_size, shuffle=False, num_workers=0), device)
        test_df["fold"] = 0
        sealed_df = predict_loader(model, scaler, DataLoader(sealed_ds, batch_size=batch_size, shuffle=False, num_workers=0), device)
        sealed_df["fold"] = -1
        holdout_df = predict_loader(model, scaler, DataLoader(holdout_ds, batch_size=batch_size, shuffle=False, num_workers=0), device) if len(holdout_ds) else pd.DataFrame(columns=["y_pred"])
        if len(holdout_df):
            holdout_df["fold"] = -1

        val_df.to_csv(outputs_out / f"canonical_val_predictions_v3{tag}{seed_tag}.csv", index=False)
        test_df.to_csv(outputs_out / f"canonical_test_predictions_v3{tag}{seed_tag}.csv", index=False)
        sealed_df.to_csv(outputs_out / f"canonical_sealed_predictions_v3{tag}{seed_tag}.csv", index=False)
        holdout_df.to_csv(outputs_out / f"canonical_holdout_x64_predictions_v3{tag}{seed_tag}.csv", index=False)
        if holdout_v2_recs:
            hv2_ds = GraphDiskDataset(holdout_v2_recs, stage2_dir, svd=svd)
            hv2_df = predict_loader(model, scaler, DataLoader(hv2_ds, batch_size=batch_size, shuffle=False, num_workers=0), device)
            hv2_df["fold"] = -1
            hv2_df.to_csv(outputs_out / f"canonical_holdout_v2_third_party_predictions_v3{tag}{seed_tag}.csv", index=False)

        # Reuse Fold 0 predictions directly for CV (Fold 0 IS the canonical split)
        if not include_legacy:
            test_df.to_csv(outputs_out / f"oof_test_fold_0{tag}{seed_tag}.csv", index=False)
            val_df.to_csv(outputs_out / f"oof_val_fold_0{tag}{seed_tag}.csv", index=False)
            (outputs_out / f"_oof_fold_0{tag}{seed_tag}.json").write_text(
                json.dumps({"fold": 0, **train_info, "test": compute_sliced_metrics(test_df)}), encoding="utf-8"
            )

        sb_df = sealed_df[sealed_df["y_true"] == 0]
        sm_df = sealed_df[sealed_df["y_true"] == 1]
        sb_fp = int((sb_df["y_pred"] == 1).sum())
        sb_n = len(sb_df)

        report.update({
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "seed": seed,
            "include_legacy": include_legacy,
            "cobaltstrike_cap": cobaltstrike_cap,
            "batch_size": batch_size,
            "grad_accum": grad_accum,
            "patience": patience,
            "train_info": train_info,
            "canonical_test": compute_sliced_metrics(test_df),
            "holdout_x64_benign_fpr": {
                "n": len(holdout_df),
                "fp": int((holdout_df["y_pred"] == 1).sum()),
                "fpr": float((holdout_df["y_pred"] == 1).mean()) if len(holdout_df) else None,
            },
            "sealed_smoke_test": {
                "benign_n": sb_n,
                "benign_fp": sb_fp,
                "benign_fpr": float(sb_fp / sb_n) if sb_n else None,
                "benign_rule_of_3_upper": float(3.0 / sb_n) if (sb_n and sb_fp == 0) else None,
                "malware_n": len(sm_df),
                "malware_tpr": float((sm_df["y_pred"] == 1).mean()) if len(sm_df) else None,
                "malware_per_family": {
                    fam: {"n": len(g), "recall": float((g["y_pred"] == 1).mean())}
                    for fam, g in sm_df.groupby("family")
                },
            },
            "cpu_latency_ms": benchmark_cpu_latency(model, test_ds),
        })
        report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"[Canonical Saved] Checkpoints, CSVs, and report -> {report_path}", flush=True)

    # --- 5-Fold Group-Disjoint OOF CV (fold-strict SVD + per-fold checkpoints & val/test CSVs) ---
    if cv:
        n_cv_ep = cv_epochs if cv_epochs is not None else epochs
        print(f"\n=== Running 5-Fold Group-Disjoint OOF CV (epochs={n_cv_ep}, start_fold={start_fold}) ===", flush=True)
        headline_recs = [r for r in all_recs if r["split"] in ("train", "val", "test")]
        oof_dfs: List[pd.DataFrame] = []
        fold_summaries = []
        for te_fold in range(5):
            fold_test_csv = outputs_out / f"oof_test_fold_{te_fold}{tag}{seed_tag}.csv"
            fold_meta_json = outputs_out / f"_oof_fold_{te_fold}{tag}{seed_tag}.json"
            if fold_test_csv.exists() and (te_fold < start_fold or fold_meta_json.exists()):
                f_pred = pd.read_csv(fold_test_csv)
                oof_dfs.append(f_pred)
                if fold_meta_json.exists():
                    fold_summaries.append(json.loads(fold_meta_json.read_text(encoding="utf-8")))
                else:
                    fold_summaries.append({"fold": te_fold, "reused_from_csv": True, "test": compute_sliced_metrics(f_pred)})
                print(f"\n--- Fold {te_fold} [Reused from {fold_test_csv.name}] ---", flush=True)
                continue

            va_fold = (te_fold + 1) % 5
            tr_r = [r for r in headline_recs if int(r["cv_fold"]) not in (te_fold, va_fold)]
            va_r = [r for r in headline_recs if int(r["cv_fold"]) == va_fold]
            te_r = [r for r in headline_recs if int(r["cv_fold"]) == te_fold]
            _assert_quarantine_recs(splits_df, tr_r, va_r, te_r, include_legacy=False)

            svd_f = fit_svd_from_stage1([r["sha256"] for r in tr_r], max_nodes_per_graph=500)
            fold_dir = DATA_V3 / f"_tmp_fold_{te_fold}_{outputs_out.name}"
            fold_ckpt = models_out / f"_ckpt_fold_{te_fold}{tag}{seed_tag}.pt"
            print(f"\n--- Fold {te_fold} (train={len(tr_r)}, val={len(va_r)}, test={len(te_r)}, epochs={n_cv_ep}) ---", flush=True)
            f_model, f_scaler, f_info = train_one_split(
                tr_r, va_r, fold_dir, svd_f,
                epochs=n_cv_ep, lr=lr, batch_size=batch_size, grad_accum=grad_accum,
                patience=patience, cobaltstrike_cap=cobaltstrike_cap, device=device, ckpt_path=fold_ckpt,
            )
            torch.save(f_model.state_dict(), models_out / f"fold_{te_fold}_model{tag}{seed_tag}.pt")
            torch.save(f_scaler.state_dict(), models_out / f"fold_{te_fold}_scaler{tag}{seed_tag}.pt")

            f_va_ds = GraphDiskDataset(va_r, fold_dir, svd=svd_f)
            f_va_pred = predict_loader(f_model, f_scaler, DataLoader(f_va_ds, batch_size=batch_size, shuffle=False, num_workers=0), device)
            f_va_pred["fold"] = va_fold
            f_va_pred.to_csv(outputs_out / f"oof_val_fold_{te_fold}{tag}{seed_tag}.csv", index=False)

            f_te_ds = GraphDiskDataset(te_r, fold_dir, svd=svd_f)
            f_pred = predict_loader(f_model, f_scaler, DataLoader(f_te_ds, batch_size=batch_size, shuffle=False, num_workers=0), device)
            f_pred["fold"] = te_fold
            f_pred.to_csv(fold_test_csv, index=False)

            f_sum = {"fold": te_fold, **f_info, "test": compute_sliced_metrics(f_pred)}
            fold_meta_json.write_text(json.dumps(f_sum), encoding="utf-8")
            oof_dfs.append(f_pred)
            fold_summaries.append(f_sum)
            shutil.rmtree(fold_dir, ignore_errors=True)
            gc.collect()

        oof_all = pd.concat(oof_dfs, ignore_index=True)
        oof_csv = outputs_out / f"oof_predictions_v3{tag}{seed_tag}.csv"
        oof_all.to_csv(oof_csv, index=False)
        report["oof_cv"] = {
            "metrics": compute_sliced_metrics(oof_all),
            "bootstrap_ci": family_cluster_bootstrap_ci(oof_all, n_boot=bootstrap_iters, seed=seed),
            "folds": fold_summaries,
        }
        report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\n[Saved] Full CV Report & OOF -> {report_path} / {oof_csv}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--epochs", type=int, default=20)
    parser.add_argument("--cv_epochs", type=int, default=None)
    parser.add_argument("--cv_only", action="store_true")
    parser.add_argument("--start_fold", type=int, default=0)
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--lr", type=float, default=1e-3)
    parser.add_argument("--batch_size", type=int, default=8)
    parser.add_argument("--grad_accum", type=int, default=4)
    parser.add_argument("--patience", type=int, default=6)
    parser.add_argument("--cobaltstrike_cap", type=int, default=60)
    parser.add_argument("--include_legacy", action="store_true")
    parser.add_argument("--cv", action="store_true", help="Run 5-fold group-disjoint OOF CV")
    parser.add_argument("--bootstrap_iters", type=int, default=10000)
    parser.add_argument("--splits_csv", type=Path, default=None)
    parser.add_argument("--models_dir", type=Path, default=None)
    parser.add_argument("--outputs_dir", type=Path, default=None)
    parser.add_argument("--stage2_dir", type=Path, default=None)
    parser.add_argument("--svd_path", type=Path, default=None)
    args = parser.parse_args()
    run_training(
        epochs=args.epochs,
        lr=args.lr,
        batch_size=args.batch_size,
        grad_accum=args.grad_accum,
        patience=args.patience,
        cobaltstrike_cap=args.cobaltstrike_cap,
        include_legacy=args.include_legacy,
        cv=args.cv,
        cv_epochs=args.cv_epochs,
        cv_only=args.cv_only,
        start_fold=args.start_fold,
        seed=args.seed,
        bootstrap_iters=args.bootstrap_iters,
        splits_csv=args.splits_csv,
        models_dir=args.models_dir,
        outputs_dir=args.outputs_dir,
        stage2_dir_override=args.stage2_dir,
        svd_path_override=args.svd_path,
    )
