"""Compare GraphShield v5 against standard public ML and GNN architectures on frozen v5 splits."""
from __future__ import annotations

import argparse
import copy
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.nn.functional as F
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import balanced_accuracy_score, roc_auc_score
from torch.optim.lr_scheduler import CosineAnnealingLR, LinearLR, SequentialLR
from torch_geometric.loader import DataLoader
from torch_geometric.nn import GATConv, GCNConv, GINConv, global_max_pool, global_mean_pool

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))
sys.path.insert(0, str(PROJECT_ROOT))

import scripts.train_production_v3 as tp3  # noqa: E402
import scripts.train_v4_uniform as tv4  # noqa: E402
import scripts.train_v5_uniform as tv5  # noqa: E402
from src.data.augmentations import augment_graph_batch  # noqa: E402
from src.models.graphsage import MalwareGraphSAGE  # noqa: E402

EVAL_SPLITS = (
    "canonical_test",
    "holdout_x64_benign_fpr",
    "holdout_v2_third_party",
    "holdout_v3_toolchain",
    "holdout_v4_third_party",
    "sealed",
)


class ClassicalGNNBaseline(nn.Module):
    """Uniform 2-layer public GNN backbone (GCN / GIN / GAT) + mean||max readout."""

    def __init__(self, arch: str, in_channels: int = 44, hidden_channels: int = 64, num_classes: int = 2):
        super().__init__()
        self.arch = arch
        if arch == "gcn":
            self.conv1 = GCNConv(in_channels, hidden_channels)
            self.conv2 = GCNConv(hidden_channels, hidden_channels)
        elif arch == "gin":
            mlp1 = nn.Sequential(nn.Linear(in_channels, hidden_channels), nn.ReLU(), nn.Linear(hidden_channels, hidden_channels))
            mlp2 = nn.Sequential(nn.Linear(hidden_channels, hidden_channels), nn.ReLU(), nn.Linear(hidden_channels, hidden_channels))
            self.conv1 = GINConv(mlp1, train_eps=True)
            self.conv2 = GINConv(mlp2, train_eps=True)
        elif arch == "gat":
            # 4 heads x 16 dims = 64 dims matches GCN/GIN/SAGE hidden width
            self.conv1 = GATConv(in_channels, hidden_channels // 4, heads=4, dropout=0.2)
            self.conv2 = GATConv(hidden_channels, hidden_channels, heads=1, dropout=0.2)
        else:
            raise ValueError(f"Unsupported GNN arch: {arch}")

        self.classifier = nn.Sequential(
            nn.Linear(hidden_channels * 2, hidden_channels),
            nn.ReLU(),
            nn.Dropout(p=0.5),
            nn.Linear(hidden_channels, num_classes),
        )

    def forward(self, x: torch.Tensor, edge_index: torch.Tensor, batch: torch.Tensor) -> torch.Tensor:
        act = F.elu if self.arch == "gat" else F.relu
        h = act(self.conv1(x, edge_index))
        h = act(self.conv2(h, edge_index))
        hg = torch.cat([global_mean_pool(h, batch), global_max_pool(h, batch)], dim=1)
        return self.classifier(hg)


class PoolMLP(nn.Module):
    """2-layer MLP over global mean||max pooled 44D node features (zero message passing)."""

    def __init__(self, in_dim: int = 88, hidden: int = 64):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(in_dim, hidden),
            nn.LayerNorm(hidden),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(hidden, 2),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x)


def build_gnn_baseline(name: str, in_channels: int = 44, hidden_channels: int = 64) -> nn.Module:
    if name == "vanilla_sage":
        return MalwareGraphSAGE(in_channels=in_channels, hidden_channels=hidden_channels, num_classes=2)
    return ClassicalGNNBaseline(name, in_channels=in_channels, hidden_channels=hidden_channels, num_classes=2)


def _train_gnn_model(
    model: nn.Module,
    train_loader: DataLoader,
    val_loader: DataLoader,
    epochs: int,
    lr: float,
    batch_size: int,
    grad_accum: int,
    patience: int,
    device: torch.device,
) -> Tuple[nn.Module, tp3.TemperatureScaler, Dict[str, Any]]:
    model = model.to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    criterion = nn.CrossEntropyLoss(reduction="none")
    warmup = min(3, max(1, epochs // 5))
    scheduler = SequentialLR(
        optimizer,
        schedulers=[
            LinearLR(optimizer, start_factor=0.1, total_iters=warmup),
            CosineAnnealingLR(optimizer, T_max=max(1, epochs - warmup), eta_min=1e-5),
        ],
        milestones=[warmup],
    )

    best_bacc, best_ep, best_weights, no_imp = -1.0, 0, None, 0
    for ep in range(1, epochs + 1):
        t_ep = time.perf_counter()
        model.train()
        tot_loss, n_b = 0.0, 0
        optimizer.zero_grad()
        for step, batch in enumerate(train_loader, 1):
            aug = augment_graph_batch(batch, p_edge=0.10, p_mask=0.05, noise_std=0.01, training=True).to(device)
            sw = batch.sample_weight.to(device).view(-1)
            loss = (criterion(model(aug.x, aug.edge_index, aug.batch), aug.y) * sw).mean()
            (loss / grad_accum).backward()
            if step % grad_accum == 0 or step == len(train_loader):
                torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=2.0)
                optimizer.step()
                optimizer.zero_grad()
            tot_loss += float(loss.item())
            n_b += 1
        scheduler.step()

        bacc = tp3.eval_val_bacc_fast(model, val_loader, device)
        if bacc > best_bacc:
            best_bacc, best_ep, no_imp = bacc, ep, 0
            best_weights = copy.deepcopy(model.state_dict())
        else:
            no_imp += 1
        print(f"    ep {ep:2d}/{epochs:2d} | loss={tot_loss/max(1,n_b):.4f} | val_bacc={bacc*100:.2f}% | best={best_bacc*100:.2f}% ({time.perf_counter()-t_ep:.1f}s)", flush=True)
        if patience > 0 and ep >= max(8, warmup + 3) and no_imp >= patience:
            break

    if best_weights is not None:
        model.load_state_dict(best_weights)
    model.eval()
    v_logits, v_y = [], []
    with torch.no_grad():
        for b in val_loader:
            b = b.to(device)
            v_logits.append(model(b.x, b.edge_index, b.batch))
            v_y.append(b.y)
    scaler = tp3.TemperatureScaler().to(device)
    temp = scaler.fit(torch.cat(v_logits, dim=0), torch.cat(v_y, dim=0))
    return model, scaler, {"best_epoch": best_ep, "best_val_bacc": round(best_bacc, 5), "temperature": round(temp, 4)}


def _extract_tabular_features(recs: List[Dict[str, Any]], stage2_dir: Path, svd: Any) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Return (X_stats [n,5], X_pool88 [n,88], num_nodes [n]) aligned with recs."""
    ds = tp3.GraphDiskDataset(recs, stage2_dir, svd=svd)
    stats_rows, pool_rows, nnodes = [], [], []
    for i, r in enumerate(recs):
        d = ds[i]
        n = int(d.x.shape[0])
        e = int(d.edge_index.shape[1])
        fs = float(r.get("file_size", 0) or 0)
        is_x86 = 1.0 if str(r.get("architecture", "")) == "x86" else 0.0
        stats_rows.append([np.log1p(fs), np.log1p(n), np.log1p(e), float(e) / max(n, 1), is_x86])
        if n > 0:
            xm = d.x.mean(dim=0).numpy()
            xx = d.x.max(dim=0).values.numpy()
            pool_rows.append(np.concatenate([xm, xx], axis=0))
        else:
            pool_rows.append(np.zeros(88, dtype=np.float32))
        nnodes.append(n)
    return np.asarray(stats_rows, dtype=np.float32), np.asarray(pool_rows, dtype=np.float32), np.asarray(nnodes, dtype=np.int64)


def _pred_df_from_probs(recs: List[Dict[str, Any]], probs: np.ndarray, num_nodes: np.ndarray) -> pd.DataFrame:
    probs = np.clip(np.asarray(probs, dtype=np.float64), 1e-6, 1.0 - 1e-6)
    logits = np.log(probs / (1.0 - probs))
    return pd.DataFrame([
        {
            "sha256": str(r["sha256"]).lower(),
            "y_true": int(r["label"]),
            "raw_logit_diff": float(lg),
            "y_prob": float(p),
            "y_pred": int(p >= 0.5),
            "architecture": str(r["architecture"]),
            "family": str(r.get("family", "")),
            "group_id": str(r.get("group_id", "")),
            "num_nodes": int(nn),
        }
        for r, p, lg, nn in zip(recs, probs, logits, num_nodes)
    ])


def summarize_eval_predictions(split_dfs: Dict[str, pd.DataFrame], meta_df: pd.DataFrame) -> Dict[str, Any]:
    """Compute standardized benchmark metrics across canonical_test, holdouts, and sealed."""
    row: Dict[str, Any] = {}
    te = split_dfs["canonical_test"].copy()
    te["sha256"] = te["sha256"].str.lower()
    te = te.merge(meta_df[["sha256", "linker_bucket"]], on="sha256", how="left")
    m_te = tp3.compute_sliced_metrics(te)
    ov = m_te["overall"]
    row["test_auc"] = round(float(ov["roc_auc"]), 4)
    row["test_acc"] = round(float(ov["accuracy"]), 4)
    row["test_bacc"] = round(float(ov["balanced_accuracy"]), 4)
    row["test_tpr"] = round(float(ov["tpr"]), 4)
    row["test_fpr"] = round(float(ov["fpr"]), 4)
    row["test_x86_auc"] = round(float(m_te["x86"]["roc_auc"]), 4)
    row["test_x64_auc"] = round(float(m_te["x64"]["roc_auc"]), 4)

    old = te[te["linker_bucket"] == "older_or_other"]
    if len(old) and old["y_true"].nunique() == 2:
        row["older_auc"] = round(float(roc_auc_score(old["y_true"], old["y_prob"])), 4)
        old_b = old[old["y_true"] == 0]
        row["older_ben_fpr"] = round(float((old_b["y_pred"] == 1).mean()), 4) if len(old_b) else None
    big = te[te["num_nodes"] > 20000]
    if len(big) and big["y_true"].nunique() == 2:
        row["gt20k_auc"] = round(float(roc_auc_score(big["y_true"], big["y_prob"])), 4)

    for sp in ("holdout_x64_benign_fpr", "holdout_v2_third_party", "holdout_v3_toolchain", "holdout_v4_third_party"):
        hs = split_dfs[sp]
        row[f"{sp}_fpr"] = round(float((hs["y_pred"] == 1).mean()), 4)
        row[f"{sp}_fp"] = f"{int((hs['y_pred']==1).sum())}/{len(hs)}"

    sl = split_dfs["sealed"]
    row["sealed_auc"] = round(float(roc_auc_score(sl["y_true"], sl["y_prob"])), 4)
    sl_b = sl[sl["y_true"] == 0]
    sl_m = sl[sl["y_true"] == 1]
    row["sealed_ben_fpr"] = round(float((sl_b["y_pred"] == 1).mean()), 4)
    row["sealed_mal_tpr"] = round(float((sl_m["y_pred"] == 1).mean()), 4)
    return row


def _load_v5_reference(outputs_dir: Path) -> Dict[str, pd.DataFrame]:
    mapping = {
        "canonical_test": "canonical_test_predictions_v3_seed43.csv",
        "holdout_x64_benign_fpr": "canonical_holdout_x64_predictions_v3_seed43.csv",
        "holdout_v2_third_party": "canonical_holdout_v2_third_party_predictions_v3_seed43.csv",
        "holdout_v3_toolchain": "canonical_holdout_v3_toolchain_predictions_seed43.csv",
        "holdout_v4_third_party": "canonical_holdout_v4_third_party_predictions_seed43.csv",
        "sealed": "canonical_sealed_predictions_v3_seed43.csv",
    }
    return {k: pd.read_csv(outputs_dir / fn) for k, fn in mapping.items()}


def _linker_bucket(df: pd.DataFrame) -> pd.Series:
    lv = df["linker_ver"].astype(str)
    has_rich = df["has_rich_header"].fillna(False).astype(bool)
    is_14x = has_rich & lv.str.match(r"^(14\.|19\.)")
    return pd.Series(np.where(is_14x, "14.x", "older_or_other"), index=df.index)


def run_benchmark(seed: int = 43, cap_ms_os: int = 280, epochs: int = 20, batch_size: int = 8) -> List[Dict[str, Any]]:
    tv5._bind_v5_stage1_dir()
    tv4._set_seed(seed) if hasattr(tv4, "_set_seed") else tp3._set_seed(seed)
    tp3._set_seed(seed)

    splits_df = pd.read_csv(tv5.SPLITS_V5)
    splits_df["sha256"] = splits_df["sha256"].str.lower()
    valid = tv4._assert_v4_protocol_and_quarantine(splits_df)
    valid["linker_bucket"] = _linker_bucket(valid)

    tr_recs = valid[valid["split"] == "train"].to_dict(orient="records")
    va_recs = valid[valid["split"] == "val"].to_dict(orient="records")
    split_recs: Dict[str, List[Dict[str, Any]]] = {
        "canonical_test": valid[valid["split"] == "test"].to_dict(orient="records"),
        "holdout_x64_benign_fpr": valid[valid["split"] == "holdout_x64_benign_fpr"].to_dict(orient="records"),
        "holdout_v2_third_party": valid[valid["split"] == "holdout_v2_third_party"].to_dict(orient="records"),
        "holdout_v3_toolchain": valid[valid["split"] == "holdout_v3_toolchain"].to_dict(orient="records"),
        "holdout_v4_third_party": valid[valid["split"] == "holdout_v4_third_party"].to_dict(orient="records"),
        "sealed": valid[valid["split"].isin(["sealed_benign", "sealed_malware"])].to_dict(orient="records"),
    }

    tr_capped = tv4.cap_ms_os_recs(tr_recs, cap_ms_os, seed=42)
    tr_capped = tp3._cap_cobaltstrike_recs(tr_capped, 60, seed=seed)
    cell_w = tp3._compute_cell_weights_recs(tr_capped)
    svd = joblib.load(tv5.SVD_V5_PATH)
    device = torch.device("cpu")

    # 1. Tabular baselines
    X_tr_st, X_tr_p88, _ = _extract_tabular_features(tr_capped, tv5.STAGE2_V5_DIR, svd)
    X_va_st, X_va_p88, _ = _extract_tabular_features(va_recs, tv5.STAGE2_V5_DIR, svd)
    y_tr = np.asarray([int(r["label"]) for r in tr_capped], dtype=np.int64)
    sw_tr = np.asarray([cell_w[(str(r["architecture"]), int(r["label"]))] for r in tr_capped], dtype=np.float32)

    eval_cache_tab = {sp: _extract_tabular_features(recs, tv5.STAGE2_V5_DIR, svd) for sp, recs in split_recs.items()}

    results: List[Dict[str, Any]] = []

    for name, X_tr_use in (
        ("gbdt_cfg_stats", X_tr_st),
        ("gbdt_stats_plus_pool44", np.hstack([X_tr_st, X_tr_p88])),
    ):
        t0 = time.perf_counter()
        clf = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.05, random_state=seed)
        clf.fit(X_tr_use, y_tr, sample_weight=sw_tr)
        preds = {}
        for sp, recs in split_recs.items():
            Xs, Xp, nn_arr = eval_cache_tab[sp]
            X_ev = Xs if name == "gbdt_cfg_stats" else np.hstack([Xs, Xp])
            preds[sp] = _pred_df_from_probs(recs, clf.predict_proba(X_ev)[:, 1], nn_arr)
        row = {"model": name, "family": "Tabular GBDT", "params": 0, "train_time_s": round(time.perf_counter() - t0, 2)}
        row.update(summarize_eval_predictions(preds, valid))
        results.append(row)
        print(f"[{name}] TestAUC={row['test_auc']} SealedAUC={row['sealed_auc']} ({row['train_time_s']}s)", flush=True)

    # PoolMLP (no message passing)
    t0 = time.perf_counter()
    tp3._set_seed(seed)
    mlp = PoolMLP(in_dim=88, hidden=64)
    opt = torch.optim.AdamW(mlp.parameters(), lr=1e-3, weight_decay=1e-4)
    xt_tr = torch.from_numpy(X_tr_p88)
    yt_tr = torch.from_numpy(y_tr)
    wt_tr = torch.from_numpy(sw_tr)
    xt_va = torch.from_numpy(X_va_p88)
    yt_va = np.asarray([int(r["label"]) for r in va_recs])
    best_b, best_w = -1.0, None
    for _ in range(40):
        mlp.train()
        opt.zero_grad()
        loss = (F.cross_entropy(mlp(xt_tr), yt_tr, reduction="none") * wt_tr).mean()
        loss.backward()
        opt.step()
        mlp.eval()
        with torch.no_grad():
            vb = float(balanced_accuracy_score(yt_va, mlp(xt_va).argmax(dim=1).numpy()))
        if vb > best_b:
            best_b, best_w = vb, copy.deepcopy(mlp.state_dict())
    if best_w is not None:
        mlp.load_state_dict(best_w)
    mlp.eval()
    preds_mlp = {}
    with torch.no_grad():
        for sp, recs in split_recs.items():
            _, Xp, nn_arr = eval_cache_tab[sp]
            probs = F.softmax(mlp(torch.from_numpy(Xp)), dim=1)[:, 1].numpy()
            preds_mlp[sp] = _pred_df_from_probs(recs, probs, nn_arr)
    row = {
        "model": "pool_mlp_no_mp",
        "family": "Non-GNN MLP",
        "params": sum(p.numel() for p in mlp.parameters()),
        "train_time_s": round(time.perf_counter() - t0, 2),
    }
    row.update(summarize_eval_predictions(preds_mlp, valid))
    results.append(row)
    print(f"[pool_mlp_no_mp] TestAUC={row['test_auc']} SealedAUC={row['sealed_auc']} ({row['train_time_s']}s)", flush=True)

    # 2. Public GNN architectures on the exact same PyG loaders
    train_ds = tp3.GraphDiskDataset(tr_capped, tv5.STAGE2_V5_DIR, svd=svd, weights_map=cell_w)
    val_ds = tp3.GraphDiskDataset(va_recs, tv5.STAGE2_V5_DIR, svd=svd)
    train_loader = DataLoader(train_ds, batch_size=batch_size, shuffle=True, num_workers=0)
    val_loader = DataLoader(val_ds, batch_size=batch_size, shuffle=False, num_workers=0)
    eval_loaders = {
        sp: DataLoader(tp3.GraphDiskDataset(recs, tv5.STAGE2_V5_DIR, svd=svd), batch_size=batch_size, shuffle=False, num_workers=0)
        for sp, recs in split_recs.items()
    }

    for gnn_name, label in (
        ("gcn", "Public GNN (Kipf & Welling)"),
        ("gin", "Public GNN (Xu et al. / MalNet)"),
        ("gat", "Public GNN (Velickovic et al.)"),
        ("vanilla_sage", "Public GNN (2-layer GraphSAGE)"),
    ):
        print(f"\n=== Training {gnn_name} (seed={seed}, epochs={epochs}) ===", flush=True)
        t0 = time.perf_counter()
        tp3._set_seed(seed)
        model = build_gnn_baseline(gnn_name, in_channels=44, hidden_channels=64)
        model, scaler, info = _train_gnn_model(
            model, train_loader, val_loader,
            epochs=epochs, lr=1e-3, batch_size=batch_size, grad_accum=4, patience=6, device=device,
        )
        preds = {sp: tp3.predict_loader(model, scaler, ld, device) for sp, ld in eval_loaders.items()}
        row = {
            "model": gnn_name,
            "family": label,
            "params": sum(p.numel() for p in model.parameters()),
            "train_time_s": round(time.perf_counter() - t0, 1),
            **info,
        }
        row.update(summarize_eval_predictions(preds, valid))
        results.append(row)
        print(f"[{gnn_name}] TestAUC={row['test_auc']} SealedAUC={row['sealed_auc']} SealedBenFPR={row['sealed_ben_fpr']} SealedMalTPR={row['sealed_mal_tpr']}", flush=True)

    # 3. Existing GraphShield v5 Fold-0 Seed-43 reference
    from src.models.improved_graphsage import ImprovedGraphShield
    v5_preds = _load_v5_reference(tv5.OUTPUTS_V5_DIR)
    v5_params = sum(p.numel() for p in ImprovedGraphShield(44, 64, 2, 3, 0.5).parameters())
    v5_row = {"model": "graphshield_v5", "family": "Ours (ImprovedGraphShield)", "params": v5_params, "train_time_s": None}
    v5_row.update(summarize_eval_predictions(v5_preds, valid))
    results.append(v5_row)

    out_json = tv5.OUTPUTS_V5_DIR / f"public_benchmark_fold0_seed{seed}.json"
    out_csv = tv5.OUTPUTS_V5_DIR / f"public_benchmark_fold0_seed{seed}.csv"
    out_json.write_text(json.dumps({"seed": seed, "cap_ms_os": cap_ms_os, "results": results}, indent=2), encoding="utf-8")
    pd.DataFrame(results).to_csv(out_csv, index=False)
    print(f"\n[Saved] {out_csv} and {out_json}", flush=True)
    return results


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--seed", type=int, default=43)
    p.add_argument("--cap-ms-os", type=int, default=280)
    p.add_argument("--epochs", type=int, default=20)
    p.add_argument("--batch-size", type=int, default=8)
    args = p.parse_args()
    run_benchmark(seed=args.seed, cap_ms_os=args.cap_ms_os, epochs=args.epochs, batch_size=args.batch_size)
