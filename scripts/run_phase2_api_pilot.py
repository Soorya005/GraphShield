"""
Phase 2 API-Semantic Pilot: 3-way Fold-0 Seed-43 ablation on protocol_splits_v4.csv.

Strict apples-to-apples comparison on Fold 0 (seed=43, cap_ms_os=280):
  Arm 1: API-only baselines (LogisticRegression & 2-layer MLP on 19-dim graph API vector)
  Arm 2: Existing v4 Fold-0 CFG-only baseline (read from outputs_v4/*_seed43.csv)
  Arm 3: CFG + API-Semantic GNN (62-dim node features + 19-dim late-fusion MLP)

Leaves protocol_splits_v4.csv, stage1_cache_v4, models_v4, and holdouts strictly read-only.
"""

from __future__ import annotations

import argparse
import copy
import json
import shutil
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.nn.functional as F
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import balanced_accuracy_score, roc_auc_score
from torch_geometric.data import Data
from torch_geometric.loader import DataLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.build_graph_features_v3 as bgf  # noqa: E402
import scripts.train_production_v3 as tp3  # noqa: E402
from scripts.train_v4_uniform import (  # noqa: E402
    COHORT_SUBDIRS,
    SPLITS_V4,
    STAGE1_V4_DIR,
    SVD_V4_PATH,
    VALID_STATUSES,
    _assert_v4_protocol_and_quarantine,
    cap_ms_os_recs,
)
from src.features.api_ontology import (  # noqa: E402
    GRAPH_API_DIM,
    NUM_API_BUCKETS,
    extract_cfg_api_features,
)
from src.models.improved_graphsage import ImprovedGraphShield  # noqa: E402

DATA_V3 = PROJECT_ROOT / "data_v3"
CFGS_V3_ROOT = DATA_V3 / "processed" / "cfgs_v3_uniform"
API_CACHE_DIR = DATA_V3 / "api_cache_v4"
OUT_PILOT_DIR = PROJECT_ROOT / "outputs_v4_api_pilot"


def _api_worker(task: Tuple[str, str, str]) -> str:
    sha, cfg_p_s, out_p_s = task
    out_p = Path(out_p_s)
    if out_p.exists():
        return sha
    d = json.loads(Path(cfg_p_s).read_text(encoding="utf-8"))
    h_idx, b_ids, gvec = extract_cfg_api_features(d.get("nodes", []))
    np.savez_compressed(out_p, hooked_idx=h_idx, bucket_ids=b_ids, graph_vec=gvec)
    return sha


def build_api_cache(valid_df: pd.DataFrame, workers: int = 4) -> None:
    API_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    tasks = []
    for r in valid_df.itertuples(index=False):
        sha = str(r.sha256).lower()
        out_p = API_CACHE_DIR / f"{sha}.npz"
        if not out_p.exists():
            cfg_p = CFGS_V3_ROOT / COHORT_SUBDIRS[str(r.v3_cohort)] / f"{sha}_cfg.json"
            tasks.append((sha, str(cfg_p), str(out_p)))
    print(f"[ApiCache-v4] Cached={len(valid_df) - len(tasks)} | Missing={len(tasks)}", flush=True)
    if not tasks:
        return
    t0 = time.perf_counter()
    with ProcessPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(_api_worker, t) for t in tasks]
        for i, fut in enumerate(as_completed(futs), 1):
            fut.result()
            if i % 500 == 0 or i == len(tasks):
                print(f"  [ApiCache-v4] {i}/{len(tasks)} ({time.perf_counter() - t0:.1f}s)", flush=True)


class APIGraphShield(nn.Module):
    """ImprovedGraphShield (62-dim CFG+API node input) fused with 19-dim graph capability summary."""

    def __init__(
        self,
        in_channels: int = 44 + NUM_API_BUCKETS,
        api_dim: int = GRAPH_API_DIM,
        hidden_channels: int = 64,
        api_hidden: int = 32,
        num_layers: int = 3,
        dropout: float = 0.5,
    ):
        super().__init__()
        self.encoder = ImprovedGraphShield(
            in_channels=in_channels,
            hidden_channels=hidden_channels,
            num_classes=2,
            num_layers=num_layers,
            dropout=dropout,
        )
        self.api_proj = nn.Sequential(
            nn.Linear(api_dim, api_hidden),
            nn.LayerNorm(api_hidden),
            nn.ReLU(),
        )
        fused_dim = hidden_channels * 3 + api_hidden
        self.fused_classifier = nn.Sequential(
            nn.LayerNorm(fused_dim),
            nn.Linear(fused_dim, hidden_channels),
            nn.ReLU(),
            nn.Dropout(p=dropout),
            nn.Linear(hidden_channels, 2),
        )

    def forward(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor,
        batch: torch.Tensor,
        api_summary: torch.Tensor,
    ) -> torch.Tensor:
        g_emb = self.encoder.get_embeddings(x, edge_index, batch)
        a_emb = self.api_proj(api_summary)
        return self.fused_classifier(torch.cat([g_emb, a_emb], dim=-1))


class APIGraphDiskDataset:
    """Disk-cached dataset combining Stage-1 NPZ + SVD + 18-bucket node tags + 19-dim graph summary."""

    def __init__(
        self,
        records: List[Dict[str, Any]],
        cache_dir: Path,
        svd: Any,
        weights_map: Optional[Dict[Tuple[str, int], float]] = None,
    ):
        self.records = [
            r for r in records
            if (STAGE1_V4_DIR / f"{str(r['sha256']).lower()}.npz").exists()
            and (API_CACHE_DIR / f"{str(r['sha256']).lower()}.npz").exists()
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
        pt_p = self.cache_dir / f"{sha}.pt"
        if pt_p.exists():
            data: Data = torch.load(pt_p, map_location="cpu", weights_only=False)
        else:
            sf, tok_csr, ei = bgf._load_stage1_csr(STAGE1_V4_DIR / f"{sha}.npz")
            svd_f = self.svd.transform(tok_csr).astype(np.float32)
            api_z = np.load(API_CACHE_DIR / f"{sha}.npz")
            node_api = np.zeros((sf.shape[0], NUM_API_BUCKETS), dtype=np.float32)
            h_idx = api_z["hooked_idx"]
            b_ids = api_z["bucket_ids"]
            if len(h_idx):
                valid_m = h_idx < sf.shape[0]
                node_api[h_idx[valid_m], b_ids[valid_m]] = 1.0
            x_62 = np.hstack([sf, svd_f, node_api]).astype(np.float32, copy=False)
            gvec = api_z["graph_vec"].astype(np.float32, copy=False)
            data = Data(
                x=torch.from_numpy(x_62),
                edge_index=torch.from_numpy(ei.astype(np.int64)),
                api_summary=torch.from_numpy(gvec).unsqueeze(0),
                y=torch.tensor([int(rec["label"])], dtype=torch.long),
                sha256=sha,
                architecture=str(rec["architecture"]),
                family=str(rec["family"]),
            )
            torch.save(data, pt_p)
        w = float(self.weights_map.get((str(rec["architecture"]), int(rec["label"])), 1.0))
        data.sample_weight = torch.tensor([w], dtype=torch.float32)
        return data


def _load_api_matrix(records: List[Dict[str, Any]]) -> Tuple[np.ndarray, np.ndarray, List[Dict[str, Any]]]:
    xs, ys, kept = [], [], []
    for r in records:
        p = API_CACHE_DIR / f"{str(r['sha256']).lower()}.npz"
        if not p.exists():
            continue
        xs.append(np.load(p)["graph_vec"].astype(np.float32))
        ys.append(int(r["label"]))
        kept.append(r)
    return np.vstack(xs), np.asarray(ys, dtype=np.int64), kept


def _run_api_only_arm(
    tr_r: List[Dict[str, Any]],
    va_r: List[Dict[str, Any]],
    eval_sets: Dict[str, List[Dict[str, Any]]],
    weights_map: Dict[Tuple[str, int], float],
    seed: int = 43,
) -> Dict[str, Any]:
    X_tr, y_tr, r_tr = _load_api_matrix(tr_r)
    X_va, y_va, _ = _load_api_matrix(va_r)
    sw = np.array([weights_map[(str(r["architecture"]), int(r["label"]))] for r in r_tr], dtype=np.float64)

    lr = LogisticRegression(C=1.0, max_iter=1000, random_state=seed)
    lr.fit(X_tr, y_tr, sample_weight=sw)
    val_bacc_lr = balanced_accuracy_score(y_va, lr.predict(X_va))

    torch.manual_seed(seed)
    mlp = nn.Sequential(nn.Linear(GRAPH_API_DIM, 32), nn.ReLU(), nn.Dropout(0.3), nn.Linear(32, 2))
    opt = torch.optim.AdamW(mlp.parameters(), lr=3e-3, weight_decay=1e-4)
    crit = nn.CrossEntropyLoss(reduction="none")
    xt, yt, wt = torch.from_numpy(X_tr), torch.from_numpy(y_tr), torch.from_numpy(sw.astype(np.float32))
    xv = torch.from_numpy(X_va)
    best_b, best_w = -1.0, None
    for _ in range(150):
        mlp.train()
        opt.zero_grad()
        loss = (crit(mlp(xt), yt) * wt).mean()
        loss.backward()
        opt.step()
        mlp.eval()
        with torch.no_grad():
            vb = balanced_accuracy_score(y_va, mlp(xv).argmax(1).numpy())
        if vb > best_b:
            best_b, best_w = vb, copy.deepcopy(mlp.state_dict())
    mlp.load_state_dict(best_w)
    mlp.eval()

    results = {"val_bacc_lr": float(val_bacc_lr), "val_bacc_mlp": float(best_b)}
    for name, recs in eval_sets.items():
        X_ev, y_ev, r_ev = _load_api_matrix(recs)
        p_lr = lr.predict_proba(X_ev)[:, 1]
        with torch.no_grad():
            p_mlp = F.softmax(mlp(torch.from_numpy(X_ev)), dim=1)[:, 1].numpy()
        for tag, probs in (("api_lr", p_lr), ("api_mlp", p_mlp)):
            df = pd.DataFrame({
                "sha256": [str(r["sha256"]).lower() for r in r_ev],
                "y_true": y_ev,
                "y_prob": probs,
                "y_pred": (probs >= 0.5).astype(int),
                "architecture": [str(r["architecture"]) for r in r_ev],
                "family": [str(r["family"]) for r in r_ev],
            })
            df.to_csv(OUT_PILOT_DIR / f"{tag}_{name}_seed{seed}.csv", index=False)
            results.setdefault(tag, {})[name] = _summarize_df(df)
    return results


def _predict_api_gnn(
    model: nn.Module,
    scaler: tp3.TemperatureScaler,
    recs: List[Dict[str, Any]],
    cache_dir: Path,
    svd: Any,
    device: torch.device,
    node_only: bool = False,
) -> pd.DataFrame:
    ds = APIGraphDiskDataset(recs, cache_dir, svd)
    loader = DataLoader(ds, batch_size=8, shuffle=False, num_workers=0)
    model.eval()
    rows = []
    with torch.no_grad():
        for b in loader:
            b = b.to(device)
            raw = model(b.x, b.edge_index, b.batch) if node_only else model(b.x, b.edge_index, b.batch, b.api_summary)
            probs = F.softmax(scaler(raw), dim=1)[:, 1].cpu().numpy()
            ptr = b.ptr.cpu().numpy()
            for i in range(len(probs)):
                rows.append({
                    "sha256": str(b.sha256[i]),
                    "y_true": int(b.y[i]),
                    "y_prob": float(probs[i]),
                    "y_pred": int(probs[i] >= 0.5),
                    "architecture": str(b.architecture[i]),
                    "family": str(b.family[i]),
                    "num_nodes": int(ptr[i + 1] - ptr[i]),
                })
    return pd.DataFrame(rows)


def _summarize_df(df: pd.DataFrame) -> Dict[str, Any]:
    y, p, pr = df["y_true"].to_numpy(), df["y_prob"].to_numpy(), df["y_pred"].to_numpy()
    out: Dict[str, Any] = {"n": int(len(df)), "fpr_p05": float((pr[y == 0] == 1).mean()) if (y == 0).any() else None}
    if (y == 1).any():
        out["tpr_p05"] = float((pr[y == 1] == 1).mean())
    if (y == 0).any() and (y == 1).any():
        out["auc"] = float(roc_auc_score(y, p))
        out["acc"] = float((pr == y).mean())
        out["bacc"] = float(balanced_accuracy_score(y, pr))
        for a in ("x86", "x64"):
            s = df[df["architecture"] == a]
            if s["y_true"].nunique() == 2:
                out[f"{a}_auc"] = float(roc_auc_score(s["y_true"], s["y_prob"]))
                out[f"{a}_tpr"] = float((s.loc[s["y_true"] == 1, "y_pred"] == 1).mean())
                out[f"{a}_fpr"] = float((s.loc[s["y_true"] == 0, "y_pred"] == 1).mean())
    return out


def run_pilot(
    seed: int = 43,
    epochs: int = 20,
    cap_ms_os: int = 280,
    workers: int = 4,
    node_only: bool = False,
) -> None:
    tp3._set_seed(seed)
    bgf.STAGE1_DIR = STAGE1_V4_DIR
    tp3.STAGE1_DIR = STAGE1_V4_DIR
    OUT_PILOT_DIR.mkdir(parents=True, exist_ok=True)

    splits_df = pd.read_csv(SPLITS_V4)
    splits_df["sha256"] = splits_df["sha256"].str.lower()
    valid_df = _assert_v4_protocol_and_quarantine(splits_df)
    build_api_cache(valid_df, workers=workers)

    recs = valid_df.to_dict(orient="records")
    tr_r = cap_ms_os_recs(tp3._cap_cobaltstrike_recs([r for r in recs if r["split"] == "train"], 60, 42), cap_ms_os, seed=42)
    va_r = [r for r in recs if r["split"] == "val"]
    te_r = [r for r in recs if r["split"] == "test"]
    tp3._assert_quarantine_recs(splits_df, tr_r, va_r, te_r, include_legacy=False)

    eval_sets = {
        "test": te_r,
        "holdout_x64": [r for r in recs if r["split"] == "holdout_x64_benign_fpr"],
        "holdout_v2": [r for r in recs if r["split"] == "holdout_v2_third_party"],
        "holdout_v3": [r for r in recs if r["split"] == "holdout_v3_toolchain"],
        "holdout_v4": [r for r in recs if r["split"] == "holdout_v4_third_party"],
        "sealed": [r for r in recs if r["split"] in ("sealed_benign", "sealed_malware")],
    }
    w_map = tp3._compute_cell_weights_recs(tr_r)

    api_only_res = None
    if not node_only:
        print(f"\n=== Arm 1: API-only Baseline (train={len(tr_r)}, val={len(va_r)}, test={len(te_r)}) ===", flush=True)
        api_only_res = _run_api_only_arm(tr_r, va_r, eval_sets, w_map, seed=seed)

    arm_lbl = "Arm 4: Node-Only 62-dim ImprovedGraphShield" if node_only else "Arm 3: CFG + API-Semantic APIGraphShield"
    print(f"\n=== {arm_lbl} (Fold 0, seed {seed}) ===", flush=True)
    svd = joblib.load(SVD_V4_PATH)
    tmp_cache = DATA_V3 / f"_tmp_api_pilot_f0_s{seed}_{'node62' if node_only else 'fused'}"
    tr_ds = APIGraphDiskDataset(tr_r, tmp_cache, svd, weights_map=w_map)
    va_ds = APIGraphDiskDataset(va_r, tmp_cache, svd)
    tr_loader = DataLoader(tr_ds, batch_size=8, shuffle=True, num_workers=0)
    va_loader = DataLoader(va_ds, batch_size=8, shuffle=False, num_workers=0)

    device = torch.device("cpu")
    if node_only:
        model: nn.Module = ImprovedGraphShield(
            in_channels=44 + NUM_API_BUCKETS, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5
        ).to(device)
    else:
        model = APIGraphShield().to(device)
    opt = torch.optim.AdamW(model.parameters(), lr=1e-3, weight_decay=1e-4)
    crit = nn.CrossEntropyLoss(reduction="none")
    sched = torch.optim.lr_scheduler.SequentialLR(
        opt,
        [torch.optim.lr_scheduler.LinearLR(opt, 0.1, total_iters=3),
         torch.optim.lr_scheduler.CosineAnnealingLR(opt, max(1, epochs - 3), eta_min=1e-5)],
        milestones=[3],
    )

    best_bacc, best_w, no_imp = -1.0, None, 0
    for ep in range(1, epochs + 1):
        t0 = time.perf_counter()
        model.train()
        opt.zero_grad()
        tot_loss, nb = 0.0, 0
        for step, b in enumerate(tr_loader, 1):
            b = b.to(device)
            x = b.x.clone()
            mask = torch.rand(x.size(0)) < 0.05
            x[mask] = 0.0
            x[:, :12] += torch.randn_like(x[:, :12]) * 0.01
            keep_e = torch.rand(b.edge_index.size(1)) >= 0.10
            ei = b.edge_index[:, keep_e]
            out = model(x, ei, b.batch) if node_only else model(x, ei, b.batch, b.api_summary)
            loss = (crit(out, b.y) * b.sample_weight.view(-1)).mean()
            (loss / 4.0).backward()
            if step % 4 == 0 or step == len(tr_loader):
                torch.nn.utils.clip_grad_norm_(model.parameters(), 2.0)
                opt.step()
                opt.zero_grad()
            tot_loss += float(loss.item())
            nb += 1
        sched.step()

        model.eval()
        ys, ps = [], []
        with torch.no_grad():
            for b in va_loader:
                b = b.to(device)
                ps.append((model(b.x, b.edge_index, b.batch) if node_only else model(b.x, b.edge_index, b.batch, b.api_summary)).argmax(1).cpu().numpy())
                ys.append(b.y.cpu().numpy())
        vb = float(balanced_accuracy_score(np.concatenate(ys), np.concatenate(ps)))
        if vb > best_bacc:
            best_bacc, best_w, no_imp = vb, copy.deepcopy(model.state_dict()), 0
        else:
            no_imp += 1
        print(f"  Ep {ep:2d}/{epochs} | Loss={tot_loss / max(1, nb):.4f} | ValBAcc={vb * 100:.2f}% | Best={best_bacc * 100:.2f}% ({time.perf_counter() - t0:.1f}s)", flush=True)
        if ep >= 8 and no_imp >= 6:
            break

    model.load_state_dict(best_w)
    model.eval()
    vl, vy = [], []
    with torch.no_grad():
        for b in va_loader:
            b = b.to(device)
            vl.append((model(b.x, b.edge_index, b.batch) if node_only else model(b.x, b.edge_index, b.batch, b.api_summary)).cpu())
            vy.append(b.y.cpu())
    scaler = tp3.TemperatureScaler().to(device)
    scaler.fit(torch.cat(vl), torch.cat(vy))

    gnn_res = {"val_bacc": float(best_bacc)}
    prefix = "api_node62" if node_only else "api_gnn"
    for name, sub_r in eval_sets.items():
        df_ev = _predict_api_gnn(model, scaler, sub_r, tmp_cache, svd, device, node_only=node_only)
        df_ev.to_csv(OUT_PILOT_DIR / f"{prefix}_{name}_seed{seed}.csv", index=False)
        gnn_res[name] = _summarize_df(df_ev)

    shutil.rmtree(tmp_cache, ignore_errors=True)
    if node_only:
        summary = {"seed": seed, "cap_ms_os": cap_ms_os, "node_only_62": gnn_res}
        out_json = OUT_PILOT_DIR / f"phase2_api_node62_seed{seed}.json"
    else:
        summary = {"seed": seed, "cap_ms_os": cap_ms_os, "arm1_api_only": api_only_res, "arm3_api_gnn": gnn_res}
        out_json = OUT_PILOT_DIR / f"phase2_api_pilot_seed{seed}.json"
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\n[Done] Phase 2 Pilot ({prefix}) Summary -> {out_json}\n" + json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--seed", type=int, default=43)
    p.add_argument("--epochs", type=int, default=20)
    p.add_argument("--cap-ms-os", type=int, default=280)
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--node-only", action="store_true")
    args = p.parse_args()
    run_pilot(seed=args.seed, epochs=args.epochs, cap_ms_os=args.cap_ms_os, workers=args.workers, node_only=args.node_only)
