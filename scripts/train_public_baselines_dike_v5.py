"""Train and save public baseline models on the frozen GraphShield v5 splits.

This reuses the exact protocol/feature pipeline from
``scripts/benchmark_public_models_v5.py`` (seed 43, cap_ms_os=280,
CobaltStrike cap=60, arch x label cell weights) and persists checkpoints so the
same trained baselines can be evaluated on the external DikeDataset graphs.

Saved artifacts (under outputs_v5_public_eval/baseline_models/):
  gbdt_cfg_stats.joblib, gbdt_stats_plus_pool44.joblib
  pool_mlp_no_mp.pt
  gcn.pt, gin.pt, gat.pt, vanilla_sage.pt
  train_metadata.json

The WSL copy of data_v3 holds the heavy v5 stage caches; this script binds the
stage directories to /home/sungod/graphshield_v3/data_v3 without modifying the
project's data_v3 folder.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn.functional as F
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import balanced_accuracy_score
from torch_geometric.loader import DataLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))
sys.path.insert(0, str(PROJECT_ROOT))

import scripts.build_graph_features_v3 as bgf  # noqa: E402
import scripts.benchmark_public_models_v5 as bpm  # noqa: E402
import scripts.train_production_v3 as tp3  # noqa: E402
import scripts.train_v4_uniform as tv4  # noqa: E402
import scripts.train_v5_uniform as tv5  # noqa: E402

WSL_DATA_V3 = Path("/home/sungod/graphshield_v3/data_v3")
DEFAULT_OUT_DIR = PROJECT_ROOT / "outputs_v5_public_eval" / "baseline_models"
ALL_MODELS = ("gbdt_cfg_stats", "gbdt_stats_plus_pool44", "pool_mlp_no_mp", "gcn", "gin", "gat", "vanilla_sage")


def _bind_stage_paths() -> None:
    """Bind read-only WSL stage caches and build a writable stage2 overlay.

    The WSL ``stage2_cache_v5`` copy has fewer files than stage1; GraphDiskDataset
    builds missing stage-2 graphs from stage1 and writes them into its cache dir.
    A symlink overlay avoids writing anything into the existing cache copy.
    """
    stage1 = WSL_DATA_V3 / "stage1_cache_v5"
    stage2_src = WSL_DATA_V3 / "stage2_cache_v5"
    overlay = Path("/home/sungod/v5_public_eval/dikedataset/processed/stage2_cache_v5_train_overlay")
    overlay.mkdir(parents=True, exist_ok=True)
    for src in stage2_src.glob("*.pt"):
        dst = overlay / src.name
        if not dst.exists():
            try:
                dst.symlink_to(src)
            except OSError:
                pass
    tv5.STAGE1_V5_DIR = stage1
    tv5.STAGE2_V5_DIR = overlay
    bgf.STAGE1_DIR = stage1
    tp3.STAGE1_DIR = stage1
    tv4.STAGE1_V4_DIR = WSL_DATA_V3 / "stage1_cache_v4"
    tv4.STAGE2_V4_DIR = overlay


def _materialize_stage2(records: List[Dict[str, Any]], svd: Any, overlay: Path) -> None:
    """Build any missing stage-2 .pt files into the writable overlay once."""
    overlay.mkdir(parents=True, exist_ok=True)
    seen = set()
    missing: List[Dict[str, Any]] = []
    for rec in records:
        sha = str(rec["sha256"]).lower()
        if sha in seen:
            continue
        seen.add(sha)
        if not (overlay / f"{sha}.pt").exists():
            missing.append(rec)
    if not missing:
        print(f"[Baseline] Stage2 overlay complete ({len(seen)} records).", flush=True)
        return
    print(f"[Baseline] Materializing {len(missing)} missing stage2 graphs -> {overlay}", flush=True)
    t0 = time.perf_counter()
    built = 0
    for i, rec in enumerate(missing, 1):
        sha = str(rec["sha256"]).lower()
        data = bgf.build_pyg_data_single(rec, svd)
        if data is None:
            continue
        tmp = overlay / f"{sha}.pt.tmp"
        torch.save(data, tmp)
        tmp.replace(overlay / f"{sha}.pt")
        built += 1
        if i % 50 == 0 or i == len(missing):
            print(f"  [Stage2 overlay] {i}/{len(missing)} built ({time.perf_counter()-t0:.1f}s)", flush=True)
    print(f"[Baseline] Stage2 overlay ready: built={built}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--models", default=",".join(ALL_MODELS))
    parser.add_argument("--seed", type=int, default=43)
    parser.add_argument("--cap-ms-os", type=int, default=280)
    parser.add_argument("--epochs", type=int, default=20)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    models = [m.strip() for m in args.models.split(",") if m.strip()]
    bad = [m for m in models if m not in ALL_MODELS]
    if bad:
        raise SystemExit(f"Unknown models: {bad}; valid={ALL_MODELS}")

    _bind_stage_paths()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    tp3._set_seed(args.seed)

    splits_df = pd.read_csv(tv5.SPLITS_V5)
    splits_df["sha256"] = splits_df["sha256"].str.lower()
    valid = tv4._assert_v4_protocol_and_quarantine(splits_df)
    tr_recs = valid[valid["split"] == "train"].to_dict(orient="records")
    va_recs = valid[valid["split"] == "val"].to_dict(orient="records")
    tr_capped = tv4.cap_ms_os_recs(tr_recs, args.cap_ms_os, seed=42)
    tr_capped = tp3._cap_cobaltstrike_recs(tr_capped, 60, seed=args.seed)
    cell_w = tp3._compute_cell_weights_recs(tr_capped)
    svd = joblib.load(tv5.SVD_V5_PATH)
    _materialize_stage2(tr_capped + va_recs, svd, tv5.STAGE2_V5_DIR)
    device = torch.device("cpu")

    meta_path = args.out_dir / "train_metadata.json"
    if meta_path.exists():
        metadata: Dict[str, Any] = json.loads(meta_path.read_text(encoding="utf-8"))
    else:
        metadata = {}
    metadata.update({
        "seed": args.seed,
        "cap_ms_os": args.cap_ms_os,
        "epochs": args.epochs,
        "batch_size": args.batch_size,
        "n_train_raw": len(tr_recs),
        "n_train_capped": len(tr_capped),
        "n_val": len(va_recs),
        "stage1_dir": str(tv5.STAGE1_V5_DIR),
        "stage2_dir": str(tv5.STAGE2_V5_DIR),
        "splits_csv": str(tv5.SPLITS_V5),
        "models": {},
    })

    # --- Tabular GBDT baselines -------------------------------------------------
    gbdt_names = [m for m in models if m.startswith("gbdt_")]
    if gbdt_names:
        X_tr_st, X_tr_p88, _ = bpm._extract_tabular_features(tr_capped, tv5.STAGE2_V5_DIR, svd)
        y_tr = np.asarray([int(r["label"]) for r in tr_capped], dtype=np.int64)
        sw_tr = np.asarray(
            [cell_w[(str(r["architecture"]), int(r["label"]))] for r in tr_capped], dtype=np.float32
        )
        for name in gbdt_names:
            ckpt = args.out_dir / f"{name}.joblib"
            if ckpt.exists() and not args.force:
                print(f"[Baseline] {name} already exists at {ckpt}; skipping.", flush=True)
                continue
            t0 = time.perf_counter()
            X_use = X_tr_st if name == "gbdt_cfg_stats" else np.hstack([X_tr_st, X_tr_p88])
            clf = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.05, random_state=args.seed)
            clf.fit(X_use, y_tr, sample_weight=sw_tr)
            joblib.dump(clf, ckpt)
            info = {"kind": "gbdt", "feature_set": name, "train_time_s": round(time.perf_counter() - t0, 2)}
            metadata["models"][name] = info
            print(f"[Baseline] Saved {name} ({info['train_time_s']}s)", flush=True)

    # --- PoolMLP (no message passing) ------------------------------------------
    if "pool_mlp_no_mp" in models:
        ckpt = args.out_dir / "pool_mlp_no_mp.pt"
        if ckpt.exists() and not args.force:
            print(f"[Baseline] pool_mlp_no_mp already exists at {ckpt}; skipping.", flush=True)
        else:
            X_tr_st, X_tr_p88, _ = bpm._extract_tabular_features(tr_capped, tv5.STAGE2_V5_DIR, svd)
            X_va_st, X_va_p88, _ = bpm._extract_tabular_features(va_recs, tv5.STAGE2_V5_DIR, svd)
            y_tr = np.asarray([int(r["label"]) for r in tr_capped], dtype=np.int64)
            sw_tr = np.asarray(
                [cell_w[(str(r["architecture"]), int(r["label"]))] for r in tr_capped], dtype=np.float32
            )
            t0 = time.perf_counter()
            tp3._set_seed(args.seed)
            mlp = bpm.PoolMLP(in_dim=88, hidden=64)
            opt = torch.optim.AdamW(mlp.parameters(), lr=1e-3, weight_decay=1e-4)
            xt_tr, yt_tr, wt_tr = torch.from_numpy(X_tr_p88), torch.from_numpy(y_tr), torch.from_numpy(sw_tr)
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
            torch.save(
                {"arch": "pool_mlp_no_mp", "in_dim": 88, "hidden": 64, "state_dict": mlp.state_dict(),
                 "best_val_bacc": best_b},
                ckpt,
            )
            info = {"kind": "pool_mlp", "best_val_bacc": round(best_b, 5),
                    "train_time_s": round(time.perf_counter() - t0, 2)}
            metadata["models"]["pool_mlp_no_mp"] = info
            print(f"[Baseline] Saved pool_mlp_no_mp ({info['train_time_s']}s)", flush=True)

    # --- Public GNN baselines ---------------------------------------------------
    gnn_specs = (
        ("gcn", "Public GNN (Kipf & Welling)"),
        ("gin", "Public GNN (Xu et al. / MalNet)"),
        ("gat", "Public GNN (Velickovic et al.)"),
        ("vanilla_sage", "Public GNN (2-layer GraphSAGE)"),
    )
    gnn_names = [n for n, _ in gnn_specs if n in models]
    if gnn_names:
        train_ds = tp3.GraphDiskDataset(tr_capped, tv5.STAGE2_V5_DIR, svd=svd, weights_map=cell_w)
        val_ds = tp3.GraphDiskDataset(va_recs, tv5.STAGE2_V5_DIR, svd=svd)
        train_loader = DataLoader(train_ds, batch_size=args.batch_size, shuffle=True, num_workers=0)
        val_loader = DataLoader(val_ds, batch_size=args.batch_size, shuffle=False, num_workers=0)
        for gnn_name, label in gnn_specs:
            if gnn_name not in models:
                continue
            ckpt = args.out_dir / f"{gnn_name}.pt"
            if ckpt.exists() and not args.force:
                print(f"[Baseline] {gnn_name} already exists at {ckpt}; skipping.", flush=True)
                continue
            print(f"\n=== Training {gnn_name} (seed={args.seed}, epochs={args.epochs}) ===", flush=True)
            t0 = time.perf_counter()
            tp3._set_seed(args.seed)
            model = bpm.build_gnn_baseline(gnn_name, in_channels=44, hidden_channels=64)
            model, scaler, info = bpm._train_gnn_model(
                model, train_loader, val_loader,
                epochs=args.epochs, lr=1e-3, batch_size=args.batch_size,
                grad_accum=4, patience=6, device=device,
            )
            torch.save(
                {"arch": gnn_name, "in_channels": 44, "hidden_channels": 64,
                 "state_dict": model.state_dict(),
                 "scaler_state_dict": scaler.state_dict()},
                ckpt,
            )
            info = {"kind": "gnn", "label": label, "params": sum(p.numel() for p in model.parameters()),
                    **info, "train_time_s": round(time.perf_counter() - t0, 1)}
            metadata["models"][gnn_name] = info
            meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
            print(f"[Baseline] Saved {gnn_name}: {info}", flush=True)

    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(f"[Baseline] Saved metadata to {meta_path}", flush=True)


if __name__ == "__main__":
    main()
