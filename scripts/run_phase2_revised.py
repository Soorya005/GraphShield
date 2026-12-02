"""
scripts/run_phase2_revised.py
=============================
Phase 2 (Revised): Seed Variance with unchanged v2 recipe.

Runs 3 seeds (default: 43, 44, 45) across:
  - full_v2 on Fold 3 (MSYS2 / toolchain fold)
  - full_v2 on Fold 2 (CobaltStrike zero-shot fold)
  - struct12 on Fold 3 (structural-only comparison on MSYS2 fold)

Also loads Seed 42 from outputs_v2/ and outputs_ablation_v2/ for the 4-seed summary table.
Saves raw logits per sample with report_bucket and toolchain_tag. Never scores holdout or sealed.
"""
from __future__ import annotations

import argparse
import copy
import gc
import json
from pathlib import Path
import shutil
import sys
import time
from typing import Any, Dict, List

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from torch.optim.lr_scheduler import CosineAnnealingLR, LinearLR, SequentialLR
from torch_geometric.data import Data
from torch_geometric.loader import DataLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))
sys.path.insert(0, str(PROJECT_ROOT))

from scripts.build_graph_features_v3 import fit_svd_from_stage1
from scripts.run_ablation_v2 import _enrich_predictions, summarize_variant
from scripts.train_production_v3 import (
    DATA_V3,
    MANIFESTS,
    GraphDiskDataset,
    TemperatureScaler,
    _assert_quarantine_recs,
    _cap_cobaltstrike_recs,
    _compute_cell_weights_recs,
    _set_seed,
    eval_val_bacc_fast,
    predict_loader,
)
from src.data.augmentations import augment_graph_batch
from src.models.improved_graphsage import ImprovedGraphShield


class SeedVariantDataset(GraphDiskDataset):
    def __init__(self, variant: str, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.variant = variant

    def __getitem__(self, idx: int) -> Data:
        d = super().__getitem__(idx)
        if self.variant == "struct12":
            d = d.clone()
            d.x = d.x[:, :12].contiguous()
        return d


def train_one(
    variant: str,
    seed: int,
    train_recs: List[Dict[str, Any]],
    val_recs: List[Dict[str, Any]],
    cache_dir: Path,
    svd: Any,
    epochs: int = 20,
    lr: float = 1e-3,
    batch_size: int = 8,
    grad_accum: int = 4,
    patience: int = 6,
    cobaltstrike_cap: int = 60,
) -> tuple[ImprovedGraphShield, TemperatureScaler, Dict[str, Any]]:
    device = torch.device("cpu")
    in_ch = 12 if variant == "struct12" else 44
    train_capped = _cap_cobaltstrike_recs(train_recs, cobaltstrike_cap, seed)
    cell_weights = _compute_cell_weights_recs(train_capped)

    train_ds = SeedVariantDataset(variant, train_capped, cache_dir, svd=svd, weights_map=cell_weights)
    val_ds = SeedVariantDataset(variant, val_recs, cache_dir, svd=svd)
    train_loader = DataLoader(train_ds, batch_size=batch_size, shuffle=True, num_workers=0)
    val_loader = DataLoader(val_ds, batch_size=batch_size, shuffle=False, num_workers=0)

    model = ImprovedGraphShield(
        in_channels=in_ch, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5
    ).to(device)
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

    best_val_bacc, best_epoch, best_weights, no_improve = -1.0, 0, None, 0
    for epoch in range(1, epochs + 1):
        ep_t0 = time.perf_counter()
        model.train()
        total_loss, n_batches = 0.0, 0
        optimizer.zero_grad()
        for step, batch in enumerate(train_loader, 1):
            aug = augment_graph_batch(
                batch, p_edge=0.10, p_mask=0.05, noise_std=0.01, continuous_dim=12, training=True
            ).to(device)
            sw = batch.sample_weight.to(device).view(-1)
            out = model(aug.x, aug.edge_index, aug.batch)
            raw_loss = (criterion(out, aug.y) * sw).mean()
            (raw_loss / grad_accum).backward()
            if step % grad_accum == 0 or step == len(train_loader):
                torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=2.0)
                optimizer.step()
                optimizer.zero_grad()
            total_loss += float(raw_loss.item())
            n_batches += 1
        scheduler.step()

        val_bacc = eval_val_bacc_fast(model, val_loader, device)
        if val_bacc > best_val_bacc:
            best_val_bacc, best_epoch = val_bacc, epoch
            best_weights = copy.deepcopy(model.state_dict())
            no_improve = 0
        else:
            no_improve += 1

        print(
            f"  [{variant} s={seed}] Ep {epoch:2d}/{epochs} | Loss={total_loss/max(1,n_batches):.4f} | "
            f"ValBAcc={val_bacc*100:.2f}% | Best={best_val_bacc*100:.2f}% ({time.perf_counter()-ep_t0:.1f}s)",
            flush=True,
        )
        if patience > 0 and epoch >= max(8, warmup_epochs + 3) and no_improve >= patience:
            print(f"  [{variant} s={seed}] [EarlyStop] best={best_val_bacc*100:.2f}% @ ep {best_epoch}", flush=True)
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
    return model, scaler, {"best_epoch": best_epoch, "best_val_bacc": best_val_bacc, "temperature": temp}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", nargs="+", type=int, default=[43, 44, 45])
    parser.add_argument("--epochs", type=int, default=20)
    parser.add_argument("--splits_csv", type=Path, default=MANIFESTS / "protocol_splits_v2.csv")
    parser.add_argument("--outputs_dir", type=Path, default=PROJECT_ROOT / "outputs_phase2_seed_variance")
    args = parser.parse_args()

    args.outputs_dir.mkdir(parents=True, exist_ok=True)
    splits_df = pd.read_csv(args.splits_csv)
    splits_df["sha256"] = splits_df["sha256"].str.lower()

    ben_tags = pd.read_csv(MANIFESTS / "benign_toolchain_tags.csv")
    ben_tags["sha256"] = ben_tags["sha256"].str.lower()
    mal_tags_p = MANIFESTS / "malware_toolchain_tags.csv"
    if mal_tags_p.exists():
        mal_tags = pd.read_csv(mal_tags_p)
        mal_tags["sha256"] = mal_tags["sha256"].str.lower()
        all_tags_df = pd.concat(
            [ben_tags[["sha256", "toolchain_tag"]], mal_tags[["sha256", "toolchain_tag"]]],
            ignore_index=True,
        )
    else:
        all_tags_df = ben_tags[["sha256", "toolchain_tag"]].copy()

    headline_recs = [
        r for r in splits_df.to_dict(orient="records") if r["split"] in ("train", "val", "test")
    ]

    # Run full_v2 on folds 3 & 2, and struct12 on fold 3 for each seed
    jobs = []
    for variant, fold in [("full_v2", 3), ("full_v2", 2), ("struct12", 3)]:
        for seed in args.seeds:
            jobs.append((variant, fold, seed))

    summary_rows = []
    for variant, te_fold, seed in jobs:
        run_dir = args.outputs_dir / f"{variant}_fold{te_fold}_seed{seed}"
        run_dir.mkdir(parents=True, exist_ok=True)
        pred_csv = run_dir / "oof_test_predictions.csv"
        meta_json = run_dir / "summary.json"

        if pred_csv.exists() and meta_json.exists():
            print(f"[Reuse] {run_dir.name}", flush=True)
            res = json.loads(meta_json.read_text(encoding="utf-8"))
        else:
            _set_seed(seed)
            va_fold = (te_fold + 1) % 5
            tr_r = [r for r in headline_recs if int(r["cv_fold"]) not in (te_fold, va_fold)]
            va_r = [r for r in headline_recs if int(r["cv_fold"]) == va_fold]
            te_r = [r for r in headline_recs if int(r["cv_fold"]) == te_fold]
            _assert_quarantine_recs(splits_df, tr_r, va_r, te_r, include_legacy=False)

            svd_f = fit_svd_from_stage1([r["sha256"] for r in tr_r], max_nodes_per_graph=500)
            fold_dir = DATA_V3 / f"_tmp_p2_{variant}_f{te_fold}_s{seed}"
            print(f"\n=== Phase2 [{variant}] Fold {te_fold} Seed {seed} (tr={len(tr_r)}, va={len(va_r)}, te={len(te_r)}) ===", flush=True)
            t0 = time.perf_counter()
            model, scaler, f_info = train_one(variant, seed, tr_r, va_r, fold_dir, svd_f, epochs=args.epochs)
            elapsed_s = round(time.perf_counter() - t0, 1)

            torch.save(model.state_dict(), run_dir / "model.pt")
            torch.save(scaler.state_dict(), run_dir / "scaler.pt")

            te_ds = SeedVariantDataset(variant, te_r, fold_dir, svd=svd_f)
            te_pred = predict_loader(
                model, scaler, DataLoader(te_ds, batch_size=8, shuffle=False), torch.device("cpu")
            )
            te_pred["fold"] = te_fold
            te_pred["seed"] = seed
            te_pred = _enrich_predictions(te_pred, splits_df, all_tags_df)
            te_pred.to_csv(pred_csv, index=False)

            res = summarize_variant(f"{variant}_seed{seed}", te_pred)
            res["seed"] = seed
            res["fold"] = te_fold
            res["base_variant"] = variant
            res["train_info"] = {**f_info, "elapsed_s": elapsed_s}
            meta_json.write_text(json.dumps(res, indent=2), encoding="utf-8")

            shutil.rmtree(fold_dir, ignore_errors=True)
            gc.collect()

        sl = res["sliced"]
        cs = res.get("cs_zero_shot_fold2")
        bkt = res["bucket_fpr"]
        summary_rows.append({
            "variant": variant,
            "fold": te_fold,
            "seed": seed,
            "x86_auc": sl["x86"]["roc_auc"],
            "x64_non_cs_auc": sl["x64_non_cs"]["roc_auc"],
            "cs_auc": cs["roc_auc"] if cs else None,
            "msys2_fp": bkt["MSYS2"]["fp"] if "MSYS2" in bkt else None,
            "os_fp": bkt["OS"]["fp"] if "OS" in bkt else None,
            "ms3p_fp": bkt["MS_3P"]["fp"] if "MS_3P" in bkt else None,
            "nonms3p_fp": bkt["NON_MS_3P"]["fp"] if "NON_MS_3P" in bkt else None,
        })

    sum_df = pd.DataFrame(summary_rows)
    sum_df.to_csv(args.outputs_dir / "phase2_seed_variance_summary.csv", index=False)
    print("\n=== Phase 2 Revised Summary ===")
    print(sum_df.to_string(index=False))


if __name__ == "__main__":
    main()
