"""
scripts/run_ablation_v2.py
==========================
Phase 1: Feature-Group Ablation on Protocol v2.

Matches the v2 full model seed/config:
  SEED=42, epochs=20, lr=1e-3, batch_size=8, grad_accum=4, patience=6,
  cobaltstrike_cap=60, hidden_channels=64, num_layers=3, dropout=0.5,
  weight_decay=1e-4, DropEdge=0.10, Mask=0.05, NoiseStd=0.01, per-fold SVD.

Variants:
  - struct12       : Structural-12 features only (in_channels=12), real edges
  - svd32          : Token-SVD-32 features only (in_channels=32), real edges
  - shuffled_edges : Full 44 features, random edge permutation per graph
  - topo9          : Pure topology-9 (struct12 minus is_hooked, size_log, instruction_count_log)

Saves raw logits per sample with report_bucket and toolchain_tag.
Never scores holdout or sealed splits.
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
from scripts.train_production_v3 import (
    DATA_V3,
    MANIFESTS,
    SEED,
    GraphDiskDataset,
    TemperatureScaler,
    _assert_quarantine_recs,
    _cap_cobaltstrike_recs,
    _compute_cell_weights_recs,
    _set_seed,
    compute_metrics,
    compute_sliced_metrics,
    eval_val_bacc_fast,
    predict_loader,
)
from src.data.augmentations import augment_graph_batch
from src.models.improved_graphsage import ImprovedGraphShield

# Pure topology indices in struct_feats (excluding 8=is_hooked, 10=size_log, 11=instruction_count_log)
TOPO9_IDX = [0, 1, 2, 3, 4, 5, 6, 7, 9]

VARIANT_DIMS = {
    "struct12": 12,
    "svd32": 32,
    "shuffled_edges": 44,
    "topo9": 9,
}


def _transform_data(data: Data, variant: str, seed: int = SEED) -> Data:
    d = data.clone()
    if variant == "struct12":
        d.x = d.x[:, :12].contiguous()
    elif variant == "svd32":
        d.x = d.x[:, 12:44].contiguous()
    elif variant == "topo9":
        d.x = d.x[:, TOPO9_IDX].contiguous()
    elif variant == "shuffled_edges":
        n = d.x.size(0)
        e = d.edge_index.size(1)
        if n > 1 and e > 0:
            sha = str(getattr(d, "sha256", ""))
            g_seed = (seed + sum(ord(c) for c in sha)) % (2**31 - 1)
            rng = torch.Generator().manual_seed(g_seed)
            src = torch.randint(0, n, (e,), generator=rng, dtype=torch.long)
            dst = torch.randint(0, n, (e,), generator=rng, dtype=torch.long)
            d.edge_index = torch.stack([src, dst], dim=0)
    else:
        raise ValueError(f"Unknown variant: {variant}")
    return d


class AblationDataset(GraphDiskDataset):
    def __init__(self, variant: str, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.variant = variant

    def __getitem__(self, idx: int) -> Data:
        d = super().__getitem__(idx)
        return _transform_data(d, self.variant)


def train_ablation_fold(
    variant: str,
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
    in_ch = VARIANT_DIMS[variant]
    train_capped = _cap_cobaltstrike_recs(train_recs, cobaltstrike_cap, SEED)
    cell_weights = _compute_cell_weights_recs(train_capped)

    train_ds = AblationDataset(variant, train_capped, cache_dir, svd=svd, weights_map=cell_weights)
    val_ds = AblationDataset(variant, val_recs, cache_dir, svd=svd)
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
                batch,
                p_edge=0.10,
                p_mask=0.05,
                noise_std=0.01,
                continuous_dim=(0 if variant == "svd32" else min(12, in_ch)),
                training=True,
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
            f"  [{variant}] Ep {epoch:2d}/{epochs} | Loss={total_loss/max(1,n_batches):.4f} | "
            f"ValBAcc={val_bacc*100:.2f}% | Best={best_val_bacc*100:.2f}% ({time.perf_counter()-ep_t0:.1f}s)",
            flush=True,
        )
        if patience > 0 and epoch >= max(8, warmup_epochs + 3) and no_improve >= patience:
            print(f"  [{variant}] [EarlyStop] best={best_val_bacc*100:.2f}% @ ep {best_epoch}", flush=True)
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


def _enrich_predictions(
    df_pred: pd.DataFrame, splits_df: pd.DataFrame, all_tags_df: pd.DataFrame
) -> pd.DataFrame:
    df = df_pred.copy()
    df["sha256"] = df["sha256"].str.lower()
    meta_cols = ["sha256", "report_bucket", "vendor_group", "source"]
    meta = splits_df[[c for c in meta_cols if c in splits_df.columns]].drop_duplicates("sha256")
    df = df.merge(meta, on="sha256", how="left", suffixes=("", "_split"))
    tmeta = all_tags_df[["sha256", "toolchain_tag"]].drop_duplicates("sha256")
    df = df.merge(tmeta, on="sha256", how="left")
    fallback = pd.Series(
        np.where(df["y_true"] == 1, "malware_no_raw", "unknown"),
        index=df.index,
    )
    df["toolchain_tag"] = df["toolchain_tag"].fillna(fallback)
    return df


def summarize_variant(variant: str, df_enriched: pd.DataFrame) -> Dict[str, Any]:
    ben = df_enriched[df_enriched["y_true"] == 0]
    bucket_fpr = {}
    for bkt in ("OS", "MS_3P", "MSYS2", "NON_MS_3P"):
        sub = ben[ben["report_bucket"] == bkt]
        if len(sub):
            fp = int(sub["y_pred"].sum())
            bucket_fpr[bkt] = {"fp": fp, "n": len(sub), "fpr": round(fp / len(sub), 4)}

    tag_fpr = {}
    for tag, sub in ben.groupby("toolchain_tag"):
        fp = int(sub["y_pred"].sum())
        tag_fpr[str(tag)] = {"fp": fp, "n": len(sub), "fpr": round(fp / len(sub), 4)}

    cs_sub = df_enriched[
        (df_enriched["architecture"] == "x64") & (df_enriched["family"].str.lower() == "cobaltstrike")
    ]
    cs_ben = df_enriched[
        (df_enriched["architecture"] == "x64") & (df_enriched["y_true"] == 0) & (df_enriched["fold"] == 2)
    ]
    cs_metrics = None
    if len(cs_sub) and len(cs_ben):
        cs_eval = pd.concat([cs_sub, cs_ben], ignore_index=True)
        cs_metrics = compute_metrics(
            cs_eval["y_true"].to_numpy(), cs_eval["y_prob"].to_numpy(), cs_eval["num_nodes"].to_numpy()
        )

    return {
        "variant": variant,
        "folds_included": sorted(int(f) for f in df_enriched["fold"].unique()),
        "sliced": compute_sliced_metrics(df_enriched),
        "bucket_fpr": bucket_fpr,
        "toolchain_tag_fpr": tag_fpr,
        "cs_zero_shot_fold2": cs_metrics,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--variants",
        nargs="+",
        default=["struct12", "svd32", "shuffled_edges", "topo9"],
        choices=list(VARIANT_DIMS.keys()),
    )
    parser.add_argument("--folds", nargs="+", type=int, default=[3, 2, 0, 1, 4])
    parser.add_argument("--epochs", type=int, default=20)
    parser.add_argument("--splits_csv", type=Path, default=MANIFESTS / "protocol_splits_v2.csv")
    parser.add_argument("--outputs_dir", type=Path, default=PROJECT_ROOT / "outputs_ablation_v2")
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

    # Strictly headline splits only; never load or score holdout or sealed
    headline_recs = [
        r for r in splits_df.to_dict(orient="records") if r["split"] in ("train", "val", "test")
    ]

    summary_all = {}
    for variant in args.variants:
        v_dir = args.outputs_dir / variant
        v_dir.mkdir(parents=True, exist_ok=True)

        for te_fold in args.folds:
            fold_csv = v_dir / f"oof_test_fold_{te_fold}.csv"
            fold_meta = v_dir / f"_fold_{te_fold}_meta.json"
            if fold_csv.exists() and fold_meta.exists():
                print(f"[{variant}] Reusing existing {fold_csv.name}", flush=True)
                continue

            _set_seed(SEED)
            va_fold = (te_fold + 1) % 5
            tr_r = [r for r in headline_recs if int(r["cv_fold"]) not in (te_fold, va_fold)]
            va_r = [r for r in headline_recs if int(r["cv_fold"]) == va_fold]
            te_r = [r for r in headline_recs if int(r["cv_fold"]) == te_fold]
            _assert_quarantine_recs(splits_df, tr_r, va_r, te_r, include_legacy=False)

            svd_f = fit_svd_from_stage1([r["sha256"] for r in tr_r], max_nodes_per_graph=500)
            fold_dir = DATA_V3 / f"_tmp_ablation_{variant}_f{te_fold}"
            print(f"\n=== [{variant}] Fold {te_fold} (tr={len(tr_r)}, va={len(va_r)}, te={len(te_r)}) ===", flush=True)
            t0 = time.perf_counter()
            model, scaler, f_info = train_ablation_fold(
                variant, tr_r, va_r, fold_dir, svd_f, epochs=args.epochs
            )
            elapsed_s = round(time.perf_counter() - t0, 1)
            torch.save(model.state_dict(), v_dir / f"fold_{te_fold}_model.pt")
            torch.save(scaler.state_dict(), v_dir / f"fold_{te_fold}_scaler.pt")

            te_ds = AblationDataset(variant, te_r, fold_dir, svd=svd_f)
            te_pred = predict_loader(
                model, scaler, DataLoader(te_ds, batch_size=8, shuffle=False), torch.device("cpu")
            )
            te_pred["fold"] = te_fold
            te_pred = _enrich_predictions(te_pred, splits_df, all_tags_df)
            te_pred.to_csv(fold_csv, index=False)

            f_res = summarize_variant(variant, te_pred)
            f_res["train_info"] = {**f_info, "elapsed_s": elapsed_s}
            fold_meta.write_text(json.dumps(f_res, indent=2), encoding="utf-8")

            shutil.rmtree(fold_dir, ignore_errors=True)
            gc.collect()

        # Aggregate all completed fold CSVs for this variant
        avail_csvs = sorted(v_dir.glob("oof_test_fold_*.csv"))
        oof_df = pd.concat([pd.read_csv(p) for p in avail_csvs], ignore_index=True)
        oof_df.to_csv(v_dir / "oof_predictions.csv", index=False)
        res = summarize_variant(variant, oof_df)
        (v_dir / "summary.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
        summary_all[variant] = res

    tag_suffix = "_fold3" if args.folds == [3] else ""
    out_json = args.outputs_dir / f"ablation_summary{tag_suffix}.json"
    out_json.write_text(json.dumps(summary_all, indent=2), encoding="utf-8")
    print(f"\n[Done] Ablation summary saved to {out_json}")


if __name__ == "__main__":
    main()
