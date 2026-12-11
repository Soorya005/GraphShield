"""
Build v3 uniform Stage-1 cache and train 3-seed (43, 44, 45) 5-fold GraphShield-v3.

Strictly reads uniform CFGs (cfgs_v3_uniform) via stage1_cache_v3, leaving v2
stage1_cache and stage2_cache_v2 untouched. Enforces holdout_v3_toolchain and
sealed quarantine assertions on every fold before training.
"""

from __future__ import annotations

import argparse
import gc
import json
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd
import torch
from torch_geometric.loader import DataLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.build_graph_features_v3 as bgf  # noqa: E402
import scripts.train_production_v3 as tp3  # noqa: E402

DATA_V3 = PROJECT_ROOT / "data_v3"
MANIFESTS = DATA_V3 / "manifests"
SPLITS_V3 = MANIFESTS / "protocol_splits_v3.csv"
CFGS_V3_ROOT = DATA_V3 / "processed" / "cfgs_v3_uniform"
STAGE1_V3_DIR = DATA_V3 / "stage1_cache_v3"
STAGE2_V3_DIR = DATA_V3 / "stage2_cache_v3"
MODELS_V3_DIR = PROJECT_ROOT / "models_v3"
OUTPUTS_V3_DIR = PROJECT_ROOT / "outputs_v3"
SVD_V3_PATH = MODELS_V3_DIR / "fitted_svd_32_v3.joblib"
STATS_V3_PATH = MANIFESTS / "cfg_summary_stats_v3.csv"

VALID_STATUSES = {"SUCCESS", "REUSED_NORM_T_DR_T"}
COHORT_SUBDIRS = {
    "benign_uniform_2026-12-03": "benign",
    "v3_expansion_2026": "benign_toolchain",
    "malware_uniform_2026-12": "malware",
}
DEFAULT_SEEDS = [43, 44, 45]


def _bind_v3_stage1_dir() -> None:
    """Redirect Stage-1 paths in shared builders strictly to stage1_cache_v3."""
    bgf.STAGE1_DIR = STAGE1_V3_DIR
    tp3.STAGE1_DIR = STAGE1_V3_DIR


def _cfg_path_for_row(row: Any) -> Path:
    sub = COHORT_SUBDIRS[str(row.v3_cohort)]
    return CFGS_V3_ROOT / sub / f"{str(row.sha256).lower()}_cfg.json"


def _assert_v3_protocol_and_quarantine(splits_df: pd.DataFrame) -> pd.DataFrame:
    """Validate uniform extraction flags and verify zero holdout/sealed leakage."""
    valid = splits_df[splits_df["extraction_status"].isin(VALID_STATUSES)].copy()
    for col in ("normalize", "data_references", "resolve_indirect_jumps"):
        bad = valid[~valid[col].astype(bool)]
        assert bad.empty, f"Found non-uniform rows ({col}=False): {len(bad)}"

    recs = valid.to_dict(orient="records")
    tr = [r for r in recs if r["split"] == "train"]
    va = [r for r in recs if r["split"] == "val"]
    te = [r for r in recs if r["split"] == "test"]
    tp3._assert_quarantine_recs(splits_df, tr, va, te, include_legacy=False)

    hv3_shas = set(splits_df.loc[splits_df["split"] == "holdout_v3_toolchain", "sha256"].str.lower())
    hv3_vendors = set(splits_df.loc[splits_df["split"] == "holdout_v3_toolchain", "vendor_group"].astype(str))
    cv_recs = [r for r in recs if r["split"] in ("train", "val", "test")]
    assert not ({str(r["sha256"]).lower() for r in cv_recs} & hv3_shas), "holdout_v3_toolchain SHA leak in CV"
    assert not ({str(r["vendor_group"]) for r in cv_recs} & hv3_vendors), "holdout_v3_toolchain vendor leak in CV"
    return valid


def build_stage1_v3(splits_df: pd.DataFrame, workers: int = 4) -> pd.DataFrame:
    """Build Stage-1 .npz feature caches for all 2,596 valid uniform v3 CFGs."""
    _bind_v3_stage1_dir()
    STAGE1_V3_DIR.mkdir(parents=True, exist_ok=True)
    valid = _assert_v3_protocol_and_quarantine(splits_df)

    existing_stats: Dict[str, Dict[str, Any]] = {}
    if STATS_V3_PATH.exists():
        for rec in pd.read_csv(STATS_V3_PATH).to_dict(orient="records"):
            existing_stats[str(rec["sha256"]).lower()] = rec

    stats_rows: List[Dict[str, Any]] = []
    tasks = []
    for row in valid.itertuples(index=False):
        sha = str(row.sha256).lower()
        cfg_p = _cfg_path_for_row(row)
        if not cfg_p.exists():
            raise FileNotFoundError(f"Missing uniform CFG: {cfg_p}")
        npz_p = STAGE1_V3_DIR / f"{sha}.npz"
        if npz_p.exists() and sha in existing_stats:
            stats_rows.append(existing_stats[sha])
        elif npz_p.exists():
            try:
                struct_feats, _, edge_index = bgf._load_stage1_csr(npz_p)
                stats_rows.append({
                    "sha256": sha,
                    "num_nodes": int(struct_feats.shape[0]),
                    "num_edges": int(edge_index.shape[1]),
                    "sum_instr": int(np.expm1(struct_feats[:, 11]).sum()) if struct_feats.shape[0] else 0,
                    "sum_block_bytes": int(np.expm1(struct_feats[:, 10]).sum()) if struct_feats.shape[0] else 0,
                    "cfg_json_bytes": int(cfg_p.stat().st_size),
                })
                continue
            except Exception:
                npz_p.unlink(missing_ok=True)
        if not npz_p.exists():
            tasks.append((sha, str(cfg_p), str(npz_p), int(cfg_p.stat().st_size)))

    small = sorted([(s, c, n) for s, c, n, sz in tasks if sz <= 8 * 1024 * 1024], key=lambda x: x[0])
    huge = sorted([(s, c, n) for s, c, n, sz in tasks if sz > 8 * 1024 * 1024], key=lambda x: x[0])
    print(f"[Stage1-v3] Cached={len(stats_rows)} | Small={len(small)} (w={workers}) | Huge>8MB={len(huge)}", flush=True)

    t0 = time.perf_counter()
    if small:
        with ProcessPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(bgf._stage1_worker, t) for t in small]
            for i, fut in enumerate(as_completed(futs), 1):
                rec = fut.result()
                if rec is not None:
                    stats_rows.append(rec)
                if i % 250 == 0 or i == len(small):
                    print(f"  [Stage1-v3 small] {i}/{len(small)} ({time.perf_counter()-t0:.1f}s)", flush=True)
    if huge:
        for i, t in enumerate(huge, 1):
            rec = bgf._stage1_worker(t)
            if rec is not None:
                stats_rows.append(rec)
            gc.collect()
            if i % 25 == 0 or i == len(huge):
                print(f"  [Stage1-v3 huge]  {i}/{len(huge)} ({time.perf_counter()-t0:.1f}s)", flush=True)

    stats_df = pd.DataFrame(stats_rows).drop_duplicates(subset=["sha256"])
    stats_df.to_csv(STATS_V3_PATH, index=False)
    missing_npz = [
        str(s).lower() for s in valid["sha256"] if not (STAGE1_V3_DIR / f"{str(s).lower()}.npz").exists()
    ]
    assert not missing_npz, f"Missing Stage-1 NPZ after build: {len(missing_npz)}"
    print(f"[Stage1-v3] Complete: {len(stats_df)} graphs ready in {STAGE1_V3_DIR.name}", flush=True)
    return stats_df


def _eval_holdout_v3_toolchain(splits_df: pd.DataFrame, seed: int, svd: Any) -> Path:
    """Score the 16 valid holdout_v3_toolchain CFGs using the Canonical Fold-0 model."""
    out_csv = OUTPUTS_V3_DIR / f"canonical_holdout_v3_toolchain_predictions_seed{seed}.csv"
    if out_csv.exists():
        return out_csv

    seed_tag = f"_seed{seed}" if seed != tp3.SEED else ""
    model_p = MODELS_V3_DIR / f"best_production_graphshield_v3{seed_tag}.pt"
    scaler_p = MODELS_V3_DIR / f"temperature_scaler_v3{seed_tag}.pt"
    device = torch.device("cpu")

    model = tp3.ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5).to(device)
    model.load_state_dict(torch.load(model_p, map_location="cpu", weights_only=True))
    scaler = tp3.TemperatureScaler().to(device)
    scaler.load_state_dict(torch.load(scaler_p, map_location="cpu", weights_only=True))

    hv3_recs = [
        r for r in splits_df.to_dict(orient="records")
        if r["split"] == "holdout_v3_toolchain" and r["extraction_status"] in VALID_STATUSES
    ]
    ds = tp3.GraphDiskDataset(hv3_recs, STAGE2_V3_DIR, svd=svd)
    pred_df = tp3.predict_loader(model, scaler, DataLoader(ds, batch_size=8, shuffle=False, num_workers=0), device)
    pred_df["fold"] = -1
    pred_df["seed"] = seed
    pred_df.to_csv(out_csv, index=False)
    fp = int((pred_df["y_pred"] == 1).sum())
    print(f"  [Holdout-v3 seed={seed}] n={len(pred_df)} fp@0.5={fp} ({fp/max(1,len(pred_df))*100:.1f}%)", flush=True)
    return out_csv


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage1-only", action="store_true")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--seeds", nargs="+", type=int, default=DEFAULT_SEEDS)
    parser.add_argument("--epochs", type=int, default=20)
    args = parser.parse_args()

    _bind_v3_stage1_dir()
    splits_df = pd.read_csv(SPLITS_V3)
    splits_df["sha256"] = splits_df["sha256"].str.lower()

    build_stage1_v3(splits_df, workers=args.workers)
    if args.stage1_only:
        return

    MODELS_V3_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUTS_V3_DIR.mkdir(parents=True, exist_ok=True)
    valid = _assert_v3_protocol_and_quarantine(splits_df)

    if not SVD_V3_PATH.exists():
        train_shas = valid.loc[valid["split"] == "train", "sha256"].tolist()
        svd_0 = bgf.fit_svd_from_stage1(train_shas, max_nodes_per_graph=500)
        joblib.dump(svd_0, SVD_V3_PATH)
    svd_0 = joblib.load(SVD_V3_PATH)

    summary = []
    t_all = time.perf_counter()
    for seed in args.seeds:
        t_s = time.perf_counter()
        print(f"\n================ TRAIN V3 UNIFORM: SEED {seed} ================", flush=True)
        tp3.run_training(
            epochs=args.epochs,
            cv=True,
            cv_only=False,
            seed=seed,
            splits_csv=SPLITS_V3,
            models_dir=MODELS_V3_DIR,
            outputs_dir=OUTPUTS_V3_DIR,
            stage2_dir_override=STAGE2_V3_DIR,
            svd_path_override=SVD_V3_PATH,
        )
        _eval_holdout_v3_toolchain(splits_df, seed=seed, svd=svd_0)
        summary.append({"seed": seed, "elapsed_s": round(time.perf_counter() - t_s, 1)})

    meta_out = OUTPUTS_V3_DIR / "train_v3_uniform_run_meta.json"
    meta_out.write_text(json.dumps({"total_elapsed_s": round(time.perf_counter() - t_all, 1), "runs": summary}, indent=2), encoding="utf-8")
    print(f"\n[Done] All seeds finished in {(time.perf_counter() - t_all)/60:.1f} min -> {meta_out}", flush=True)


if __name__ == "__main__":
    main()
