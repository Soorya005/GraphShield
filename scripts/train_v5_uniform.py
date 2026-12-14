"""
Build v5 uniform Stage-1 cache and train 3-seed (43, 44, 45) 5-fold 44-dim GraphShield-v5.

Seeding from stage1_cache_v4, keeps v2/v3/v4 caches and models untouched in isolated
stage1_cache_v5, stage2_cache_v5, models_v5, and outputs_v5.
"""

from __future__ import annotations

import argparse
import gc
import json
import shutil
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.build_graph_features_v3 as bgf  # noqa: E402
import scripts.train_production_v3 as tp3  # noqa: E402
from scripts.train_v4_uniform import (  # noqa: E402
    CFGS_V3_ROOT,
    COHORT_SUBDIRS as COHORT_SUBDIRS_V4,
    DEFAULT_SEEDS,
    STAGE1_V4_DIR,
    VALID_STATUSES,
    _assert_v4_protocol_and_quarantine,
    _install_v4_training_cap,
    cap_ms_os_recs,
)
import scripts.train_v4_uniform as tv4  # noqa: E402

DATA_V3 = PROJECT_ROOT / "data_v3"
MANIFESTS = DATA_V3 / "manifests"
SPLITS_V5 = MANIFESTS / "protocol_splits_v5.csv"
STAGE1_V5_DIR = DATA_V3 / "stage1_cache_v5"
STAGE2_V5_DIR = DATA_V3 / "stage2_cache_v5"
MODELS_V5_DIR = PROJECT_ROOT / "models_v5"
OUTPUTS_V5_DIR = PROJECT_ROOT / "outputs_v5"
SVD_V5_PATH = MODELS_V5_DIR / "fitted_svd_32_v5.joblib"
STATS_V5_PATH = MANIFESTS / "cfg_summary_stats_v5.csv"

COHORT_SUBDIRS = {
    **COHORT_SUBDIRS_V4,
    "v5_gorust_benign_2026": "benign_v5_gorust",
    "v5_x64_malware_2026": "malware_v5_x64",
}


def _bind_v5_stage1_dir() -> None:
    bgf.STAGE1_DIR = STAGE1_V5_DIR
    tp3.STAGE1_DIR = STAGE1_V5_DIR
    tv4.MODELS_V4_DIR = MODELS_V5_DIR
    tv4.OUTPUTS_V4_DIR = OUTPUTS_V5_DIR
    tv4.STAGE2_V4_DIR = STAGE2_V5_DIR


def build_stage1_v5(splits_df: pd.DataFrame, workers: int = 4) -> pd.DataFrame:
    _bind_v5_stage1_dir()
    STAGE1_V5_DIR.mkdir(parents=True, exist_ok=True)
    valid = _assert_v4_protocol_and_quarantine(splits_df)

    existing_stats: Dict[str, Dict[str, Any]] = {}
    if STATS_V5_PATH.exists():
        for rec in pd.read_csv(STATS_V5_PATH).to_dict(orient="records"):
            existing_stats[str(rec["sha256"]).lower()] = rec

    stats_rows: List[Dict[str, Any]] = []
    tasks = []
    seeded = 0
    for row in valid.itertuples(index=False):
        sha = str(row.sha256).lower()
        cfg_p = CFGS_V3_ROOT / COHORT_SUBDIRS[str(row.v3_cohort)] / f"{sha}_cfg.json"
        if not cfg_p.exists():
            raise FileNotFoundError(f"Missing uniform CFG: {cfg_p}")
        npz_p = STAGE1_V5_DIR / f"{sha}.npz"
        v4_npz = STAGE1_V4_DIR / f"{sha}.npz"
        if not npz_p.exists() and v4_npz.exists():
            shutil.copy2(v4_npz, npz_p)
            seeded += 1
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
    print(f"[Stage1-v5] Cached={len(stats_rows)} (seeded_v4={seeded}) | Small={len(small)} (w={workers}) | Huge>8MB={len(huge)}", flush=True)

    t0 = time.perf_counter()
    if small:
        with ProcessPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(bgf._stage1_worker, t) for t in small]
            for i, fut in enumerate(as_completed(futs), 1):
                rec = fut.result()
                if rec is not None:
                    stats_rows.append(rec)
                if i % 100 == 0 or i == len(small):
                    print(f"  [Stage1-v5 small] {i}/{len(small)} ({time.perf_counter()-t0:.1f}s)", flush=True)
    if huge:
        for i, t in enumerate(huge, 1):
            rec = bgf._stage1_worker(t)
            if rec is not None:
                stats_rows.append(rec)
            gc.collect()
            if i % 25 == 0 or i == len(huge):
                print(f"  [Stage1-v5 huge]  {i}/{len(huge)} ({time.perf_counter()-t0:.1f}s)", flush=True)

    stats_df = pd.DataFrame(stats_rows).drop_duplicates(subset=["sha256"])
    stats_df.to_csv(STATS_V5_PATH, index=False)
    missing_npz = [str(s).lower() for s in valid["sha256"] if not (STAGE1_V5_DIR / f"{str(s).lower()}.npz").exists()]
    assert not missing_npz, f"Missing Stage-1 NPZ after build: {len(missing_npz)}"
    print(f"[Stage1-v5] Complete: {len(stats_df)} graphs ready in {STAGE1_V5_DIR.name}", flush=True)
    return stats_df


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage1-only", action="store_true")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--seeds", nargs="+", type=int, default=DEFAULT_SEEDS)
    parser.add_argument("--epochs", type=int, default=20)
    parser.add_argument("--cap-ms-os", type=int, default=280)
    args = parser.parse_args()

    _bind_v5_stage1_dir()
    splits_df = pd.read_csv(SPLITS_V5)
    splits_df["sha256"] = splits_df["sha256"].str.lower()

    build_stage1_v5(splits_df, workers=args.workers)
    if args.stage1_only:
        return

    MODELS_V5_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUTS_V5_DIR.mkdir(parents=True, exist_ok=True)
    valid = _assert_v4_protocol_and_quarantine(splits_df)
    _install_v4_training_cap(valid, args.cap_ms_os)

    if not SVD_V5_PATH.exists():
        tr_recs = valid[valid["split"] == "train"].to_dict(orient="records")
        capped_tr = cap_ms_os_recs(tr_recs, args.cap_ms_os, seed=tp3.SEED)
        svd_0 = bgf.fit_svd_from_stage1([r["sha256"] for r in capped_tr], max_nodes_per_graph=500)
        joblib.dump(svd_0, SVD_V5_PATH)
    svd_0 = joblib.load(SVD_V5_PATH)

    summary = []
    t_all = time.perf_counter()
    for seed in args.seeds:
        t_s = time.perf_counter()
        print(f"\n================ TRAIN V5 UNIFORM: SEED {seed} (cap_ms_os={args.cap_ms_os}) ================", flush=True)
        tp3.run_training(
            epochs=args.epochs,
            cv=True,
            cv_only=False,
            seed=seed,
            splits_csv=SPLITS_V5,
            models_dir=MODELS_V5_DIR,
            outputs_dir=OUTPUTS_V5_DIR,
            stage2_dir_override=STAGE2_V5_DIR,
            svd_path_override=SVD_V5_PATH,
        )
        tv4._eval_holdout_split(splits_df, "holdout_v3_toolchain", seed=seed, svd=svd_0)
        tv4._eval_holdout_split(splits_df, "holdout_v4_third_party", seed=seed, svd=svd_0)
        summary.append({"seed": seed, "elapsed_s": round(time.perf_counter() - t_s, 1)})

    meta_out = OUTPUTS_V5_DIR / "train_v5_uniform_run_meta.json"
    prev_runs = {}
    if meta_out.exists():
        prev = json.loads(meta_out.read_text(encoding="utf-8"))
        for r in prev.get("runs", []):
            prev_runs[int(r["seed"])] = r
    for r in summary:
        prev_runs[int(r["seed"])] = r
    merged_runs = [prev_runs[s] for s in sorted(prev_runs)]
    meta_out.write_text(
        json.dumps(
            {
                "cap_ms_os": args.cap_ms_os,
                "total_elapsed_s": round(sum(float(r["elapsed_s"]) for r in merged_runs), 1),
                "runs": merged_runs,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"\n[Done] All seeds finished in {(time.perf_counter() - t_all)/60:.1f} min -> {meta_out}", flush=True)


if __name__ == "__main__":
    main()
