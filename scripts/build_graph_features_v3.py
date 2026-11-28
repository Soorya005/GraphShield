"""
GraphShield data_v3 -- Two-Stage Protocol-Compliant Feature & Cache Builder
===========================================================================
Stage 1 (once per CFG):
  Parses each eligible CFG JSON in data_v3/processed/cfgs_pcc/ once, saving:
    - data_v3/stage1_cache/{sha256}.npz  (struct_feats [N,12], CSR token matrix [N,1024], edge_index [2,E])
    - data_v3/manifests/cfg_summary_stats.csv (sha256, num_nodes, num_edges, sum_instr, sum_bytes, cfg_json_bytes)

Stage 2 (per split / fold):
  Fits TruncatedSVD(32) strictly on train graphs (subsampling <= 500 nodes/graph)
  and builds PyG Data objects into data_v3/graphs_cache.pt.

Reads splits from data_v3/manifests/protocol_splits_v1.csv.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
import gc
from pathlib import Path
import sys
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
import scipy.sparse as sp
from sklearn.decomposition import TruncatedSVD
import torch
from torch_geometric.data import Data

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))
sys.path.insert(0, str(PROJECT_ROOT))

from src.features.cfg_parser import load_cfg
from src.features.fit_svd import SVD_N_COMPONENTS, SVD_RANDOM_STATE, _make_svd, _make_vectorizer
from src.features.structural_features import compute_structural_features
from src.features.text_features import graph_tokens

SEED = 42
DATA_V3 = PROJECT_ROOT / "data_v3"
PROCESSED_CFGS = DATA_V3 / "processed" / "cfgs_pcc"
MANIFESTS = DATA_V3 / "manifests"
STAGE1_DIR = DATA_V3 / "stage1_cache"
MODELS_DIR = DATA_V3 / "models"

DEFAULT_KEEP_SPLITS = {
    "train",
    "val",
    "test",
    "sealed_benign",
    "sealed_malware",
    "holdout_x64_benign_fpr",
    "holdout_v2_third_party",
}


def _stage1_worker(task: Tuple[str, str, str]) -> Optional[Dict[str, Any]]:
    sha, cfg_path_str, npz_path_str = task
    cfg_path = Path(cfg_path_str)
    if not cfg_path.exists():
        return None
    pg = load_cfg(str(cfg_path))
    if pg.is_empty or pg.N == 0:
        return None
    struct_feats = compute_structural_features(pg)
    tokens = graph_tokens(pg)
    vectorizer = _make_vectorizer()
    tok_csr: sp.csr_matrix = vectorizer.transform(tokens)
    ei = (
        np.asarray(pg.edge_index, dtype=np.int64).T
        if pg.edge_index
        else np.zeros((2, 0), dtype=np.int64)
    )
    tmp_npz = f"{npz_path_str}.tmp.npz"
    np.savez(
        tmp_npz,
        struct_feats=struct_feats,
        tok_data=tok_csr.data.astype(np.float32),
        tok_indices=tok_csr.indices.astype(np.int32),
        tok_indptr=tok_csr.indptr.astype(np.int32),
        tok_shape=np.asarray(tok_csr.shape, dtype=np.int64),
        edge_index=ei,
    )
    Path(tmp_npz).replace(npz_path_str)
    return {
        "sha256": sha,
        "num_nodes": int(pg.N),
        "num_edges": int(ei.shape[1]),
        "sum_instr": int(sum(n.instruction_count for n in pg.nodes)),
        "sum_block_bytes": int(sum(n.size for n in pg.nodes)),
        "cfg_json_bytes": int(cfg_path.stat().st_size),
    }


def run_stage1(
    splits_df: pd.DataFrame,
    include_legacy: bool = True,
    cfgs_dir: Path = PROCESSED_CFGS,
    workers: int = 4,
) -> pd.DataFrame:
    """Parse each relevant CFG JSON once into stage1_cache/*.npz and summary stats CSV."""
    STAGE1_DIR.mkdir(parents=True, exist_ok=True)
    target_splits = set(DEFAULT_KEEP_SPLITS)
    if include_legacy:
        target_splits.add("legacy_ablation")

    sub = splits_df[splits_df["split"].isin(target_splits)].copy()
    stats_rows: List[Dict[str, Any]] = []
    stats_path = MANIFESTS / "cfg_summary_stats.csv"

    existing_stats: Dict[str, Dict[str, Any]] = {}
    if stats_path.exists():
        for r in pd.read_csv(stats_path).to_dict(orient="records"):
            existing_stats[str(r["sha256"]).lower()] = r

    tasks: List[Tuple[str, str, str, int]] = []
    for row in sub.itertuples(index=False):
        sha = str(row.sha256).lower()
        npz_path = STAGE1_DIR / f"{sha}.npz"
        if npz_path.exists() and sha in existing_stats:
            stats_rows.append(existing_stats[sha])
        elif npz_path.exists():
            # Recover summary stats directly from already-built .npz without re-parsing JSON
            try:
                struct_feats, tok_csr, edge_index = _load_stage1_csr(npz_path)
                cfg_p = cfgs_dir / f"{sha}_cfg.json"
                stats_rows.append({
                    "sha256": sha,
                    "num_nodes": int(struct_feats.shape[0]),
                    "num_edges": int(edge_index.shape[1]),
                    "sum_instr": int(np.expm1(struct_feats[:, 11]).sum()) if struct_feats.shape[0] else 0,
                    "sum_block_bytes": int(np.expm1(struct_feats[:, 10]).sum()) if struct_feats.shape[0] else 0,
                    "cfg_json_bytes": int(cfg_p.stat().st_size) if cfg_p.exists() else 0,
                })
                continue
            except Exception:
                npz_path.unlink(missing_ok=True)
            cfg_p = cfgs_dir / f"{sha}_cfg.json"
            sz = cfg_p.stat().st_size if cfg_p.exists() else 0
            tasks.append((sha, str(cfg_p), str(npz_path), sz))
        else:
            cfg_p = cfgs_dir / f"{sha}_cfg.json"
            sz = cfg_p.stat().st_size if cfg_p.exists() else 0
            tasks.append((sha, str(cfg_p), str(npz_path), sz))

    # Split into normal (<= 8 MB, parallel) and huge (> 8 MB, serial) to prevent OOM
    small_tasks = sorted([(s, c, n) for s, c, n, sz in tasks if sz <= 8 * 1024 * 1024], key=lambda x: x[0])
    large_tasks = sorted([(s, c, n) for s, c, n, sz in tasks if sz > 8 * 1024 * 1024], key=lambda x: x[0])

    print(f"[Stage1] Cached={len(stats_rows)} | Small={len(small_tasks)} (workers={workers}) | Huge>8MB={len(large_tasks)} (serial)", flush=True)
    t0 = time.perf_counter()
    built = 0
    if small_tasks:
        if workers <= 1:
            for idx, t in enumerate(small_tasks, 1):
                rec = _stage1_worker(t)
                if rec is not None:
                    stats_rows.append(rec)
                    built += 1
                if idx % 250 == 0 or idx == len(small_tasks):
                    print(f"  [Stage1 small] {idx}/{len(small_tasks)} built={built} ({time.perf_counter()-t0:.1f}s)", flush=True)
                    pd.DataFrame(stats_rows).drop_duplicates(subset=["sha256"]).to_csv(stats_path, index=False)
        else:
            with ProcessPoolExecutor(max_workers=workers) as ex:
                futs = [ex.submit(_stage1_worker, t) for t in small_tasks]
                for idx, fut in enumerate(as_completed(futs), 1):
                    rec = fut.result()
                    if rec is not None:
                        stats_rows.append(rec)
                        built += 1
                    if idx % 250 == 0 or idx == len(small_tasks):
                        print(f"  [Stage1 small] {idx}/{len(small_tasks)} built={built} ({time.perf_counter()-t0:.1f}s)", flush=True)
                        pd.DataFrame(stats_rows).drop_duplicates(subset=["sha256"]).to_csv(stats_path, index=False)

    if large_tasks:
        import gc
        for idx, t in enumerate(large_tasks, 1):
            rec = _stage1_worker(t)
            if rec is not None:
                stats_rows.append(rec)
                built += 1
            gc.collect()
            if idx % 25 == 0 or idx == len(large_tasks):
                print(f"  [Stage1 huge]  {idx}/{len(large_tasks)} built={built} ({time.perf_counter()-t0:.1f}s)", flush=True)
                pd.DataFrame(stats_rows).drop_duplicates(subset=["sha256"]).to_csv(stats_path, index=False)

    stats_df = pd.DataFrame(stats_rows).drop_duplicates(subset=["sha256"])
    stats_df.to_csv(stats_path, index=False)
    print(f"[Stage1] Complete: {len(stats_df)} graphs cached -> {stats_path.name}")
    return stats_df


def _load_stage1_csr(npz_path: Path) -> Tuple[np.ndarray, sp.csr_matrix, np.ndarray]:
    with np.load(npz_path, allow_pickle=False) as z:
        struct_feats = z["struct_feats"]
        tok_csr = sp.csr_matrix(
            (z["tok_data"], z["tok_indices"], z["tok_indptr"]),
            shape=tuple(z["tok_shape"]),
        )
        edge_index = z["edge_index"]
    return struct_feats, tok_csr, edge_index


def fit_svd_from_stage1(
    train_shas: Iterable[str],
    max_nodes_per_graph: int = 500,
    seed: int = SVD_RANDOM_STATE,
) -> TruncatedSVD:
    """Fit TruncatedSVD(32) on train-only Stage-1 sparse matrices, subsampling <= max_nodes/graph."""
    blocks: List[sp.csr_matrix] = []
    for idx, sha in enumerate(sorted(train_shas), 1):
        npz_path = STAGE1_DIR / f"{sha}.npz"
        if not npz_path.exists():
            continue
        _, tok_csr, _ = _load_stage1_csr(npz_path)
        n = tok_csr.shape[0]
        if n == 0:
            continue
        if max_nodes_per_graph and n > max_nodes_per_graph:
            rng = np.random.default_rng(seed + idx)
            sel = np.sort(rng.choice(n, size=max_nodes_per_graph, replace=False))
            tok_csr = tok_csr[sel]
        blocks.append(tok_csr)

    if not blocks:
        raise RuntimeError("No training Stage-1 matrices available to fit SVD.")

    X_train = sp.vstack(blocks, format="csr")
    svd = _make_svd()
    svd.fit(X_train)
    print(
        f"[Stage2 SVD] Fitted on {len(blocks)} train graphs ({X_train.shape[0]:,} sampled nodes), "
        f"explained_var={svd.explained_variance_ratio_.sum():.4f}"
    )
    return svd


def build_pyg_data_single(rec: Dict[str, Any], svd: TruncatedSVD) -> Optional[Data]:
    """Load one Stage-1 .npz and transform with SVD into a PyG Data object."""
    sha = str(rec["sha256"]).lower()
    npz_path = STAGE1_DIR / f"{sha}.npz"
    if not npz_path.exists():
        return None
    struct_feats, tok_csr, edge_index = _load_stage1_csr(npz_path)
    if struct_feats.shape[0] == 0:
        return None
    svd_feats = svd.transform(tok_csr).astype(np.float32)
    x_44 = np.hstack([struct_feats, svd_feats]).astype(np.float32, copy=False)
    return Data(
        x=torch.from_numpy(x_44),
        edge_index=torch.from_numpy(edge_index.copy()),
        y=torch.tensor([int(rec["label"])], dtype=torch.long),
        sha256=sha,
        family=str(rec["family"]),
        architecture=str(rec["architecture"]),
        group_id=str(rec["group_id"]),
        split=str(rec["split"]),
        cv_fold=int(rec["cv_fold"]),
        is_legacy=bool(rec["is_legacy"]),
        cell_weight=float(rec["cell_weight"]),
        file_size=int(rec.get("file_size") or 0),
    )


def build_graph_cache(
    include_legacy: bool = False,
    stage1_only: bool = False,
    max_nodes_per_graph: int = 500,
    cfgs_dir: Path = PROCESSED_CFGS,
    workers: int = 4,
    splits_csv: Optional[Path] = None,
    stage2_dir_override: Optional[Path] = None,
    svd_out_override: Optional[Path] = None,
) -> None:
    print("=== GraphShield Two-Stage Feature Builder ===")
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    stage2_dir = stage2_dir_override or (DATA_V3 / ("stage2_cache_with_legacy" if include_legacy else "stage2_cache"))
    stage2_dir.mkdir(parents=True, exist_ok=True)

    splits_path = splits_csv or (MANIFESTS / "protocol_splits_v1.csv")
    if not splits_path.exists():
        raise FileNotFoundError(f"Missing splits file: {splits_path}")

    splits_df = pd.read_csv(splits_path)
    splits_df["sha256"] = splits_df["sha256"].str.lower()

    run_stage1(splits_df, include_legacy=True, cfgs_dir=cfgs_dir, workers=workers)
    if stage1_only:
        return

    keep = set(DEFAULT_KEEP_SPLITS)
    if include_legacy:
        keep.add("legacy_ablation")
    sub = splits_df[splits_df["split"].isin(keep)].copy()

    train_shas = sub.loc[sub["split"] == "train", "sha256"].tolist()
    sealed_shas = set(sub.loc[sub["split"].isin(["sealed_benign", "sealed_malware"]), "sha256"])
    assert not (set(train_shas) & sealed_shas), "Sealed sample found in SVD training list!"

    t0 = time.perf_counter()
    svd = fit_svd_from_stage1(train_shas, max_nodes_per_graph=max_nodes_per_graph)
    svd_path = svd_out_override or (MODELS_DIR / ("fitted_svd_32_with_legacy.joblib" if include_legacy else "fitted_svd_32.joblib"))
    joblib.dump(svd, svd_path)

    # Stream one graph at a time into stage2_dir/{sha}.pt (keeps Python heap < 300 MB)
    recs = sub.to_dict(orient="records")
    saved = 0
    for idx, rec in enumerate(recs, 1):
        sha = str(rec["sha256"]).lower()
        out_p = stage2_dir / f"{sha}.pt"
        if not out_p.exists():
            data = build_pyg_data_single(rec, svd)
            if data is None:
                continue
            torch.save(data, out_p)
            del data
        saved += 1
        if idx % 1000 == 0 or idx == len(recs):
            print(f"  [Stage2] {idx}/{len(recs)} ready in {stage2_dir.name} ({time.perf_counter()-t0:.1f}s)")

    print(f"[Complete] {saved} Stage-2 graph files ready in {stage2_dir} ({time.perf_counter()-t0:.1f}s)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage1_only", action="store_true", help="Only extract Stage-1 cache + summary CSV")
    parser.add_argument("--include_legacy", action="store_true", help="Include legacy_ablation split in Stage 2 cache")
    parser.add_argument("--max_nodes_per_graph", type=int, default=500)
    parser.add_argument("--cfgs_dir", type=Path, default=PROCESSED_CFGS)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--splits_csv", type=Path, default=None)
    parser.add_argument("--stage2_dir", type=Path, default=None)
    parser.add_argument("--svd_out", type=Path, default=None)
    args = parser.parse_args()
    build_graph_cache(
        include_legacy=args.include_legacy,
        stage1_only=args.stage1_only,
        max_nodes_per_graph=args.max_nodes_per_graph,
        cfgs_dir=args.cfgs_dir,
        workers=args.workers,
        splits_csv=args.splits_csv,
        stage2_dir_override=args.stage2_dir,
        svd_out_override=args.svd_out,
    )
