"""Evaluate saved public baselines on the same DikeDataset graphs as GraphShield v5.

The comparison cohort is exactly the rows where v5 produced a graph-model score
(decision == PREDICTED): the same reduced CFGs, the same 44-D node features
(v5 SVD bundle), and the same labels/metadata.  Baselines are the frozen models
trained on frozen v5 train/val splits by train_public_baselines_dike_v5.py.

Outputs (outputs_v5_public_eval/):
  dike_baseline_comparison.csv
  dike_baseline_paired_stats.csv
  dike_baseline_predictions.csv
  dike_baseline_summary.json
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn.functional as F
from scipy.stats import binomtest
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from torch.utils.data import Dataset
from torch_geometric.data import Data
from torch_geometric.loader import DataLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))
sys.path.insert(0, str(PROJECT_ROOT))

import scripts.benchmark_public_models_v5 as bpm  # noqa: E402
import scripts.train_production_v3 as tp3  # noqa: E402
from src.features.fit_svd import _make_vectorizer  # noqa: E402
from src.web.bundle import extract_and_featurize, run_angr_subprocess  # noqa: E402

DEFAULT_DATA_ROOT = Path("/home/sungod/v5_public_eval")
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "outputs_v5_public_eval"
DEFAULT_BASELINE_DIR = DEFAULT_OUTPUT_DIR / "baseline_models"


def _r(v: Optional[float], d: int = 4) -> Optional[float]:
    if v is None:
        return None
    try:
        if np.isnan(v) or np.isinf(v):
            return None
    except TypeError:
        return None
    return round(float(v), d)


def _ece(y: np.ndarray, p: np.ndarray, n_bins: int = 10) -> float:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    for lo, hi in zip(bins[:-1], bins[1:]):
        mask = (p >= lo) & (p < hi) if hi < 1.0 else (p >= lo) & (p <= hi)
        if mask.sum() == 0:
            continue
        ece += (mask.sum() / len(y)) * abs(float(p[mask].mean()) - float(y[mask].mean()))
    return float(ece)


def _metrics(y: np.ndarray, p: np.ndarray, dz: Optional[np.ndarray] = None) -> Dict[str, Any]:
    if dz is None:
        dz = np.log(np.clip(p, 1e-6, 1 - 1e-6) / np.clip(1 - p, 1e-6, 1 - 1e-6))
    yp = (dz >= 0.0).astype(int)
    n_pos, n_neg = int((y == 1).sum()), int((y == 0).sum())
    tn, fp, fn, tp = confusion_matrix(y, yp, labels=[0, 1]).ravel()
    return {
        "n": int(len(y)),
        "n_malware": n_pos,
        "n_benign": n_neg,
        "roc_auc": _r(roc_auc_score(y, p)) if n_pos and n_neg else None,
        "pr_auc": _r(average_precision_score(y, p)) if n_pos and n_neg else None,
        "accuracy": _r(accuracy_score(y, yp)),
        "balanced_accuracy": _r(balanced_accuracy_score(y, yp)) if n_pos and n_neg else None,
        "tpr": _r(tp / n_pos) if n_pos else None,
        "fpr": _r(fp / n_neg) if n_neg else None,
        "precision": _r(precision_score(y, yp, zero_division=0)),
        "f1": _r(f1_score(y, yp, zero_division=0)),
        "brier": _r(brier_score_loss(y, p)) if n_pos and n_neg else None,
        "ece_10": _r(_ece(y, p)) if n_pos and n_neg else None,
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
    }


class DikeGraphDataset(Dataset):
    def __init__(self, shas: List[str], cache_dir: Path):
        self.shas = [str(s).lower() for s in shas]
        self.cache_dir = cache_dir

    def __len__(self) -> int:
        return len(self.shas)

    def __getitem__(self, idx: int) -> Data:
        return torch.load(self.cache_dir / f"{self.shas[idx]}.pt", map_location="cpu", weights_only=False)


def build_graph_cache(
    pred: pd.DataFrame,
    cfg_dir: Path,
    cache_dir: Path,
    svd: Any,
    hasher: Any,
    data_root: Path,
    force: bool = False,
) -> Tuple[List[Data], np.ndarray, np.ndarray]:
    """Build per-sha PyG Data cache and tabular arrays aligned with pred rows."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    bundle_like = SimpleNamespace(svd=svd, hasher=hasher)
    stats_rows: List[List[float]] = []
    pool_rows: List[List[float]] = []
    built = 0
    t0 = time.perf_counter()
    for i, rec in enumerate(pred.itertuples(index=False), 1):
        sha = str(rec.sha256).lower()
        pt_path = cache_dir / f"{sha}.pt"
        if force or not pt_path.exists():
            cfg_path = cfg_dir / f"{sha}.json"
            if not cfg_path.exists():
                raise FileNotFoundError(f"Missing reduced CFG for predicted sample {sha}: {cfg_path}")
            with cfg_path.open("r", encoding="utf-8") as fh:
                cfg = json.load(fh)
            feat = extract_and_featurize(
                bundle_like, cfg_dict=cfg, file_path=None,
                reduce_pcc=True, is_already_reduced=True,
                timeout_s=60, memory_cap_mb=4096, max_nodes_abstain=150000,
            )
            if feat.get("error_code"):
                raise RuntimeError(f"Featurization failed for {sha}: {feat['error_code']} {feat.get('error_reason')}")
            x = torch.from_numpy(np.asarray(feat["x"], dtype=np.float32))
            ei = torch.from_numpy(np.asarray(feat["edge_index"], dtype=np.int64))
            data = Data(x=x, edge_index=ei, y=torch.tensor([int(rec.label)], dtype=torch.long))
            tmp = pt_path.parent / (pt_path.name + ".tmp")
            torch.save(data, tmp)
            tmp.replace(pt_path)
            built += 1
            if built % 200 == 0:
                print(f"[BaselineEval] Built graph cache {built} ({time.perf_counter()-t0:.1f}s)", flush=True)
        else:
            data = torch.load(pt_path, map_location="cpu", weights_only=False)
        x = data.x
        ei = data.edge_index
        n = int(x.shape[0])
        e = int(ei.shape[1])
        is_x86 = 1.0 if str(getattr(rec, "arch_key", "")) == "x86" else 0.0
        fs = float(getattr(rec, "file_size", 0) or 0)
        stats_rows.append([np.log1p(fs), np.log1p(n), np.log1p(e), float(e) / max(n, 1), is_x86])
        if n > 0:
            pool_rows.append(np.concatenate([x.mean(dim=0).numpy(), x.max(dim=0).values.numpy()], axis=0))
        else:
            pool_rows.append(np.zeros(88, dtype=np.float32))
    return [], np.asarray(stats_rows, dtype=np.float32), np.asarray(pool_rows, dtype=np.float32)


def _paired_bootstrap_auc_diff(
    y: np.ndarray, p_a: np.ndarray, p_b: np.ndarray, n_boot: int = 500, seed: int = 43
) -> Tuple[Optional[float], Optional[float], Optional[float]]:
    """Stratified paired bootstrap CI for AUC(a) - AUC(b)."""
    if len(np.unique(y)) < 2 or n_boot <= 0:
        return None, None, None
    rng = np.random.RandomState(seed)
    pos_idx = np.where(y == 1)[0]
    neg_idx = np.where(y == 0)[0]
    diffs: List[float] = []
    for _ in range(n_boot):
        take = np.concatenate([
            rng.choice(pos_idx, size=len(pos_idx), replace=True),
            rng.choice(neg_idx, size=len(neg_idx), replace=True),
        ])
        auc_a = roc_auc_score(y[take], p_a[take])
        auc_b = roc_auc_score(y[take], p_b[take])
        diffs.append(float(auc_a - auc_b))
    arr = np.asarray(diffs)
    lo, hi = np.percentile(arr, [2.5, 97.5])
    return _r(lo), _r(hi), _r(np.mean(arr))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, default=DEFAULT_DATA_ROOT)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--baseline-dir", type=Path, default=DEFAULT_BASELINE_DIR)
    parser.add_argument("--tag", default="full")
    parser.add_argument("--manifest", type=Path,
                        default=PROJECT_ROOT / "data_v5_public_eval" / "manifests" / "dike_cohort_manifest.csv")
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--n-boot", type=int, default=500)
    parser.add_argument("--force-cache", action="store_true")
    args = parser.parse_args()

    pred_csv = args.output_dir / f"dike_v5_{args.tag}_predictions.csv"
    if not pred_csv.exists():
        raise SystemExit(f"Missing v5 predictions: {pred_csv}")
    v5_all = pd.read_csv(pred_csv)
    v5_all["sha256"] = v5_all["sha256"].astype(str).str.lower()
    pred = v5_all[v5_all["decision"] == "PREDICTED"].copy().reset_index(drop=True)
    if len(pred) == 0:
        raise SystemExit("No PREDICTED rows in v5 predictions CSV.")
    print(f"[BaselineEval] Cohort = v5 graph-scored rows: n={len(pred)}", flush=True)

    svd = joblib.load(PROJECT_ROOT / "models_v5" / "fitted_svd_32_v5.joblib")
    hasher = _make_vectorizer()
    cfg_dir = args.data_root / "dikedataset" / "processed" / "cfgs_pcc"
    cache_dir = args.data_root / "dikedataset" / "processed" / "dike_stage2_baseline"
    _, X_stats, X_pool = build_graph_cache(
        pred, cfg_dir, cache_dir, svd, hasher, args.data_root, force=args.force_cache
    )
    y = pred["label"].to_numpy(dtype=int)
    shas = pred["sha256"].tolist()

    pred_out: pd.DataFrame = pred[[
        "sha256", "label", "arch_key", "family_primary", "file_size", "malice",
        "probability_malware", "delta_z", "verdict",
    ]].copy()
    pred_out = pred_out.rename(columns={
        "probability_malware": "v5_p_mal", "delta_z": "v5_delta_z", "verdict": "v5_verdict",
    })

    rows: List[Dict[str, Any]] = []
    paired_rows: List[Dict[str, Any]] = []
    model_specs: Dict[str, Tuple[np.ndarray, Optional[np.ndarray]]] = {}

    # v5 row on the same cohort
    v5_y = y
    v5_p = pred["probability_malware"].to_numpy(dtype=float)
    v5_dz = pred["delta_z"].to_numpy(dtype=float)
    v5_m = _metrics(v5_y, v5_p, v5_dz)
    meta_path = args.baseline_dir / "train_metadata.json"
    training_meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    v5_row = {"model": "graphshield_v5", "family": "Ours (ImprovedGraphShield)", "params": 43331,
              "train_time_s": None, **v5_m}
    rows.append(v5_row)
    print(f"[BaselineEval] graphshield_v5: AUC={v5_m['roc_auc']} acc={v5_m['accuracy']} TPR={v5_m['tpr']} FPR={v5_m['fpr']}", flush=True)

    # --- GBDT models ------------------------------------------------------------
    for name, X_use in (
        ("gbdt_cfg_stats", X_stats),
        ("gbdt_stats_plus_pool44", np.hstack([X_stats, X_pool])),
    ):
        ckpt = args.baseline_dir / f"{name}.joblib"
        if not ckpt.exists():
            print(f"[BaselineEval] Skipping {name} (missing {ckpt})", flush=True)
            continue
        clf = joblib.load(ckpt)
        p = clf.predict_proba(X_use)[:, 1].astype(float)
        m = _metrics(y, p)
        meta = training_meta.get("models", {}).get(name, {})
        rows.append({"model": name, "family": "Tabular GBDT", "params": 0,
                     "train_time_s": meta.get("train_time_s"), **m})
        pred_out[f"{name}_p_mal"] = p
        model_specs[name] = (p, None)
        _paired_row(paired_rows, name, y, p, v5_p, v5_dz, args.n_boot)
        print(f"[BaselineEval] {name}: AUC={m['roc_auc']} acc={m['accuracy']} TPR={m['tpr']} FPR={m['fpr']}", flush=True)

    # --- PoolMLP ---------------------------------------------------------------
    ckpt = args.baseline_dir / "pool_mlp_no_mp.pt"
    if ckpt.exists():
        state = torch.load(ckpt, map_location="cpu", weights_only=False)
        mlp = bpm.PoolMLP(in_dim=88, hidden=64)
        mlp.load_state_dict(state["state_dict"])
        mlp.eval()
        with torch.no_grad():
            probs = F.softmax(mlp(torch.from_numpy(X_pool)), dim=1)[:, 1].numpy().astype(float)
        m = _metrics(y, probs)
        meta = training_meta.get("models", {}).get("pool_mlp_no_mp", {})
        rows.append({"model": "pool_mlp_no_mp", "family": "Non-GNN MLP",
                     "params": sum(p.numel() for p in mlp.parameters()),
                     "train_time_s": meta.get("train_time_s"), **m})
        pred_out["pool_mlp_no_mp_p_mal"] = probs
        model_specs["pool_mlp_no_mp"] = (probs, None)
        _paired_row(paired_rows, "pool_mlp_no_mp", y, probs, v5_p, v5_dz, args.n_boot)
        print(f"[BaselineEval] pool_mlp_no_mp: AUC={m['roc_auc']} acc={m['accuracy']}", flush=True)
    else:
        print(f"[BaselineEval] Skipping pool_mlp_no_mp (missing {ckpt})", flush=True)

    # --- GNN models ------------------------------------------------------------
    for gnn_name, label in (
        ("gcn", "Public GNN (Kipf & Welling)"),
        ("gin", "Public GNN (Xu et al. / MalNet)"),
        ("gat", "Public GNN (Velickovic et al.)"),
        ("vanilla_sage", "Public GNN (2-layer GraphSAGE)"),
    ):
        ckpt = args.baseline_dir / f"{gnn_name}.pt"
        if not ckpt.exists():
            print(f"[BaselineEval] Skipping {gnn_name} (missing {ckpt})", flush=True)
            continue
        state = torch.load(ckpt, map_location="cpu", weights_only=False)
        model = bpm.build_gnn_baseline(gnn_name, in_channels=44, hidden_channels=64)
        model.load_state_dict(state["state_dict"])
        model.eval()
        scaler = tp3.TemperatureScaler()
        if state.get("scaler_state_dict"):
            scaler.load_state_dict(state["scaler_state_dict"])
        scaler.eval()
        ds = DikeGraphDataset(shas, cache_dir)
        loader = DataLoader(ds, batch_size=args.batch_size, shuffle=False, num_workers=0)
        all_p: List[float] = []
        all_dz: List[float] = []
        with torch.no_grad():
            for batch in loader:
                logits = model(batch.x, batch.edge_index, batch.batch)
                scaled = scaler(logits)
                probs = F.softmax(scaled, dim=1)[:, 1]
                dz = logits[:, 1] - logits[:, 0]
                all_p.extend(probs.cpu().numpy().astype(float).tolist())
                all_dz.extend(dz.cpu().numpy().astype(float).tolist())
        probs = np.asarray(all_p, dtype=float)
        dzs = np.asarray(all_dz, dtype=float)
        assert len(probs) == len(y), (len(probs), len(y))
        m = _metrics(y, probs, dzs)
        meta = training_meta.get("models", {}).get(gnn_name, {})
        rows.append({"model": gnn_name, "family": label,
                     "params": sum(p.numel() for p in model.parameters()),
                     "train_time_s": meta.get("train_time_s"), **m})
        pred_out[f"{gnn_name}_p_mal"] = probs
        pred_out[f"{gnn_name}_delta_z"] = dzs
        model_specs[gnn_name] = (probs, dzs)
        _paired_row(paired_rows, gnn_name, y, probs, v5_p, v5_dz, args.n_boot, dz_m=dzs)
        print(f"[BaselineEval] {gnn_name}: AUC={m['roc_auc']} acc={m['accuracy']} TPR={m['tpr']} FPR={m['fpr']}", flush=True)

    comp_df = pd.DataFrame(rows)
    paired_df = pd.DataFrame(paired_rows)
    comp_df.to_csv(args.output_dir / "dike_baseline_comparison.csv", index=False)
    paired_df.to_csv(args.output_dir / "dike_baseline_paired_stats.csv", index=False)
    pred_out.to_csv(args.output_dir / "dike_baseline_predictions.csv", index=False)

    # Same comparison on the subset with no overlap with any data_v3 manifest.
    leakfree_info: Dict[str, Any] = {"available": False}
    if args.manifest.exists():
        man = pd.read_csv(args.manifest, keep_default_na=False)
        man["sha256"] = man["sha256"].astype(str).str.lower()
        for col in ("leak_in_protocol_v5", "leak_in_any_manifest"):
            if col in man.columns:
                man[col] = man[col].map(
                    lambda v: bool(v) if isinstance(v, (bool, np.bool_))
                    else str(v).strip().lower() in ("1", "true", "yes", "y")
                )
        flags = man[["sha256", "leak_in_protocol_v5", "leak_in_any_manifest"]].drop_duplicates("sha256")
        tagged = pred_out.merge(flags, on="sha256", how="left")
        tagged["leak_in_protocol_v5"] = tagged["leak_in_protocol_v5"].fillna(False).astype(bool)
        tagged["leak_in_any_manifest"] = tagged["leak_in_any_manifest"].fillna(False).astype(bool)
        lf = tagged[~tagged["leak_in_any_manifest"]].reset_index(drop=True)
        if len(lf):
            y_lf = lf["label"].to_numpy(dtype=int)
            v5_p_lf = lf["v5_p_mal"].to_numpy(dtype=float)
            v5_dz_lf = lf["v5_delta_z"].to_numpy(dtype=float)
            comp_meta = comp_df.set_index("model")
            lf_rows: List[Dict[str, Any]] = []
            lf_paired: List[Dict[str, Any]] = []
            v5_row_lf = comp_meta.loc["graphshield_v5"].to_dict()
            v5_row_lf.update(_metrics(y_lf, v5_p_lf, v5_dz_lf))
            v5_row_lf["model"] = "graphshield_v5"
            lf_rows.append(v5_row_lf)
            for name, (_, orig_dz) in model_specs.items():
                if name not in comp_meta.index or f"{name}_p_mal" not in lf.columns:
                    continue
                p_lf = lf[f"{name}_p_mal"].to_numpy(dtype=float)
                dz_lf = None
                if orig_dz is not None and f"{name}_delta_z" in lf.columns:
                    dz_lf = lf[f"{name}_delta_z"].to_numpy(dtype=float)
                row_lf = comp_meta.loc[name].to_dict()
                row_lf["model"] = name
                row_lf.update(_metrics(y_lf, p_lf, dz_lf))
                lf_rows.append(row_lf)
                _paired_row(lf_paired, name, y_lf, p_lf, v5_p_lf, v5_dz_lf, args.n_boot, dz_m=dz_lf)
            comp_lf = pd.DataFrame(lf_rows)
            paired_lf = pd.DataFrame(lf_paired)
            comp_lf.to_csv(args.output_dir / "dike_baseline_comparison_leakfree.csv", index=False)
            paired_lf.to_csv(args.output_dir / "dike_baseline_paired_stats_leakfree.csv", index=False)
            leakfree_info = {
                "available": True,
                "n": int(len(lf)),
                "n_malware": int((y_lf == 1).sum()),
                "n_benign": int((y_lf == 0).sum()),
                "results": lf_rows,
                "paired_vs_v5": lf_paired,
            }
            print(f"[BaselineEval] Leak-free subset n={len(lf)}; saved leak-free comparison outputs", flush=True)

    summary = {
        "tag": args.tag,
        "cohort": "v5 decision == PREDICTED (graph-model scored)",
        "n": int(len(y)),
        "n_malware": int((y == 1).sum()),
        "n_benign": int((y == 0).sum()),
        "results": rows,
        "paired_vs_v5": paired_rows,
        "leakfree_subset": leakfree_info,
    }
    (args.output_dir / "dike_baseline_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(comp_df.to_string(index=False), flush=True)
    print(f"[BaselineEval] Saved comparison outputs to {args.output_dir}", flush=True)


def _paired_row(
    out: List[Dict[str, Any]],
    name: str,
    y: np.ndarray,
    p: np.ndarray,
    v5_p: np.ndarray,
    v5_dz: np.ndarray,
    n_boot: int,
    dz_m: Optional[np.ndarray] = None,
) -> None:
    """Append paired AUC-difference CI and exact McNemar test vs v5."""
    auc_m = roc_auc_score(y, p)
    auc_v5 = roc_auc_score(y, v5_p)
    lo, hi, mean_diff = _paired_bootstrap_auc_diff(y, p, v5_p, n_boot=n_boot)
    pred_m = ((dz_m >= 0.0) if dz_m is not None else (p >= 0.5)).astype(int)
    pred_v = (v5_dz >= 0.0).astype(int)
    correct_m = pred_m == y
    correct_v = pred_v == y
    b = int((correct_v & ~correct_m).sum())  # v5 right, baseline wrong
    c = int((~correct_v & correct_m).sum())  # v5 wrong, baseline right
    if b + c > 0:
        p_mcnemar = float(binomtest(min(b, c), b + c, 0.5, alternative="two-sided").pvalue)
    else:
        p_mcnemar = 1.0
    out.append({
        "model": name,
        "n": int(len(y)),
        "auc_model": _r(auc_m),
        "auc_v5": _r(auc_v5),
        "auc_diff_model_minus_v5": _r(auc_m - auc_v5),
        "auc_diff_ci95_low": lo,
        "auc_diff_ci95_high": hi,
        "auc_diff_bootstrap_mean": mean_diff,
        "acc_model": _r(accuracy_score(y, pred_m)),
        "acc_v5": _r(accuracy_score(y, pred_v)),
        "acc_diff_model_minus_v5": _r(accuracy_score(y, pred_m) - accuracy_score(y, pred_v)),
        "mcnemar_v5_right_model_wrong": b,
        "mcnemar_v5_wrong_model_right": c,
        "mcnemar_exact_p": _r(p_mcnemar, 6),
    })


if __name__ == "__main__":
    main()
