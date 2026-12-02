"""
scripts/run_pcc_ablation_v2.py
==============================
Weeks 2-3 PCC Ablation (No Training / Re-extraction):
1. Exact full-corpus PCC node & edge reduction % across all 2,516 v2 CV graphs
   computed from cfgs_pcc/*.json provenance (original_nodes / original_edges).
2. Paired unreduced vs PCC-reduced inference comparison across all paired CFGs
   in data_v3/processed/{benign,malware} vs data_v3/reduced/{benign,malware}:
   - Latency (median & p90 ms/graph)
   - Prediction agreement, logit drift, and unseen-in-training accuracy / ROC AUC delta.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
import time
from typing import Any, Dict, List

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, roc_auc_score
import torch
import torch.nn.functional as F

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.web.bundle import VersionedBundle, extract_and_featurize

DATA_V3 = PROJECT_ROOT / "data_v3"
WIN_DATA_V3 = Path("/mnt/c/Users/SOORYA/projects/major project/malware/data_v3")
RAW_PAIRED_DATA = WIN_DATA_V3 if (WIN_DATA_V3 / "processed" / "benign").exists() else DATA_V3
SPLITS_CSV = DATA_V3 / "manifests" / "protocol_splits_v2.csv"
PCC_DIR = DATA_V3 / "processed" / "cfgs_pcc"
OUT_DIR = Path("/mnt/c/Users/SOORYA/projects/major project/malware/outputs_v2")
if not OUT_DIR.exists():
    OUT_DIR = PROJECT_ROOT / "outputs_v2"


def compute_full_corpus_reduction_stats(splits_df: pd.DataFrame) -> Dict[str, Any]:
    hl = splits_df[splits_df["split"].isin(["train", "val", "test"])].copy()
    hl["sha"] = hl["sha256"].str.lower()

    rows = []
    for _, r in hl.iterrows():
        p = PCC_DIR / f"{r['sha']}_cfg.json"
        if not p.exists():
            continue
        with open(p, "r", encoding="utf-8") as fh:
            d = json.load(fh)
        nodes = d.get("nodes") or []
        edges = d.get("edges") or []
        pcc_n = len(nodes)
        pcc_e = len(edges)
        removed_n = sum(len(e.get("original_nodes") or []) for e in edges if e.get("is_compressed"))
        comp_e = sum(1 for e in edges if e.get("is_compressed"))
        expanded_e = sum(len(e.get("original_edges") or []) for e in edges if e.get("is_compressed"))
        orig_n = pcc_n + removed_n
        orig_e = pcc_e - comp_e + expanded_e
        rows.append({
            "sha256": r["sha"],
            "label": int(r["label"]),
            "architecture": str(r["architecture"]),
            "orig_n": orig_n,
            "pcc_n": pcc_n,
            "orig_e": orig_e,
            "pcc_e": pcc_e,
        })

    df = pd.DataFrame(rows)
    def _agg(sub: pd.DataFrame) -> Dict[str, Any]:
        on, pn = int(sub["orig_n"].sum()), int(sub["pcc_n"].sum())
        oe, pe = int(sub["orig_e"].sum()), int(sub["pcc_e"].sum())
        per_graph_red = (1.0 - sub["pcc_n"] / sub["orig_n"].clip(lower=1)) * 100.0
        return {
            "n_graphs": len(sub),
            "total_orig_nodes": on,
            "total_pcc_nodes": pn,
            "pooled_node_reduction_pct": round((1.0 - pn / max(1, on)) * 100.0, 2),
            "mean_per_graph_node_reduction_pct": round(float(per_graph_red.mean()), 2),
            "median_per_graph_node_reduction_pct": round(float(per_graph_red.median()), 2),
            "total_orig_edges": oe,
            "total_pcc_edges": pe,
            "pooled_edge_reduction_pct": round((1.0 - pe / max(1, oe)) * 100.0, 2),
        }

    return {
        "overall": _agg(df),
        "benign": _agg(df[df["label"] == 0]),
        "malware": _agg(df[df["label"] == 1]),
        "x86": _agg(df[df["architecture"] == "x86"]),
        "x64": _agg(df[df["architecture"] == "x64"]),
    }


def evaluate_paired_unreduced_vs_pcc(splits_df: pd.DataFrame) -> Dict[str, Any]:
    bundle = VersionedBundle.load_v2(
        model_path=PROJECT_ROOT / "models_v2" / "best_production_graphshield_v3.pt",
        scaler_path=PROJECT_ROOT / "models_v2" / "temperature_scaler_v3.pt",
        svd_path=DATA_V3 / "models" / "fitted_svd_32_v2.joblib",
        version="v2.0.0",
    )
    meta = splits_df.set_index(splits_df["sha256"].str.lower()).to_dict(orient="index")

    pairs = []
    for sub in ("benign", "malware"):
        raw_dir = RAW_PAIRED_DATA / "processed" / sub
        red_dir = RAW_PAIRED_DATA / "reduced" / sub
        if not raw_dir.exists() or not red_dir.exists():
            continue
        for rp in sorted(raw_dir.glob("*_cfg.json")):
            sha = rp.name.replace("_cfg.json", "").lower()
            cp = red_dir / f"{sha}_cfg_reduced.json"
            if cp.exists():
                m = meta.get(sha, {})
                pairs.append((sha, 0 if sub == "benign" else 1, str(m.get("split", "unknown")), rp, cp))

    prev_threads = torch.get_num_threads()
    torch.set_num_threads(1)

    recs = []
    for sha, lbl, spl, rp, cp in pairs:
        with open(rp, "r", encoding="utf-8") as fh:
            d_orig = json.load(fh)
        with open(cp, "r", encoding="utf-8") as fh:
            d_pcc = json.load(fh)

        f_o = extract_and_featurize(bundle, cfg_dict=d_orig, reduce_pcc=False, max_nodes_abstain=500000)
        f_p = extract_and_featurize(bundle, cfg_dict=d_pcc, reduce_pcc=False, is_already_reduced=True, max_nodes_abstain=500000)
        if f_o.get("error_code") or f_p.get("error_code"):
            continue

        def _infer(x, ei):
            t0 = time.perf_counter()
            with torch.no_grad():
                xt = torch.from_numpy(x.astype(np.float32))
                eit = torch.from_numpy(ei.astype(np.int64))
                bt = torch.zeros(xt.size(0), dtype=torch.long)
                rl = bundle.model(xt, eit, bt)
                sl = bundle.scaler(rl) if bundle.scaler is not None else rl
                prob = float(F.softmax(sl, dim=1)[0, 1].item())
                dz = float((rl[0, 1] - rl[0, 0]).item())
            ms = (time.perf_counter() - t0) * 1000.0
            return prob, dz, ms

        p_o, z_o, ms_o = _infer(f_o["x"], f_o["edge_index"])
        p_p, z_p, ms_p = _infer(f_p["x"], f_p["edge_index"])
        recs.append({
            "sha256": sha,
            "label": lbl,
            "split": spl,
            "orig_nodes": int(f_o["x"].shape[0]),
            "pcc_nodes": int(f_p["x"].shape[0]),
            "orig_ms": ms_o,
            "pcc_ms": ms_p,
            "prob_orig": p_o,
            "prob_pcc": p_p,
            "logit_orig": z_o,
            "logit_pcc": z_p,
            "pred_orig": int(p_o >= 0.5),
            "pred_pcc": int(p_p >= 0.5),
        })

    torch.set_num_threads(prev_threads)
    df = pd.DataFrame(recs)
    df.to_csv(OUT_DIR / "pcc_ablation_paired.csv", index=False)

    eval_sub = df[~df["split"].isin(["train", "unknown"])].copy()
    has_both = len(eval_sub) > 0 and eval_sub["label"].nunique() == 2

    return {
        "n_paired_total": len(df),
        "mean_orig_nodes": round(float(df["orig_nodes"].mean()), 1),
        "mean_pcc_nodes": round(float(df["pcc_nodes"].mean()), 1),
        "paired_node_reduction_pct": round((1.0 - df["pcc_nodes"].sum() / max(1, df["orig_nodes"].sum())) * 100.0, 2),
        "orig_latency_median_ms": round(float(df["orig_ms"].median()), 3),
        "pcc_latency_median_ms": round(float(df["pcc_ms"].median()), 3),
        "orig_latency_p90_ms": round(float(df["orig_ms"].quantile(0.9)), 3),
        "pcc_latency_p90_ms": round(float(df["pcc_ms"].quantile(0.9)), 3),
        "prediction_agreement_all": round(float((df["pred_orig"] == df["pred_pcc"]).mean()), 4),
        "mean_abs_prob_diff": round(float((df["prob_orig"] - df["prob_pcc"]).abs().mean()), 4),
        "eval_non_train_n": len(eval_sub),
        "eval_non_train_acc_orig": round(float(accuracy_score(eval_sub["label"], eval_sub["pred_orig"])), 4) if len(eval_sub) else None,
        "eval_non_train_acc_pcc": round(float(accuracy_score(eval_sub["label"], eval_sub["pred_pcc"])), 4) if len(eval_sub) else None,
        "eval_non_train_auc_orig": round(float(roc_auc_score(eval_sub["label"], eval_sub["prob_orig"])), 4) if has_both else None,
        "eval_non_train_auc_pcc": round(float(roc_auc_score(eval_sub["label"], eval_sub["prob_pcc"])), 4) if has_both else None,
    }


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    splits_df = pd.read_csv(SPLITS_CSV)
    corpus_stats = compute_full_corpus_reduction_stats(splits_df)
    paired_stats = evaluate_paired_unreduced_vs_pcc(splits_df)
    report = {
        "full_corpus_2516_reduction": corpus_stats,
        "paired_unreduced_vs_pcc": paired_stats,
    }
    out_p = OUT_DIR / "pcc_ablation_v2_report.json"
    out_p.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
