"""
Independent Batch Evaluation on New Dataset Cohort
===================================================
Evaluates frozen GraphShield models on the newly downloaded dataset
(data/new_eval_dataset/dataset_manifest.csv) without retraining.

Usage:
  python scripts/test_new_dataset.py --arm reduced
  python scripts/test_new_dataset.py --arm original
  python scripts/test_new_dataset.py --sample malware_locky
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from pathlib import Path

import pandas as pd
from sklearn.metrics import accuracy_score, balanced_accuracy_score, confusion_matrix

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = PROJECT_ROOT / "data" / "new_eval_dataset" / "dataset_manifest.csv"
OUTPUT_DIR = PROJECT_ROOT / "outputs" / "new_dataset_evaluation"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def main():
    parser = argparse.ArgumentParser(description="Evaluate GraphShield on New Dataset Cohort")
    parser.add_argument("--arm", type=str, default="reduced", choices=["reduced", "original"])
    parser.add_argument("--sample", type=str, default=None, help="Evaluate a single sample_id")
    parser.add_argument("--manifest", type=str, default=str(MANIFEST_PATH))
    args = parser.parse_args()

    manifest_p = Path(args.manifest)
    if not manifest_p.exists():
        print(f"Error: Manifest not found at {manifest_p}. Run scripts/download_new_eval_dataset.py first.")
        sys.exit(1)

    df_manifest = pd.read_csv(manifest_p)
    print("=" * 75)
    print(f"EVALUATING GRAPHSHIELD ON NEW DATASET ({args.arm.upper()} ARM)")
    print(f"Loaded {len(df_manifest)} samples from manifest: {manifest_p.name}")
    print("=" * 75)

    from src.web.config import WebAppConfig
    from src.web.pipeline import WebAnalysisPipeline

    config = WebAppConfig.load()
    pipeline = WebAnalysisPipeline(config)

    records = []
    for _, row in df_manifest.iterrows():
        s_id = row["sample_id"]
        if args.sample and s_id != args.sample:
            continue

        rel_path = row["relative_path"]
        abs_path = PROJECT_ROOT / "data" / "new_eval_dataset" / rel_path
        if not abs_path.exists():
            print(f"  [MISSING] {s_id} ({rel_path})")
            continue

        res = pipeline.analyze_binary(str(abs_path), arm=args.arm)
        is_correct = None
        if res.decision == "PREDICTED" and res.verdict:
            pred_lbl = 1 if res.verdict == "MALWARE" else 0
            is_correct = bool(pred_lbl == int(row["ground_truth_label"]))

        record = {
            "sample_id": s_id,
            "filename": row["filename"],
            "category": row["category"],
            "family": row["family"],
            "architecture": row["architecture"],
            "ground_truth": row["ground_truth_class"],
            "ground_truth_label": int(row["ground_truth_label"]),
            "decision": res.decision,
            "verdict": res.verdict,
            "abstention_code": res.abstention_code,
            "abstention_reason": res.abstention_reason,
            "confidence": res.confidence,
            "prob_malware": res.probability_malware,
            "delta_z": res.delta_z,
            "is_correct": is_correct,
            "warnings_count": len(res.warnings),
            "warnings": "; ".join(res.warnings) if res.warnings else "",
            "nodes": res.graph_metrics.get("num_nodes"),
            "edges": res.graph_metrics.get("num_edges"),
        }
        records.append(record)
        status_sym = "[ABSTAIN]" if res.decision == "ABSTAINED" else ("[PASS]" if is_correct else "[FAIL]")
        print(f"  {status_sym} {s_id:25s} | True: {row['ground_truth_class']:7s} | Pred: {str(res.verdict):7s} | Decision: {res.decision}")

    df_results = pd.DataFrame(records)
    out_csv = OUTPUT_DIR / f"new_dataset_eval_{args.arm}.csv"
    df_results.to_csv(out_csv, index=False)
    print(f"\nSaved detailed evaluation report: {out_csv}")

    # Compute summary metrics for predicted samples
    df_pred = df_results[df_results["decision"] == "PREDICTED"].copy()
    n_abstained = len(df_results[df_results["decision"] == "ABSTAINED"])
    print("\n" + "=" * 50)
    print(f"EVALUATION SUMMARY ({args.arm.upper()} ARM)")
    print("=" * 50)
    print(f"Total Samples Evaluated: {len(df_results)}")
    print(f"Abstained (.NET / OOD):  {n_abstained}")
    print(f"Classified by GNN:       {len(df_pred)}")

    if len(df_pred) > 0:
        y_true = df_pred["ground_truth_label"].astype(int)
        y_pred = df_pred["verdict"].apply(lambda v: 1 if v == "MALWARE" else 0)
        acc = accuracy_score(y_true, y_pred)
        bal_acc = balanced_accuracy_score(y_true, y_pred)
        cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
        print(f"Accuracy on Classified:  {acc * 100:.2f}%")
        print(f"Balanced Accuracy:       {bal_acc * 100:.2f}%")
        print("Confusion Matrix [ [TN, FP], [FN, TP] ]:")
        print(cm)
    print("=" * 50)


if __name__ == "__main__":
    main()
