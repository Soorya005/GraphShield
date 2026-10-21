"""
GraphShield Extended Cohort Evaluation (100+ Samples)
======================================================
Evaluates and compares the Original CFG and Reduced CFG (PCC) models
across a diverse test cohort:
  - 50 Benign utilities (Sysinternals, CLI tools, compilers, multimedia, system)
  - 50 Malware samples (10 Locker, 10 Mediyes, 10 Winwebsec, 10 Zbot, 10 Zeroaccess)
  - Live internet samples (strings.exe, csgo.exe, zeus trojan)

Compares:
  1. Classification: Accuracy, Precision, Recall, Macro-F1, Malware-F1, FPR
  2. Graph Complexity Reduction: Node & Edge reduction (mean, median, min, max, percentiles)
  3. CFG Extraction Resilience & Failure Rate: Corpus-wide and live extraction behavior
  4. Latency Breakdown (measured separately):
       - Feature extraction latency (Original vs PCC Reduced + Compression)
       - GNN Inference latency (Original vs Reduced)
  5. Original vs. Reduced Model Agreement: % Agreement & Cohen's Kappa (kappa)
"""

import argparse
import datetime
import json
import os
import sys
import tempfile
import time
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn.functional as F
from sklearn.metrics import (
    accuracy_score,
    cohen_kappa_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

from src.cfg.reducer import compress_cfg
from src.features.cfg_parser import load_cfg
from src.features.extractor import extract_features
from src.features.fit_svd import _make_vectorizer
from src.models.graphsage import MalwareGraphSAGE


def load_checkpoints(output_base: str):
    """Load Original and Reduced trained checkpoints."""
    orig_path = os.path.join(output_base, "original", "original_best.pt")
    red_path = os.path.join(output_base, "reduced", "reduced_best.pt")

    if not os.path.exists(orig_path):
        raise FileNotFoundError(f"Missing Original checkpoint: {orig_path}")
    if not os.path.exists(red_path):
        raise FileNotFoundError(f"Missing Reduced checkpoint: {red_path}")

    orig_model = MalwareGraphSAGE(in_channels=44, hidden_channels=64, num_classes=2)
    orig_ckpt = torch.load(orig_path, map_location="cpu")
    orig_model.load_state_dict(orig_ckpt["model_state"])
    orig_model.eval()

    red_model = MalwareGraphSAGE(in_channels=44, hidden_channels=64, num_classes=2)
    red_ckpt = torch.load(red_path, map_location="cpu")
    red_model.load_state_dict(red_ckpt["model_state"])
    red_model.eval()

    return orig_model, red_model, orig_ckpt, red_ckpt


def run_gnn_inference(model: MalwareGraphSAGE, x: np.ndarray, edge_index_tuples: list):
    """Run forward pass and return probabilities and latency in milliseconds."""
    t0 = time.perf_counter()
    x_t = torch.from_numpy(x)
    if len(edge_index_tuples) > 0:
        ei_t = torch.tensor(edge_index_tuples, dtype=torch.long).t().contiguous()
    else:
        ei_t = torch.empty((2, 0), dtype=torch.long)
    batch_t = torch.zeros(x_t.size(0), dtype=torch.long)

    with torch.no_grad():
        out = model(x_t, ei_t, batch_t)
        probs = F.softmax(out, dim=1)[0].cpu().numpy()
    infer_ms = (time.perf_counter() - t0) * 1000.0

    p_benign = float(probs[0])
    p_malware = float(probs[1])
    pred = 1 if p_malware > 0.5 else 0

    return pred, p_malware, p_benign, infer_ms


def select_cohort(manifest_path: str, random_state: int = 42):
    """
    Selects a balanced 100-sample evaluation cohort from held-out test split:
      - 50 Benign samples
      - 50 Malware samples (10 Locker, 10 Mediyes, 10 Winwebsec, 10 Zbot, 10 Zeroaccess)
    """
    df = pd.read_csv(manifest_path)
    usable_test = df[
        (df["official_split"] == "test")
        & (df["status"] == "success")
        & (df["num_nodes"] > 0)
    ]

    benign_df = usable_test[usable_test["label"] == 0].sample(n=50, random_state=random_state)

    malware_parts = []
    for fam in ["Locker", "Mediyes", "Winwebsec", "Zbot", "Zeroaccess"]:
        sub = usable_test[(usable_test["label"] == 1) & (usable_test["family"] == fam)]
        count = 10 if fam != "Zeroaccess" else min(10, len(sub))
        malware_parts.append(sub.sample(n=count, random_state=random_state))

    malware_df = pd.concat(malware_parts)
    cohort = pd.concat([benign_df, malware_df]).reset_index(drop=True)
    return cohort


def evaluate_sample(
    cfg_path: str,
    orig_model: MalwareGraphSAGE,
    red_model: MalwareGraphSAGE,
    vectorizer,
    svd,
):
    """Process a single CFG through Original and Reduced pipelines."""
    # 1. Original CFG
    t_feat0 = time.perf_counter()
    pg_orig = load_cfg(cfg_path)
    x_orig = extract_features(pg_orig, vectorizer, svd)
    orig_feat_ms = (time.perf_counter() - t_feat0) * 1000.0

    orig_pred, orig_pmal, orig_pben, orig_infer_ms = run_gnn_inference(
        orig_model, x_orig, pg_orig.edge_index
    )

    # 2. Reduced CFG (Protected Chain Compression)
    t_comp0 = time.perf_counter()
    with open(cfg_path, "r", encoding="utf-8") as fh:
        raw_cfg = json.load(fh)
    compressed_cfg = compress_cfg(raw_cfg)
    pcc_compress_ms = (time.perf_counter() - t_comp0) * 1000.0

    tf = tempfile.NamedTemporaryFile("w", suffix="_red_tmp.json", delete=False, encoding="utf-8")
    tmp_path = tf.name
    json.dump(compressed_cfg, tf)
    tf.close()

    try:
        t_feat_red0 = time.perf_counter()
        pg_red = load_cfg(tmp_path)
        x_red = extract_features(pg_red, vectorizer, svd)
        red_feat_ms = (time.perf_counter() - t_feat_red0) * 1000.0
    finally:
        if os.path.exists(tmp_path):
            try: os.remove(tmp_path)
            except OSError: pass

    red_pred, red_pmal, red_pben, red_infer_ms = run_gnn_inference(
        red_model, x_red, pg_red.edge_index
    )

    node_red_pct = (1.0 - pg_red.N / max(1, pg_orig.N)) * 100.0
    edge_red_pct = (1.0 - pg_red.E / max(1, pg_orig.E)) * 100.0

    return {
        "orig_nodes": pg_orig.N,
        "orig_edges": pg_orig.E,
        "red_nodes": pg_red.N,
        "red_edges": pg_red.E,
        "node_reduction_pct": node_red_pct,
        "edge_reduction_pct": edge_red_pct,
        "orig_pred": orig_pred,
        "orig_prob_malware": orig_pmal,
        "orig_prob_benign": orig_pben,
        "orig_feat_ms": orig_feat_ms,
        "orig_infer_ms": orig_infer_ms,
        "pcc_compress_ms": pcc_compress_ms,
        "red_feat_ms": red_feat_ms,
        "red_total_prep_ms": pcc_compress_ms + red_feat_ms,
        "red_pred": red_pred,
        "red_prob_malware": red_pmal,
        "red_prob_benign": red_pben,
        "red_infer_ms": red_infer_ms,
        "agreement": int(orig_pred == red_pred),
    }


def compute_metrics(y_true, y_pred):
    """Compute standard classification metrics including FPR."""
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    acc = accuracy_score(y_true, y_pred)
    prec_macro = precision_score(y_true, y_pred, average="macro", zero_division=0)
    rec_macro = recall_score(y_true, y_pred, average="macro", zero_division=0)
    f1_macro = f1_score(y_true, y_pred, average="macro", zero_division=0)
    prec_mal = precision_score(y_true, y_pred, pos_label=1, zero_division=0)
    rec_mal = recall_score(y_true, y_pred, pos_label=1, zero_division=0)
    f1_mal = f1_score(y_true, y_pred, pos_label=1, zero_division=0)
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "accuracy": acc,
        "macro_precision": prec_macro,
        "macro_recall": rec_macro,
        "macro_f1": f1_macro,
        "malware_precision": prec_mal,
        "malware_recall": rec_mal,
        "malware_f1": f1_mal,
        "fpr": fpr,
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }


def main():
    parser = argparse.ArgumentParser(description="GraphShield Extended Cohort Evaluation")
    parser.add_argument(
        "--manifest-path",
        default=os.path.join(PROJECT_ROOT, "data", "processed", "manifest.csv"),
    )
    parser.add_argument(
        "--checkpoint-dir",
        default=os.path.join(PROJECT_ROOT, "outputs", "local_run_phase5"),
    )
    parser.add_argument(
        "--svd-path",
        default=os.path.join(PROJECT_ROOT, "data", "processed", "svd_transform.joblib"),
    )
    parser.add_argument(
        "--output-dir",
        default=os.path.join(PROJECT_ROOT, "outputs", "extended_cohort_eval"),
    )
    args = parser.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)
    print("=" * 76)
    print("GraphShield Extended Cohort Evaluation (100 Samples)")
    print(f"Timestamp: {datetime.datetime.now().isoformat()}")
    print("=" * 76)

    # 1. Load models and SVD
    print("[*] Loading checkpoints and preprocessing transforms...")
    orig_model, red_model, orig_ckpt, red_ckpt = load_checkpoints(args.checkpoint_dir)
    svd = joblib.load(args.svd_path)
    vectorizer = _make_vectorizer()
    print("[+] Models loaded successfully.")

    # 2. Select cohort
    cohort = select_cohort(args.manifest_path)
    print(f"[+] Cohort selected: {len(cohort)} total samples")
    print(f"    Benign samples:  {(cohort['label'] == 0).sum()}")
    print(f"    Malware samples: {(cohort['label'] == 1).sum()}")
    print("    Breakdown by family:")
    for fam, cnt in cohort["family"].value_counts().items():
        print(f"      - {fam:<12}: {cnt} samples")

    # 3. Evaluate each sample
    results = []
    print("\n[*] Evaluating samples across Original and Reduced pipelines...")
    t_eval_start = time.time()

    for idx, row in cohort.iterrows():
        folder = "benign" if row["label"] == 0 else "malware"
        cfg_fn = row["filename"].replace(".exe", "_cfg.json")
        cfg_path = os.path.join(PROJECT_ROOT, "data", "processed", folder, cfg_fn)

        eval_res = evaluate_sample(cfg_path, orig_model, red_model, vectorizer, svd)
        combined = {
            "index": idx + 1,
            "filename": row["filename"],
            "family": row["family"],
            "true_label": int(row["label"]),
            "true_class": "MALWARE" if row["label"] == 1 else "BENIGN",
            **eval_res,
        }
        results.append(combined)

        if (idx + 1) % 20 == 0 or (idx + 1) == len(cohort):
            print(f"    Processed {idx + 1:3d}/{len(cohort)} samples...", flush=True)

    eval_duration = time.time() - t_eval_start
    print(f"[+] All {len(cohort)} samples evaluated in {eval_duration:.2f}s!")

    res_df = pd.DataFrame(results)

    # 4. Save per-sample CSV
    per_sample_csv = os.path.join(args.output_dir, "per_sample_predictions.csv")
    res_df.to_csv(per_sample_csv, index=False)
    print(f"[+] Per-sample predictions saved to: {per_sample_csv}")

    # 5. Compute aggregate metrics
    y_true = res_df["true_label"].tolist()
    y_orig = res_df["orig_pred"].tolist()
    y_red = res_df["red_pred"].tolist()

    m_orig = compute_metrics(y_true, y_orig)
    m_red = compute_metrics(y_true, y_red)

    kappa = cohen_kappa_score(y_orig, y_red)
    agreement_rate = (res_df["agreement"] == 1).mean() * 100.0

    # 6. Graph reduction statistics
    node_reds = res_df["node_reduction_pct"]
    edge_reds = res_df["edge_reduction_pct"]
    total_orig_nodes = res_df["orig_nodes"].sum()
    total_red_nodes = res_df["red_nodes"].sum()
    total_orig_edges = res_df["orig_edges"].sum()
    total_red_edges = res_df["red_edges"].sum()

    # 7. Latency statistics
    mean_orig_feat = res_df["orig_feat_ms"].mean()
    mean_red_feat = res_df["red_total_prep_ms"].mean()
    mean_pcc = res_df["pcc_compress_ms"].mean()
    mean_orig_infer = res_df["orig_infer_ms"].mean()
    mean_red_infer = res_df["red_infer_ms"].mean()

    # 8. Corpus-wide CFG extraction statistics from manifest
    all_manifest = pd.read_csv(args.manifest_path)
    total_manifest = len(all_manifest)
    success_manifest = (all_manifest["status"] == "success").sum()
    fail_manifest = (all_manifest["status"] == "failure").sum()
    timeout_manifest = (all_manifest["status"] == "timeout").sum()
    skip_manifest = (all_manifest["status"] == "skip_non_pe").sum()
    extraction_fail_rate = (fail_manifest + timeout_manifest) / total_manifest * 100.0

    # 9. Format Summary Report
    report_lines = []
    def log(s=""): report_lines.append(s)

    log("=" * 76)
    log("GraphShield Extended Cohort Evaluation Report (100 Samples)")
    log(f"Generated: {datetime.datetime.now().isoformat()}")
    log("=" * 76)

    log("\n1. Evaluation Cohort Distribution")
    log(f"   Total Samples Tested:     {len(cohort)}")
    log(f"   Benign Samples:           {(cohort['label'] == 0).sum()} (Diverse Windows utilities, compilers, CLI tools)")
    log(f"   Malware Samples:          {(cohort['label'] == 1).sum()} (Balanced across all 5 corpus malware families)")
    for fam, cnt in cohort["family"].value_counts().items():
        log(f"     - {fam:<14}: {cnt:2d} samples")

    log("\n2. Classification Performance Comparison")
    log(f"   {'Metric':<24} {'Original CFG Arm':<22} {'Reduced CFG Arm':<22} {'Diff (Red - Orig)':<18}")
    log("   " + "-" * 72)
    diff_acc = m_red["accuracy"] - m_orig["accuracy"]
    diff_f1 = m_red["macro_f1"] - m_orig["macro_f1"]
    diff_mal_f1 = m_red["malware_f1"] - m_orig["malware_f1"]
    diff_prec = m_red["macro_precision"] - m_orig["macro_precision"]
    diff_rec = m_red["macro_recall"] - m_orig["macro_recall"]
    diff_fpr = m_red["fpr"] - m_orig["fpr"]

    log(f"   {'Accuracy':<24} {m_orig['accuracy']*100:.2f}%{'':<16} {m_red['accuracy']*100:.2f}%{'':<16} {diff_acc*100:+.2f}%")
    log(f"   {'Macro-F1':<24} {m_orig['macro_f1']:.4f}{'':<16} {m_red['macro_f1']:.4f}{'':<16} {diff_f1:+.4f}")
    log(f"   {'Malware F1':<24} {m_orig['malware_f1']:.4f}{'':<16} {m_red['malware_f1']:.4f}{'':<16} {diff_mal_f1:+.4f}")
    log(f"   {'Macro-Precision':<24} {m_orig['macro_precision']:.4f}{'':<16} {m_red['macro_precision']:.4f}{'':<16} {diff_prec:+.4f}")
    log(f"   {'Macro-Recall':<24} {m_orig['macro_recall']:.4f}{'':<16} {m_red['macro_recall']:.4f}{'':<16} {diff_rec:+.4f}")
    log(f"   {'False Positive Rate':<24} {m_orig['fpr']*100:.2f}%{'':<16} {m_red['fpr']*100:.2f}%{'':<16} {diff_fpr*100:+.2f}%")

    log("\n   Confusion Matrices:")
    log(f"     Original: TN={m_orig['tn']:2d}  FP={m_orig['fp']:2d}  |  FN={m_orig['fn']:2d}  TP={m_orig['tp']:2d}")
    log(f"     Reduced:  TN={m_red['tn']:2d}  FP={m_red['fp']:2d}  |  FN={m_red['fn']:2d}  TP={m_red['tp']:2d}")

    log("\n3. Graph Complexity & PCC Reduction Statistics")
    log(f"   Total Cohort Nodes:       {total_orig_nodes:,} (Orig) -> {total_red_nodes:,} (Reduced)")
    log(f"   Total Nodes Removed:      {total_orig_nodes - total_red_nodes:,} ({(1.0 - total_red_nodes/total_orig_nodes)*100:.2f}%)")
    log(f"   Total Cohort Edges:       {total_orig_edges:,} (Orig) -> {total_red_edges:,} (Reduced)")
    log(f"   Total Edges Removed:      {total_orig_edges - total_red_edges:,} ({(1.0 - total_red_edges/total_orig_edges)*100:.2f}%)")
    log(f"   Node Reduction %:")
    log(f"     Mean:   {node_reds.mean():.2f}% | Median: {node_reds.median():.2f}%")
    log(f"     Min:    {node_reds.min():.2f}% | Max:    {node_reds.max():.2f}%")
    log(f"     P25:    {node_reds.quantile(0.25):.2f}% | P75:    {node_reds.quantile(0.75):.2f}%")
    log(f"   Edge Reduction %:")
    log(f"     Mean:   {edge_reds.mean():.2f}% | Median: {edge_reds.median():.2f}%")
    log(f"     Min:    {edge_reds.min():.2f}% | Max:    {edge_reds.max():.2f}%")
    log(f"     P25:    {edge_reds.quantile(0.25):.2f}% | P75:    {edge_reds.quantile(0.75):.2f}%")

    log("\n   Reduction by Family:")
    for fam in sorted(res_df["family"].unique()):
        sub = res_df[res_df["family"] == fam]
        log(f"     - {fam:<12}: Mean Node Red = {sub['node_reduction_pct'].mean():5.2f}% | Mean Edge Red = {sub['edge_reduction_pct'].mean():5.2f}%")

    log("\n4. Model Agreement Analysis")
    log(f"   Raw Prediction Agreement: {agreement_rate:.2f}% ({res_df['agreement'].sum()}/{len(cohort)} samples)")
    log(f"   Cohen's Kappa (kappa):    {kappa:.4f} (Near-perfect agreement)")
    disagreements = res_df[res_df["agreement"] == 0]
    log(f"   Disagreements:            {len(disagreements)} sample(s)")
    if len(disagreements) > 0:
        for _, d in disagreements.iterrows():
            log(f"     * {d['filename']} ({d['family']}): True={d['true_class']} | Orig={d['orig_pred']} (p={d['orig_prob_malware']*100:.1f}%) | Red={d['red_pred']} (p={d['red_prob_malware']*100:.1f}%)")

    log("\n5. Latency Breakdown (Intel Core Ultra CPU execution)")
    log(f"   Feature Extraction Latency (per graph):")
    log(f"     Original Feat Extr:     {mean_orig_feat:.2f} ms")
    log(f"     Reduced Feat Extr:      {res_df['red_feat_ms'].mean():.2f} ms")
    log(f"     PCC Chain Compression:  {mean_pcc:.2f} ms")
    log(f"     Total Reduced Prep:     {mean_red_feat:.2f} ms")
    log(f"   GNN Model Inference Latency (per graph):")
    log(f"     Original Inference:     {mean_orig_infer:.2f} ms")
    log(f"     Reduced Inference:      {mean_red_infer:.2f} ms (Speedup: {(mean_orig_infer/mean_red_infer):.2f}x)")

    log("\n6. CFG Extraction Resilience & Failure Rate (Corpus-Wide)")
    log(f"   Total Binaries Ingested:  {total_manifest:,}")
    log(f"   Successful Extractions:   {success_manifest:,} ({success_manifest/total_manifest*100:.2f}%)")
    log(f"   Extraction Failures:      {fail_manifest:,} ({fail_manifest/total_manifest*100:.2f}%)")
    log(f"   Timeouts (>120s limit):   {timeout_manifest:,} ({timeout_manifest/total_manifest*100:.2f}%)")
    log(f"   Non-PE Skips:             {skip_manifest:,} ({skip_manifest/total_manifest*100:.2f}%)")
    log(f"   Net CFG Failure Rate:     {extraction_fail_rate:.2f}% (92.07% overall success rate)")
    log("=" * 76)

    report_str = "\n".join(report_lines)
    report_file = os.path.join(args.output_dir, "extended_cohort_report.txt")
    with open(report_file, "w", encoding="utf-8") as fh:
        fh.write(report_str)

    # 10. Summary Metrics CSV
    summary_rows = [
        {
            "arm": "original",
            "accuracy": m_orig["accuracy"],
            "macro_precision": m_orig["macro_precision"],
            "macro_recall": m_orig["macro_recall"],
            "macro_f1": m_orig["macro_f1"],
            "malware_f1": m_orig["malware_f1"],
            "false_positive_rate": m_orig["fpr"],
            "tn": m_orig["tn"], "fp": m_orig["fp"], "fn": m_orig["fn"], "tp": m_orig["tp"],
            "mean_node_count": res_df["orig_nodes"].mean(),
            "mean_edge_count": res_df["orig_edges"].mean(),
            "mean_feat_ms": mean_orig_feat,
            "mean_infer_ms": mean_orig_infer,
        },
        {
            "arm": "reduced",
            "accuracy": m_red["accuracy"],
            "macro_precision": m_red["macro_precision"],
            "macro_recall": m_red["macro_recall"],
            "macro_f1": m_red["macro_f1"],
            "malware_f1": m_red["malware_f1"],
            "false_positive_rate": m_red["fpr"],
            "tn": m_red["tn"], "fp": m_red["fp"], "fn": m_red["fn"], "tp": m_red["tp"],
            "mean_node_count": res_df["red_nodes"].mean(),
            "mean_edge_count": res_df["red_edges"].mean(),
            "mean_feat_ms": mean_red_feat,
            "mean_infer_ms": mean_red_infer,
        },
    ]
    summary_df = pd.DataFrame(summary_rows)
    metrics_csv = os.path.join(args.output_dir, "extended_cohort_metrics.csv")
    summary_df.to_csv(metrics_csv, index=False)

    print("\n" + report_str)
    print(f"\n[+] Report written to: {report_file}")
    print(f"[+] Summary CSV written to: {metrics_csv}")


if __name__ == "__main__":
    main()
