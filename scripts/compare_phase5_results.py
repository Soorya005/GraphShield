"""
GraphShield Phase 5 -- A/B Comparison Report Generator
=======================================================
Reads phase5_result_original.json and phase5_result_reduced.json
and generates a side-by-side comparison report and CSV.

Usage:
  python scripts/compare_phase5_results.py \
      --output-dir /path/to/outputs           # default: drive outputs
      --local-output-dir ./local_reports/     # optional local copy

The script does NOT run any training.
It only reads the per-arm JSON result files written by train_arm().

Reduction percentages are computed from the matched Original/Reduced
graph metadata stored in each arm's result JSON (total_nodes,
total_edges, mean_nodes, mean_edges fields) and from
reduction_stats in the Reduced result JSON.
"""

import argparse
import csv
import datetime
import json
import os
import sys

# Default output root matches the Colab script
DEFAULT_OUTPUT_ROOT = "/content/drive/MyDrive/GraphShield/outputs"


def parse_args():
    p = argparse.ArgumentParser(
        description="Generate GraphShield Phase 5 A/B comparison report."
    )
    p.add_argument(
        "--output-dir",
        default=DEFAULT_OUTPUT_ROOT,
        help="Directory containing phase5_result_*.json files "
             "(default: %(default)s)"
    )
    p.add_argument(
        "--local-output-dir",
        default=None,
        help="Optional local directory to also write the report and CSV."
    )
    return p.parse_args()


def load_result(output_dir: str, arm: str) -> dict:
    path = os.path.join(output_dir, f"phase5_result_{arm}.json")
    if not os.path.isfile(path):
        raise FileNotFoundError(
            f"Result file for '{arm}' arm not found at {path}. "
            f"Run training for the '{arm}' arm first."
        )
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def load_history(output_dir: str, arm: str):
    path = os.path.join(output_dir, f"phase5_training_history_{arm}.csv")
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        return list(reader)


def _pct_diff(orig_val, red_val, invert=False):
    """
    Returns percentage change from orig to red.
    If invert=True, sign is flipped (so a reduction in nodes
    is reported as a positive reduction percentage).
    """
    if orig_val is None or orig_val == 0:
        return float("nan")
    diff = (red_val - orig_val) / orig_val * 100
    return -diff if invert else diff


def generate_report(orig: dict, red: dict, orig_hist, red_hist) -> str:
    lines = []

    def log(s=""):
        lines.append(s)

    log("=" * 72)
    log("GraphShield Phase 5 -- A/B Comparison Report")
    log(f"Generated: {datetime.datetime.now().isoformat()}")
    if orig.get("is_benchmark_run") or red.get("is_benchmark_run"):
        log("*** WARNING: One or both arms were benchmark (partial-epoch) runs. ***")
        log("*** Results are NOT the full 50-epoch experiment.                  ***")
    log("=" * 72)

    log("\n1. Training Configuration")
    log(f"   Max epochs (locked):     50")
    log(f"   Original effective eps:  {orig.get('effective_epochs', '?')}")
    log(f"   Reduced  effective eps:  {red.get('effective_epochs', '?')}")
    log(f"   Seed: 42  |  Adam lr=0.001  |  wd=1e-4  |  batch=4")
    log(f"   Class weights: benign=4.439210  malware=0.563465")
    log(f"   Node cap: NOT APPLIED")

    log("\n2. Validation Results (internal split, best epoch)")
    log(f"   {'Metric':<25} {'Original':>12} {'Reduced':>12}")
    log(f"   {'-'*25} {'-'*12} {'-'*12}")
    for label, o_val, r_val in [
        ("Best epoch",          orig["best_epoch"],   red["best_epoch"]),
        ("Best val Macro-F1",   orig["best_val_f1"],  red["best_val_f1"]),
        ("Best val ROC-AUC",    orig["best_val_auc"], red["best_val_auc"]),
    ]:
        log(f"   {label:<25} {o_val:>12.4f} {r_val:>12.4f}")

    log("\n3. Official Test Results")
    log(f"   {'Metric':<25} {'Original':>12} {'Reduced':>12} {'Delta':>10}")
    log(f"   {'-'*25} {'-'*12} {'-'*12} {'-'*10}")
    metrics = [
        ("Accuracy",       "test_accuracy"),
        ("Macro-F1",       "test_macro_f1"),
        ("Macro-Precision","test_macro_prec"),
        ("Macro-Recall",   "test_macro_rec"),
        ("ROC-AUC",        "test_roc_auc"),
        ("Malware Prec",   "test_mal_prec"),
        ("Malware Recall", "test_mal_rec"),
        ("Malware F1",     "test_mal_f1"),
    ]
    for label, key in metrics:
        o_v = orig.get(key, float("nan"))
        r_v = red.get(key, float("nan"))
        delta = r_v - o_v if (o_v == o_v and r_v == r_v) else float("nan")
        sign = "+" if delta > 0 else ""
        log(f"   {label:<25} {o_v:>12.4f} {r_v:>12.4f} {sign}{delta:>9.4f}")

    log("\n4. Confusion Matrices")
    for label, res in [("Original", orig), ("Reduced", red)]:
        cm = res.get("confusion_matrix", [[0,0],[0,0]])
        log(f"   {label}: TN={cm[0][0]} FP={cm[0][1]} | FN={cm[1][0]} TP={cm[1][1]}")

    log("\n5. Family-wise Test Results")
    families = ["Locker", "Mediyes", "Winwebsec", "Zbot", "Zeroaccess"]
    log(f"   {'Family':<15} {'O-F1':>7} {'R-F1':>7} {'O-Rec':>7} {'R-Rec':>7} "
        f"{'O-AUC':>7} {'R-AUC':>7} N")
    log(f"   {'-'*15} {'-'*7} {'-'*7} {'-'*7} {'-'*7} {'-'*7} {'-'*7} ---")
    for fam in families:
        o_fam = orig.get("family_results", {}).get(fam, {})
        r_fam = red.get("family_results",  {}).get(fam, {})
        if not o_fam and not r_fam:
            continue
        o_f1  = o_fam.get("f1",  float("nan"))
        r_f1  = r_fam.get("f1",  float("nan"))
        o_rec = o_fam.get("recall", float("nan"))
        r_rec = r_fam.get("recall", float("nan"))
        o_auc = o_fam.get("auc", float("nan"))
        r_auc = r_fam.get("auc", float("nan"))
        n     = o_fam.get("n", r_fam.get("n", "?"))
        log(f"   {fam:<15} {o_f1:>7.4f} {r_f1:>7.4f} {o_rec:>7.4f} {r_rec:>7.4f} "
            f"{o_auc:>7.4f} {r_auc:>7.4f} {n}")

    log("\n6. Graph Size and Reduction (test set)")
    o_nodes = orig.get("mean_nodes", float("nan"))
    r_nodes = red.get("mean_nodes", float("nan"))
    o_edges = orig.get("mean_edges", float("nan"))
    r_edges = red.get("mean_edges", float("nan"))
    node_red_pct = _pct_diff(o_nodes, r_nodes, invert=True)
    edge_red_pct = _pct_diff(o_edges, r_edges, invert=True)
    log(f"   Mean nodes per graph:   Original={o_nodes:.1f}  "
        f"Reduced={r_nodes:.1f}  "
        f"Reduction={node_red_pct:.2f}%")
    log(f"   Mean edges per graph:   Original={o_edges:.1f}  "
        f"Reduced={r_edges:.1f}  "
        f"Reduction={edge_red_pct:.2f}%")

    rs = red.get("reduction_stats")
    if rs:
        log(f"   Node reduction (test):  mean={rs.get('node_mean',0):.2f}%  "
            f"median={rs.get('node_median',0):.2f}%  "
            f"P25={rs.get('node_p25',0):.2f}%  P75={rs.get('node_p75',0):.2f}%")
        log(f"   Edge reduction (test):  mean={rs.get('edge_mean',0):.2f}%  "
            f"median={rs.get('edge_median',0):.2f}%")
        log(f"   Graphs with fewer nodes: {rs.get('nodes_decreased',0)}  "
            f"unchanged: {rs.get('nodes_unchanged',0)}")

    log("\n7. Inference Time")
    for label, res in [("Original", orig), ("Reduced", red)]:
        log(f"   {label}: {res.get('infer_time_s',0):.2f}s total  "
            f"{res.get('infer_ms_per_graph',0):.2f}ms/graph")
    infer_speedup = (orig.get("infer_time_s", 0) /
                     red.get("infer_time_s", 1)
                     if red.get("infer_time_s", 0) > 0 else float("nan"))
    log(f"   Speedup (orig/red): {infer_speedup:.3f}x")

    log("\n8. Training History Summary")
    for label, hist in [("Original", orig_hist), ("Reduced", red_hist)]:
        if hist is None:
            log(f"   {label}: history CSV not found")
            continue
        if hist:
            last = hist[-1]
            log(f"   {label}: {len(hist)} epochs  "
                f"last val_f1={last.get('validation_macro_f1','?')}  "
                f"last val_auc={last.get('validation_roc_auc','?')}")

    log("\n9. Checkpoints")
    log(f"   Original best:   {orig.get('ckpt_path', '?')}")
    log(f"   Reduced  best:   {red.get('ckpt_path', '?')}")

    log("\n10. Reproducibility")
    log(f"   Seed=42  Internal split: 80/20 stratified  "
        f"Best ckpt=val Macro-F1")
    log("    Note: bit-level determinism not guaranteed on CUDA.")

    log("\n" + "=" * 72)
    log("END OF COMPARISON REPORT")
    log("=" * 72)

    return "\n".join(lines)


def generate_csv(orig: dict, red: dict) -> list:
    metrics = [
        ("test_accuracy",   "Test Accuracy"),
        ("test_macro_f1",   "Test Macro-F1"),
        ("test_macro_prec", "Test Macro-Precision"),
        ("test_macro_rec",  "Test Macro-Recall"),
        ("test_roc_auc",    "Test ROC-AUC"),
        ("test_mal_prec",   "Malware Precision"),
        ("test_mal_rec",    "Malware Recall"),
        ("test_mal_f1",     "Malware F1"),
        ("best_epoch",      "Best Epoch"),
        ("best_val_f1",     "Best Val Macro-F1"),
        ("best_val_auc",    "Best Val ROC-AUC"),
        ("infer_time_s",    "Inference Time (s)"),
        ("infer_ms_per_graph", "Inference ms/graph"),
        ("mean_nodes",      "Mean Nodes (test)"),
        ("mean_edges",      "Mean Edges (test)"),
    ]
    rows = []
    for key, label in metrics:
        o_v = orig.get(key, "")
        r_v = red.get(key, "")
        try:
            delta = float(r_v) - float(o_v) if o_v != "" else ""
        except Exception:
            delta = ""
        rows.append({
            "metric": label,
            "original": o_v,
            "reduced": r_v,
            "delta_reduced_minus_original": delta,
        })
    return rows


def main():
    args = parse_args()
    output_dir = args.output_dir
    local_dir  = args.local_output_dir

    print("=" * 72)
    print("GraphShield Phase 5 -- A/B Comparison Report Generator")
    print("=" * 72)
    print(f"Reading results from: {output_dir}")

    try:
        orig = load_result(output_dir, "original")
        print(f"  [OK] Original result: epoch={orig['best_epoch']}  "
              f"test_f1={orig['test_macro_f1']:.4f}")
    except FileNotFoundError as e:
        print(f"  [MISSING] {e}")
        sys.exit(1)

    try:
        red = load_result(output_dir, "reduced")
        print(f"  [OK] Reduced  result: epoch={red['best_epoch']}  "
              f"test_f1={red['test_macro_f1']:.4f}")
    except FileNotFoundError as e:
        print(f"  [MISSING] {e}")
        sys.exit(1)

    orig_hist = load_history(output_dir, "original")
    red_hist  = load_history(output_dir, "reduced")

    report_text = generate_report(orig, red, orig_hist, red_hist)
    csv_rows    = generate_csv(orig, red)

    report_path = os.path.join(output_dir, "phase5_comparison_report.txt")
    csv_path    = os.path.join(output_dir, "phase5_comparison_metrics.csv")

    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report_text)
    print(f"\nComparison report -> {report_path}")

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["metric","original","reduced",
                                          "delta_reduced_minus_original"])
        w.writeheader()
        w.writerows(csv_rows)
    print(f"Comparison CSV     -> {csv_path}")

    # Optionally write a local copy
    if local_dir:
        os.makedirs(local_dir, exist_ok=True)
        local_report = os.path.join(local_dir, "phase5_comparison_report.txt")
        local_csv    = os.path.join(local_dir, "phase5_comparison_metrics.csv")
        with open(local_report, "w", encoding="utf-8") as f:
            f.write(report_text)
        with open(local_csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["metric","original","reduced",
                                              "delta_reduced_minus_original"])
            w.writeheader()
            w.writerows(csv_rows)
        print(f"Local report copy  -> {local_report}")
        print(f"Local CSV copy     -> {local_csv}")

    print()
    print(report_text)


if __name__ == "__main__":
    main()
