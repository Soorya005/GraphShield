"""
Seed Variance Analysis & Flip Detection
=========================================
Aggregates metrics across seeds for Original and Reduced arms.
Detects all native test samples whose prediction flips between seeds.
Outputs:
- outputs/seed_variance_evaluation/seed_variance_summary_metrics.csv
- outputs/seed_variance_evaluation/test_sample_flips_between_seeds.csv
"""

import json
import os
from pathlib import Path
import pandas as pd
import numpy as np


def main():
    base_dir = Path("outputs/seed_variance_evaluation")
    root_base = Path("../outputs/seed_variance_evaluation")
    
    # Scan all run directories
    run_dirs = [d for d in base_dir.iterdir() if d.is_dir() and ("_seed" in d.name)]
    if not run_dirs:
        print("No completed seed directories found in", base_dir)
        return

    all_metrics = []
    arm_preds = {"original": {}, "reduced": {}}

    for d in sorted(run_dirs):
        parts = d.name.split("_seed")
        if len(parts) != 2:
            continue
        arm, seed = parts[0], int(parts[1])
        
        m_file = d / "metrics.json"
        p_file = d / "native_test_predictions.csv"
        
        if m_file.exists():
            with open(m_file) as f:
                m = json.load(f)
                all_metrics.append(m)
        
        if p_file.exists():
            df_p = pd.read_csv(p_file)
            arm_preds[arm][seed] = df_p.set_index("filename")

    df_m = pd.DataFrame(all_metrics)
    print("\n--- Current Seed Metrics ---")
    print(df_m[["arm", "seed", "benign_recall", "malware_recall", "macro_f1", "balanced_accuracy"]])

    # Summary Mean and SD
    summary_rows = []
    for arm in ["original", "reduced"]:
        sub = df_m[df_m["arm"] == arm]
        if len(sub) == 0:
            continue
        row = {
            "arm": arm,
            "seeds_completed": len(sub),
            "seeds_list": str(sub["seed"].tolist()),
            "benign_recall_mean": float(sub["benign_recall"].mean()),
            "benign_recall_std": float(sub["benign_recall"].std()) if len(sub) > 1 else 0.0,
            "malware_recall_mean": float(sub["malware_recall"].mean()),
            "malware_recall_std": float(sub["malware_recall"].std()) if len(sub) > 1 else 0.0,
            "macro_f1_mean": float(sub["macro_f1"].mean()),
            "macro_f1_std": float(sub["macro_f1"].std()) if len(sub) > 1 else 0.0,
            "balanced_accuracy_mean": float(sub["balanced_accuracy"].mean()),
            "balanced_accuracy_std": float(sub["balanced_accuracy"].std()) if len(sub) > 1 else 0.0,
        }
        summary_rows.append(row)

    df_summary = pd.DataFrame(summary_rows)
    for p in [base_dir, root_base]:
        df_summary.to_csv(p / "seed_variance_summary_metrics.csv", index=False)
    print("\nSummary Metrics:\n", df_summary)

    # Analyze sample flips
    flip_rows = []
    for arm in ["original", "reduced"]:
        seeds = sorted(arm_preds[arm].keys())
        if len(seeds) < 2:
            continue
        ref_seed = seeds[0]
        ref_df = arm_preds[arm][ref_seed]
        
        for fn, r_row in ref_df.iterrows():
            preds = [r_row["pred"]]
            probs = [r_row["prob"]]
            for s in seeds[1:]:
                if fn in arm_preds[arm][s].index:
                    s_row = arm_preds[arm][s].loc[fn]
                    preds.append(s_row["pred"])
                    probs.append(s_row["prob"])
            
            # Did it flip?
            if len(set(preds)) > 1:
                flip_rows.append({
                    "arm": arm,
                    "filename": fn,
                    "label": r_row["label"],
                    "family": r_row["family"],
                    "architecture": r_row["architecture"],
                    "nodes": r_row["nodes"],
                    "edges": r_row["edges"],
                    "predictions": str(dict(zip(seeds, preds))),
                    "probabilities": str(dict(zip(seeds, [round(p, 4) for p in probs]))),
                    "flip_count": len(set(preds)),
                })

    df_flips = pd.DataFrame(flip_rows)
    for p in [base_dir, root_base]:
        df_flips.to_csv(p / "test_sample_flips_between_seeds.csv", index=False)
    print(f"\nTotal flipping samples found across completed seeds: {len(df_flips)}")


if __name__ == "__main__":
    main()
