"""
Generate Presentation & Defense Quality Charts
==============================================
Generates publication-ready figures for GraphShield audit, LOFO zero-day
generalization, benign architecture stratification, and seed stability.

Outputs saved to:
1. outputs/presentation_charts/
2. ARTIFACT_DIR for instant viewing in report
"""

import json
import os
import re
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np
import pandas as pd
import seaborn as sns

# Styling configuration
plt.style.use("seaborn-v0_8-whitegrid" if "seaborn-v0_8-whitegrid" in plt.style.available else "default")
plt.rcParams["font.sans-serif"] = ["DejaVu Sans", "Arial", "Helvetica"]
plt.rcParams["axes.edgecolor"] = "#cccccc"
plt.rcParams["axes.linewidth"] = 0.8
plt.rcParams["grid.color"] = "#eeeeee"
plt.rcParams["grid.linestyle"] = "--"
plt.rcParams["grid.alpha"] = 0.7

ARTIFACT_DIR = Path(r"C:\Users\SOORYA\.gemini\antigravity-ide\brain\f476cce0-538e-4ce0-a64e-f75b806c59a1")
LOCAL_OUT_DIR = Path("outputs/presentation_charts")
LOCAL_OUT_DIR.mkdir(parents=True, exist_ok=True)


def parse_ci(ci_str: str) -> tuple[float, float]:
    """Parse '[low, high]' string into float tuple."""
    if not isinstance(ci_str, str):
        return (0.0, 0.0)
    cleaned = ci_str.strip("[]() ")
    parts = cleaned.split(",")
    return float(parts[0]), float(parts[1])


def save_fig_dual(fig, filename: str):
    """Save to both local output dir and artifact dir at 300 DPI."""
    local_p = LOCAL_OUT_DIR / filename
    art_p = ARTIFACT_DIR / filename
    fig.savefig(local_p, dpi=300, bbox_inches="tight")
    fig.savefig(art_p, dpi=300, bbox_inches="tight")
    print(f"Saved: {local_p} & {art_p}")


# ==============================================================================
# CHART 1: LOFO Zero-Day Generalization (Recall across Unseen Families)
# ==============================================================================
def plot_lofo_zero_day_generalization():
    df_gnn = pd.read_csv("outputs/gnn_lofo_evaluation/gnn_lofo_reduced_summary.csv")
    df_st1 = pd.read_csv("outputs/lofo_stage1_evaluation/lofo_stage1_summary_by_family.csv")

    families = ["Winwebsec", "Zbot", "Locker", "Zeroaccess", "Mediyes"]
    counts = {"Winwebsec": 4260, "Zbot": 1430, "Locker": 237, "Zeroaccess": 53, "Mediyes": 1442}
    labels = [f"{fam}\n(N={counts[fam]:,})" for fam in families]

    gnn_rec = []
    gnn_err_low = []
    gnn_err_high = []
    for fam in families:
        r = df_gnn[df_gnn["left_out_family"] == fam].iloc[0]
        rec = r["malware_recall"] * 100
        low, high = parse_ci(r["malware_recall_95ci"])
        gnn_rec.append(rec)
        gnn_err_low.append(rec - low * 100)
        gnn_err_high.append(high * 100 - rec)

    lgb_rec = []
    lgb_err_low = []
    lgb_err_high = []
    for fam in families:
        r = df_st1[(df_st1["model"] == "LightGBM") & (df_st1["family"] == fam)].iloc[0]
        rec = r["malware_recall"] * 100
        low, high = parse_ci(r["malware_recall_95ci"])
        lgb_rec.append(rec)
        lgb_err_low.append(rec - low * 100)
        lgb_err_high.append(high * 100 - rec)

    lr_rec = []
    lr_err_low = []
    lr_err_high = []
    for fam in families:
        r = df_st1[(df_st1["model"] == "Token-Bag LR") & (df_st1["family"] == fam)].iloc[0]
        rec = r["malware_recall"] * 100
        low, high = parse_ci(r["malware_recall_95ci"])
        lr_rec.append(rec)
        lr_err_low.append(rec - low * 100)
        lr_err_high.append(high * 100 - rec)

    x = np.arange(len(families))
    width = 0.26

    fig, ax = plt.subplots(figsize=(11, 6.5))

    c_gnn = "#1f77b4"  # Royal blue
    c_lgb = "#ff7f0e"  # Amber orange
    c_lr = "#2ca02c"   # Forest green

    rects1 = ax.bar(x - width, gnn_rec, width, yerr=[gnn_err_low, gnn_err_high],
                    label="GraphShield (PCC Reduced GraphSAGE)", color=c_gnn, capsize=4, edgecolor="black", linewidth=0.7, zorder=3)
    rects2 = ax.bar(x, lgb_rec, width, yerr=[lgb_err_low, lgb_err_high],
                    label="LightGBM (PE Metadata Baseline)", color=c_lgb, capsize=4, edgecolor="black", linewidth=0.7, zorder=3)
    rects3 = ax.bar(x + width, lr_rec, width, yerr=[lr_err_low, lr_err_high],
                    label="Token-Bag LR (API Strings Baseline)", color=c_lr, capsize=4, edgecolor="black", linewidth=0.7, zorder=3)

    # Annotate bar values
    def autolabel(rects, text_color):
        for rect in rects:
            height = rect.get_height()
            offset = 2.5 if height < 90 else -5
            tc = text_color if height < 90 else "white"
            ax.annotate(f"{height:.1f}%",
                        xy=(rect.get_x() + rect.get_width() / 2, height),
                        xytext=(0, offset),
                        textcoords="offset points",
                        ha="center", va="bottom" if height < 90 else "top",
                        fontsize=8.5, fontweight="bold", color=tc)

    autolabel(rects1, "#0d3b66")
    autolabel(rects2, "#b85d00")
    autolabel(rects3, "#185c18")

    # Annotations highlighting major insights
    ax.annotate("+35.5% GNN\nAdvantage", xy=(x[0] - width, gnn_rec[0]), xytext=(x[0] - 0.45, 107),
                ha="center", fontsize=8.5, fontweight="bold", color=c_gnn,
                arrowprops=dict(arrowstyle="->", color=c_gnn, lw=1.2))

    ax.annotate("LightGBM\nCollapses (0.6%)", xy=(x[4], lgb_rec[4]), xytext=(x[4] - 0.05, 25),
                ha="center", fontsize=8.5, fontweight="bold", color=c_lgb,
                arrowprops=dict(arrowstyle="->", color=c_lgb, lw=1.2))

    ax.set_ylabel("Malware Recall on Unseen Zero-Day Family (%)", fontsize=11, fontweight="bold")
    ax.set_title("Leave-One-Family-Out (LOFO) Zero-Day Generalization Benchmark\n(Exact 95% Clopper-Pearson Confidence Intervals)",
                 fontsize=13, fontweight="bold", pad=15)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=10, fontweight="bold")
    ax.set_ylim(0, 115)
    ax.legend(loc="upper right", frameon=True, framealpha=0.95, fontsize=9.5)
    ax.grid(axis="y", linestyle="--", alpha=0.5, zorder=0)

    save_fig_dual(fig, "lofo_zero_day_generalization.png")
    plt.close(fig)


# ==============================================================================
# CHART 2: Architecture-Stratified Benign Specificity (x86 vs x64)
# ==============================================================================
def plot_benign_recall_by_architecture():
    df_gnn = pd.read_csv("outputs/gnn_lofo_evaluation/gnn_lofo_reduced_summary.csv")

    families = ["Winwebsec", "Zbot", "Locker", "Zeroaccess", "Mediyes"]
    x = np.arange(len(families))
    width = 0.28

    overall_ben = [df_gnn[df_gnn["left_out_family"] == f]["benign_recall"].iloc[0] * 100 for f in families]
    x86_ben = [df_gnn[df_gnn["left_out_family"] == f]["benign_x86_recall"].iloc[0] * 100 for f in families]
    x64_ben = [df_gnn[df_gnn["left_out_family"] == f]["benign_x64_recall"].iloc[0] * 100 for f in families]

    fig, ax = plt.subplots(figsize=(10, 6))

    c_all = "#4a5568"
    c_x86 = "#3182ce"
    c_x64 = "#38a169"

    r1 = ax.bar(x - width, overall_ben, width, label="Overall Benign Recall (N=160)", color=c_all, edgecolor="black", linewidth=0.7)
    r2 = ax.bar(x, x86_ben, width, label="32-bit x86 Benign Recall (N=60)", color=c_x86, edgecolor="black", linewidth=0.7)
    r3 = ax.bar(x + width, x64_ben, width, label="64-bit x64 Benign Recall (N=100)", color=c_x64, edgecolor="black", linewidth=0.7)

    for rects in [r1, r2, r3]:
        for rect in rects:
            h = rect.get_height()
            ax.annotate(f"{h:.1f}%",
                        xy=(rect.get_x() + rect.get_width() / 2, h),
                        xytext=(0, 2),
                        textcoords="offset points",
                        ha="center", va="bottom",
                        fontsize=8, fontweight="bold")

    ax.set_ylabel("Benign Recall / Specificity (%)", fontsize=11, fontweight="bold")
    ax.set_title("GNN Benign Specificity Stratified by Binary Architecture\n(Evaluated on 800 Deduplicated Native Windows Binaries Across 5 LOFO Folds)",
                 fontsize=12, fontweight="bold", pad=15)
    ax.set_xticks(x)
    ax.set_xticklabels([f"Fold {i+1}\n(Leaving {f})" for i, f in enumerate(families)], fontsize=9.5, fontweight="bold")
    ax.set_ylim(70, 108)
    ax.axhline(100.0, color="#38a169", linestyle=":", alpha=0.7, label="100% Perfect Specificity Line")
    ax.legend(loc="lower right", frameon=True, framealpha=0.95, fontsize=9.5)

    save_fig_dual(fig, "benign_recall_architecture_stratification.png")
    plt.close(fig)


# ==============================================================================
# CHART 3: Seed Stability & Flips Analysis (5 Seeds x 2 Arms)
# ==============================================================================
def plot_seed_stability_and_arms():
    seeds = [7, 42, 99, 1337, 2026]
    orig_dir = Path("outputs/seed_variance_evaluation")

    orig_mal, orig_ben, orig_f1 = [], [], []
    red_mal, red_ben, red_f1 = [], [], []

    for s in seeds:
        with open(orig_dir / f"original_seed{s}" / "metrics.json") as f:
            d = json.load(f)
            orig_mal.append(d["malware_recall"] * 100)
            orig_ben.append(d["benign_recall"] * 100)
            orig_f1.append(d["macro_f1"] * 100)

        with open(orig_dir / f"reduced_seed{s}" / "metrics.json") as f:
            d = json.load(f)
            red_mal.append(d["malware_recall"] * 100)
            red_ben.append(d["benign_recall"] * 100)
            red_f1.append(d["macro_f1"] * 100)

    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(14, 5))

    x = np.arange(len(seeds))
    w = 0.35

    # Panel 1: Malware Recall
    ax1.bar(x - w/2, orig_mal, w, label="Original Arm", color="#2b6cb0", edgecolor="black", linewidth=0.6)
    ax1.bar(x + w/2, red_mal, w, label="PCC Reduced Arm", color="#dd6b20", edgecolor="black", linewidth=0.6)
    ax1.set_title("Malware Recall Across 5 Seeds\n(Parity: 99.52% vs 99.59%)", fontsize=11, fontweight="bold")
    ax1.set_xticks(x)
    ax1.set_xticklabels([f"Seed {s}" for s in seeds], fontsize=9)
    ax1.set_ylim(95, 101)
    ax1.set_ylabel("Recall (%)", fontsize=10, fontweight="bold")
    ax1.legend(loc="lower left", fontsize=8.5)

    # Panel 2: Benign Recall
    b1 = ax2.bar(x - w/2, orig_ben, w, label="Original Arm", color="#2b6cb0", edgecolor="black", linewidth=0.6)
    b2 = ax2.bar(x + w/2, red_ben, w, label="PCC Reduced Arm", color="#dd6b20", edgecolor="black", linewidth=0.6)
    # Highlight Seed 99 converged marker
    ax2.scatter(2 + w/2, 100.0, color="#38a169", s=90, zorder=5, marker="*", label="Seed 99 (Epoch 15 Converged: 100%)")
    ax2.set_title("Benign Recall Across 5 Seeds\n(Diagnostic: Seed 99 early-stopped @ep2)", fontsize=11, fontweight="bold")
    ax2.set_xticks(x)
    ax2.set_xticklabels([f"Seed {s}" for s in seeds], fontsize=9)
    ax2.set_ylim(80, 103)
    ax2.legend(loc="lower left", fontsize=8)

    # Panel 3: Macro-F1
    ax3.bar(x - w/2, orig_f1, w, label="Original Arm", color="#2b6cb0", edgecolor="black", linewidth=0.6)
    ax3.bar(x + w/2, red_f1, w, label="PCC Reduced Arm", color="#dd6b20", edgecolor="black", linewidth=0.6)
    ax3.set_title("Macro-F1 Across 5 Seeds\n(High Stability: Mean 0.985 vs 0.980)", fontsize=11, fontweight="bold")
    ax3.set_xticks(x)
    ax3.set_xticklabels([f"Seed {s}" for s in seeds], fontsize=9)
    ax3.set_ylim(90, 101)
    ax3.legend(loc="lower left", fontsize=8.5)

    plt.suptitle("GraphShield Seed Variance & Arm Comparison Benchmark (N=10 Models on 2,484 Native Test Binaries)",
                 fontsize=13, fontweight="bold", y=1.02)
    plt.tight_layout()
    save_fig_dual(fig, "seed_variance_stability.png")
    plt.close(fig)


# ==============================================================================
# CHART 4: Test Sample Prediction Stability & Flips Breakdown
# ==============================================================================
def plot_test_flips_breakdown():
    df_flips = pd.read_csv("outputs/seed_variance_evaluation/test_sample_flips_between_seeds.csv")
    total_samples = 2484

    # Flips in Reduced Arm
    red_flips = df_flips[df_flips["arm"] == "reduced"]
    n_ben_flips = len(red_flips[red_flips["label"] == 0])
    n_mal_flips = len(red_flips[red_flips["label"] == 1])
    n_stable = total_samples - (n_ben_flips + n_mal_flips)

    fig, ax = plt.subplots(figsize=(8.5, 6))

    labels = [
        f"Completely Stable Invariant\nAcross All 5 Seeds\n({n_stable:,} / 2,484 | {n_stable/total_samples*100:.1f}%)",
        f"Small 32-bit Benign Flips\n(Driven by Seed 99 Ep 2 Early-Stop)\n({n_ben_flips} / 2,484 | {n_ben_flips/total_samples*100:.2f}%)",
        f"Borderline Malware Flips\n({n_mal_flips} / 2,484 | {n_mal_flips/total_samples*100:.2f}%)",
    ]
    sizes = [n_stable, n_ben_flips, n_mal_flips]
    colors = ["#2b6cb0", "#e53e3e", "#dd6b20"]
    explode = (0, 0.12, 0.12)

    wedges, texts, autotexts = ax.pie(
        sizes, explode=explode, labels=labels, colors=colors,
        autopct="%1.1f%%", startangle=140,
        pctdistance=0.75,
        textprops=dict(color="#1a202c", fontsize=10, fontweight="bold"),
        wedgeprops=dict(width=0.45, edgecolor="white", linewidth=2)  # Donut
    )

    for at in autotexts:
        at.set_color("white")
        at.set_fontsize(11)
        at.set_weight("bold")

    ax.set_title("Test Sample Prediction Consistency Across 5 Random Seeds\n(PCC Reduced Arm on 2,484 Native Test Binaries)",
                 fontsize=12, fontweight="bold", pad=20)

    # Note center text
    ax.text(0, 0, f"98.15%\nInvariant\nStability", ha="center", va="center", fontsize=12, fontweight="bold", color="#2b6cb0")

    save_fig_dual(fig, "test_sample_flips_breakdown.png")
    plt.close(fig)


# ==============================================================================
# CHART 5: Multi-Metric LOFO Performance Comparison (Balanced Acc & Macro-F1)
# ==============================================================================
def plot_lofo_multimetric_summary():
    df_gnn = pd.read_csv("outputs/gnn_lofo_evaluation/gnn_lofo_reduced_summary.csv")
    df_st1 = pd.read_csv("outputs/lofo_stage1_evaluation/lofo_stage1_summary_by_family.csv")

    families = ["Winwebsec", "Zbot", "Locker", "Zeroaccess", "Mediyes"]
    x = np.arange(len(families))
    w = 0.26

    gnn_bal = [df_gnn[df_gnn["left_out_family"] == f]["balanced_accuracy"].iloc[0] * 100 for f in families]
    lgb_bal = [df_st1[(df_st1["model"] == "LightGBM") & (df_st1["family"] == f)]["balanced_accuracy"].iloc[0] * 100 for f in families]
    lr_bal = [df_st1[(df_st1["model"] == "Token-Bag LR") & (df_st1["family"] == f)]["balanced_accuracy"].iloc[0] * 100 for f in families]

    gnn_f1 = [df_gnn[df_gnn["left_out_family"] == f]["macro_f1"].iloc[0] * 100 for f in families]
    lgb_f1 = [df_st1[(df_st1["model"] == "LightGBM") & (df_st1["family"] == f)]["macro_f1"].iloc[0] * 100 for f in families]
    lr_f1 = [df_st1[(df_st1["model"] == "Token-Bag LR") & (df_st1["family"] == f)]["macro_f1"].iloc[0] * 100 for f in families]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 6))

    c_gnn = "#1f77b4"
    c_lgb = "#ff7f0e"
    c_lr = "#2ca02c"

    # Balanced Accuracy
    ax1.bar(x - w, gnn_bal, w, label="GraphShield (GraphSAGE)", color=c_gnn, edgecolor="black", linewidth=0.7)
    ax1.bar(x, lgb_bal, w, label="LightGBM (Metadata)", color=c_lgb, edgecolor="black", linewidth=0.7)
    ax1.bar(x + w, lr_bal, w, label="Token-Bag LR (API Strings)", color=c_lr, edgecolor="black", linewidth=0.7)
    ax1.set_title("Balanced Accuracy on Unseen Family Fold", fontsize=12, fontweight="bold")
    ax1.set_xticks(x)
    ax1.set_xticklabels(families, fontsize=10, fontweight="bold")
    ax1.set_ylim(40, 105)
    ax1.set_ylabel("Balanced Accuracy (%)", fontsize=11, fontweight="bold")
    ax1.legend(loc="lower left", fontsize=9)

    # Macro-F1
    ax2.bar(x - w, gnn_f1, w, label="GraphShield (GraphSAGE)", color=c_gnn, edgecolor="black", linewidth=0.7)
    ax2.bar(x, lgb_f1, w, label="LightGBM (Metadata)", color=c_lgb, edgecolor="black", linewidth=0.7)
    ax2.bar(x + w, lr_f1, w, label="Token-Bag LR (API Strings)", color=c_lr, edgecolor="black", linewidth=0.7)
    ax2.set_title("Macro-F1 Score on Unseen Family Fold", fontsize=12, fontweight="bold")
    ax2.set_xticks(x)
    ax2.set_xticklabels(families, fontsize=10, fontweight="bold")
    ax2.set_ylim(0, 105)
    ax2.set_ylabel("Macro-F1 (%)", fontsize=11, fontweight="bold")
    ax2.legend(loc="upper right", fontsize=9)

    plt.suptitle("Leave-One-Family-Out (LOFO) Overall Generalization Metrics Across Models",
                 fontsize=14, fontweight="bold", y=1.02)
    plt.tight_layout()
    save_fig_dual(fig, "multi_metric_lofo_summary.png")
    plt.close(fig)


def main():
    print("Generating presentation-quality charts...")
    plot_lofo_zero_day_generalization()
    plot_benign_recall_by_architecture()
    plot_seed_stability_and_arms()
    plot_test_flips_breakdown()
    plot_lofo_multimetric_summary()
    print("All 5 presentation charts generated successfully!")


if __name__ == "__main__":
    main()
