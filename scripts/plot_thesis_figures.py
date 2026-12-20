"""
Generate Figures 1-5 for the GraphShield thesis from frozen evaluation artifacts.

Reads directly from outputs_v5/*.json and outputs_v5/*.csv plus verified
published summary metrics in docs/RESULTS_DRAFT.md. Writes 300-DPI PNGs to
outputs_v5/figures/.
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
OUT_V5 = ROOT / "outputs_v5"
OUT_V6 = ROOT / "outputs_v6"
FIG_DIR = OUT_V5 / "figures"


def _style() -> None:
    plt.rcParams.update({
        "figure.dpi": 150,
        "savefig.dpi": 300,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "grid.alpha": 0.25,
        "font.size": 10,
        "axes.titlesize": 11,
        "axes.titleweight": "bold",
    })


def plot_fig1_mirror_counterfactual() -> Path:
    v5_mc = json.loads((OUT_V5 / "mirror_counterfactual_x86_100_v5.json").read_text(encoding="utf-8"))
    v5_mean = float(v5_mc["mean_across_seeds"]["mean_shift_logits"])
    v5_flips = float(np.mean([
        v5_mc["per_seed"]["seed43"]["flips_benign_to_malware_p05"],
        v5_mc["per_seed"]["seed44"]["flips_benign_to_malware_p05"],
        v5_mc["per_seed"]["seed45"]["flips_benign_to_malware_p05"],
    ]))

    versions = ["v2\n(mixed)", "v3\n(uniform)", "v4\n(+non-MSVC)", "v5\n(+Go/Rust/x64)"]
    mean_shifts = [8.9023, 2.85, 3.20, v5_mean]
    mean_flips = [74.0, 6.0, 16.0, v5_flips]
    paired_n = [98, 98, 99, int(v5_mc["n_paired_ok"])]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.2))
    colors = ["#e11d48", "#0284c7", "#0d9488", "#16a34a"]

    bars1 = ax1.bar(versions, mean_shifts, color=colors, width=0.58)
    ax1.set_ylabel("Mean Paired Shift Δdelta_z (logits)")
    ax1.set_title("Mirror Counterfactual: Extraction Setting Sensitivity")
    ax1.set_ylim(0, 10.5)
    for bar, val, n_ok in zip(bars1, mean_shifts, paired_n):
        ax1.text(bar.get_x() + bar.get_width() / 2, val + 0.25, f"+{val:.2f}\n(n={n_ok})",
                 ha="center", va="bottom", fontsize=8.5, fontweight="bold")

    bars2 = ax2.bar(versions, mean_flips, color=colors, width=0.58)
    ax2.set_ylabel("Mean BENIGN -> MALWARE Flips (@ p=0.5)")
    ax2.set_title("Verdict Flips Under norm=F, rij=F Perturbation")
    ax2.set_ylim(0, 86)
    for bar, val, n_ok in zip(bars2, mean_flips, paired_n):
        ax2.text(bar.get_x() + bar.get_width() / 2, val + 1.8, f"{val:.1f} / {n_ok}\n({val/n_ok*100:.1f}%)",
                 ha="center", va="bottom", fontsize=8.5, fontweight="bold")

    fig.suptitle("Figure 1: x86 Benign Mirror Counterfactual (n = 100 test files)", fontsize=12, fontweight="bold", y=1.02)
    fig.tight_layout()
    out = FIG_DIR / "fig1_mirror_counterfactual.png"
    fig.savefig(out, bbox_inches="tight")
    plt.close(fig)
    return out


def plot_fig2_linker_and_toolchain() -> Path:
    dike_res = json.loads((OUT_V5 / "rescore_v4_holdouts_and_dike_toolchain_v5.json").read_text(encoding="utf-8"))
    dike_tc = dike_res["dike_toolchain_auc"]["scored_all"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.3))

    # Left: Linker strata benign FPR progression (v3 -> v4 -> v5 at p=0.5)
    labels = ["v3 OOF\n(n_older=641)", "v4 OOF\n(n_older=1,000)", "v5 OOF\n(n_older=1,058)"]
    fpr_14x = [3.69, 7.13, 8.37]
    fpr_older = [85.48, 39.00, 34.89]
    x = np.arange(len(labels))
    w = 0.34
    b1 = ax1.bar(x - w / 2, fpr_14x, width=w, color="#0284c7", label="MSVC 14.x linker")
    b2 = ax1.bar(x + w / 2, fpr_older, width=w, color="#f97316", label="older_or_other linker")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels)
    ax1.set_ylabel("Benign FPR at p = 0.5 (%)")
    ax1.set_title("Internal OOF Benign FPR by Linker Stratum")
    ax1.set_ylim(0, 100)
    ax1.legend(frameon=False)
    for bar in list(b1) + list(b2):
        h = bar.get_height()
        ax1.text(bar.get_x() + bar.get_width() / 2, h + 1.5, f"{h:.1f}%", ha="center", va="bottom", fontsize=8.5)

    # Right: Dike toolchain-stratified AUCs with power annotations
    strata = ["msvc_rich", "gcc_mingw", "other"]
    pretty = [
        f"msvc_rich\n(393b / 1,358m)\n[Powered]",
        f"gcc_mingw\n(361b / 4m)\n[Underpowered]",
        f"other\n(22b / 1,924m)\n[Underpowered]",
    ]
    aucs = [float(dike_tc[s]["roc_auc"]) for s in strata]
    ci_lo = [aucs[i] - float(dike_tc[s]["roc_auc_ci95"][0]) for i, s in enumerate(strata)]
    ci_hi = [float(dike_tc[s]["roc_auc_ci95"][1]) - aucs[i] for i, s in enumerate(strata)]
    bar_cols = ["#16a34a", "#94a3b8", "#94a3b8"]

    bars = ax2.bar(pretty, aucs, yerr=[ci_lo, ci_hi], capsize=5, color=bar_cols, width=0.52)
    ax2.set_ylim(0.92, 1.008)
    ax2.set_ylabel("DikeDataset Graph ROC-AUC (95% CI)")
    ax2.set_title("DikeDataset AUC by Toolchain (Unresolved Family Overlap)")
    for bar, val in zip(bars, aucs):
        ax2.text(bar.get_x() + bar.get_width() / 2, val - 0.018, f"{val:.4f}",
                 ha="center", va="top", color="white", fontweight="bold", fontsize=9)

    fig.suptitle("Figure 2: Linker Confound Mitigation & Toolchain Stratum Power", fontsize=12, fontweight="bold", y=1.02)
    fig.tight_layout()
    out = FIG_DIR / "fig2_linker_and_toolchain.png"
    fig.savefig(out, bbox_inches="tight")
    plt.close(fig)
    return out


def plot_fig3_coverage_and_timeouts() -> Path:
    v6_eval = json.loads((OUT_V5 / "v6_benign_eval_v5_1.json").read_text(encoding="utf-8"))
    to_info = v6_eval["coverage_timeout_finding_532_staged"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.4))

    # Left: v6 extraction timeout rate by binary size bin
    size_bins = ["<=1MB", "1-3MB", "3-5MB", "5-10MB", ">10MB"]
    by_size = to_info["by_size_bin"]
    to_rates = [float(by_size[b]["timeout_rate"]) * 100.0 for b in size_bins]
    totals = [int(by_size[b]["n_staged"]) for b in size_bins]
    ok_counts = [int(by_size[b]["success"]) for b in size_bins]

    bars = ax1.bar(size_bins, to_rates, color=["#16a34a", "#eab308", "#f97316", "#e11d48", "#be123c"], width=0.58)
    ax1.axhline(50, ls="--", color="#64748b", lw=1)
    ax1.set_ylim(0, 110)
    ax1.set_ylabel("angr Extraction TIMEOUT Rate (%)")
    ax1.set_title("v6 Benign Extraction Cliff by Size (n = 532 EXEs)")
    for bar, r, ok, tot in zip(bars, to_rates, ok_counts, totals):
        ax1.text(bar.get_x() + bar.get_width() / 2, r + 2.0, f"{r:.1f}%\n({ok}/{tot} OK)",
                 ha="center", va="bottom", fontsize=8)

    # Right: timeout rate by toolchain
    tc_order = ["non_rich_other", "msvc_rich", "msys2_dll", "gcc_mingw", "qt_cpp", "rust_msvc", "delphi_fpc", "go_buildinfo", "rust_gnu"]
    by_tc = to_info["by_toolchain_tag"]
    tc_rates = [float(by_tc[t]["timeout_rate"]) * 100.0 for t in tc_order]
    tc_tots = [int(by_tc[t]["n_staged"]) for t in tc_order]
    y_pos = np.arange(len(tc_order))
    cols = ["#16a34a" if r < 40 else ("#f97316" if r < 80 else "#e11d48") for r in tc_rates]

    ax2.barh(y_pos, tc_rates, color=cols, height=0.62)
    ax2.set_yticks(y_pos)
    ax2.set_yticklabels([f"{t} (n={n})" for t, n in zip(tc_order, tc_tots)], fontsize=8.5)
    ax2.invert_yaxis()
    ax2.set_xlim(0, 110)
    ax2.set_xlabel("angr Extraction TIMEOUT Rate (%)")
    ax2.set_title("v6 Benign TIMEOUT Rate by Compiler Toolchain")
    for y, r in zip(y_pos, tc_rates):
        ax2.text(r + 1.5, y, f"{r:.1f}%", va="center", fontsize=8.5)

    fig.suptitle("Figure 3: Coverage & Extraction Selection Bias (Fixed 60s/120s Timeouts)", fontsize=12, fontweight="bold", y=1.02)
    fig.tight_layout()
    out = FIG_DIR / "fig3_coverage_and_timeouts.png"
    fig.savefig(out, bbox_inches="tight")
    plt.close(fig)
    return out


def plot_fig4_oof_calibration_sweep() -> Path:
    sweep = pd.read_csv(OUT_V5 / "oof_operating_point_sweep_v5.csv")
    spread = pd.read_csv(OUT_V5 / "seed_disagreement_sweep_v5.csv")

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.0, 4.3))

    wt = sweep[sweep["mode"] == "with_toolchain_routing"].copy()
    for arch, color, label in [("x86", "#0284c7", "x86 (n=1,487)"), ("x64", "#e11d48", "x64 (n=1,354)")]:
        sub = wt[wt["arch"] == arch]
        feas = sub[sub["feasible"] == True]
        infeas = sub[sub["feasible"] == False]
        ax1.scatter(infeas["accepted_fpr"] * 100.0, infeas["coverage"] * 100.0, s=16, alpha=0.25, color=color)
        ax1.scatter(feas["accepted_fpr"] * 100.0, feas["coverage"] * 100.0, s=36, alpha=0.9, color=color, edgecolors="k", linewidths=0.4, label=f"{label} feasible")

    ax1.axvline(2.0, ls="--", color="#0f172a", lw=1.2, label="Max Accepted FPR = 2%")
    ax1.set_xlabel("Cross-Fitted Accepted FPR (%)")
    ax1.set_ylabel("Accepted Coverage (%)")
    ax1.set_title("208-Point OOF Grid (No Spread Gate)")
    ax1.legend(frameon=False, fontsize=8.5)

    # Right: Best feasible x64 coverage across spread_cutoff values
    s64 = spread[(spread["arch"] == "x64") & (spread["feasible"] == True)].copy()
    if not s64.empty:
        best_by_sc = s64.groupby("spread_cutoff", as_index=False)["coverage"].max().sort_values("spread_cutoff")
        sc_labels = [str(v) if v < 900 else "None" for v in best_by_sc["spread_cutoff"]]
        covs = best_by_sc["coverage"].to_numpy() * 100.0
        bars = ax2.bar(sc_labels, covs, color=["#16a34a" if abs(v - 2.5) < 0.01 else "#64748b" for v in best_by_sc["spread_cutoff"]], width=0.58)
        for bar, c in zip(bars, covs):
            ax2.text(bar.get_x() + bar.get_width() / 2, c + 0.5, f"{c:.1f}%", ha="center", va="bottom", fontsize=8)
    ax2.set_ylim(0, 28)
    ax2.set_xlabel("Max Allowed Cross-Seed Spread Cutoff (x64)")
    ax2.set_ylabel("Max Feasible x64 Coverage (%)")
    ax2.set_title("x64 Seed-Disagreement Gate (v5.1.0 picks < 2.5)")

    fig.suptitle("Figure 4: Cross-Fitted 3-Zone Operating-Point Selection (FPR <= 2%, TPR >= 95%)", fontsize=12, fontweight="bold", y=1.02)
    fig.tight_layout()
    out = FIG_DIR / "fig4_oof_calibration_sweep.png"
    fig.savefig(out, bbox_inches="tight")
    plt.close(fig)
    return out


def plot_fig5_covariate_shift_v6() -> Path:
    df = pd.read_csv(OUT_V5 / "v6_benign_predictions_v5_1.csv")
    scored = df[df["delta_z"].notna()].copy()
    ext = scored[scored["v6_partition"] == "external_test_v6"]
    cv = scored[scored["v6_partition"] == "v6_cv"]

    fig, ax = plt.subplots(figsize=(9.5, 4.3))
    bins = np.linspace(-7.0, 6.0, 32)
    ax.hist(cv["delta_z"].astype(float), bins=bins, alpha=0.65, color="#0284c7", label=f"v6_cv benign (n={len(cv)}, med={cv['delta_z'].median():.2f})")
    ax.hist(ext["delta_z"].astype(float), bins=bins, alpha=0.75, color="#f97316", label=f"external_test_v6 benign (n={len(ext)}, med={ext['delta_z'].median():.2f})")

    # Reference medians from internal v5 OOF benign & Dike benign (read_only_followup_v5.json)
    ax.axvline(-3.9972, ls=":", color="#16a34a", lw=2.0, label="v5 OOF benign median (-4.00)")
    ax.axvline(-2.3651, ls="-.", color="#7c3aed", lw=1.8, label="Dike benign median (-2.37)")
    ax.axvline(-3.0552, ls="--", color="#0f172a", lw=1.2, label="v5.1.0 x64 benign cutoff (-3.06)")
    ax.axvline(2.9423, ls="--", color="#e11d48", lw=1.2, label="v5.1.0 x64 malware cutoff (+2.94)")

    ax.set_ylim(0, 33)
    ax.set_xlabel("3-Seed Mean Raw Logit Margin delta_z")
    ax.set_ylabel("Binary Count")
    ax.set_title("Figure 5: Covariate Shift on External Benign Binaries (v6 n = 234 Scored under v5.1.0)")
    ax.legend(frameon=True, facecolor="white", framealpha=0.92, edgecolor="#cbd5e1", fontsize=8.0, loc="upper left")

    fig.tight_layout()
    out = FIG_DIR / "fig5_covariate_shift_v6.png"
    fig.savefig(out, bbox_inches="tight")
    plt.close(fig)
    return out


def plot_fig6_v6_and_v7_roadmap() -> Path:
    v6_eval = json.loads((OUT_V6 / "v6_oof_calibration_and_external_eval.json").read_text(encoding="utf-8"))
    gnn_f0 = json.loads((OUT_V6 / "v6_stronger_gnn_fold0.json").read_text(encoding="utf-8"))
    dike = json.loads((OUT_V6 / "dike_v6_and_packed_eval.json").read_text(encoding="utf-8"))["part_a_scored_dike_4062"]
    bounded = json.loads((OUT_V5 / "bounded_cfg_benchmark_v6.json").read_text(encoding="utf-8"))["summary"]["variant_recovery"]
    cap = json.loads((OUT_V6 / "capstone_cfg_benchmark_v7.json").read_text(encoding="utf-8"))["summary"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.4, 4.4))

    # Left: x64 OOF / Fold-0 AUC & Dike coverage progression (v5.1.0 -> v6.0.0 -> Hybrid)
    metrics_lbl = ["x64 OOF\nROC-AUC", "Dike Scored\nAUC", "Dike Scored\nCoverage", "Dike msvc_rich\nCoverage"]
    v5_vals = [0.8770, dike["v5_1_0"]["overall"]["roc_auc"], dike["v5_1_0"]["overall"]["coverage"], dike["v5_1_0"]["by_toolchain"]["msvc_rich"]["coverage"]]
    v6_vals = [v6_eval["operating_points_by_arch"]["x64"]["full_oof_with_ci"]["roc_auc"], dike["v6_0_0_pilot"]["overall"]["roc_auc"], dike["v6_0_0_pilot"]["overall"]["coverage"], dike["v6_0_0_pilot"]["by_toolchain"]["msvc_rich"]["coverage"]]
    x = np.arange(len(metrics_lbl))
    w = 0.35
    b1 = ax1.bar(x - w / 2, [v * 100 for v in v5_vals], w, label="v5.1.0 (Deployed)", color="#64748b")
    b2 = ax1.bar(x + w / 2, [v * 100 for v in v6_vals], w, label="v6.0.0 Pilot", color="#0284c7")
    for b in [*b1, *b2]:
        h = b.get_height()
        ax1.text(b.get_x() + b.get_width() / 2, h + 1.5, f"{h:.1f}", ha="center", va="bottom", fontsize=8, fontweight="bold")
    ax1.axhline(gnn_f0["hybrid_v6_3hop_plus_gbdt"]["x64_auc"] * 100, ls=":", color="#16a34a", lw=1.4, label=f"v6 Fold-0 Hybrid x64 AUC ({gnn_f0['hybrid_v6_3hop_plus_gbdt']['x64_auc']*100:.1f})")
    ax1.set_xticks(x, metrics_lbl)
    ax1.set_ylim(0, 114)
    ax1.set_ylabel("Score / Coverage (%)")
    ax1.set_title("v5.1.0 vs. v6.0.0 Pilot Generalization & Coverage")
    ax1.legend(frameon=True, facecolor="white", framealpha=0.92, edgecolor="#cbd5e1", fontsize=8.0, loc="lower right")

    # Right: >3 MB TIMEOUT recovery benchmark (n=30 v6_cv TIMEOUT EXEs)
    methods = ["CFGFast\ntext_only\ndr=True", "CFGFast\nno_complete\ndr=False", "CFGFast\ntext_only\ndr=False", "Capstone\nskipdata=True\n(v7 candidate)"]
    rates = [
        bounded["text_only_dr_true"]["recovery_rate"] * 100,
        bounded["no_complete_dr_false"]["recovery_rate"] * 100,
        bounded["text_only_dr_false"]["recovery_rate"] * 100,
        cap["recovery_rate"] * 100,
    ]
    med_s = [
        bounded["text_only_dr_true"]["median_elapsed_s"],
        bounded["no_complete_dr_false"]["median_elapsed_s"],
        bounded["text_only_dr_false"]["median_elapsed_s"],
        cap["median_extract_s"],
    ]
    cols = ["#f59e0b", "#f97316", "#ea580c", "#16a34a"]
    bars = ax2.bar(methods, rates, color=cols, width=0.55)
    for bar, rt, ms in zip(bars, rates, med_s):
        ax2.text(bar.get_x() + bar.get_width() / 2, rt + 2.0, f"{rt:.1f}%\n(med {ms:.1f}s)", ha="center", va="bottom", fontsize=8, fontweight="bold")
    ax2.set_ylim(0, 120)
    ax2.set_ylabel("TIMEOUT Recovery Rate (%)")
    ax2.set_title("v6_cv > 3 MB TIMEOUT Recovery (n = 30 EXEs)")

    fig.suptitle("Figure 6: GraphShield v6.0.0 Pilot & v7 Fast-Extractor Gains", fontsize=12, fontweight="bold", y=1.02)
    fig.tight_layout()
    out = FIG_DIR / "fig6_v6_and_v7_roadmap.png"
    fig.savefig(out, bbox_inches="tight")
    plt.close(fig)
    return out


def main() -> None:
    _style()
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    paths = [
        plot_fig1_mirror_counterfactual(),
        plot_fig2_linker_and_toolchain(),
        plot_fig3_coverage_and_timeouts(),
        plot_fig4_oof_calibration_sweep(),
        plot_fig5_covariate_shift_v6(),
        plot_fig6_v6_and_v7_roadmap(),
    ]
    for p in paths:
        print(f"Wrote {p.relative_to(ROOT)} ({p.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
