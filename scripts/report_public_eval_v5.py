"""Render the DikeDataset external-evaluation report as Markdown.

Reads the summary/CSV artifacts produced by summarize_dike_v5.py and (if
available) eval_public_baselines_dike_v5.py, and writes
docs/RESULTS_PUBLIC_EVAL_V5.md.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "outputs_v5_public_eval"
DEFAULT_COHORT_DIR = PROJECT_ROOT / "data_v5_public_eval" / "manifests"
DEFAULT_REPORT = PROJECT_ROOT / "docs" / "RESULTS_PUBLIC_EVAL_V5.md"


def _fmt(v: Any, digits: int = 4) -> str:
    if v is None:
        return "—"
    try:
        if pd.isna(v):
            return "—"
    except (TypeError, ValueError):
        pass
    if isinstance(v, float):
        return f"{v:.{digits}f}"
    return str(v)


def _pct(v: Optional[float], digits: int = 1) -> str:
    if v is None:
        return "—"
    try:
        if pd.isna(v):
            return "—"
    except (TypeError, ValueError):
        pass
    return f"{100.0 * float(v):.{digits}f}%"


def _ci(pair: Any, pct: bool = False, digits: int = 4) -> str:
    if not pair or pair[0] is None or pair[1] is None:
        return "—"
    try:
        if pd.isna(pair[0]) or pd.isna(pair[1]):
            return "—"
    except (TypeError, ValueError):
        pass
    if pct:
        return f"[{_pct(pair[0], 1)}, {_pct(pair[1], 1)}]"
    return f"[{_fmt(pair[0], digits)}, {_fmt(pair[1], digits)}]"


def _int0(value: Any) -> int:
    try:
        if value is None or pd.isna(value):
            return 0
        return int(value)
    except (TypeError, ValueError):
        return 0


def _md_table(rows: List[Dict[str, Any]], headers: List[str]) -> str:
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(str(row.get(h, "")) for h in headers) + " |")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--cohort-dir", type=Path, default=DEFAULT_COHORT_DIR)
    parser.add_argument("--tag", default="full")
    parser.add_argument("--report-out", type=Path, default=DEFAULT_REPORT)
    args = parser.parse_args()

    summary = json.loads((args.output_dir / f"dike_v5_{args.tag}_summary.json").read_text(encoding="utf-8"))
    cohort = json.loads((args.cohort_dir / "dike_cohort_summary.json").read_text(encoding="utf-8"))
    download = {}
    dl_path = Path("/home/sungod/v5_public_eval/dikedataset/download_summary.json")
    if dl_path.exists():
        download = json.loads(dl_path.read_text(encoding="utf-8"))
    per_arch = pd.read_csv(args.output_dir / f"dike_v5_{args.tag}_per_arch.csv")
    per_family = pd.read_csv(args.output_dir / f"dike_v5_{args.tag}_per_family.csv")
    per_size = pd.read_csv(args.output_dir / f"dike_v5_{args.tag}_per_size.csv")
    outcomes = pd.read_csv(args.output_dir / f"dike_v5_{args.tag}_outcomes_by_class.csv")
    malice = pd.read_csv(args.output_dir / f"dike_v5_{args.tag}_malice_sensitivity.csv")

    lines: List[str] = []
    lines.append("# External Evaluation of GraphShield v5 on DikeDataset (Public PEs)")
    lines.append("")
    lines.append("_Generated from isolated evaluation artifacts in `outputs_v5_public_eval/`. "
                 "Raw samples and reduced CFGs live on WSL2 ext4 under "
                 "`/home/sungod/v5_public_eval/`; `data_v3` was not modified._")
    lines.append("")

    lines.append("## 1. Dataset and isolation")
    lines.append("")
    lines.append("- **Source:** DikeDataset / figshare record DOI `10.6084/m9.figshare.6635642.v1` "
                 "(`Dataset.rar`), labels from the official DikeDataset GitHub mirror. "
                 "DikeDataset labels are VirusTotal-derived soft scores; benign files have malice 0.")
    if download:
        st = download.get("staging", {})
        lines.append(f"- **Archive:** size `{st.get('archive_size', '—')}` bytes; MD5 `{st.get('archive_md5', '—')}` "
                     f"(verified against the published MD5).")
    lines.append(f"- **PE cohort (type=0 labels):** `{summary['cohort']['manifest_rows']}` raw PE files staged "
                 f"(benign `{cohort['class_counts'].get('benign', 0)}`, malware `{cohort['class_counts'].get('malware', 0)}`); "
                 f"OLE samples (type=1) were excluded.")
    lines.append(f"- **Leakage audit:** SHA-256 overlap with `data_v3/manifests/protocol_splits_v5.csv`: "
                 f"`{cohort['overlap_protocol_v5']}`; overlap with the union of all `data_v3/manifests/*.csv` hashes: "
                 f"`{cohort['overlap_any_data_v3_manifest']}`. Because the target is the full DikeDataset PE cohort "
                 "(`9,952` PEs), all PE files are evaluated and reported as the primary full-cohort result; "
                 "leak-free sensitivity subsets are reported in §3.5.")
    lines.append(f"- **Evaluated in this run:** `{summary['cohort']['predictions_rows']}` PEs "
                 f"(benign `{summary['cohort']['class_counts'].get('0', 0)}`, "
                 f"malware `{summary['cohort']['class_counts'].get('1', 0)}`).")
    if summary["cohort"].get("predictions_include_leaked_rows"):
        lines.append(f"- **Overlap among evaluated predictions:** "
                     f"`{summary['cohort'].get('leaked_rows_among_predictions_protocol_v5', 0)}` rows overlap "
                     f"`protocol_splits_v5.csv` and "
                     f"`{summary['cohort'].get('leaked_rows_among_predictions_any_manifest', 0)}` rows overlap any "
                     "`data_v3` manifest; `data_v3` itself was not modified.")
    lines.append("")

    lines.append("### Cohort composition (static PE screening metadata)")
    lines.append("")
    rows = []
    for cls in ("benign", "malware"):
        rows.append({
            "class": cls,
            "n": cohort["class_counts"].get(cls, 0),
            "arch": ", ".join(f"{k}: {v}" for k, v in cohort["arch_by_class"].get(cls, {}).items()),
            "prescreen_codes": ", ".join(
                f"{k or 'PASS'}: {v}" for k, v in cohort["prescreen_codes_by_class"].get(cls, {}).items()
            ),
        })
    lines.append(_md_table(rows, ["class", "n", "arch", "prescreen_codes"]))
    lines.append("")
    mal_arch = cohort.get("arch_by_class", {}).get("malware", {})
    mal_n = sum(int(v) for v in mal_arch.values())
    mal_x86 = int(mal_arch.get("x86", 0))
    lines.append("_Note: all production pre-screening gates are applied before angr. "
                 f"The DikeDataset malware subset is overwhelmingly x86 "
                 f"({mal_x86:,}/{mal_n:,} PE files; only {int(mal_arch.get('x64', 0))} x64); "
                 "per-architecture results are shown in §3.1._")
    lines.append("")

    e2e = summary["end_to_end"]
    lines.append("## 2. End-to-end production pipeline results")
    lines.append("")
    rows = []
    for cls in ("benign", "malware"):
        b = e2e[cls]
        rows.append({
            "class": cls,
            "n": b["n"],
            "abstained": f"{b['abstained']} ({_pct(b['abstention_rate'])})",
            "predicted": b["predicted"],
            "BENIGN / REVIEW / MALWARE": f"{b['verdict_counts']['BENIGN']} / {b['verdict_counts']['REVIEW']} / {b['verdict_counts']['MALWARE']}",
            "review_or_malware (all)": _pct(b["review_or_malware_rate_all"]),
        })
    lines.append(_md_table(rows, ["class", "n", "abstained", "predicted", "BENIGN / REVIEW / MALWARE", "review_or_malware (all)"]))
    lines.append("")
    acc = e2e["accepted_three_zone"]
    ci = e2e.get("accepted_three_zone_ci95", {})
    lines.append("**Three-zone accepted decisions** (REVIEW and ABSTAINED both withheld):")
    lines.append("")
    lines.append(f"- Accepted: `{acc['n_accepted']}` / `{e2e['total']}` (coverage `{_pct(acc['coverage_of_all'])}`, "
                 f"benign `{_pct(acc['coverage_benign'])}`, malware `{_pct(acc['coverage_malware'])}`)")
    lines.append(f"- Accepted TPR: `{_pct(acc['accepted_tpr'])}` {_ci(ci.get('accepted_tpr'), pct=True)}; "
                 f"Accepted FPR: `{_pct(acc['accepted_fpr'])}` {_ci(ci.get('accepted_fpr'), pct=True)}; "
                 f"coverage 95% CI {_ci(ci.get('coverage'), pct=True)}")
    lines.append("")
    lines.append("### Abstention / outcome breakdown by class")
    lines.append("")
    out_rows = []
    for cls in ("benign", "malware"):
        sub = outcomes[outcomes["class"] == cls]
        out_rows.append({
            "class": cls,
            "outcomes": ", ".join(f"{r.code}: {r['count']} ({_pct(r.rate_of_class)})" for _, r in sub.iterrows()),
        })
    lines.append(_md_table(out_rows, ["class", "outcomes"]))
    lines.append("")

    gm = summary["graph_model_only"]
    gci = summary.get("graph_model_only_ci95", {})
    lines.append("## 3. Graph-model-only results (successfully extracted/reduced graphs)")
    lines.append("")
    lines.append(f"Cohort: `{gm.get('n', 0)}` v5-scored graphs "
                 f"(malware `{gm.get('n_malware', 0)}`, benign `{gm.get('n_benign', 0)}`). "
                 "Scores are the 3-seed ensemble mean of temperature-scaled malware probabilities; "
                 "the binary decision boundary uses the raw-logit margin `delta_z >= 0`.")
    lines.append("")
    metric_rows = [
        {"metric": "ROC-AUC", "value": _fmt(gm.get("roc_auc")), "95% CI": _ci(gci.get("roc_auc"))},
        {"metric": "PR-AUC (average precision)", "value": _fmt(gm.get("pr_auc")), "95% CI": _ci(gci.get("pr_auc"))},
        {"metric": "Accuracy (delta_z >= 0)", "value": _pct(gm.get("accuracy_dz0")), "95% CI": _ci(gci.get("accuracy_dz0"), pct=True)},
        {"metric": "Balanced accuracy", "value": _pct(gm.get("balanced_accuracy_dz0")), "95% CI": _ci(gci.get("balanced_accuracy_dz0"), pct=True)},
        {"metric": "TPR (recall)", "value": _pct(gm.get("tpr_dz0")), "95% CI": _ci(gci.get("tpr_dz0"), pct=True)},
        {"metric": "FPR", "value": _pct(gm.get("fpr_dz0")), "95% CI": _ci(gci.get("fpr_dz0"), pct=True)},
        {"metric": "Precision", "value": _pct(gm.get("precision_dz0")), "95% CI": "—"},
        {"metric": "F1", "value": _fmt(gm.get("f1_dz0")), "95% CI": "—"},
        {"metric": "Brier score", "value": _fmt(gm.get("brier")), "95% CI": _ci(gci.get("brier"))},
        {"metric": "ECE (10 bins)", "value": _fmt(gm.get("ece_10")), "95% CI": _ci(gci.get("ece_10"))},
        {"metric": "Mean P(malware): malware / benign",
         "value": f"{_fmt(gm.get('mean_p_malware'))} / {_fmt(gm.get('mean_p_benign'))}", "95% CI": "—"},
    ]
    lines.append(_md_table(metric_rows, ["metric", "value", "95% CI"]))
    lines.append("")
    lines.append(f"Three-zone verdict counts among these scored graphs: `{gm.get('verdict_counts', {})}`. "
                 "Bootstrap CIs are class-stratified simple per-sample bootstrap (1,000 resamples); "
                 "they do not cluster by family.")
    lines.append("")

    lines.append("### 3.1 Per-architecture slices")
    lines.append("")
    arch_rows = []
    for _, r in per_arch.iterrows():
        arch_rows.append({
            "arch": r["arch_key"], "n": int(r["n_total"]),
            "malware / benign": f"{int(r['n_malware'])} / {int(r['n_benign'])}",
            "malware abstention": _pct(r["malware_abstention_rate"]),
            "benign abstention": _pct(r["benign_abstention_rate"]),
            "accepted TPR": _pct(r["accepted_tpr"]),
            "accepted FPR": _pct(r["accepted_fpr"]),
            "graph n": _int0(r.get("graph_n", 0)),
            "graph ROC-AUC": _fmt(r.get("graph_roc_auc")),
            "graph TPR / FPR": f"{_pct(r.get('graph_tpr_dz0'))} / {_pct(r.get('graph_fpr_dz0'))}",
        })
    lines.append(_md_table(arch_rows, ["arch", "n", "malware / benign", "malware abstention", "benign abstention",
                                       "accepted TPR", "accepted FPR", "graph n", "graph ROC-AUC", "graph TPR / FPR"]))
    lines.append("")

    lines.append("### 3.2 Per-family slices")
    lines.append("")
    fam_rows = []
    for _, r in per_family.iterrows():
        fam_rows.append({
            "family": r["family_primary"], "class": r["class"], "n": int(r["n_total"]),
            "predicted": int(r["n_predicted"]),
            "abstention": _pct(r["abstention_rate"]),
            "P(MALWARE | predicted)": _pct(r["malware_verdict_rate_among_predicted"]),
            "P(REVIEW | predicted)": _pct(r["review_rate_among_predicted"]),
            "mean P(malware)": _fmt(r["mean_p_malware"]),
            "mean delta_z": _fmt(r["mean_delta_z"]),
        })
    lines.append(_md_table(fam_rows, ["family", "class", "n", "predicted", "abstention",
                                      "P(MALWARE | predicted)", "P(REVIEW | predicted)",
                                      "mean P(malware)", "mean delta_z"]))
    lines.append("")

    lines.append("### 3.3 Per-size slices")
    lines.append("")
    size_rows = []
    for _, r in per_size.iterrows():
        size_rows.append({
            "size": r["size_bucket"], "n": int(r["n_total"]),
            "malware / benign": f"{int(r['n_malware'])} / {int(r['n_benign'])}",
            "abstention": _pct(r["abstention_rate"]),
            "graph n": _int0(r.get("graph_n", 0)),
            "graph ROC-AUC": _fmt(r.get("graph_roc_auc")),
            "graph TPR / FPR": f"{_pct(r.get('graph_tpr_dz0'))} / {_pct(r.get('graph_fpr_dz0'))}",
        })
    lines.append(_md_table(size_rows, ["size", "n", "malware / benign", "abstention", "graph n",
                                       "graph ROC-AUC", "graph TPR / FPR"]))
    lines.append("")

    lines.append("### 3.4 Label-confidence sensitivity (DikeDataset malice threshold)")
    lines.append("")
    sens_rows = []
    for _, r in malice.iterrows():
        sens_rows.append({
            "malice >= ": r["malice_threshold"], "n": int(r["n_total"]),
            "malware": int(r["n_malware"]),
            "accepted TPR": _pct(r["accepted_tpr"]),
            "accepted FPR": _pct(r["accepted_fpr"]),
            "graph ROC-AUC": _fmt(r["graph_roc_auc"]),
            "graph accuracy": _pct(r["graph_accuracy_dz0"]),
        })
    lines.append(_md_table(sens_rows, ["malice >= ", "n", "malware", "accepted TPR", "accepted FPR",
                                       "graph ROC-AUC", "graph accuracy"]))
    lines.append("")

    leak_subsets = summary.get("leakage_subsets", {})
    if leak_subsets:
        lines.append("### 3.5 Leakage-audit sensitivity subsets")
        lines.append("")
        lines.append("The full DikeDataset cohort contains SHA-256 overlaps with the internal `data_v3` manifests "
                     "(including `protocol_splits_v5.csv`). Because those hashes may have appeared in training data "
                     "for both v5 and the baselines, the table below repeats the main metrics after excluding overlaps. "
                     "The full-cohort results above remain the primary requested evaluation.")
        lines.append("")
        leak_rows = []
        labels = (
            ("full_cohort", "Full DikeDataset PE cohort"),
            ("exclude_protocol_v5_overlap", "Exclude protocol_splits_v5 overlap"),
            ("exclude_any_data_v3_manifest_overlap", "Exclude any data_v3 manifest overlap"),
        )
        for key, label in labels:
            b = leak_subsets.get(key)
            if not b:
                continue
            e = b.get("end_to_end", {}).get("accepted_three_zone", {})
            g = b.get("graph_model_only", {})
            leak_rows.append({
                "subset": label,
                "n": b.get("n_total", 0),
                "malware / benign": f"{b.get('n_malware', 0)} / {b.get('n_benign', 0)}",
                "graph n": g.get("n", 0),
                "graph ROC-AUC": _fmt(g.get("roc_auc")),
                "graph TPR / FPR": f"{_pct(g.get('tpr_dz0'))} / {_pct(g.get('fpr_dz0'))}",
                "accepted TPR / FPR": f"{_pct(e.get('accepted_tpr'))} / {_pct(e.get('accepted_fpr'))}",
                "coverage": _pct(e.get("coverage_of_all")),
            })
        lines.append(_md_table(leak_rows, ["subset", "n", "malware / benign", "graph n", "graph ROC-AUC",
                                           "graph TPR / FPR", "accepted TPR / FPR", "coverage"]))
        lines.append("")

    # Baselines
    comp_path = args.output_dir / "dike_baseline_comparison.csv"
    paired_path = args.output_dir / "dike_baseline_paired_stats.csv"
    lines.append("## 4. Same-cohort public baseline comparison")
    lines.append("")
    lines.append("Baselines were trained on the frozen v5 train/val splits (seed 43; `cap_ms_os=280`, "
                 "CobaltStrike cap 60, arch×label cell weights) and evaluated once on the exact same "
                 "v5-scored DikeDataset graphs, using the same 44-D node features and v5 SVD. "
                 "No baseline was tuned or threshold-adjusted on DikeDataset.")
    lines.append("")
    if comp_path.exists():
        comp = pd.read_csv(comp_path)
        paired = pd.read_csv(paired_path) if paired_path.exists() else pd.DataFrame()
        rows = []
        for _, r in comp.iterrows():
            pr = paired[paired["model"] == r["model"]] if len(paired) else pd.DataFrame()
            prow = pr.iloc[0] if len(pr) else {}
            diff_txt = "—"
            if len(pr):
                diff_txt = (f"{_fmt(prow['auc_diff_model_minus_v5'])} "
                            f"{_ci([prow['auc_diff_ci95_low'], prow['auc_diff_ci95_high']])}; "
                            f"McNemar p={_fmt(prow['mcnemar_exact_p'], 3)}")
            rows.append({
                "model": r["model"], "family": r["family"], "params": int(r["params"]),
                "ROC-AUC": _fmt(r["roc_auc"]), "PR-AUC": _fmt(r["pr_auc"]),
                "accuracy": _pct(r["accuracy"]), "balanced acc": _pct(r["balanced_accuracy"]),
                "TPR": _pct(r["tpr"]), "FPR": _pct(r["fpr"]),
                "Brier": _fmt(r["brier"]), "AUC diff vs v5 (95% CI); McNemar": diff_txt,
            })
        lines.append(_md_table(rows, ["model", "family", "params", "ROC-AUC", "PR-AUC", "accuracy",
                                      "balanced acc", "TPR", "FPR", "Brier", "AUC diff vs v5 (95% CI); McNemar"]))
        lines.append("")
        lines.append("_Paired AUC differences are model minus v5; negative values mean the baseline has lower AUC. "
                     "McNemar exact tests compare binary predictions: tabular baselines use the 0.5 probability "
                     "boundary; GNN baselines and v5 use the raw-logit margin `delta_z >= 0`._")
        lines.append("")
        lf_comp_path = args.output_dir / "dike_baseline_comparison_leakfree.csv"
        if lf_comp_path.exists():
            lf_comp = pd.read_csv(lf_comp_path)
            lf_rows = []
            for _, r in lf_comp.iterrows():
                lf_rows.append({
                    "model": r["model"], "n": int(r["n"]),
                    "ROC-AUC": _fmt(r["roc_auc"]), "PR-AUC": _fmt(r["pr_auc"]),
                    "accuracy": _pct(r["accuracy"]), "balanced acc": _pct(r["balanced_accuracy"]),
                    "TPR": _pct(r["tpr"]), "FPR": _pct(r["fpr"]),
                    "Brier": _fmt(r["brier"]),
                })
            lines.append("**Leak-free baseline sensitivity** (same v5 graph-scored cohort, excluding hashes present "
                         "in any `data_v3/manifests/*.csv`):")
            lines.append("")
            lines.append(_md_table(lf_rows, ["model", "n", "ROC-AUC", "PR-AUC", "accuracy",
                                             "balanced acc", "TPR", "FPR", "Brier"]))
            lines.append("")
    else:
        lines.append("_Baseline comparison outputs are not present yet._")
    lines.append("")

    # Internal reference context
    ref_path = PROJECT_ROOT / "outputs_v5" / "public_benchmark_fold0_seed43.json"
    lines.append("## 5. Internal frozen-split reference (not directly comparable)")
    lines.append("")
    if ref_path.exists():
        ref = json.loads(ref_path.read_text(encoding="utf-8"))
        ref_rows = []
        for r in ref.get("results", []):
            ref_rows.append({
                "model": r["model"], "test AUC": _fmt(r.get("test_auc")),
                "sealed AUC": _fmt(r.get("sealed_auc")),
                "sealed benign FPR": _pct(r.get("sealed_ben_fpr")),
                "sealed malware TPR": _pct(r.get("sealed_mal_tpr")),
            })
        lines.append(_md_table(ref_rows, ["model", "test AUC", "sealed AUC", "sealed benign FPR", "sealed malware TPR"]))
        lines.append("")
        lines.append("These internal numbers come from the frozen v5 protocol splits (`outputs_v5/public_benchmark_fold0_seed43.json`) "
                     "and are shown only as a reference point; they use a different cohort and protocol from the DikeDataset external evaluation above.")
    lines.append("")

    lines.append("## 6. Limitations")
    lines.append("")
    lines.append("- DikeDataset is a 2018 collection; its malware is overwhelmingly x86 (8,967/8,970 PEs; only 3 x64 malware, all abstained), so x64 malware generalization is untested here.")
    lines.append("- The DikeDataset PE subset has many more malware than benign files; accuracy is dominated by malware. Balanced accuracy, TPR, and FPR are the primary summaries.")
    lines.append("- Production pre-screening abstains on packed/installer/frozen/unsupported samples; those samples never reach the GNN and are counted separately rather than as benign predictions.")
    lines.append("- DikeDataset labels are VirusTotal-derived soft labels. Primary families are the argmax of the dataset's soft family columns, not hard ground-truth family assignments.")
    lines.append("- Bootstrap intervals are simple class-stratified per-sample intervals (1,000 resamples), not family/vendor-clustered intervals.")
    lines.append("- Baseline models are single-seed (seed 43) runs on the frozen v5 splits; v5 numbers on DikeDataset are from the deployed 3-seed ensemble.")
    lines.append("")

    args.report_out.parent.mkdir(parents=True, exist_ok=True)
    args.report_out.write_text("\n".join(lines), encoding="utf-8")
    print(f"[Report] Saved {args.report_out}", flush=True)


if __name__ == "__main__":
    main()
