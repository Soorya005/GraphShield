"""Summarize GraphShield v5 predictions on the DikeDataset PE cohort.

Produces two metric layers:
1. End-to-end production pipeline behaviour (abstention codes, coverage,
   accepted-only TPR/FPR, three-zone REVIEW routing).
2. Graph-model-only detection metrics on successfully extracted/reduced graphs
   (ROC-AUC, PR-AUC, accuracy, balanced accuracy, TPR/FPR, Brier, ECE),
   overall and sliced by architecture, size bucket, and DikeDataset family.

Also emits bootstrap 95% confidence intervals (simple per-sample bootstrap;
benign and malware resampled separately so both classes stay represented).
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd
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

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "outputs_v5_public_eval"
DEFAULT_MANIFEST = PROJECT_ROOT / "data_v5_public_eval" / "manifests" / "dike_cohort_manifest.csv"
SIZE_BINS = [-1, 100_000, 1_000_000, 5_000_000, 15_000_000, float("inf")]
SIZE_LABELS = ["<100KB", "100KB-1MB", "1-5MB", "5-15MB", ">15MB"]


def _r(value: Optional[float], digits: int = 4) -> Optional[float]:
    if value is None:
        return None
    try:
        if np.isnan(value) or np.isinf(value):
            return None
    except TypeError:
        return None
    return round(float(value), digits)


def _safe_div(num: float, den: float) -> Optional[float]:
    return float(num) / float(den) if den else None


def _ece(y: np.ndarray, p: np.ndarray, n_bins: int = 10) -> Optional[float]:
    if len(y) == 0:
        return None
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    for lo, hi in zip(bins[:-1], bins[1:]):
        mask = (p >= lo) & (p < hi) if hi < 1.0 else (p >= lo) & (p <= hi)
        n = int(mask.sum())
        if n == 0:
            continue
        ece += (n / len(y)) * abs(float(p[mask].mean()) - float(y[mask].mean()))
    return float(ece)


def _graph_metrics(df: pd.DataFrame) -> Dict[str, Any]:
    if len(df) == 0:
        return {"n": 0}
    y = df["label"].to_numpy(dtype=int)
    p = df["probability_malware"].to_numpy(dtype=float)
    dz = df["delta_z"].to_numpy(dtype=float)
    n_pos = int((y == 1).sum())
    n_neg = int((y == 0).sum())
    out: Dict[str, Any] = {
        "n": int(len(df)),
        "n_malware": n_pos,
        "n_benign": n_neg,
    }
    yp = (dz >= 0.0).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, yp, labels=[0, 1]).ravel()
    out.update({
        "accuracy_dz0": _r(accuracy_score(y, yp)),
        "balanced_accuracy_dz0": _r(balanced_accuracy_score(y, yp)) if n_pos and n_neg else None,
        "tpr_dz0": _r(_safe_div(tp, n_pos)),
        "fpr_dz0": _r(_safe_div(fp, n_neg)),
        "precision_dz0": _r(_safe_div(tp, tp + fp)),
        "f1_dz0": _r(f1_score(y, yp, zero_division=0)),
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
        "roc_auc": _r(roc_auc_score(y, p)) if n_pos and n_neg else None,
        "pr_auc": _r(average_precision_score(y, p)) if n_pos and n_neg else None,
        "brier": _r(brier_score_loss(y, p)) if n_pos and n_neg else None,
        "ece_10": _r(_ece(y, p)) if n_pos and n_neg else None,
        "mean_p_malware": _r(p[y == 1].mean()) if n_pos else None,
        "mean_p_benign": _r(p[y == 0].mean()) if n_neg else None,
        "mean_delta_z_malware": _r(dz[y == 1].mean()) if n_pos else None,
        "mean_delta_z_benign": _r(dz[y == 0].mean()) if n_neg else None,
    })
    # Three-zone counts among predicted rows.
    vc = df["verdict"].fillna("NONE").value_counts().to_dict()
    out["verdict_counts"] = {str(k): int(v) for k, v in vc.items()}
    return out


def _bootstrap_metrics(
    df: pd.DataFrame,
    metric_fn: Callable[[pd.DataFrame], Dict[str, Any]],
    keys: Sequence[str],
    n_boot: int,
    seed: int = 43,
) -> Dict[str, Tuple[Optional[float], Optional[float]]]:
    """Class-stratified bootstrap CI for selected scalar metrics."""
    if len(df) == 0 or n_boot <= 0:
        return {k: (None, None) for k in keys}
    rng = np.random.RandomState(seed)
    groups = [df[df["label"] == 0], df[df["label"] == 1]]
    values: Dict[str, List[float]] = {k: [] for k in keys}
    n_neg, n_pos = len(groups[0]), len(groups[1])
    for _ in range(n_boot):
        parts = []
        for g, n in zip(groups, (n_neg, n_pos)):
            if n > 0:
                parts.append(g.iloc[rng.randint(0, n, size=n)])
        sample = pd.concat(parts, axis=0) if parts else df.iloc[0:0]
        m = metric_fn(sample)
        for k in keys:
            v = m.get(k)
            if v is not None:
                try:
                    values[k].append(float(v))
                except (TypeError, ValueError):
                    pass
    out: Dict[str, Tuple[Optional[float], Optional[float]]] = {}
    for k in keys:
        arr = np.asarray(values[k], dtype=float)
        if len(arr) == 0:
            out[k] = (None, None)
        else:
            lo, hi = np.percentile(arr, [2.5, 97.5])
            out[k] = (_r(lo), _r(hi))
    return out


def _end_to_end_block(df: pd.DataFrame, n_boot: int) -> Dict[str, Any]:
    out: Dict[str, Any] = {"total": int(len(df))}
    for cls_name, y in (("benign", 0), ("malware", 1)):
        sub = df[df["label"] == y]
        abst = sub[sub["decision"] == "ABSTAINED"]
        pred = sub[sub["decision"] == "PREDICTED"]
        mal_v = int((pred["verdict"] == "MALWARE").sum())
        ben_v = int((pred["verdict"] == "BENIGN").sum())
        rev_v = int((pred["verdict"] == "REVIEW").sum())
        out[cls_name] = {
            "n": int(len(sub)),
            "abstained": int(len(abst)),
            "abstention_rate": _r(_safe_div(len(abst), len(sub))),
            "abstention_codes": {str(k): int(v) for k, v in Counter(abst["abstention_code"].fillna("NONE")).items()},
            "predicted": int(len(pred)),
            "verdict_counts": {"BENIGN": ben_v, "REVIEW": rev_v, "MALWARE": mal_v},
            "review_rate_among_predicted": _r(_safe_div(rev_v, len(pred))),
            "malware_verdict_rate_among_predicted": _r(_safe_div(mal_v, len(pred))),
            "suspicious_or_review_rate_all": _r(_safe_div(mal_v + rev_v, len(sub))) if y == 1 else None,
            "review_or_malware_rate_all": _r(_safe_div(mal_v + rev_v, len(sub))),
        }

    accepted = df[df["decision"] == "PREDICTED"].copy()
    accepted = accepted[accepted["verdict"].isin(["BENIGN", "MALWARE"])]
    acc_mal = accepted[accepted["label"] == 1]
    acc_ben = accepted[accepted["label"] == 0]
    out["accepted_three_zone"] = {
        "n_accepted": int(len(accepted)),
        "coverage_of_all": _r(_safe_div(len(accepted), len(df))),
        "coverage_benign": _r(_safe_div(len(acc_ben), int((df["label"] == 0).sum()))),
        "coverage_malware": _r(_safe_div(len(acc_mal), int((df["label"] == 1).sum()))),
        "accepted_tpr": _r(_safe_div((acc_mal["verdict"] == "MALWARE").sum(), len(acc_mal))),
        "accepted_fpr": _r(_safe_div((acc_ben["verdict"] == "MALWARE").sum(), len(acc_ben))),
        "accepted_accuracy": _r(accuracy_score(accepted["label"], (accepted["verdict"] == "MALWARE").astype(int))) if len(accepted) else None,
        "accepted_precision": _r(_safe_div(((accepted["verdict"] == "MALWARE") & (accepted["label"] == 1)).sum(), (accepted["verdict"] == "MALWARE").sum())) if len(accepted) else None,
    }
    # Bootstrap CI for accepted TPR/FPR and coverage.
    def _accepted_metrics(sample: pd.DataFrame) -> Dict[str, Any]:
        acc = sample[sample["decision"] == "PREDICTED"]
        acc = acc[acc["verdict"].isin(["BENIGN", "MALWARE"])]
        am = acc[acc["label"] == 1]
        ab = acc[acc["label"] == 0]
        return {
            "accepted_tpr": _safe_div((am["verdict"] == "MALWARE").sum(), len(am)),
            "accepted_fpr": _safe_div((ab["verdict"] == "MALWARE").sum(), len(ab)),
            "coverage": _safe_div(len(acc), len(sample)),
        }
    ci = _bootstrap_metrics(
        df, _accepted_metrics, ("accepted_tpr", "accepted_fpr", "coverage"), n_boot=n_boot
    )
    out["accepted_three_zone_ci95"] = {k: list(v) if v[0] is not None else [None, None] for k, v in ci.items()}
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--tag", default="full")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--n-boot", type=int, default=1000)
    parser.add_argument("--report-name", default=None)
    args = parser.parse_args()

    pred_path = args.output_dir / f"dike_v5_{args.tag}_predictions.csv"
    if not pred_path.exists():
        raise SystemExit(f"Predictions CSV not found: {pred_path}")
    df = pd.read_csv(pred_path, keep_default_na=False)
    # Restore nullable numeric columns that keep_default_na=False may leave as strings/empty.
    for col in (
        "label", "family_confidence", "malice", "file_size", "raw_size_mb",
        "probability_malware", "probability_benign", "raw_logit_malware",
        "raw_logit_benign", "delta_z", "threshold_low", "threshold_high",
        "num_nodes", "num_edges", "edge_node_ratio", "density",
        "angr_time_s", "featurize_time_s", "model_time_ms", "total_elapsed_s",
    ):
        if col in df.columns:
            df[col] = pd.to_numeric(df[col].replace("", np.nan), errors="coerce")
    for col in ("is_abstention", "is_packed", "is_dll", "is_dotnet", "prescreen_only"):
        if col in df.columns:
            df[col] = df[col].map(
                lambda v: str(v).strip().lower() in ("1", "true", "yes", "y")
                if not isinstance(v, (bool, np.bool_)) else bool(v)
            )
    if "abstention_code" in df.columns:
        df["abstention_code"] = df["abstention_code"].replace("", np.nan)
    if "verdict" in df.columns:
        df["verdict"] = df["verdict"].replace("", np.nan)

    man = pd.read_csv(args.manifest, keep_default_na=False)
    man["sha256"] = man["sha256"].astype(str).str.lower()
    df["sha256"] = df["sha256"].astype(str).str.lower()
    for col in ("leak_in_protocol_v5", "leak_in_any_manifest", "pilot_selected"):
        if col in man.columns:
            man[col] = man[col].map(
                lambda v: bool(v) if isinstance(v, (bool, np.bool_))
                else str(v).strip().lower() in ("1", "true", "yes", "y")
            )

    n_manifest = len(man)
    n_leak_any = int(man["leak_in_any_manifest"].sum())
    n_leak_v5 = int(man["leak_in_protocol_v5"].sum())

    # Attach manifest leakage flags to predictions and determine expected target count.
    flag_cols = man[["sha256", "leak_in_protocol_v5", "leak_in_any_manifest"]].drop_duplicates("sha256")
    df = df.merge(flag_cols, on="sha256", how="left")
    df["leak_in_protocol_v5"] = df["leak_in_protocol_v5"].fillna(False).astype(bool)
    df["leak_in_any_manifest"] = df["leak_in_any_manifest"].fillna(False).astype(bool)

    allowed = man[man["pilot_selected"]] if args.tag == "pilot" else man
    expected_all = len(allowed)
    expected_leakfree = int((~allowed["leak_in_any_manifest"]).sum())
    predictions_include_leaks = bool(df["leak_in_any_manifest"].any()) if len(df) else False
    n_eval_expected = expected_all if predictions_include_leaks else expected_leakfree

    def _cohort_block(sub: pd.DataFrame, n_boot: int) -> Dict[str, Any]:
        sub = sub.copy()
        sub_pred = sub[sub["decision"] == "PREDICTED"]
        block: Dict[str, Any] = {
            "n_total": int(len(sub)),
            "n_malware": int((sub["label"] == 1).sum()),
            "n_benign": int((sub["label"] == 0).sum()),
            "n_predicted": int(len(sub_pred)),
            "end_to_end": _end_to_end_block(sub, n_boot=n_boot),
            "abstention_codes_overall": {
                str(k): int(v) for k, v in Counter(sub["abstention_code"].fillna("PREDICTED")).items()
            },
            "graph_model_only": _graph_metrics(sub_pred),
        }
        block["graph_model_only_ci95"] = {
            k: list(v) if v[0] is not None else [None, None]
            for k, v in _bootstrap_metrics(
                sub_pred, _graph_metrics, graph_ci_keys, n_boot=n_boot
            ).items()
        }
        return block

    graph_ci_keys = ("roc_auc", "pr_auc", "accuracy_dz0", "balanced_accuracy_dz0", "tpr_dz0", "fpr_dz0", "brier", "ece_10")
    block_full = _cohort_block(df, n_boot=args.n_boot)
    summary: Dict[str, Any] = {
        "tag": args.tag,
        "predictions_csv": str(pred_path),
        "manifest_csv": str(args.manifest),
        "cohort": {
            "manifest_rows": n_manifest,
            "manifest_leakage_protocol_v5": n_leak_v5,
            "manifest_leakage_any_manifest": n_leak_any,
            "manifest_leakage_rows": n_leak_any,
            "evaluation_targets": n_eval_expected,
            "predictions_rows": int(len(df)),
            "class_counts": {str(k): int(v) for k, v in df["label"].value_counts().sort_index().items()},
            "missing_from_predictions": int(max(0, n_eval_expected - len(df))),
            "predictions_include_leaked_rows": predictions_include_leaks,
            "leaked_rows_among_predictions_protocol_v5": int(df["leak_in_protocol_v5"].sum()),
            "leaked_rows_among_predictions_any_manifest": int(df["leak_in_any_manifest"].sum()),
        },
        "end_to_end": block_full["end_to_end"],
        "abstention_codes_overall": block_full["abstention_codes_overall"],
        "graph_model_only": block_full["graph_model_only"],
        "graph_model_only_ci95": block_full["graph_model_only_ci95"],
        "leakage_subsets": {
            "full_cohort": block_full,
            "exclude_protocol_v5_overlap": _cohort_block(df[~df["leak_in_protocol_v5"]], n_boot=args.n_boot),
            "exclude_any_data_v3_manifest_overlap": _cohort_block(df[~df["leak_in_any_manifest"]], n_boot=args.n_boot),
        },
    }

    pred = df[df["decision"] == "PREDICTED"].copy()

    # Per-architecture slices (end-to-end + graph-only).
    per_arch_rows: List[Dict[str, Any]] = []
    for arch, sub in df.groupby("arch_key"):
        sub_pred = sub[sub["decision"] == "PREDICTED"]
        e2e_b = _end_to_end_block(sub, n_boot=0)
        gm = _graph_metrics(sub_pred)
        row = {"arch_key": str(arch), "n_total": int(len(sub)),
               "n_malware": int((sub["label"] == 1).sum()),
               "n_benign": int((sub["label"] == 0).sum())}
        row.update({
            "malware_abstention_rate": e2e_b["malware"]["abstention_rate"],
            "benign_abstention_rate": e2e_b["benign"]["abstention_rate"],
            "accepted_tpr": e2e_b["accepted_three_zone"]["accepted_tpr"],
            "accepted_fpr": e2e_b["accepted_three_zone"]["accepted_fpr"],
            "coverage": e2e_b["accepted_three_zone"]["coverage_of_all"],
            **{f"graph_{k}": v for k, v in gm.items() if k not in ("verdict_counts",)},
        })
        per_arch_rows.append(row)
    per_arch_df = pd.DataFrame(per_arch_rows)
    per_arch_df.to_csv(args.output_dir / f"dike_v5_{args.tag}_per_arch.csv", index=False)

    # Per-family slices (DikeDataset primary family for malware; benign grouped as benign).
    per_family_rows: List[Dict[str, Any]] = []
    for fam, sub in df.groupby("family_primary"):
        sub_pred = sub[sub["decision"] == "PREDICTED"]
        gm = _graph_metrics(sub_pred)
        per_family_rows.append({
            "family_primary": str(fam),
            "class": "malware" if int(sub["label"].iloc[0]) == 1 else "benign",
            "n_total": int(len(sub)),
            "n_predicted": int(len(sub_pred)),
            "abstention_rate": _r(1.0 - _safe_div(len(sub_pred), len(sub))) if len(sub) else None,
            "malware_verdict_rate_among_predicted": _r((sub_pred["verdict"] == "MALWARE").mean()) if len(sub_pred) else None,
            "review_rate_among_predicted": _r((sub_pred["verdict"] == "REVIEW").mean()) if len(sub_pred) else None,
            "mean_p_malware": _r(sub_pred["probability_malware"].mean()) if len(sub_pred) else None,
            "mean_delta_z": _r(sub_pred["delta_z"].mean()) if len(sub_pred) else None,
            "mean_file_size": _r(sub["file_size"].mean(), 1),
        })
    per_family_df = pd.DataFrame(per_family_rows).sort_values(["class", "n_total"], ascending=[True, False])
    per_family_df.to_csv(args.output_dir / f"dike_v5_{args.tag}_per_family.csv", index=False)

    # Size bucket slices (end-to-end + graph-only).
    size_rows: List[Dict[str, Any]] = []
    df["_size_bucket"] = pd.cut(df["file_size"], bins=SIZE_BINS, labels=SIZE_LABELS)
    pred["_size_bucket"] = pd.cut(pred["file_size"], bins=SIZE_BINS, labels=SIZE_LABELS)
    for label in SIZE_LABELS:
        sub = df[df["_size_bucket"] == label]
        sub_pred = pred[pred["_size_bucket"] == label]
        gm = _graph_metrics(sub_pred)
        size_rows.append({
            "size_bucket": label,
            "n_total": int(len(sub)),
            "n_malware": int((sub["label"] == 1).sum()),
            "n_benign": int((sub["label"] == 0).sum()),
            "abstention_rate": _r(_safe_div((sub["decision"] == "ABSTAINED").sum(), len(sub))),
            **{f"graph_{k}": v for k, v in gm.items() if k not in ("verdict_counts",)},
        })
    size_df = pd.DataFrame(size_rows)
    size_df.to_csv(args.output_dir / f"dike_v5_{args.tag}_per_size.csv", index=False)

    # Label-confidence sensitivity for malware (malice threshold).
    sens_rows: List[Dict[str, Any]] = []
    for thr in (0.0, 0.5, 0.7, 0.9):
        sub = df[(df["label"] == 0) | (df["malice"] >= thr)]
        sub_pred = sub[sub["decision"] == "PREDICTED"]
        gm = _graph_metrics(sub_pred)
        e2e_b = _end_to_end_block(sub, n_boot=0)
        sens_rows.append({
            "malice_threshold": thr,
            "n_total": int(len(sub)),
            "n_malware": int((sub["label"] == 1).sum()),
            "accepted_tpr": e2e_b["accepted_three_zone"]["accepted_tpr"],
            "accepted_fpr": e2e_b["accepted_three_zone"]["accepted_fpr"],
            "graph_roc_auc": gm.get("roc_auc"),
            "graph_pr_auc": gm.get("pr_auc"),
            "graph_accuracy_dz0": gm.get("accuracy_dz0"),
            "graph_tpr_dz0": gm.get("tpr_dz0"),
            "graph_fpr_dz0": gm.get("fpr_dz0"),
        })
    pd.DataFrame(sens_rows).to_csv(args.output_dir / f"dike_v5_{args.tag}_malice_sensitivity.csv", index=False)

    # Abstention reason table.
    abst_rows = []
    for cls_name, y in (("benign", 0), ("malware", 1)):
        sub = df[df["label"] == y]
        counts = Counter(sub["abstention_code"].fillna("PREDICTED"))
        for code, n in sorted(counts.items()):
            abst_rows.append({"class": cls_name, "code": code, "count": int(n),
                              "rate_of_class": _r(_safe_div(n, len(sub)))})
    pd.DataFrame(abst_rows).to_csv(args.output_dir / f"dike_v5_{args.tag}_outcomes_by_class.csv", index=False)

    summary_path = args.output_dir / f"dike_v5_{args.tag}_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2), flush=True)
    print(f"[Summary] Saved {summary_path}", flush=True)


if __name__ == "__main__":
    main()
