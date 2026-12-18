"""Evaluate the frozen GraphShield v5 production pipeline on an external manifest.

This is a thin wrapper around ``WebAnalysisPipeline.analyze_binary`` (reduced arm)
intended for independent external validation sets. It does not modify the model,
thresholds, pre-screen, or feature pipeline.

Manifest CSV (extra columns are preserved in the output):
    sha256, label, class, raw_path
where
    label     : 0/1 or benign/malware
    class     : benign|malware (derived from label if missing)
    raw_path  : path relative to --data-root (or absolute)
    sha256    : optional; computed from the file when missing/mismatched

Example:
    python scripts/eval_external_manifest.py \\
        --manifest /home/user/ext_eval/manifest.csv \\
        --data-root /home/user/ext_eval \\
        --output-dir /home/user/ext_eval/out \\
        --tag teammate1
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    brier_score_loss,
    roc_auc_score,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))
sys.path.insert(0, str(PROJECT_ROOT))

from src.web.pipeline import WebAnalysisPipeline  # noqa: E402


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def _norm_label(value: Any) -> int:
    text = str(value).strip().lower()
    if text in ("1", "malware", "malicious", "true", "yes"):
        return 1
    if text in ("0", "benign", "good", "false", "no"):
        return 0
    raise ValueError(f"Cannot parse label {value!r}; use 0/1 or benign/malware")


def _clean(v: Any) -> Any:
    if v is None:
        return None
    if isinstance(v, float) and np.isnan(v):
        return None
    if hasattr(v, "item"):
        try:
            return v.item()
        except Exception:
            pass
    return v


def _prescreen_code(pe_info: Dict[str, Any], screening: Any) -> str:
    """Mirror the production pre-screen gate order (no extraction)."""
    if not pe_info.get("is_pe", False):
        return "UNSUPPORTED_FORMAT"
    raw_size_mb = float(pe_info.get("raw_size_mb") or (pe_info.get("file_size", 0) / (1024.0 * 1024.0)))
    if raw_size_mb > screening.max_raw_pe_size_mb:
        return "TOO_LARGE"
    if pe_info.get("is_installer", False) and screening.abstain_on_installer:
        return "INSTALLER"
    if pe_info.get("is_frozen_script", False) and screening.abstain_on_frozen_script:
        return "FROZEN_SCRIPT"
    is_dotnet = bool(pe_info.get("is_dotnet", False))
    is_mixed_mode = bool(pe_info.get("is_mixed_mode", False))
    if is_dotnet and not is_mixed_mode and screening.abstain_on_managed_dotnet:
        return "DOTNET"
    if is_mixed_mode and screening.abstain_on_mixed_mode_cli:
        return "MIXED_MODE_CLI"
    if pe_info.get("is_dll", False) and screening.abstain_on_dll:
        return "DLL"
    arch_key = str(pe_info.get("arch_key", "unsupported"))
    if arch_key not in ("x86", "x64") and screening.abstain_on_unsupported_arch:
        return "UNSUPPORTED_ARCH"
    if pe_info.get("is_packed", False) and screening.abstain_on_packed:
        return "PACKED"
    return ""


def _load_completed(jsonl_path: Path) -> Dict[str, Dict[str, Any]]:
    done: Dict[str, Dict[str, Any]] = {}
    if not jsonl_path.exists():
        return done
    with jsonl_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            sha = str(row.get("sha256", "")).lower()
            if sha:
                done[sha] = row
    return done


def _safe_metric(fn, *args, **kwargs) -> Optional[float]:
    try:
        v = fn(*args, **kwargs)
        if v is None or (isinstance(v, float) and (np.isnan(v) or np.isinf(v))):
            return None
        return float(v)
    except Exception:
        return None


def _summarize(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    df = pd.DataFrame(rows)
    if df.empty:
        return {"n": 0}
    df["label"] = df["label"].astype(int)
    df["decision"] = df["decision"].fillna("")
    df["verdict"] = df["verdict"].fillna("")
    df["abstention_code"] = df["abstention_code"].fillna("")

    summary: Dict[str, Any] = {
        "n": int(len(df)),
        "label_counts": {str(k): int(v) for k, v in df["label"].value_counts().sort_index().items()},
        "decision_counts": {str(k): int(v) for k, v in df["decision"].value_counts().items()},
        "verdict_counts": {str(k): int(v) for k, v in df["verdict"].value_counts().items()},
        "abstention_codes": {
            str(k): int(v) for k, v in df.loc[df["decision"] == "ABSTAINED", "abstention_code"].value_counts().items()
        },
        "by_class": {},
        "accepted_three_zone": {},
        "graph_model_only": {},
        "per_arch": {},
    }

    for label, name in ((0, "benign"), (1, "malware")):
        sub = df[df["label"] == label]
        summary["by_class"][name] = {
            "n": int(len(sub)),
            "decisions": {str(k): int(v) for k, v in sub["decision"].value_counts().items()},
            "verdicts": {str(k): int(v) for k, v in sub.loc[sub["verdict"] != "", "verdict"].value_counts().items()},
            "abstention_codes": {
                str(k): int(v)
                for k, v in sub.loc[sub["decision"] == "ABSTAINED", "abstention_code"].value_counts().items()
            },
        }

    # Accepted BENIGN/MALWARE decisions (REVIEW and ABSTAINED withheld)
    accepted = df[df["verdict"].isin(["BENIGN", "MALWARE"])]
    accepted_y = accepted["label"].to_numpy(dtype=int)
    accepted_pred = (accepted["verdict"] == "MALWARE").to_numpy(dtype=int)
    n_acc = int(len(accepted))
    summary["accepted_three_zone"] = {
        "n_accepted": n_acc,
        "coverage_of_all": _safe_metric(lambda: n_acc / len(df)),
        "coverage_benign": _safe_metric(lambda: float((accepted_y == 0).sum()) / max(1, int((df["label"] == 0).sum()))),
        "coverage_malware": _safe_metric(lambda: float((accepted_y == 1).sum()) / max(1, int((df["label"] == 1).sum()))),
        "accepted_accuracy": _safe_metric(accuracy_score, accepted_y, accepted_pred) if n_acc else None,
        "accepted_precision": (
            _safe_metric(
                lambda: float(((accepted_pred == 1) & (accepted_y == 1)).sum()) / max(1, int((accepted_pred == 1).sum()))
            )
            if n_acc
            else None
        ),
        "accepted_tpr": (
            _safe_metric(
                lambda: float(((accepted_pred == 1) & (accepted_y == 1)).sum()) / max(1, int((accepted_y == 1).sum()))
            )
            if n_acc
            else None
        ),
        "accepted_fpr": (
            _safe_metric(
                lambda: float(((accepted_pred == 1) & (accepted_y == 0)).sum()) / max(1, int((accepted_y == 0).sum()))
            )
            if n_acc
            else None
        ),
    }

    # Graph-model-only on scored PREDICTED rows (binary boundary delta_z >= 0)
    scored = df[(df["decision"] == "PREDICTED") & df["delta_z"].notna()].copy()
    if len(scored):
        y = scored["label"].to_numpy(dtype=int)
        dz = scored["delta_z"].astype(float).to_numpy()
        p = scored["probability_malware"].astype(float).to_numpy()
        pred = (dz >= 0.0).astype(int)
        gm: Dict[str, Any] = {
            "n": int(len(scored)),
            "n_malware": int((y == 1).sum()),
            "n_benign": int((y == 0).sum()),
            "accuracy_dz0": _safe_metric(accuracy_score, y, pred),
            "balanced_accuracy_dz0": _safe_metric(balanced_accuracy_score, y, pred),
            "tpr_dz0": _safe_metric(
                lambda: float(((pred == 1) & (y == 1)).sum()) / max(1, int((y == 1).sum()))
            ),
            "fpr_dz0": _safe_metric(
                lambda: float(((pred == 1) & (y == 0)).sum()) / max(1, int((y == 0).sum()))
            ),
            "brier": _safe_metric(brier_score_loss, y, p),
        }
        if len(np.unique(y)) == 2:
            gm["roc_auc"] = _safe_metric(roc_auc_score, y, p)
            gm["pr_auc"] = _safe_metric(average_precision_score, y, p)
        summary["graph_model_only"] = gm

    # Per-architecture slices
    for arch, sub in df.groupby(df["arch_key"].fillna("").replace("", "unknown")):
        entry: Dict[str, Any] = {
            "n": int(len(sub)),
            "n_malware": int((sub["label"] == 1).sum()),
            "n_benign": int((sub["label"] == 0).sum()),
            "abstention_rate": _safe_metric(
                lambda: float((sub["decision"] == "ABSTAINED").sum()) / max(1, len(sub))
            ),
        }
        sc = sub[(sub["decision"] == "PREDICTED") & sub["delta_z"].notna()]
        if len(sc):
            y = sc["label"].to_numpy(dtype=int)
            p = sc["probability_malware"].astype(float).to_numpy()
            pred = (sc["delta_z"].astype(float).to_numpy() >= 0.0).astype(int)
            entry["graph_n"] = int(len(sc))
            entry["graph_tpr_dz0"] = _safe_metric(
                lambda: float(((pred == 1) & (y == 1)).sum()) / max(1, int((y == 1).sum()))
            )
            entry["graph_fpr_dz0"] = _safe_metric(
                lambda: float(((pred == 1) & (y == 0)).sum()) / max(1, int((y == 0).sum()))
            )
            if len(np.unique(y)) == 2:
                entry["graph_roc_auc"] = _safe_metric(roc_auc_score, y, p)
        acc = sub[sub["verdict"].isin(["BENIGN", "MALWARE"])]
        if len(acc):
            ay = acc["label"].to_numpy(dtype=int)
            ap = (acc["verdict"] == "MALWARE").to_numpy(dtype=int)
            entry["accepted_tpr"] = _safe_metric(
                lambda: float(((ap == 1) & (ay == 1)).sum()) / max(1, int((ay == 1).sum()))
            )
            entry["accepted_fpr"] = _safe_metric(
                lambda: float(((ap == 1) & (ay == 0)).sum()) / max(1, int((ay == 0).sum()))
            )
        summary["per_arch"][str(arch)] = entry

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--data-root", type=Path, default=None, help="Base dir for relative raw_path")
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--tag", default="external")
    parser.add_argument("--no-resume", action="store_true")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument(
        "--prescreen-only",
        action="store_true",
        help="Only run the static PE pre-screen (fast; no angr) and write external_<tag>_prescreen.csv",
    )
    args = parser.parse_args()

    manifest_path = args.manifest.expanduser().resolve()
    data_root = (args.data_root.expanduser().resolve() if args.data_root else manifest_path.parent)
    output_dir = (
        args.output_dir.expanduser().resolve()
        if args.output_dir
        else (PROJECT_ROOT / "outputs_v5_external_eval")
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    out_jsonl = output_dir / f"external_{args.tag}_predictions.jsonl"
    out_csv = output_dir / f"external_{args.tag}_predictions.csv"
    out_summary = output_dir / f"external_{args.tag}_summary.json"

    if args.no_resume and out_jsonl.exists():
        backup = out_jsonl.with_name(out_jsonl.name + f".bak_{time.strftime('%Y%m%d_%H%M%S')}")
        out_jsonl.rename(backup)
        print(f"[ExternalEval] Backed up previous predictions to {backup}", flush=True)

    df = pd.read_csv(manifest_path, keep_default_na=False, dtype=str)
    if "raw_path" not in df.columns:
        if "path" in df.columns:
            df["raw_path"] = df["path"]
        else:
            raise SystemExit("Manifest must contain 'raw_path' (or 'path').")
    if "label" not in df.columns:
        raise SystemExit("Manifest must contain 'label' (0/1 or benign/malware).")
    if "class" not in df.columns:
        df["class"] = df["label"].map(lambda v: "malware" if _norm_label(v) == 1 else "benign")
    if "sha256" not in df.columns:
        df["sha256"] = ""

    records = df.to_dict(orient="records")
    if args.limit is not None:
        records = records[: args.limit]

    if args.prescreen_only:
        from src.models.abstention import StaticPEInspector  # noqa: E402
        from src.web.config import WebAppConfig  # noqa: E402

        cfg = WebAppConfig.load()
        rows: List[Dict[str, Any]] = []
        for rec in records:
            rec = {k: _clean(v) for k, v in rec.items()}
            raw_path = Path(str(rec["raw_path"]))
            if not raw_path.is_absolute():
                raw_path = data_root / raw_path
            pe_info = StaticPEInspector.inspect_pe(str(raw_path))
            code = _prescreen_code(pe_info, cfg.screening) if raw_path.exists() else "FILE_MISSING"
            actual_sha = _sha256_file(raw_path) if raw_path.exists() else str(rec.get("sha256") or "").lower()
            rows.append(
                {
                    "sha256": actual_sha,
                    "filename": raw_path.name,
                    "label": rec.get("label"),
                    "class": rec.get("class"),
                    "raw_path": str(rec.get("raw_path")),
                    "prescreen_abstention_code": code or "PASS",
                    "arch_key": pe_info.get("arch_key", ""),
                    "is_packed": bool(pe_info.get("is_packed", False)),
                    "is_dll": bool(pe_info.get("is_dll", False)),
                    "is_dotnet": bool(pe_info.get("is_dotnet", False)),
                    "packed_reason": pe_info.get("packed_reason", ""),
                    "max_section_entropy": pe_info.get("max_section_entropy"),
                }
            )
        out_csv = output_dir / f"external_{args.tag}_prescreen.csv"
        pd.DataFrame(rows).to_csv(out_csv, index=False)
        codes = Counter(r["prescreen_abstention_code"] for r in rows)
        print(f"[ExternalEval] Wrote pre-screen table -> {out_csv}", flush=True)
        print(f"[ExternalEval] counts={dict(codes)}", flush=True)
        return

    completed = _load_completed(out_jsonl)
    done_paths = {str(r.get("raw_path")) for r in completed.values()}
    todo: List[Dict[str, Any]] = []
    for rec in records:
        rec = {k: _clean(v) for k, v in rec.items()}
        sha = str(rec.get("sha256") or "").strip().lower()
        if sha and sha in completed:
            continue
        if not sha and str(rec.get("raw_path")) in done_paths:
            continue
        todo.append(rec)

    print(
        f"[ExternalEval] manifest={manifest_path.name} | rows={len(records)} | "
        f"already_done={len(records) - len(todo)} | todo={len(todo)} | tag={args.tag}",
        flush=True,
    )
    if not todo:
        print("[ExternalEval] Nothing to do.", flush=True)
    else:
        pipe = WebAnalysisPipeline()
        bundle = pipe.bundles["reduced_arm"]
        print(f"[ExternalEval] Loaded production bundle version={bundle.version}", flush=True)
        t_start = time.perf_counter()
        with out_jsonl.open("a", encoding="utf-8") as fh:
            for i, rec in enumerate(todo, 1):
                rec = dict(rec)
                raw_path = Path(str(rec["raw_path"]))
                if not raw_path.is_absolute():
                    raw_path = data_root / raw_path
                try:
                    label = _norm_label(rec["label"])
                except ValueError as exc:
                    print(f"[ExternalEval] SKIP row: {exc}", flush=True)
                    continue
                rec["label"] = label
                rec["class"] = str(rec.get("class") or ("malware" if label == 1 else "benign"))
                rec["raw_path"] = str(rec["raw_path"])
                t0 = time.perf_counter()
                if not raw_path.exists():
                    row = dict(rec)
                    row.update({
                        "sha256": str(rec.get("sha256") or "").lower(),
                        "filename": raw_path.name,
                        "decision": "ABSTAINED",
                        "verdict": None,
                        "abstention_code": "FILE_MISSING",
                        "abstention_reason": f"File not found: {raw_path}",
                        "probability_malware": None,
                        "delta_z": None,
                        "total_elapsed_s": 0.0,
                    })
                    fh.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
                    fh.flush()
                    continue
                actual_sha = _sha256_file(raw_path)
                manifest_sha = str(rec.get("sha256") or "").strip().lower()
                if manifest_sha and manifest_sha != actual_sha:
                    print(
                        f"[ExternalEval] WARN sha mismatch for {raw_path.name}: manifest={manifest_sha} actual={actual_sha}",
                        flush=True,
                    )
                rec["sha256"] = actual_sha
                try:
                    res = pipe.analyze_binary(str(raw_path), arm="reduced")
                    pe_info = res.pe_info or {}
                    gm = res.graph_metrics or {}
                    row = dict(rec)
                    row.update({
                        "sha256": actual_sha,
                        "filename": raw_path.name,
                        "architecture": str(pe_info.get("architecture", rec.get("architecture", ""))),
                        "arch_key": str(pe_info.get("arch_key", rec.get("arch_key", ""))),
                        "is_packed": bool(pe_info.get("is_packed", False)),
                        "is_dll": bool(pe_info.get("is_dll", False)),
                        "is_dotnet": bool(pe_info.get("is_dotnet", False)),
                        "file_size": int(pe_info.get("file_size", raw_path.stat().st_size) or 0),
                        "decision": res.decision,
                        "verdict": res.verdict,
                        "abstention_code": res.abstention_code,
                        "abstention_reason": res.abstention_reason,
                        "probability_malware": res.probability_malware,
                        "probability_benign": res.probability_benign,
                        "raw_logit_malware": res.raw_logit_malware,
                        "raw_logit_benign": res.raw_logit_benign,
                        "delta_z": res.delta_z,
                        "num_nodes": int(gm.get("num_nodes", 0)),
                        "num_edges": int(gm.get("num_edges", 0)),
                        "elapsed_s": round(time.perf_counter() - t0, 3),
                    })
                except Exception as exc:  # keep going; record pipeline failures explicitly
                    row = dict(rec)
                    row.update({
                        "sha256": actual_sha,
                        "filename": raw_path.name,
                        "decision": "ABSTAINED",
                        "verdict": None,
                        "abstention_code": "PIPELINE_ERROR",
                        "abstention_reason": f"{type(exc).__name__}: {exc}",
                        "probability_malware": None,
                        "delta_z": None,
                        "elapsed_s": round(time.perf_counter() - t0, 3),
                    })
                fh.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
                fh.flush()
                if i % 5 == 0 or i == len(todo):
                    elapsed = time.perf_counter() - t_start
                    print(
                        f"[ExternalEval] {i}/{len(todo)} done | elapsed={elapsed/60:.1f}m | "
                        f"last={row.get('decision')}/{row.get('verdict') or row.get('abstention_code')}",
                        flush=True,
                    )

    # Assemble the full predictions table in manifest order from the JSONL.
    completed = _load_completed(out_jsonl)
    by_path = {str(r.get("raw_path")): r for r in completed.values()}
    ordered_rows: List[Dict[str, Any]] = []
    seen: set = set()
    for rec in records:
        sha = str(rec.get("sha256") or "").strip().lower()
        row = completed.get(sha) if sha else None
        if row is None:
            row = by_path.get(str(rec.get("raw_path")))
        if row is not None:
            key = str(row.get("sha256") or f"path:{row.get('raw_path')}")
            if key not in seen:
                ordered_rows.append(row)
                seen.add(key)
    # Include rows whose sha was computed at runtime (manifest had blank sha).
    for sha, row in completed.items():
        if sha not in seen:
            ordered_rows.append(row)
            seen.add(sha)

    if ordered_rows:
        pd.DataFrame(ordered_rows).to_csv(out_csv, index=False)
        summary = _summarize(ordered_rows)
        out_summary.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
        print(f"[ExternalEval] Wrote {len(ordered_rows)} rows -> {out_csv}", flush=True)
        print(f"[ExternalEval] Wrote summary -> {out_summary}", flush=True)
        print(
            "[ExternalEval] decisions="
            + json.dumps(summary.get("decision_counts", {}))
            + " verdicts="
            + json.dumps(summary.get("verdict_counts", {})),
            flush=True,
        )
        print(
            "[ExternalEval] accepted="
            + json.dumps(summary.get("accepted_three_zone", {}))
            + " graph="
            + json.dumps(summary.get("graph_model_only", {})),
            flush=True,
        )
    else:
        print("[ExternalEval] No predictions to write.", flush=True)


if __name__ == "__main__":
    main()
