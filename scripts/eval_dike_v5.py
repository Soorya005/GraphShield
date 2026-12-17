"""Evaluate the deployed GraphShield v5 3-seed ensemble on DikeDataset PEs.

The evaluation is resumable and writes only to isolated locations:

* WSL2 ext4 raw/CFG cache:
  ``<data-root>/dikedataset/processed/cfgs_pcc/<sha256>.json``
* Project result file:
  ``outputs_v5_public_eval/dike_v5_<tag>_predictions.jsonl``

Each sample goes through the production static PE pre-screening gates.  Only
samples that pass the gates are sent to angr CFGFast (60 s x86 / 120 s x64,
unchanged from production), PCC-reduced, featurized with the v5 SVD bundle,
and finally passed as a provided graph to ``WebAnalysisPipeline.analyze_binary``
so the exact production screener, ensemble inference, and per-architecture
3-zone triage logic are used.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
import torch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))
sys.path.insert(0, str(PROJECT_ROOT))

from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.abstention import StaticPEInspector  # noqa: E402
from src.web.bundle import extract_and_featurize, run_angr_subprocess  # noqa: E402
from src.web.config import WebAppConfig  # noqa: E402
from src.web.pipeline import WebAnalysisPipeline  # noqa: E402

DEFAULT_DATA_ROOT = Path("/home/sungod/v5_public_eval")
DEFAULT_MANIFEST = PROJECT_ROOT / "data_v5_public_eval" / "manifests" / "dike_cohort_manifest.csv"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "outputs_v5_public_eval"


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, (int, float, np.integer, np.floating)):
        return bool(value) and not (isinstance(value, float) and np.isnan(value))
    text = str(value).strip().lower()
    return text in ("1", "true", "yes", "y")


def _atomic_write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, separators=(",", ":"))
    os.replace(tmp, path)


def _row_from_result(
    rec: Dict[str, Any],
    res: Any,
    *,
    prescreen_only: bool,
    cfg_source: str,
    angr_time_s: float,
    featurize_time_s: float,
    total_elapsed_s: float,
) -> Dict[str, Any]:
    pe_info = res.pe_info or {}
    return {
        "sha256": rec["sha256"],
        "label": int(rec["label"]),
        "class": rec["class"],
        "family_primary": rec.get("family_primary", ""),
        "family_confidence": rec.get("family_confidence", 0.0),
        "malice": rec.get("malice", 0.0),
        "architecture": str(pe_info.get("architecture", rec.get("architecture", ""))),
        "arch_key": str(pe_info.get("arch_key", rec.get("arch_key", ""))),
        "toolchain_tag": str((pe_info.get("toolchain") or {}).get("toolchain_tag", rec.get("toolchain_tag", ""))),
        "is_packed": bool(pe_info.get("is_packed", _as_bool(rec.get("is_packed", False)))),
        "is_dll": bool(pe_info.get("is_dll", _as_bool(rec.get("is_dll", False)))),
        "is_dotnet": bool(pe_info.get("is_dotnet", _as_bool(rec.get("is_dotnet", False)))),
        "file_size": int(float(rec.get("file_size", 0) or 0)),
        "raw_size_mb": float(rec.get("raw_size_mb", 0.0) or 0.0),
        "decision": res.decision,
        "verdict": res.verdict,
        "abstention_code": res.abstention_code,
        "abstention_reason": res.abstention_reason,
        "probability_malware": res.probability_malware,
        "probability_benign": res.probability_benign,
        "raw_logit_malware": res.raw_logit_malware,
        "raw_logit_benign": res.raw_logit_benign,
        "delta_z": res.delta_z,
        "seed_delta_zs": res.seed_delta_zs,
        "threshold_low": (res.thresholds or {}).get("low"),
        "threshold_high": (res.thresholds or {}).get("high"),
        "num_nodes": int((res.graph_metrics or {}).get("num_nodes", 0)),
        "num_edges": int((res.graph_metrics or {}).get("num_edges", 0)),
        "edge_node_ratio": (res.graph_metrics or {}).get("edge_node_ratio"),
        "density": (res.graph_metrics or {}).get("density"),
        "is_abstention": bool(res.is_abstention),
        "manifest_prescreen_code": rec.get("prescreen_abstention_code", ""),
        "prescreen_only": bool(prescreen_only),
        "cfg_source": cfg_source,
        "angr_time_s": round(float(angr_time_s), 3),
        "featurize_time_s": round(float(featurize_time_s), 3),
        "model_time_ms": float(getattr(res, "model_time_ms", 0.0) or 0.0),
        "total_elapsed_s": round(float(total_elapsed_s), 3),
        "warnings": list(getattr(res, "warnings", []) or []),
        "review_reasons": list(getattr(res, "review_reasons", []) or []),
    }


def _row_from_extraction_failure(
    rec: Dict[str, Any],
    *,
    code: str,
    reason: str,
    cfg_source: str,
    angr_time_s: float,
    featurize_time_s: float,
    total_elapsed_s: float,
) -> Dict[str, Any]:
    return {
        "sha256": rec["sha256"],
        "label": int(rec["label"]),
        "class": rec["class"],
        "family_primary": rec.get("family_primary", ""),
        "family_confidence": rec.get("family_confidence", 0.0),
        "malice": rec.get("malice", 0.0),
        "architecture": str(rec.get("architecture", "")),
        "arch_key": str(rec.get("arch_key", "")),
        "toolchain_tag": str(rec.get("toolchain_tag", "")),
        "is_packed": _as_bool(rec.get("is_packed", False)),
        "is_dll": _as_bool(rec.get("is_dll", False)),
        "is_dotnet": _as_bool(rec.get("is_dotnet", False)),
        "file_size": int(float(rec.get("file_size", 0) or 0)),
        "raw_size_mb": float(rec.get("raw_size_mb", 0.0) or 0.0),
        "decision": "ABSTAINED",
        "verdict": None,
        "abstention_code": code,
        "abstention_reason": reason,
        "probability_malware": None,
        "probability_benign": None,
        "raw_logit_malware": None,
        "raw_logit_benign": None,
        "delta_z": None,
        "seed_delta_zs": [],
        "threshold_low": None,
        "threshold_high": None,
        "num_nodes": 0,
        "num_edges": 0,
        "edge_node_ratio": None,
        "density": None,
        "is_abstention": True,
        "manifest_prescreen_code": rec.get("prescreen_abstention_code", ""),
        "prescreen_only": False,
        "cfg_source": cfg_source,
        "angr_time_s": round(float(angr_time_s), 3),
        "featurize_time_s": round(float(featurize_time_s), 3),
        "model_time_ms": 0.0,
        "total_elapsed_s": round(float(total_elapsed_s), 3),
        "warnings": [code],
        "review_reasons": [],
    }


def _extract_and_featurize_worker(
    bundle: Any,
    raw_path: Path,
    cfg_path: Path,
    *,
    timeout_s: int,
    memory_cap_mb: int,
    max_nodes_abstain: int,
) -> Dict[str, Any]:
    """Thread-safe extraction/featurization worker (angr itself runs in a subprocess)."""
    t0 = time.perf_counter()
    angr_time_s = 0.0
    if cfg_path.exists():
        try:
            with cfg_path.open("r", encoding="utf-8") as fh:
                reduced_cfg = json.load(fh)
            feat = extract_and_featurize(
                bundle,
                cfg_dict=reduced_cfg,
                file_path=str(raw_path),
                reduce_pcc=True,
                is_already_reduced=True,
                timeout_s=timeout_s,
                memory_cap_mb=memory_cap_mb,
                max_nodes_abstain=max_nodes_abstain,
            )
            feat["cfg_source"] = "cache"
            feat["angr_time_s"] = 0.0
            feat["total_extract_featurize_s"] = time.perf_counter() - t0
            return feat
        except Exception:
            # A corrupt/partial cache entry should be regenerated rather than aborting.
            try:
                cfg_path.unlink()
            except OSError:
                pass

    raw_cfg, angr_time_s, err_code, err_reason = run_angr_subprocess(
        str(raw_path), timeout_s=timeout_s, memory_cap_mb=memory_cap_mb
    )
    if err_code is not None or raw_cfg is None:
        return {
            "error_code": err_code or "ANGR_CRASH",
            "error_reason": err_reason or "Unknown angr error",
            "angr_time_s": angr_time_s,
            "featurize_time_s": 0.0,
            "cfg_source": "live",
            "total_extract_featurize_s": time.perf_counter() - t0,
        }

    try:
        reduced_cfg = compress_cfg(dict(raw_cfg))
    except Exception as exc:  # mirror batch_extract_cfg_v3 fallback
        reduced_cfg = raw_cfg
        reduced_cfg["reduction_error"] = str(exc)

    try:
        _atomic_write_json(cfg_path, reduced_cfg)
    except Exception:
        # Extraction can still be evaluated in-memory even if the cache write fails.
        pass

    feat = extract_and_featurize(
        bundle,
        cfg_dict=reduced_cfg,
        file_path=str(raw_path),
        reduce_pcc=True,
        is_already_reduced=True,
        timeout_s=timeout_s,
        memory_cap_mb=memory_cap_mb,
        max_nodes_abstain=max_nodes_abstain,
    )
    feat["cfg_source"] = "live"
    feat["angr_time_s"] = angr_time_s
    feat["total_extract_featurize_s"] = time.perf_counter() - t0
    return feat


def _load_completed(path: Path) -> Dict[str, Dict[str, Any]]:
    completed: Dict[str, Dict[str, Any]] = {}
    if not path.exists():
        return completed
    with path.open("r", encoding="utf-8") as fh:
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
                completed[sha] = row
    return completed


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, default=DEFAULT_DATA_ROOT)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--tag", default="full")
    parser.add_argument("--pilot-only", action="store_true")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--include-leaks", action="store_true")
    parser.add_argument("--no-resume", action="store_true")
    args = parser.parse_args()

    if args.workers < 1:
        raise SystemExit("--workers must be >= 1")

    data_root = args.data_root.expanduser()
    cfg_dir = data_root / "dikedataset" / "processed" / "cfgs_pcc"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    out_jsonl = args.output_dir / f"dike_v5_{args.tag}_predictions.jsonl"
    if args.no_resume and out_jsonl.exists():
        backup = out_jsonl.parent / f"{out_jsonl.name}.bak_{time.strftime('%Y%m%d_%H%M%S')}"
        out_jsonl.rename(backup)
        print(f"[Eval] Backed up previous predictions to {backup}", flush=True)

    completed = _load_completed(out_jsonl)
    df = pd.read_csv(
        args.manifest,
        keep_default_na=False,
        dtype={
            "sha256": str,
            "class": str,
            "raw_path": str,
            "architecture": str,
            "arch_key": str,
            "prescreen_abstention_code": str,
            "family_primary": str,
            "packed_reason": str,
            "toolchain_tag": str,
        },
    )
    df["sha256"] = df["sha256"].astype(str).str.strip().str.lower()
    for col in ("leak_in_protocol_v5", "leak_in_any_manifest", "pilot_selected"):
        if col in df.columns:
            df[col] = df[col].map(_as_bool)
    if not args.include_leaks:
        df = df[~df["leak_in_any_manifest"]].copy()
    if args.pilot_only:
        df = df[df["pilot_selected"]].copy()
    if args.limit is not None:
        df = df.head(args.limit).copy()

    records = df.to_dict(orient="records")
    todo = [r for r in records if str(r["sha256"]) not in completed]
    print(
        f"[Eval] tag={args.tag} | targets={len(records)} | already_done={len(completed)} | todo={len(todo)} "
        f"| workers={args.workers}",
        flush=True,
    )
    if not todo:
        print("[Eval] Nothing to do.", flush=True)
        return

    config = WebAppConfig.load()
    pipe = WebAnalysisPipeline(config=config)
    bundle = pipe.bundles["reduced_arm"]
    torch.set_num_threads(1)
    memory_cap_mb = int(config.inference.memory_cap_mb)
    max_nodes_abstain = int(config.screening.max_nodes_abstain)
    print(
        f"[Eval] Production bundle loaded: version={bundle.version} | "
        f"timeouts x86={config.inference.angr_timeout_x86_s}s x64={config.inference.angr_timeout_x64_s}s | "
        f"mem_cap={memory_cap_mb}MB",
        flush=True,
    )

    t_start = time.perf_counter()
    done_new = 0
    code_counts: Counter = Counter()

    with out_jsonl.open("a", encoding="utf-8") as out_fh:
        def write_row(row: Dict[str, Any]) -> None:
            nonlocal done_new
            out_fh.write(json.dumps(row, ensure_ascii=False, default=_json_default) + "\n")
            out_fh.flush()
            done_new += 1
            code_counts[str(row.get("abstention_code") or row.get("verdict") or "?")] += 1
            if done_new % 25 == 0 or done_new == len(todo):
                elapsed = time.perf_counter() - t_start
                rate = done_new / max(elapsed, 1e-6)
                eta = (len(todo) - done_new) / max(rate, 1e-9)
                print(
                    f"[Eval] {done_new}/{len(todo)} new done | {rate:.2f} files/s | "
                    f"elapsed={elapsed/60:.1f}m | eta={eta/60:.1f}m | outcomes={dict(code_counts)}",
                    flush=True,
                )

        def run_prescreen(rec: Dict[str, Any]) -> None:
            raw_path = data_root / str(rec["raw_path"])
            t0 = time.perf_counter()
            res = pipe.analyze_binary(str(raw_path), arm="reduced")
            row = _row_from_result(
                rec, res, prescreen_only=True, cfg_source="none",
                angr_time_s=0.0, featurize_time_s=0.0,
                total_elapsed_s=time.perf_counter() - t0,
            )
            write_row(row)

        def _prescreen_code(rec: Dict[str, Any]) -> str:
            code = rec.get("prescreen_abstention_code", "")
            if code is None:
                return ""
            text = str(code).strip()
            return "" if text.lower() in ("", "nan", "none") else text

        def finish_future(rec: Dict[str, Any], feat: Dict[str, Any]) -> None:
            raw_path = data_root / str(rec["raw_path"])
            if feat.get("error_code"):
                row = _row_from_extraction_failure(
                    rec,
                    code=str(feat["error_code"]),
                    reason=str(feat.get("error_reason") or feat["error_code"]),
                    cfg_source=str(feat.get("cfg_source", "live")),
                    angr_time_s=float(feat.get("angr_time_s", 0.0)),
                    featurize_time_s=float(feat.get("featurize_time_s", 0.0)),
                    total_elapsed_s=float(feat.get("total_extract_featurize_s", 0.0)),
                )
                write_row(row)
                return
            t_inf = time.perf_counter()
            try:
                res = pipe.analyze_binary(
                    str(raw_path), arm="reduced", provided_graph=(feat["x"], feat["edge_index"])
                )
            except Exception as exc:
                row = _row_from_extraction_failure(
                    rec,
                    code="PIPELINE_ERROR",
                    reason=f"Inference pipeline exception: {type(exc).__name__}: {exc}",
                    cfg_source=str(feat.get("cfg_source", "live")),
                    angr_time_s=float(feat.get("angr_time_s", 0.0)),
                    featurize_time_s=float(feat.get("featurize_time_s", 0.0)),
                    total_elapsed_s=float(feat.get("total_extract_featurize_s", 0.0))
                    + (time.perf_counter() - t_inf),
                )
                write_row(row)
                return
            env_elapsed = time.perf_counter() - t_inf
            row = _row_from_result(
                rec, res, prescreen_only=False,
                cfg_source=str(feat.get("cfg_source", "live")),
                angr_time_s=float(feat.get("angr_time_s", 0.0)),
                featurize_time_s=float(feat.get("featurize_time_s", 0.0)),
                total_elapsed_s=float(feat.get("total_extract_featurize_s", 0.0)) + env_elapsed,
            )
            write_row(row)

        # Pre-screen rows are handled immediately; extraction rows use a bounded thread pool.
        extract_records: List[Dict[str, Any]] = []
        for rec in todo:
            if _prescreen_code(rec):
                run_prescreen(rec)
            else:
                extract_records.append(rec)

        max_inflight = max(1, args.workers * 2)
        pending: Dict[concurrent.futures.Future, Dict[str, Any]] = {}
        it = iter(extract_records)

        def submit_next() -> bool:
            try:
                rec = next(it)
            except StopIteration:
                return False
            raw_path = data_root / str(rec["raw_path"])
            cfg_path = cfg_dir / f"{rec['sha256']}.json"
            arch_key = str(rec.get("arch_key", "unsupported"))
            timeout_s = (
                int(config.inference.angr_timeout_x86_s)
                if arch_key == "x86"
                else int(config.inference.angr_timeout_x64_s)
            )
            fut = pool.submit(
                _extract_and_featurize_worker,
                bundle,
                raw_path,
                cfg_path,
                timeout_s=timeout_s,
                memory_cap_mb=memory_cap_mb,
                max_nodes_abstain=max_nodes_abstain,
            )
            pending[fut] = rec
            return True

        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
            while len(pending) < max_inflight and submit_next():
                pass
            while pending:
                done, _ = concurrent.futures.wait(
                    pending, return_when=concurrent.futures.FIRST_COMPLETED
                )
                for fut in done:
                    rec = pending.pop(fut)
                    try:
                        feat = fut.result()
                    except Exception as exc:
                        feat = {
                            "error_code": "ANGR_CRASH",
                            "error_reason": f"Worker exception: {exc}",
                            "angr_time_s": 0.0,
                            "featurize_time_s": 0.0,
                            "cfg_source": "live",
                            "total_extract_featurize_s": 0.0,
                        }
                    finish_future(rec, feat)
                    while len(pending) < max_inflight and submit_next():
                        pass

    # Merge pre-existing + new rows into a summary JSON and CSV.
    all_rows = list(_load_completed(out_jsonl).values())
    all_df = pd.DataFrame(all_rows)
    csv_path = args.output_dir / f"dike_v5_{args.tag}_predictions.csv"
    all_df.to_csv(csv_path, index=False)
    summary = {
        "tag": args.tag,
        "targets": len(records),
        "completed": len(all_rows),
        "new_this_run": done_new,
        "elapsed_s": round(time.perf_counter() - t_start, 1),
        "outcome_counts": {str(k): int(v) for k, v in all_df.get("abstention_code", pd.Series(dtype=object)).fillna("PREDICTED").value_counts().items()},
        "verdict_counts": {str(k): int(v) for k, v in all_df.get("verdict", pd.Series(dtype=object)).fillna("ABSTAINED").value_counts().items()},
        "jsonl_path": str(out_jsonl),
        "csv_path": str(csv_path),
    }
    summary_path = args.output_dir / f"dike_v5_{args.tag}_run_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"[Eval] Complete: {len(all_rows)}/{len(records)} rows -> {csv_path}", flush=True)
    print(json.dumps(summary, indent=2), flush=True)


def _json_default(obj: Any) -> Any:
    if isinstance(obj, (np.integer,)):
        return int(obj)
    if isinstance(obj, (np.floating,)):
        return float(obj)
    if isinstance(obj, np.ndarray):
        return obj.tolist()
    return str(obj)


if __name__ == "__main__":
    main()
