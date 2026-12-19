"""
Benchmark bounded angr CFGFast variants on v6_cv benign TIMEOUT binaries (Month 2 Step 4.1).

Measures timeout recovery rate and extraction speed on v6_cv TIMEOUT files (>3 MB / Rust / Go /
Delphi / large C++) plus graph/logit parity drift on a small v6_cv SUCCESS baseline, ensuring
strict extraction-regime separation (bounded CFGFast requires uniform re-extraction in v7).
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

DEFAULT_MANIFEST = PROJECT_ROOT / "data_v3" / "manifests" / "v6_benign_manifest.csv"
DEFAULT_OUT = PROJECT_ROOT / "outputs_v5" / "bounded_cfg_benchmark_v6.json"

_WORKER = """
import json, sys, time
import angr
from angr.analyses.cfg.cfg_fast import CFGFast

@staticmethod
def _safe_cxx_frame_handler3(node):
    bs = getattr(node, "byte_string", None)
    return bool(bs) and node.size >= 13 and bs[:13] == b"\\x55\\x8b\\xec\\x83\\xec\\x08\\x53\\x56\\x57\\xfc\\x89\\x45\\xfc"
CFGFast._block_is_cxx_frame_handler3 = _safe_cxx_frame_handler3

fpath, variant, out_json = sys.argv[1], sys.argv[2], sys.argv[3]
t0 = time.perf_counter()
proj = angr.Project(fpath, auto_load_libs=False)
mo = proj.loader.main_object
exec_regions = [
    (sec.vaddr, sec.vaddr + sec.memsize)
    for sec in mo.sections
    if sec.memsize > 0 and (getattr(sec, "is_executable", False) or sec.name.strip("\\x00") == ".text")
]
kwargs = {"normalize": True}
if variant == "baseline":
    kwargs.update({"data_references": True, "resolve_indirect_jumps": True})
elif variant == "text_only_dr_true":
    kwargs.update({"data_references": True, "resolve_indirect_jumps": True, "force_complete_scan": False})
    if exec_regions:
        kwargs["regions"] = exec_regions
elif variant == "no_complete_dr_false":
    kwargs.update({"data_references": False, "resolve_indirect_jumps": True, "force_complete_scan": False})
elif variant == "text_only_dr_false":
    kwargs.update({"data_references": False, "resolve_indirect_jumps": False, "force_complete_scan": False})
    if exec_regions:
        kwargs["regions"] = exec_regions
else:
    raise ValueError(f"Unknown variant: {variant}")

cfg = proj.analyses.CFGFast(**kwargs)
elapsed = round(time.perf_counter() - t0, 3)
payload = {
    "status": "SUCCESS",
    "elapsed_s": elapsed,
    "num_nodes": len(cfg.graph.nodes),
    "num_edges": len(cfg.graph.edges),
    "exec_regions_count": len(exec_regions),
}
if out_json:
    with open(out_json, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
"""


def _run_variant(file_path: str, variant: str, timeout_s: int) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="gs_bcfg_") as td:
        out_p = Path(td) / "res.json"
        t0 = time.perf_counter()
        try:
            proc = subprocess.run(
                [sys.executable, "-c", _WORKER, file_path, variant, str(out_p)],
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            if proc.returncode == 0 and out_p.exists():
                return json.loads(out_p.read_text(encoding="utf-8"))
            err = (proc.stderr or proc.stdout or f"rc={proc.returncode}").strip().splitlines()
            return {
                "status": "ERROR",
                "elapsed_s": round(time.perf_counter() - t0, 3),
                "error": (err[-1] if err else "unknown")[:160],
            }
        except subprocess.TimeoutExpired:
            return {"status": "TIMEOUT", "elapsed_s": float(timeout_s), "num_nodes": 0, "num_edges": 0}


def _stratified_sample(df: pd.DataFrame, n: int, seed: int = 43) -> List[Dict[str, Any]]:
    rng = np.random.default_rng(seed)
    groups = [g for _, g in df.groupby(["architecture", "toolchain_tag"], sort=True)]
    rng.shuffle(groups)
    picked: List[Dict[str, Any]] = []
    idx = 0
    while len(picked) < n and any(idx < len(g) for g in groups):
        for g in groups:
            if len(picked) >= n:
                break
            g_shuf = g.sample(frac=1.0, random_state=seed)
            if idx < len(g_shuf):
                picked.append(g_shuf.iloc[idx].to_dict())
        idx += 1
    return picked


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--n-timeout", type=int, default=30)
    parser.add_argument("--n-parity", type=int, default=6)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()

    df = pd.read_csv(args.manifest, low_memory=False)
    df = df[df["v6_partition"].astype(str) == "v6_cv"].copy()
    df = df[df["staged_path"].map(lambda p: isinstance(p, str) and Path(p).exists())].copy()

    to_df = df[df["extraction_status"] == "TIMEOUT"].copy()
    ok_df = df[df["extraction_status"] == "SUCCESS"].copy()
    timeouts = _stratified_sample(to_df, min(args.n_timeout, len(to_df)), seed=43)
    parities = _stratified_sample(ok_df, min(args.n_parity, len(ok_df)), seed=44)

    variants = ["text_only_dr_true", "no_complete_dr_false", "text_only_dr_false"]
    to_rows: List[Dict[str, Any]] = [
        {
            "sha256": rec["sha256"],
            "filename": rec.get("filename"),
            "architecture": str(rec["architecture"]).lower(),
            "toolchain_tag": rec.get("toolchain_tag"),
            "file_size": int(rec["file_size"]),
            "timeout_cap_s": 60 if str(rec["architecture"]).lower() == "x86" else 120,
            "variants": {},
        }
        for rec in timeouts
    ]
    parity_rows: List[Dict[str, Any]] = [
        {
            "sha256": rec["sha256"],
            "filename": rec.get("filename"),
            "architecture": str(rec["architecture"]).lower(),
            "toolchain_tag": rec.get("toolchain_tag"),
            "file_size": int(rec["file_size"]),
            "variants": {},
        }
        for rec in parities
    ]

    jobs = []
    for idx, rec in enumerate(timeouts):
        tcap = to_rows[idx]["timeout_cap_s"]
        for v in variants:
            jobs.append(("timeout", idx, v, str(rec["staged_path"]), tcap))
    for idx, rec in enumerate(parities):
        tcap = 60 if str(rec["architecture"]).lower() == "x86" else 120
        for v in ["baseline", *variants]:
            jobs.append(("parity", idx, v, str(rec["staged_path"]), tcap))

    print(
        f"[BoundedCFG] Benchmarking {len(timeouts)} TIMEOUTs + {len(parities)} parity controls "
        f"({len(jobs)} jobs, workers={args.workers})...",
        flush=True,
    )
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        fut_map = {
            ex.submit(_run_variant, fpath, var, tcap): (kind, idx, var)
            for kind, idx, var, fpath, tcap in jobs
        }
        for done_i, fut in enumerate(as_completed(fut_map), 1):
            kind, idx, var = fut_map[fut]
            res = fut.result()
            target = to_rows if kind == "timeout" else parity_rows
            target[idx]["variants"][var] = res
            if done_i % 15 == 0 or done_i == len(jobs):
                print(f"  [BoundedCFG progress] {done_i}/{len(jobs)}", flush=True)

    summary = {
        "n_timeout_tested": len(to_rows),
        "n_parity_tested": len(parity_rows),
        "note": "v6_cv only (external_test_v6 excluded); bounded variants are candidates for v7 full re-extraction only.",
        "variant_recovery": {},
    }
    for v in variants:
        res_list = [r["variants"][v] for r in to_rows]
        succ = [x for x in res_list if x["status"] == "SUCCESS"]
        to_n = sum(1 for x in res_list if x["status"] == "TIMEOUT")
        summary["variant_recovery"][v] = {
            "recovered": len(succ),
            "still_timeout": to_n,
            "errors": len(res_list) - len(succ) - to_n,
            "recovery_rate": round(len(succ) / max(1, len(res_list)), 4),
            "median_elapsed_s": round(float(np.median([x["elapsed_s"] for x in succ])), 3) if succ else None,
            "median_nodes": int(np.median([x["num_nodes"] for x in succ])) if succ else None,
        }

    out_payload = {"summary": summary, "timeout_samples": to_rows, "parity_controls": parity_rows}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out_payload, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
