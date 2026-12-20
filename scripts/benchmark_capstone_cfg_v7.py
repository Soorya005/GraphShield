"""
Benchmark fast Capstone CFG extractor vs angr CFGFast timeouts (Step 1 v7 upgrade).

Reuses the exact 30 v6_cv TIMEOUTs + 6 parity controls from outputs_v5/bounded_cfg_benchmark_v6.json
and writes outputs_v6/capstone_cfg_benchmark_v7.json.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.cfg.capstone_cfg import extract_capstone_cfg  # noqa: E402
from src.cfg.reducer import compress_cfg  # noqa: E402

BOUNDED_JSON = PROJECT_ROOT / "outputs_v5" / "bounded_cfg_benchmark_v6.json"
MANIFEST_V6 = PROJECT_ROOT / "data_v3" / "manifests" / "v6_benign_manifest.csv"
OUT_JSON = PROJECT_ROOT / "outputs_v6" / "capstone_cfg_benchmark_v7.json"


def _run_one(rec: Dict[str, Any], path_map: Dict[str, str]) -> Dict[str, Any]:
    sha = str(rec["sha256"]).lower()
    fpath = path_map.get(sha)
    if not fpath or not Path(fpath).exists():
        return {"sha256": sha, "status": "MISSING"}
    t0 = time.perf_counter()
    try:
        cfg = extract_capstone_cfg(fpath)
        t_ext = time.perf_counter() - t0
        red = compress_cfg(cfg)
        t_tot = time.perf_counter() - t0
        return {
            "sha256": sha,
            "filename": rec.get("filename"),
            "architecture": rec.get("architecture"),
            "toolchain_tag": rec.get("toolchain_tag"),
            "file_size": rec.get("file_size"),
            "status": "SUCCESS" if cfg["num_nodes"] > 0 else "EMPTY_CFG",
            "extract_s": round(t_ext, 3),
            "total_with_pcc_s": round(t_tot, 3),
            "raw_nodes": int(cfg["num_nodes"]),
            "raw_edges": int(cfg["num_edges"]),
            "pcc_nodes": int(red["num_nodes"]),
            "pcc_edges": int(red["num_edges"]),
        }
    except Exception as exc:
        return {
            "sha256": sha,
            "filename": rec.get("filename"),
            "status": "ERROR",
            "error": str(exc)[:160],
            "extract_s": round(time.perf_counter() - t0, 3),
        }


def main() -> None:
    bench = json.loads(BOUNDED_JSON.read_text(encoding="utf-8"))
    man = pd.read_csv(MANIFEST_V6, low_memory=False)
    path_map = {
        str(r.sha256).lower(): str(r.staged_path)
        for r in man.itertuples(index=False)
        if isinstance(r.staged_path, str)
    }

    to_rows: List[Dict[str, Any]] = [_run_one(r, path_map) for r in bench["timeout_samples"]]
    parity_rows: List[Dict[str, Any]] = []
    for r in bench["parity_controls"]:
        res = _run_one(r, path_map)
        base = r["variants"]["baseline"]
        res["angr_baseline_nodes"] = base.get("num_nodes")
        res["angr_baseline_edges"] = base.get("num_edges")
        res["angr_baseline_s"] = base.get("elapsed_s")
        parity_rows.append(res)

    ok_to = [r for r in to_rows if r["status"] == "SUCCESS"]
    summary = {
        "n_timeout_tested": len(to_rows),
        "capstone_recovered": len(ok_to),
        "recovery_rate": round(len(ok_to) / max(1, len(to_rows)), 4),
        "median_extract_s": round(float(np.median([r["extract_s"] for r in ok_to])), 3) if ok_to else None,
        "max_extract_s": round(max(r["extract_s"] for r in ok_to), 3) if ok_to else None,
        "median_raw_nodes": int(np.median([r["raw_nodes"] for r in ok_to])) if ok_to else None,
        "median_pcc_nodes": int(np.median([r["pcc_nodes"] for r in ok_to])) if ok_to else None,
        "n_parity_tested": len(parity_rows),
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps({"summary": summary, "timeout_samples": to_rows, "parity_controls": parity_rows}, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
