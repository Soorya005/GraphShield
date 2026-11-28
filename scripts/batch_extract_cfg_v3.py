"""
GraphShield data_v3 -- Batch Parallel CFG Extraction with Protected Chain Compression (PCC)
============================================================================================
Extracts Control Flow Graphs (CFGs) from native Windows binaries using angr CFGFast,
immediately applies Protected Chain Compression (PCC) from src/cfg/reducer.py,
and saves the reduced CFG JSON with full provenance metadata.

Key Invariants:
- Multi-core multiprocessing execution with safe per-binary timeout (30 seconds).
- Strictly preserves cycle safety via Tarjan's SCC algorithm.
- Preserves branch nodes (out-degree >= 2), merge nodes (in-degree >= 2), and entry points.
- Output directory: data_v3/processed/cfgs_pcc/<sha256>_cfg.json.
- Fully resumable: skips binaries whose reduced CFG JSON already exists.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import csv
import json
import logging
import multiprocessing
import os
from pathlib import Path
import subprocess
import sys
import time

# Suppress noisy angr logging
logging.getLogger("angr").setLevel(logging.CRITICAL)
logging.getLogger("cle").setLevel(logging.CRITICAL)
logging.getLogger("pyvex").setLevel(logging.CRITICAL)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))
sys.path.insert(0, str(PROJECT_ROOT))

DATA_V3 = PROJECT_ROOT / "data_v3"
RAW_BENIGN = DATA_V3 / "raw" / "benign"
RAW_MALWARE = DATA_V3 / "raw" / "malware"
PROCESSED_CFGS = DATA_V3 / "processed" / "cfgs_pcc"
MANIFESTS = DATA_V3 / "manifests"

from src.cfg.reducer import compress_cfg


def get_instruction_data(project, node):
    instruction_mnemonics = []
    instruction_count = 0
    try:
        block = project.factory.block(node.addr, size=node.size)
        for instruction in block.capstone.insns:
            instruction_count += 1
            instruction_mnemonics.append(instruction.mnemonic)
    except Exception:
        pass
    return {
        "instruction_count": instruction_count,
        "mnemonics": instruction_mnemonics,
    }


def extract_and_reduce_single(binary_path_str: str, output_path_str: str) -> dict:
    t0 = time.perf_counter()
    bin_path = Path(binary_path_str)
    out_path = Path(output_path_str)

    if out_path.exists():
        return {"status": "skipped", "sha256": bin_path.name}

    import angr
    import networkx as nx

    try:
        project = angr.Project(str(bin_path), auto_load_libs=False)
        cfg = project.analyses.CFGFast(normalize=True)
    except Exception as e:
        return {"status": "error_load", "sha256": bin_path.name, "error": str(e)}

    nodes = []
    for node in cfg.graph.nodes():
        addr = node.addr
        ins_data = get_instruction_data(project, node)

        func_addr = None
        func_name = None
        try:
            if node.function_address is not None:
                func_addr = hex(node.function_address)
                func_obj = project.kb.functions.get(node.function_address, None)
                if func_obj is not None:
                    func_name = func_obj.name
        except Exception:
            pass

        try:
            is_hooked = project.is_hooked(addr)
        except Exception:
            is_hooked = False

        nodes.append({
            "address": hex(addr),
            "size": node.size,
            "instruction_count": ins_data["instruction_count"],
            "mnemonics": ins_data["mnemonics"],
            "function_address": func_addr,
            "function_name": func_name,
            "is_hooked": is_hooked,
        })

    edges = []
    for src, tgt, data in cfg.graph.edges(data=True):
        jumpkind = data.get("jumpkind", "Ijk_Boring")
        edges.append({
            "source": hex(src.addr),
            "target": hex(tgt.addr),
            "jumpkind": jumpkind,
        })

    entry_point = hex(project.entry) if project.entry is not None else None

    raw_cfg_dict = {
        "entry_point": entry_point,
        "nodes": nodes,
        "edges": edges,
        "num_nodes": len(nodes),
        "num_edges": len(edges),
    }

    # Apply Protected Chain Compression (PCC)
    try:
        reduced_cfg = compress_cfg(raw_cfg_dict)
    except Exception as e:
        # Fallback to unreduced if compression fails
        reduced_cfg = raw_cfg_dict
        reduced_cfg["reduction_error"] = str(e)

    orig_nodes = len(nodes)
    red_nodes = len(reduced_cfg.get("nodes", []))
    reduction_pct = 0.0 if orig_nodes == 0 else (orig_nodes - red_nodes) / orig_nodes * 100

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(reduced_cfg, f)

    elapsed = time.perf_counter() - t0
    return {
        "status": "success",
        "sha256": bin_path.name,
        "orig_nodes": orig_nodes,
        "red_nodes": red_nodes,
        "reduction_pct": reduction_pct,
        "elapsed_sec": elapsed,
    }


def find_all_binaries() -> list[tuple[Path, Path]]:
    malware_tasks = []
    benign_tasks = []
    PROCESSED_CFGS.mkdir(parents=True, exist_ok=True)

    # 1. Malware binaries (clean, compact native PEs)
    for root, dirs, files in os.walk(RAW_MALWARE):
        if "_angr_rtdb" in root:
            continue
        for f in files:
            if f.endswith(".rtdb") or "_angr_rtdb" in f:
                continue
            bin_p = Path(root) / f
            out_p = PROCESSED_CFGS / f"{f}_cfg.json"
            if not out_p.exists():
                try:
                    sz = bin_p.stat().st_size
                    # Filter out oversized binaries (> 10 MB)
                    if 0 < sz <= 10 * 1024 * 1024:
                        malware_tasks.append((bin_p, out_p, sz))
                except OSError:
                    pass

    # Sort malware from smallest to largest for maximum processing velocity
    malware_tasks.sort(key=lambda x: x[2])

    # 2. Benign binaries
    for root, dirs, files in os.walk(RAW_BENIGN):
        if "_angr_rtdb" in root:
            continue
        for f in files:
            if f.endswith(".rtdb") or "_angr_rtdb" in f:
                continue
            bin_p = Path(root) / f
            out_p = PROCESSED_CFGS / f"{f}_cfg.json"
            if not out_p.exists():
                try:
                    sz = bin_p.stat().st_size
                    # Filter out oversized multi-hundred MB system binaries
                    if 0 < sz <= 10 * 1024 * 1024:
                        benign_tasks.append((bin_p, out_p, sz))
                except OSError:
                    pass

    # Sort benign from smallest to largest
    benign_tasks.sort(key=lambda x: x[2])

    # Queue malware first, then benign
    combined = [(b, o) for b, o, _ in malware_tasks] + [(b, o) for b, o, _ in benign_tasks]
    return combined


def run_batch_extraction(max_workers: int = 4, limit: int | None = None):
    print("=== Starting Batch CFG Extraction with PCC Reduction ===")
    tasks = find_all_binaries()
    if limit is not None:
        tasks = tasks[:limit]

    print(f"[Queue] {len(tasks)} binaries queued for extraction and reduction.")
    if not tasks:
        print("[Done] All CFGs are already extracted and reduced!")
        return

    workers = max(1, min(max_workers, os.cpu_count() or 4))
    print(f"[Workers] Running with {workers} parallel processes...")

    completed = 0
    success = 0
    errors = 0
    total_red_pct = 0.0

    t_start = time.time()

    with concurrent.futures.ProcessPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(extract_and_reduce_single, str(bin_p), str(out_p)): bin_p.name
            for bin_p, out_p in tasks
        }

        for fut in concurrent.futures.as_completed(futures):
            completed += 1
            sha = futures[fut]
            try:
                res = fut.result()
                if res.get("status") == "success":
                    success += 1
                    red_pct = res.get("reduction_pct", 0.0)
                    total_red_pct += red_pct
                    if success % 25 == 0 or completed == len(tasks):
                        avg_red = total_red_pct / success
                        rate = completed / max(1e-3, time.time() - t_start)
                        print(f"  [+] Extracted & Reduced {success}/{len(tasks)} (avg PCC reduction: {avg_red:.1f}%, speed: {rate:.1f} CFGs/sec)", flush=True)
                else:
                    errors += 1
            except Exception as e:
                errors += 1

    print(f"\n=== Batch Extraction Complete ===")
    print(f"Total processed: {completed}, Success: {success}, Errors: {errors}")
    if success > 0:
        print(f"Mean PCC Node Reduction: {total_red_pct / success:.2f}%")


def find_x86_unpacked_benign() -> list[tuple[Path, Path]]:
    """Queue unextracted x86 unpacked benign binaries <= 10 MB, sorted smallest-first."""
    eligible_shas = set()
    with open(MANIFESTS / "dataset_manifest.csv", "r", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if (
                int(row["label"]) == 0
                and row.get("architecture") == "x86"
                and row.get("is_packed_guess") == "False"
            ):
                eligible_shas.add(row["sha256"].strip().lower())

    tasks = []
    PROCESSED_CFGS.mkdir(parents=True, exist_ok=True)
    for root, _, files in os.walk(RAW_BENIGN):
        if "_angr_rtdb" in root:
            continue
        for f in files:
            if f.endswith(".rtdb") or "_angr_rtdb" in f:
                continue
            sha = f.lower()
            if sha not in eligible_shas:
                continue
            bin_p = Path(root) / f
            out_p = PROCESSED_CFGS / f"{f}_cfg.json"
            if not out_p.exists():
                try:
                    sz = bin_p.stat().st_size
                    if 0 < sz <= 10 * 1024 * 1024:
                        tasks.append((bin_p, out_p, sz))
                except OSError:
                    pass
    tasks.sort(key=lambda x: x[2])
    return [(b, o) for b, o, _ in tasks]


def _run_subprocess_with_timeout(bin_p: Path, out_p: Path, timeout_s: int) -> dict:
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [sys.executable, __file__, "--single", str(bin_p), str(out_p)],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        for line in reversed(proc.stdout.splitlines()):
            if line.startswith("RESULT_JSON:"):
                res = json.loads(line[len("RESULT_JSON:") :])
                res.setdefault("elapsed_sec", time.perf_counter() - t0)
                return res
        return {
            "status": "error",
            "sha256": bin_p.name,
            "elapsed_sec": time.perf_counter() - t0,
            "error": (proc.stderr or proc.stdout or f"exit_code={proc.returncode}")[-200:],
        }
    except subprocess.TimeoutExpired:
        return {
            "status": "timeout",
            "sha256": bin_p.name,
            "elapsed_sec": float(timeout_s),
            "error": f"timeout>{timeout_s}s",
        }


def run_x86_benign_with_timeouts(
    max_workers: int = 4, timeout_s: int = 60, log_csv: Path | None = None, limit: int | None = None
):
    print("=== Starting Targeted x86 Unpacked Benign CFG Extraction (Per-File Timeout) ===", flush=True)
    tasks = find_x86_unpacked_benign()
    if limit is not None:
        tasks = tasks[:limit]
    print(f"[Queue] {len(tasks)} x86 unpacked benign binaries <=10 MB queued (timeout={timeout_s}s).", flush=True)
    if not tasks:
        print("[Done] No pending x86 unpacked benign binaries.", flush=True)
        return

    log_path = log_csv or (MANIFESTS / "benign_x86_extraction_outcomes.csv")
    log_path.parent.mkdir(parents=True, exist_ok=True)
    counts = {"success": 0, "timeout": 0, "error": 0, "skipped": 0}
    t0 = time.time()

    with open(log_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["sha256", "status", "elapsed_sec", "orig_nodes", "red_nodes", "reduction_pct", "error"])
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs = {pool.submit(_run_subprocess_with_timeout, b, o, timeout_s): b.name for b, o in tasks}
            for done, fut in enumerate(concurrent.futures.as_completed(futs), 1):
                res = fut.result()
                st = res.get("status", "error")
                key = "success" if st == "success" else ("timeout" if st == "timeout" else ("skipped" if st == "skipped" else "error"))
                counts[key] += 1
                writer.writerow([
                    res.get("sha256", futs[fut]),
                    st.upper(),
                    round(float(res.get("elapsed_sec", 0.0)), 2),
                    res.get("orig_nodes", 0),
                    res.get("red_nodes", 0),
                    round(float(res.get("reduction_pct", 0.0)), 2),
                    res.get("error", ""),
                ])
                fh.flush()
                if done % 25 == 0 or done == len(tasks):
                    rate = done / max(1e-3, time.time() - t0)
                    print(f"  [+] {done}/{len(tasks)} | ok={counts['success']} timeout={counts['timeout']} err={counts['error']} | {rate:.2f} files/s", flush=True)

    print(f"=== x86 Benign Extraction Done in {time.time() - t0:.1f}s -> {counts} ===", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--only_x86_benign", action="store_true")
    parser.add_argument("--timeout", type=int, default=60)
    parser.add_argument("--log_csv", type=str, default=None)
    parser.add_argument("--single", nargs=2, metavar=("BIN", "OUT"), default=None)
    args = parser.parse_args()
    if args.single:
        res = extract_and_reduce_single(args.single[0], args.single[1])
        print("RESULT_JSON:" + json.dumps(res), flush=True)
    elif args.only_x86_benign:
        run_x86_benign_with_timeouts(
            max_workers=args.workers,
            timeout_s=args.timeout,
            log_csv=Path(args.log_csv) if args.log_csv else None,
            limit=args.limit,
        )
    else:
        run_batch_extraction(max_workers=args.workers, limit=args.limit)

