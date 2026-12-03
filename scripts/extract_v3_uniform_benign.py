"""
scripts/extract_v3_uniform_benign.py
====================================
Item 5 v3 Uniform Extraction (Benign):
Uses the EXACT shared live extraction function from src/web/bundle.py
(run_angr_subprocess -> CFGFast(normalize=True, data_references=True,
resolve_indirect_jumps=True) with _safe_cxx_frame_handler3 + is_hooked fix,
followed by PCC compress_cfg) to uniformly extract non-DLL benign EXEs into a
clean v3 directory (data_v3/processed/cfgs_v3_uniform/), NEVER touching v2 caches.

Skips:
  1) .dll binaries (IMAGE_FILE_DLL, out of deployment scope)
  2) The 459 benign EXEs already extracted on 2026-11-28 under norm=T, dr=T
     (re-uses/copies their verified cfgs_pcc/{sha}_cfg.json cleanly or logs reuse)
Logs per-SHA extraction parameters and StaticPEInspector toolchain tags.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
from pathlib import Path
import shutil
import sys
import threading
import time
from typing import Dict

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.cfg.reducer import compress_cfg
from src.models.abstention import StaticPEInspector
from src.web.bundle import run_angr_subprocess

EXTRACTION_SETTINGS = {
    "angr_version": "9.2.213",
    "capstone_version": "5.0.6",
    "normalize": True,
    "data_references": True,
    "resolve_indirect_jumps": True,
    "auto_load_libs": False,
}

WIN_ROOT = Path("/mnt/c/Users/SOORYA/projects/major project/malware")
RAW_MAP_JSON = Path("/mnt/c/Users/SOORYA/.gemini/antigravity/brain/8cf0c91e-a2a1-4712-a9c6-f849bdac12cf/scratch/raw_sha_map.json")


def _ok_shas(path: Path) -> set[str]:
    if not path.exists():
        return set()
    df = pd.read_csv(path)
    return set(df.loc[df["status"] == "SUCCESS", "sha256"].astype(str).str.lower())


def _extract_single_pe(
    sha: str,
    raw_p: str,
    timeout_s: int,
    out_p: Path,
    memory_cap_mb: int,
    workers: int,
    batch_id: str,
    serial_retry: bool = False,
) -> dict:
    with Path(raw_p).open("rb") as fh:
        raw_bytes = fh.read()
    tmp_bin = Path("/tmp") / f"v3_ext_{sha}.exe"
    tmp_bin.write_bytes(raw_bytes)
    try:
        raw_cfg, angr_s, err_code, _ = run_angr_subprocess(
            str(tmp_bin), timeout_s=timeout_s, memory_cap_mb=memory_cap_mb
        )
    finally:
        tmp_bin.unlink(missing_ok=True)
        shutil.rmtree(Path(f"{tmp_bin}_angr_rtdb"), ignore_errors=True)

    base = {
        "sha256": sha,
        "batch_id": batch_id,
        **EXTRACTION_SETTINGS,
        "timeout_s": timeout_s,
        "workers": str(workers),
        "serial_retry": serial_retry,
    }
    if err_code or raw_cfg is None:
        return {**base, "status": err_code or "ANGR_CRASH", "num_nodes": 0, "num_edges": 0, "elapsed_s": angr_s}

    red_cfg = compress_cfg(raw_cfg)
    out_p.write_text(json.dumps(red_cfg), encoding="utf-8")
    return {
        **base,
        "status": "SUCCESS",
        "num_nodes": len(red_cfg.get("nodes", [])),
        "num_edges": len(red_cfg.get("edges", [])),
        "elapsed_s": angr_s,
    }


def _backfill_parallelism(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    if "workers" not in df.columns:
        def _infer_w(row):
            if row["status"] == "REUSED_NORM_T_DR_T":
                return "reused"
            if row["status"] == "SUCCESS" and float(row.get("elapsed_s") or 0.0) == 0.0:
                return "1"
            return "4"
        df["workers"] = df.apply(_infer_w, axis=1)
    if "serial_retry" not in df.columns:
        df["serial_retry"] = False
    return df


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--memory-cap-mb", type=int, default=2560)
    parser.add_argument("--retry-timeouts-serial", action="store_true")
    args = parser.parse_args()

    t0 = time.perf_counter()
    data_root = PROJECT_ROOT
    m_dir = WIN_ROOT / "data_v3/manifests" if (WIN_ROOT / "data_v3/manifests").exists() else (data_root / "data_v3/manifests")
    out_cfg_dir = data_root / "data_v3/processed/cfgs_v3_uniform/benign"
    out_cfg_dir.mkdir(parents=True, exist_ok=True)
    log_csv = m_dir / "extraction_v3_uniform_benign.csv"
    tc_csv = m_dir / "benign_v3_toolchain_tags.csv"

    raw_base = WIN_ROOT if WIN_ROOT.exists() else PROJECT_ROOT
    if RAW_MAP_JSON.exists():
        raw_map = {k: str(raw_base / v) for k, v in json.loads(RAW_MAP_JSON.read_text()).items()}
    else:
        raw_map = {p.stem.lower(): str(p) for p in (data_root / "data_v3/raw/benign").rglob("*") if p.is_file() and len(p.stem) == 64}

    if args.retry_timeouts_serial:
        assert log_csv.exists(), f"Missing {log_csv}"
        df_log = _backfill_parallelism(pd.read_csv(log_csv))
        df_log["sha256"] = df_log["sha256"].astype(str).str.lower()
        to_df = df_log[df_log["status"] == "TIMEOUT"].copy()
        print(f"Serial retry queue: {len(to_df)} TIMEOUT rows (x86_60s={int((to_df['timeout_s']==60).sum())}, x64_120s={int((to_df['timeout_s']==120).sum())})", flush=True)
        if args.dry_run:
            return
        if args.limit > 0:
            to_df = to_df.iloc[: args.limit]
        row_map = {rec["sha256"]: rec for rec in df_log.to_dict(orient="records")}
        recovered = 0
        still_to = 0
        t_sr = time.perf_counter()
        for idx, rec in enumerate(to_df.itertuples(index=False), 1):
            sha = rec.sha256
            raw_p = raw_map.get(sha)
            assert raw_p and Path(raw_p).exists(), f"Missing raw PE for {sha}"
            res = _extract_single_pe(
                sha=sha,
                raw_p=raw_p,
                timeout_s=int(rec.timeout_s),
                out_p=out_cfg_dir / f"{sha}_cfg.json",
                memory_cap_mb=max(4096, args.memory_cap_mb),
                workers=1,
                batch_id="v3_uniform_benign_2026-12-03_serial_retry",
                serial_retry=True,
            )
            row_map[sha] = res
            if res["status"] == "SUCCESS":
                recovered += 1
            else:
                still_to += 1
            if idx % 10 == 0 or idx == len(to_df):
                pd.DataFrame(list(row_map.values())).to_csv(log_csv, index=False)
                dt = time.perf_counter() - t_sr
                print(f"  [Serial Retry] {idx}/{len(to_df)} done ({dt:.1f}s) | recovered={recovered}, non_success={still_to}", flush=True)
        print(f"Serial retry complete: recovered={recovered}/{len(to_df)}, remaining={still_to}", flush=True)
        return

    sp = pd.read_csv(data_root / "data_v3/manifests/protocol_splits_v2.csv")
    sp["sha_l"] = sp["sha256"].str.lower()
    ben = sp[(sp["label"] == 0) & (sp["split"].isin(["train", "val", "test", "sealed_benign", "holdout_x64_benign_fpr", "holdout_v2_third_party"]))].copy()

    already_drT = (
        _ok_shas(m_dir / "benign_x86_extraction_outcomes.csv")
        | _ok_shas(m_dir / "benign_x86_reext_63_outcomes.csv")
        | _ok_shas(m_dir / "benign_v2_extraction_outcomes.csv")
    )

    done_map: Dict[str, dict] = {}
    if log_csv.exists():
        for rec in pd.read_csv(log_csv).to_dict(orient="records"):
            done_map[str(rec["sha256"]).lower()] = rec

    tc_by_sha: Dict[str, dict] = {}
    if tc_csv.exists():
        tc_df = pd.read_csv(tc_csv)
        if len(tc_df) >= len(ben):
            for rec in tc_df.to_dict(orient="records"):
                tc_by_sha[str(rec["sha256"]).lower()] = rec

    tc_rows = []
    todo = []
    for r in ben.itertuples(index=False):
        sha = r.sha_l
        raw_p = raw_map.get(sha)
        if not raw_p or not Path(raw_p).exists():
            continue
        if sha in tc_by_sha:
            tc_rec = tc_by_sha[sha]
            is_dll = bool(tc_rec.get("is_dll", False))
            arch = str(tc_rec.get("architecture") or r.architecture)
        else:
            pe = StaticPEInspector.inspect_pe(raw_p)
            tc = pe.get("toolchain") or {}
            is_dll = bool(pe.get("is_dll", False))
            arch = pe.get("arch_key") or r.architecture
            tc_rows.append({
                "sha256": sha,
                "split_v2": r.split,
                "architecture": arch,
                "is_dll": is_dll,
                "is_dotnet": bool(pe.get("is_dotnet", False)),
                "is_packed": bool(pe.get("is_packed", False)),
                "is_installer": bool(pe.get("is_installer", False)),
                "is_frozen_script": bool(pe.get("is_frozen_script", False)),
                "raw_size_mb": pe.get("raw_size_mb"),
                "has_rich_header": tc.get("has_rich_header"),
                "linker_ver": tc.get("linker_ver"),
                "toolchain_tag": tc.get("toolchain_tag"),
            })
        if is_dll:
            continue
        out_p = out_cfg_dir / f"{sha}_cfg.json"
        if sha in done_map and out_p.exists():
            continue
        if out_p.exists() and sha not in done_map:
            try:
                d = json.loads(out_p.read_text(encoding="utf-8"))
                timeout_s = 60 if arch == "x86" else 120
                batch_id = "2026-11-28_reused_normT_drT" if sha in already_drT else "v3_uniform_benign_2026-12-03"
                done_map[sha] = {
                    "sha256": sha, "batch_id": batch_id, **EXTRACTION_SETTINGS,
                    "timeout_s": timeout_s,
                    "workers": "reused" if sha in already_drT else "1",
                    "serial_retry": False,
                    "status": "REUSED_NORM_T_DR_T" if sha in already_drT else "SUCCESS",
                    "num_nodes": len(d.get("nodes", [])), "num_edges": len(d.get("edges", [])),
                    "elapsed_s": 0.0,
                }
                continue
            except Exception:
                out_p.unlink(missing_ok=True)
        todo.append((sha, raw_p, arch, sha in already_drT))

    if tc_rows:
        pd.DataFrame(tc_rows).to_csv(tc_csv, index=False)
        print(f"Saved toolchain tags for {len(tc_rows)} benign PEs -> {tc_csv.name}", flush=True)
    else:
        print(f"Reused cached toolchain tags ({len(tc_by_sha)} rows) from {tc_csv.name}", flush=True)

    n_reuse = sum(1 for x in todo if x[3])
    print(f"Pending benign EXEs: total={len(todo)} (already_done={len(done_map)}, reuse_2026-11-28={n_reuse}, extract_live={len(todo)-n_reuse})", flush=True)

    if args.dry_run:
        return

    if args.limit > 0:
        todo = todo[: args.limit]

    new_rows = list(done_map.values())
    live_todo = []
    for sha, raw_p, arch, is_reuse in todo:
        out_p = out_cfg_dir / f"{sha}_cfg.json"
        timeout_s = 60 if arch == "x86" else 120
        if is_reuse:
            src_cfg = data_root / f"data_v3/processed/cfgs_pcc/{sha}_cfg.json"
            if src_cfg.exists():
                shutil.copy2(src_cfg, out_p)
                d = json.loads(src_cfg.read_text(encoding="utf-8"))
                new_rows.append({
                    "sha256": sha, "batch_id": "2026-11-28_reused_normT_drT", **EXTRACTION_SETTINGS,
                    "timeout_s": timeout_s, "workers": "reused", "serial_retry": False,
                    "status": "REUSED_NORM_T_DR_T",
                    "num_nodes": len(d.get("nodes", [])), "num_edges": len(d.get("edges", [])),
                    "elapsed_s": 0.0,
                })
                continue
        live_todo.append((sha, raw_p, arch, timeout_s))

    if new_rows:
        pd.DataFrame(new_rows).drop_duplicates(subset=["sha256"], keep="last").to_csv(log_csv, index=False)
        print(f"Checkpointed {len(new_rows)} rows (including reused CFGs); {len(live_todo)} live extractions remaining (workers={args.workers})", flush=True)

    if not live_todo:
        return

    rows_lock = threading.Lock()
    t_live = time.perf_counter()

    def _extract_one(item):
        sha, raw_p, _, timeout_s = item
        return _extract_single_pe(
            sha=sha,
            raw_p=raw_p,
            timeout_s=timeout_s,
            out_p=out_cfg_dir / f"{sha}_cfg.json",
            memory_cap_mb=args.memory_cap_mb,
            workers=args.workers,
            batch_id="v3_uniform_benign_2026-12-03",
            serial_retry=False,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futs = [pool.submit(_extract_one, item) for item in live_todo]
        for done_i, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            row = fut.result()
            with rows_lock:
                new_rows.append(row)
                if done_i % 25 == 0 or done_i == len(live_todo):
                    pd.DataFrame(new_rows).drop_duplicates(subset=["sha256"], keep="last").to_csv(log_csv, index=False)
                    dt = time.perf_counter() - t_live
                    rate = done_i / max(1e-3, dt)
                    eta_m = (len(live_todo) - done_i) / max(1e-6, rate) / 60.0
                    print(f"  [v3 Benign Ext] {done_i}/{len(live_todo)} live done ({dt:.1f}s, {rate:.2f} files/s, ETA ~{eta_m:.1f}m)", flush=True)

    pd.DataFrame(new_rows).drop_duplicates(subset=["sha256"], keep="last").to_csv(log_csv, index=False)
    print(f"Completed v3 benign uniform extraction log -> {log_csv}", flush=True)


if __name__ == "__main__":
    main()
