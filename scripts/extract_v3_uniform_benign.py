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
import hashlib
import json
from pathlib import Path
import shutil
import sys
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--limit", type=int, default=0)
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

    sp = pd.read_csv(data_root / "data_v3/manifests/protocol_splits_v2.csv")
    sp["sha_l"] = sp["sha256"].str.lower()
    ben = sp[(sp["label"] == 0) & (sp["split"].isin(["train", "val", "test", "sealed_benign", "holdout_x64_benign_fpr", "holdout_v2_third_party"]))].copy()

    already_drT = (
        _ok_shas(m_dir / "benign_x86_extraction_outcomes.csv")
        | _ok_shas(m_dir / "benign_x86_reext_63_outcomes.csv")
        | _ok_shas(m_dir / "benign_v2_extraction_outcomes.csv")
    )

    # Resume existing uniform log
    done_map: Dict[str, dict] = {}
    if log_csv.exists():
        for rec in pd.read_csv(log_csv).to_dict(orient="records"):
            done_map[str(rec["sha256"]).lower()] = rec

    tc_rows = []
    todo = []
    for r in ben.itertuples(index=False):
        sha = r.sha_l
        raw_p = raw_map.get(sha)
        if not raw_p or not Path(raw_p).exists():
            continue
        pe = StaticPEInspector.inspect_pe(raw_p)
        tc = pe.get("toolchain") or {}
        tc_rows.append({
            "sha256": sha,
            "split_v2": r.split,
            "architecture": pe.get("arch_key") or r.architecture,
            "is_dll": bool(pe.get("is_dll", False)),
            "is_dotnet": bool(pe.get("is_dotnet", False)),
            "is_packed": bool(pe.get("is_packed", False)),
            "is_installer": bool(pe.get("is_installer", False)),
            "is_frozen_script": bool(pe.get("is_frozen_script", False)),
            "raw_size_mb": pe.get("raw_size_mb"),
            "has_rich_header": tc.get("has_rich_header"),
            "linker_ver": tc.get("linker_ver"),
            "toolchain_tag": tc.get("toolchain_tag"),
        })
        if pe.get("is_dll"):
            continue
        if sha in done_map and (out_cfg_dir / f"{sha}_cfg.json").exists():
            continue
        todo.append((sha, raw_p, pe.get("arch_key") or r.architecture, sha in already_drT))

    pd.DataFrame(tc_rows).to_csv(tc_csv, index=False)
    print(f"Saved toolchain tags for {len(tc_rows)} benign PEs -> {tc_csv.name}", flush=True)
    n_reuse = sum(1 for x in todo if x[3])
    print(f"Pending benign EXEs: total={len(todo)} (reuse_2026-11-28={n_reuse}, extract_live={len(todo)-n_reuse})", flush=True)

    if args.dry_run:
        return

    if args.limit > 0:
        todo = todo[: args.limit]

    new_rows = list(done_map.values())
    for i, (sha, raw_p, arch, is_reuse) in enumerate(todo, 1):
        out_p = out_cfg_dir / f"{sha}_cfg.json"
        timeout_s = 60 if arch == "x86" else 120
        batch_id = "2026-11-28_reused_normT_drT" if is_reuse else "v3_uniform_benign_2026-12-03"

        if is_reuse:
            src_cfg = data_root / f"data_v3/processed/cfgs_pcc/{sha}_cfg.json"
            if src_cfg.exists():
                shutil.copy2(src_cfg, out_p)
                d = json.loads(src_cfg.read_text(encoding="utf-8"))
                new_rows.append({
                    "sha256": sha, "batch_id": batch_id, **EXTRACTION_SETTINGS,
                    "timeout_s": timeout_s, "status": "REUSED_NORM_T_DR_T",
                    "num_nodes": len(d.get("nodes", [])), "num_edges": len(d.get("edges", [])),
                    "elapsed_s": 0.0,
                })
                continue

        # Copy to WSL /tmp so 9p I/O never slows angr
        with Path(raw_p).open("rb") as fh:
            raw_bytes = fh.read()
        tmp_bin = Path("/tmp") / f"v3_ext_{sha}.exe"
        tmp_bin.write_bytes(raw_bytes)
        try:
            raw_cfg, angr_s, err_code, err_reason = run_angr_subprocess(str(tmp_bin), timeout_s=timeout_s, memory_cap_mb=4096)
        finally:
            tmp_bin.unlink(missing_ok=True)

        if err_code or raw_cfg is None:
            new_rows.append({
                "sha256": sha, "batch_id": batch_id, **EXTRACTION_SETTINGS,
                "timeout_s": timeout_s, "status": err_code or "ANGR_CRASH",
                "num_nodes": 0, "num_edges": 0, "elapsed_s": angr_s,
            })
        else:
            red_cfg = compress_cfg(raw_cfg)
            out_p.write_text(json.dumps(red_cfg), encoding="utf-8")
            new_rows.append({
                "sha256": sha, "batch_id": batch_id, **EXTRACTION_SETTINGS,
                "timeout_s": timeout_s, "status": "SUCCESS",
                "num_nodes": len(red_cfg.get("nodes", [])), "num_edges": len(red_cfg.get("edges", [])),
                "elapsed_s": angr_s,
            })

        if i % 50 == 0 or i == len(todo):
            pd.DataFrame(new_rows).drop_duplicates(subset=["sha256"], keep="last").to_csv(log_csv, index=False)
            print(f"  [v3 Benign Ext] {i}/{len(todo)} done ({time.perf_counter()-t0:.1f}s)", flush=True)

    pd.DataFrame(new_rows).drop_duplicates(subset=["sha256"], keep="last").to_csv(log_csv, index=False)
    print(f"Completed v3 benign uniform extraction log -> {log_csv}", flush=True)


if __name__ == "__main__":
    main()
