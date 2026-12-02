"""
scripts/run_coverage_audit_v2.py
================================
Week 1.3 Live Coverage & Abstain Audit:
- Tests ~100 official-vendor benign PEs + ~100 surviving raw malware PEs through
  the Week 1.2 WebAnalysisPipeline (static pre-rejects -> angr -> PCC -> SVD -> v2 GNN).
- Summarizes exact rates by outcome (PREDICTED BENIGN/REVIEW/MALWARE, INSTALLER,
  DOTNET, FROZEN_SCRIPT, PACKED, TOO_LARGE, DLL, UNSUPPORTED_ARCH, TIMEOUT, ANGR_CRASH).
- Also records the dataset-level manifest abstain breakdown (dll_excluded, dotnet_excluded,
  abstain_packed, abstain_unsupported_arch, abstain_zero_node, excluded_oversize).
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import random
import sys
import time
from typing import Dict, List

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.web.config import WebAppConfig
from src.web.pipeline import WebAnalysisPipeline

SEED = 42


def _raw_root() -> Path:
    local = PROJECT_ROOT / "data_v3" / "raw"
    if (local / "malware").exists():
        return local
    win_mnt = Path("/mnt/c/Users/SOORYA/projects/major project/malware/data_v3/raw")
    return win_mnt if win_mnt.exists() else local


def _gather_benign_candidates(n_target: int = 100) -> List[Path]:
    rng = random.Random(SEED)
    raw = _raw_root()
    pf_roots = [Path(r"C:\Program Files"), Path(r"C:\Program Files (x86)")]
    if not pf_roots[0].exists():
        pf_roots = [Path("/mnt/c/Program Files"), Path("/mnt/c/Program Files (x86)")]
    roots = [
        *pf_roots,
        raw / "benign" / "third_party_program_files_x64",
        raw / "benign" / "third_party_program_files_x86",
        raw / "benign" / "sysinternals",
        raw / "benign" / "windows_system32_x64",
        raw / "benign" / "windows_syswow64_x86",
    ]
    by_vendor: Dict[str, List[Path]] = {}
    seen_names = set()
    for rt in roots:
        if not rt.exists():
            continue
        is_flat_raw = rt.parent.name == "benign"
        if is_flat_raw:
            for p in rt.iterdir():
                if not p.is_file():
                    continue
                key = p.name.lower()
                if key in seen_names:
                    continue
                seen_names.add(key)
                by_vendor.setdefault(f"raw_{rt.name}_{p.stem.lower()}", []).append(p)
        else:
            for pat in ("*.exe", "*/*.exe", "*/*/*.exe"):
                for p in rt.glob(pat):
                    key = p.name.lower()
                    if key in seen_names:
                        continue
                    seen_names.add(key)
                    by_vendor.setdefault(p.parent.name.lower(), []).append(p)

    # Cap 2 per vendor/folder for diversity
    pool: List[Path] = []
    for vendor in sorted(by_vendor):
        items = sorted(by_vendor[vendor], key=lambda x: str(x).lower())
        rng.shuffle(items)
        pool.extend(items[:2])
    rng.shuffle(pool)
    return pool[:n_target]


def _gather_malware_candidates(n_target: int = 100) -> List[Path]:
    rng = random.Random(SEED)
    mal_root = _raw_root() / "malware"
    by_fam: Dict[str, List[Path]] = {}
    for p in sorted(mal_root.rglob("*")):
        if not p.is_file() or "_angr_rtdb" in str(p):
            continue
        fam = p.parent.name.lower()
        by_fam.setdefault(fam, []).append(p)

    # Round-robin across families up to n_target
    out: List[Path] = []
    fams = sorted(by_fam)
    for fam in fams:
        rng.shuffle(by_fam[fam])
    idx = 0
    while len(out) < n_target:
        added = False
        for fam in fams:
            if idx < len(by_fam[fam]):
                out.append(by_fam[fam][idx])
                added = True
                if len(out) >= n_target:
                    break
        if not added:
            break
        idx += 1
    return out


def _manifest_abstain_breakdown() -> Dict[str, int]:
    m_dir = PROJECT_ROOT / "data_v3" / "manifests"
    splits = pd.read_csv(m_dir / "protocol_splits_v2.csv")
    counts = splits["split"].value_counts().to_dict()
    return {
        "dll_excluded_csv": len(pd.read_csv(m_dir / "dll_excluded.csv")) if (m_dir / "dll_excluded.csv").exists() else 0,
        "dotnet_excluded_csv": len(pd.read_csv(m_dir / "dotnet_excluded.csv")) if (m_dir / "dotnet_excluded.csv").exists() else 0,
        "manifest_abstain_packed": int(counts.get("abstain_packed", 0)),
        "manifest_abstain_unsupported_arch": int(counts.get("abstain_unsupported_arch", 0)),
        "manifest_abstain_zero_node": int(counts.get("abstain_zero_node", 0)),
        "manifest_excluded_oversize": int(counts.get("excluded_oversize", 0)),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--n_benign", type=int, default=100)
    parser.add_argument("--n_malware", type=int, default=100)
    parser.add_argument("--out_dir", type=Path, default=PROJECT_ROOT / "outputs_v2")
    args = parser.parse_args()

    cfg = WebAppConfig.load()
    pipe = WebAnalysisPipeline(cfg)

    ben_files = _gather_benign_candidates(args.n_benign)
    mal_files = _gather_malware_candidates(args.n_malware)

    rows = []
    for label, paths in [(0, ben_files), (1, mal_files)]:
        for i, p in enumerate(paths, 1):
            t0 = time.perf_counter()
            try:
                res = pipe.analyze_binary(str(p), arm="reduced")
                tc = res.toolchain_info or {}
                rows.append({
                    "true_label": label,
                    "filename": p.name,
                    "parent": p.parent.name,
                    "sha256": res.sha256,
                    "decision": res.decision,
                    "verdict": res.verdict,
                    "abstention_code": res.abstention_code,
                    "raw_logit_diff": res.delta_z,
                    "prob_malware": res.probability_malware,
                    "arch_key": (res.pe_info or {}).get("arch_key"),
                    "raw_size_mb": (res.pe_info or {}).get("raw_size_mb"),
                    "toolchain_tag": tc.get("toolchain_tag"),
                    "num_nodes": (res.graph_metrics or {}).get("num_nodes", 0),
                    "angr_time_s": res.angr_time_s,
                    "model_time_ms": res.model_time_ms,
                    "elapsed_s": round(time.perf_counter() - t0, 3),
                })
            except OSError as exc:
                rows.append({
                    "true_label": label,
                    "filename": p.name,
                    "parent": p.parent.name,
                    "sha256": "",
                    "decision": "ABSTAINED",
                    "verdict": None,
                    "abstention_code": "READ_BLOCKED_AV",
                    "raw_logit_diff": None,
                    "prob_malware": None,
                    "arch_key": None,
                    "raw_size_mb": None,
                    "toolchain_tag": None,
                    "num_nodes": 0,
                    "angr_time_s": 0.0,
                    "model_time_ms": 0.0,
                    "elapsed_s": round(time.perf_counter() - t0, 3),
                })
            if i % 20 == 0 or i == len(paths):
                pd.DataFrame(rows).to_csv(args.out_dir / "coverage_audit_v2.csv", index=False)
                print(f"[Audit label={label}] {i}/{len(paths)} done", flush=True)

    df = pd.DataFrame(rows)
    df.to_csv(args.out_dir / "coverage_audit_v2.csv", index=False)

    summary = {"manifest_abstain_breakdown": _manifest_abstain_breakdown()}
    for lbl_name, lbl_val in [("benign", 0), ("malware", 1)]:
        sub = df[df["true_label"] == lbl_val]
        outcomes = Counter(
            np.where(sub["decision"] == "ABSTAINED", sub["abstention_code"].fillna("ABSTAIN"), "PRED_" + sub["verdict"].fillna("UNK"))
        )
        summary[lbl_name] = {
            "n": len(sub),
            "outcome_counts": dict(outcomes),
            "mean_angr_s": round(float(sub["angr_time_s"].mean()), 3) if len(sub) else 0.0,
            "mean_model_ms": round(float(sub["model_time_ms"].mean()), 3) if len(sub) else 0.0,
        }

    (args.out_dir / "coverage_audit_v2.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
