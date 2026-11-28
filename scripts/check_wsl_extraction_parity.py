"""
WSL2 Extraction Parity Check (Protocol Freeze v1, Section 12)
=============================================================
Re-extracts 20 existing benign raw binaries (10 x86 + 10 x64) in WSL2 and compares
post-PCC node/edge counts against stored cfgs_pcc/{sha}_cfg.json using:
  1) src/cfg/extractor.py (CFGFast(normalize=True)) + compress_cfg (earlier 5,838 pipeline)
  2) scripts/batch_extract_cfg_v3.py (CFGFast(normalize=False, resolve_indirect_jumps=False)) + compress_cfg (new 424 pipeline)
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))
sys.path.insert(0, str(PROJECT_ROOT))

from scripts.batch_extract_cfg_v3 import extract_and_reduce_single
from src.cfg.extractor import extract_cfg
from src.cfg.reducer import compress_cfg


def main(n_per_arch: int = 10) -> None:
    import angr
    import capstone

    print(f"[Env] angr={angr.__version__} | capstone={capstone.__version__}", flush=True)
    assert angr.__version__ == "9.2.213", f"Expected angr==9.2.213, got {angr.__version__}"
    assert capstone.__version__ == "5.0.6", f"Expected capstone==5.0.6, got {capstone.__version__}"

    splits = pd.read_csv(PROJECT_ROOT / "data_v3/manifests/protocol_splits_v1.csv")
    new_batch = set(
        pd.read_csv(PROJECT_ROOT / "data_v3/manifests/benign_x86_extraction_outcomes.csv")["sha256"].str.lower()
    )
    cfgs_dir = PROJECT_ROOT / "data_v3/processed/cfgs_pcc"
    if not cfgs_dir.exists() or not any(cfgs_dir.glob("*_cfg.json")):
        cfgs_dir = Path("/mnt/c/Users/SOORYA/projects/major project/malware/data_v3/processed/cfgs_pcc")
    raw_dir = PROJECT_ROOT / "data_v3/raw/benign"
    if not raw_dir.exists():
        raw_dir = Path("/mnt/c/Users/SOORYA/projects/major project/malware/data_v3/raw/benign")

    subdirs = [raw_dir] + [d for d in raw_dir.iterdir() if d.is_dir()]
    chosen = []
    for arch in ("x86", "x64"):
        sub = splits[
            (splits["label"] == 0)
            & (splits["architecture"] == arch)
            & (splits["split"].isin(["train", "val", "test"]))
            & (splits["file_size"] <= 80_000)
        ].sort_values("sha256")
        cnt = 0
        for sha in sub["sha256"].str.lower():
            cand = None
            for sd in subdirs:
                for name in (f"{sha}.exe", sha):
                    p = sd / name
                    if p.exists():
                        cand = p
                        break
                if cand is not None:
                    break
            if cand is not None and (cfgs_dir / f"{sha}_cfg.json").exists():
                chosen.append((arch, sha, sha in new_batch, cand, cfgs_dir / f"{sha}_cfg.json"))
                cnt += 1
                if cnt >= n_per_arch:
                    break

    assert len(chosen) == 2 * n_per_arch, f"Only found {len(chosen)} binaries for parity check"

    matches_expected = 0
    with tempfile.TemporaryDirectory() as tmpdir:
        for arch, sha, is_new, bin_path, stored_cfg_path in chosen:
            local_bin = Path(tmpdir) / bin_path.name
            local_bin.write_bytes(bin_path.read_bytes())
            stored = json.loads(stored_cfg_path.read_text(encoding="utf-8"))
            sn, se = len(stored.get("nodes", [])), len(stored.get("edges", []))

            if is_new:
                out_cfg = Path(tmpdir) / f"{sha}_cfg.json"
                extract_and_reduce_single(str(local_bin), str(out_cfg))
                reext = json.loads(out_cfg.read_text(encoding="utf-8"))
                pipe = "batch_extract_v3(norm=False)"
            else:
                raw_json = Path(tmpdir) / f"{sha}_raw.json"
                raw_dict = extract_cfg(str(local_bin), str(raw_json))
                reext = compress_cfg(raw_dict)
                pipe = "extract_cfg(norm=True)"

            rn, re_ = len(reext.get("nodes", [])), len(reext.get("edges", []))
            match = (sn == rn) and (se == re_)
            matches_expected += int(match)
            status = "MATCH" if match else "DIFF"
            print(f"  [{status}] {arch} {sha[:12]} [{pipe}] stored=({sn},{se}) reext=({rn},{re_})", flush=True)

    print(f"\n[Parity Summary] Matched expected extractor: {matches_expected}/{len(chosen)}", flush=True)


if __name__ == "__main__":
    main()
