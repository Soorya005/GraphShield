"""
Regression test: live extract_and_featurize() vs cached stage2_cache_v2 features
for pinned 2026-11-28 (CFGFast normalize=True, data_references=True) binaries.

Skips cleanly when angr != 9.2.213 or local raw/cache artifacts are unavailable.

KNOWN EXTRACTION-DRIFT NOTE (Protocol v2 cache):
The v2 cache combines three CFGFast parameter regimes, so non-(norm=T, dr=T) batches
drift when re-extracted with live bundle.py (CFGFast(normalize=True, data_references=True)):
  - 2026-10-30/31 batch (normalize=True, data_references=False; n=3,069):
      be662e359ff0 (891 vs 893 nodes, |Δdz|=0.709),
      0d199ee5adc2 (1027 vs 1035 nodes, |Δdz|=0.231),
      5c45e20e9c49 (5995 vs 6078 nodes, |Δdz|=0.071),
      a460078cc5e9 (925 vs 929 nodes, |Δdz|=0.054),
      107206c062ba (TIMEOUT at 60s x86 cap).
  - 2026-10-31_night batch (normalize=False, resolve_indirect_jumps=False; n=595 malware):
      ddf2542dc5ac (2662 vs 2557, |Δdz|=3.713),
      e98dccc92e17 (6393 vs 6874, |Δdz|=2.184),
      5c859ca16583 (61 vs 45, |Δdz|=7.554; flips cached +7.22 to live -0.34),
      652863391698 (15553 vs 15994, |Δdz|=5.522),
      92cbccda50de (9216 vs 10003, |Δdz|=2.750).
"""
from __future__ import annotations

from pathlib import Path
import sys

import pytest
import torch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

angr = pytest.importorskip("angr")
if getattr(angr, "__version__", None) != "9.2.213":
    pytest.skip(f"Pinned to angr==9.2.213 (found {getattr(angr, '__version__', None)})", allow_module_level=True)

from src.web.bundle import VersionedBundle, extract_and_featurize
from src.web.config import WebAppConfig

MATCHING_BATCH_CASES = [
    ("x86", "948b9c1a31060cf0298d444dee6975ceee7c4d3745f741cda3940a99c5b207ea", "benign/windows_winsxs"),
    ("x86", "4abb8179e34a5914a15eddc8b9b3b1c39c80f4dc89b19413b244f38b4e28e04a", "benign/windows_winsxs"),
    ("x64", "a10ce6f6148fd961a1cb2963d15f369418eab5708d49aa4dc83653afae418412", "benign/third_party_program_files_x64"),
    ("x64", "7e63d356856632d4a08933a32b5e9a42d97b1b0539e28723b0135e295532b0af", "benign/third_party_program_files_x64"),
]


def _resolve_raw(rel_sub: str, sha: str) -> Path | None:
    for base in [
        PROJECT_ROOT / "data_v3/raw",
        Path("/mnt/c/Users/SOORYA/projects/major project/malware/data_v3/raw"),
    ]:
        cand = base / rel_sub / sha
        if cand.exists():
            return cand
    return None


def test_live_vs_cached_parity_matching_batch():
    cfg = WebAppConfig.load()
    mc = cfg.models["reduced_arm"]
    model_p = PROJECT_ROOT / mc.checkpoint_path
    scaler_p = PROJECT_ROOT / mc.scaler_path if mc.scaler_path else None
    svd_p = PROJECT_ROOT / mc.svd_path
    if not (model_p.exists() and svd_p.exists()):
        pytest.skip("Production checkpoint or SVD artifact unavailable")

    bundle = VersionedBundle.load_v2(model_p, scaler_p, svd_p)
    checked = 0
    for arch, sha, rel_sub in MATCHING_BATCH_CASES:
        pt_p = PROJECT_ROOT / f"data_v3/stage2_cache_v2/{sha}.pt"
        raw_p = _resolve_raw(rel_sub, sha)
        if not (pt_p.exists() and raw_p is not None):
            continue

        cached = torch.load(pt_p, weights_only=False)
        fr = extract_and_featurize(bundle, file_path=str(raw_p), reduce_pcc=True, is_already_reduced=False, timeout_s=60)
        assert not fr.get("error_code"), f"{arch} {sha[:12]} failed: {fr.get('error_code')} {fr.get('error_reason')}"

        x_live = torch.from_numpy(fr["x"])
        ei_live = torch.from_numpy(fr["edge_index"])
        assert tuple(x_live.shape) == tuple(cached.x.shape), f"{sha[:12]} node/feat shape mismatch"
        assert tuple(ei_live.shape) == tuple(cached.edge_index.shape), f"{sha[:12]} edge shape mismatch"

        if torch.equal(ei_live, cached.edge_index):
            max_feat_diff = float((x_live - cached.x).abs().max())
            assert max_feat_diff <= 1e-4, f"{sha[:12]} max_feat_diff={max_feat_diff}"

        with torch.no_grad():
            o_live = bundle.model(x_live, ei_live, torch.zeros(x_live.shape[0], dtype=torch.long))
            o_cache = bundle.model(cached.x, cached.edge_index, torch.zeros(cached.x.shape[0], dtype=torch.long))
            dz_diff = abs(float(o_live[0, 1] - o_live[0, 0]) - float(o_cache[0, 1] - o_cache[0, 0]))
        assert dz_diff <= 1e-4, f"{sha[:12]} dz_diff={dz_diff}"
        checked += 1

    if checked == 0:
        pytest.skip("No matching raw PE + stage2_cache_v2 artifacts found in current environment")
