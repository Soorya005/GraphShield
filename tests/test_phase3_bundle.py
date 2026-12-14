"""Lightweight unit tests for Phase 3 v2 bundle, triage routing, and shared featurization."""
from __future__ import annotations

import json
from pathlib import Path
import struct

import numpy as np
import pytest

from src.web.bundle import VersionedBundle, extract_and_featurize, sanitize_filename
from src.web.config import WebAppConfig
from src.web.pipeline import WebAnalysisPipeline


def _make_minimal_pe(tmp_path: Path, *, machine: int = 0x8664, is_dll: bool = False, name: str = "") -> Path:
    """Construct a minimal syntactically valid PE header for unit testing PE gates."""
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)  # e_lfanew = 0x80
    buf[0x80:0x84] = b"PE\x00\x00"
    chars = 0x0002 | (0x2000 if is_dll else 0)
    struct.pack_into("<HHIIIHH", buf, 0x84, machine, 0, 0, 0, 0, 0xF0, chars)
    magic = 0x020B if machine == 0x8664 else 0x010B
    struct.pack_into("<HBB", buf, 0x98, magic, 14, 0)
    fname = name or f"sample_{machine:x}_{'dll' if is_dll else 'exe'}.bin"
    p = tmp_path / fname
    p.write_bytes(bytes(buf))
    return p


def _sample_cfg() -> dict:
    return {
        "file": "sample.exe",
        "entry_point": "0x401000",
        "nodes": [
            {"address": "0x401000", "size": 12, "instruction_count": 3, "mnemonics": ["push", "mov", "call"], "function_address": "0x401000", "function_name": "main", "is_hooked": False},
            {"address": "0x401010", "size": 8, "instruction_count": 2, "mnemonics": ["mov", "jmp"], "function_address": "0x401000", "function_name": "main", "is_hooked": False},
            {"address": "0x401020", "size": 8, "instruction_count": 2, "mnemonics": ["xor", "ret"], "function_address": "0x401000", "function_name": "main", "is_hooked": False},
            {"address": "0x500000", "size": 4, "instruction_count": 1, "mnemonics": [], "function_address": "0x500000", "function_name": "VirtualAlloc", "is_hooked": True},
        ],
        "edges": [
            {"source": "0x401000", "target": "0x401010", "jumpkind": "Ijk_Boring"},
            {"source": "0x401010", "target": "0x401020", "jumpkind": "Ijk_Boring"},
            {"source": "0x401000", "target": "0x500000", "jumpkind": "Ijk_Call"},
        ],
    }


def test_bundle_load_and_extract_and_featurize():
    cfg = WebAppConfig.load()
    pipe = WebAnalysisPipeline(cfg)
    assert "reduced_arm" in pipe.bundles
    bundle = pipe.bundles["reduced_arm"]
    res = extract_and_featurize(bundle, cfg_dict=_sample_cfg(), reduce_pcc=True)
    assert res["error_code"] is None
    x = res["x"]
    ei = res["edge_index"]
    assert x.shape[1] == 44
    assert x.dtype == np.float32
    assert ei.shape[0] == 2
    assert x.shape[0] == 3  # chain node 0x401010 compressed by PCC


def test_three_way_triage_and_toolchain_routing():
    cfg = WebAppConfig.load()
    pipe = WebAnalysisPipeline(cfg)
    bundle = pipe.bundles["reduced_arm"]
    assert bundle.version == "v5.0.0"
    assert len(bundle.ensemble_models) == 3

    v, r = bundle.triage_from_logits(-2.0, "x86", "msvc_rich")
    assert v == "BENIGN" and r == []

    v, r = bundle.triage_from_logits(-2.0, "x86", "gcc_mingw")
    assert v == "REVIEW" and len(r) == 1

    v, r = bundle.triage_from_logits(-3.5, "x64", "nsis_inno")
    assert v == "REVIEW" and len(r) == 1

    v, r = bundle.triage_from_logits(0.2, "x64", "msvc_rich")
    assert v == "REVIEW"

    v, r = bundle.triage_from_logits(3.5, "x64", "msvc_rich")
    assert v == "MALWARE"


def test_abstention_gates(tmp_path: Path):
    cfg = WebAppConfig.load()
    pipe = WebAnalysisPipeline(cfg)

    dll_pe = _make_minimal_pe(tmp_path, machine=0x8664, is_dll=True)
    r_dll = pipe.analyze_binary(str(dll_pe))
    assert r_dll.is_abstention and r_dll.abstention_code == "DLL"

    arm_pe = _make_minimal_pe(tmp_path, machine=0xAA64, is_dll=False)
    r_arm = pipe.analyze_binary(str(arm_pe))
    assert r_arm.is_abstention and r_arm.abstention_code == "UNSUPPORTED_ARCH"

    # Zero-node check via extract_and_featurize
    bundle = pipe.bundles["reduced_arm"]
    zres = extract_and_featurize(bundle, cfg_dict={"nodes": [], "edges": []})
    assert zres["error_code"] == "ZERO_NODES"

    # Too-large check via extract_and_featurize
    lres = extract_and_featurize(bundle, cfg_dict=_sample_cfg(), reduce_pcc=False, max_nodes_abstain=2)
    assert lres["error_code"] == "TOO_LARGE"

    # Installer / Frozen Script wrapper pre-rejects before angr
    inst_pe = _make_minimal_pe(tmp_path, machine=0x8664, is_dll=False, name="inst.bin")
    inst_pe.write_bytes(inst_pe.read_bytes() + b"NullsoftInst NSIS installer")
    r_inst = pipe.analyze_binary(str(inst_pe))
    assert r_inst.is_abstention and r_inst.abstention_code == "INSTALLER"

    py_pe = _make_minimal_pe(tmp_path, machine=0x8664, is_dll=False, name="frozen.bin")
    py_pe.write_bytes(py_pe.read_bytes() + b"PYZ-00.pyz pyi-windows-manifest-file")
    r_py = pipe.analyze_binary(str(py_pe))
    assert r_py.is_abstention and r_py.abstention_code == "FROZEN_SCRIPT"

    # Filename sanitization + SHA-256 repeatability & cached CFG cache hit
    assert sanitize_filename("../../evil<script>.exe") == "evil_script_.exe"
    r1 = pipe.analyze_binary(str(inst_pe))
    assert r1.sha256 == r_inst.sha256

    cfg_pe = _make_minimal_pe(tmp_path, machine=0x8664, is_dll=False, name="cached_demo.bin")
    demo_cfg_dir = Path("outputs/demo_cfgs")
    demo_cfg_dir.mkdir(parents=True, exist_ok=True)
    demo_cfg_path = demo_cfg_dir / "cached_demo_cfg_reduced.json"
    try:
        demo_cfg_path.write_text(json.dumps(_sample_cfg()), encoding="utf-8")
        first = pipe.analyze_binary(str(cfg_pe))
        second = pipe.analyze_binary(str(cfg_pe))
        assert not first.cache_hit and second.cache_hit
        assert first.verdict in ("BENIGN", "REVIEW", "MALWARE")
        assert first.thresholds == {"arch": "x64", "low": -3.0552, "high": 2.9423}
        assert len(first.seed_delta_zs) == 3
        assert first.scan_id and len(first.top_attended_blocks) == 4
        assert len(first.cfg_graph["hotspot"]["nodes"]) == 4
        assert len(first.cfg_graph["full"]["nodes"]) == 4
        blk = pipe.get_block_detail(first.scan_id, 0)
        assert blk is not None and blk["address"] == "0x401000" and blk["mnemonics"] == ["push", "mov", "call"]
        assert pipe.get_block_detail("missing_scan", 0) is None
    finally:
        demo_cfg_path.unlink(missing_ok=True)


def test_fastapi_endpoints_in_process(tmp_path: Path):
    from fastapi.testclient import TestClient
    from src.web.app import app

    client = TestClient(app)
    h = client.get("/api/health").json()
    assert h["status"] == "healthy" and h["version"] == "5.0.0"
    assert h["ensemble_sizes"]["reduced_arm"] == 3

    cfg_pe = _make_minimal_pe(tmp_path, machine=0x8664, is_dll=False, name="api_demo.bin")
    demo_cfg_dir = Path("outputs/demo_cfgs")
    demo_cfg_dir.mkdir(parents=True, exist_ok=True)
    demo_cfg_path = demo_cfg_dir / "api_demo_cfg_reduced.json"
    try:
        demo_cfg_path.write_text(json.dumps(_sample_cfg()), encoding="utf-8")
        r = client.post(
            "/api/analyze",
            files={"file": ("api_demo.bin", cfg_pe.read_bytes(), "application/octet-stream")},
            data={"arm": "reduced"},
        )
        assert r.status_code == 200
        body = r.json()
        assert body["decision"] == "PREDICTED" and body["bundle_version"] == "v5.0.0"
        nid = body["top_attended_blocks"][0]["node_id"]
        b = client.get(f"/api/block/{body['scan_id']}/{nid}")
        assert b.status_code == 200 and b.json()["node_id"] == nid
        assert client.get(f"/api/block/{body['scan_id']}/99999").status_code == 404
    finally:
        demo_cfg_path.unlink(missing_ok=True)
