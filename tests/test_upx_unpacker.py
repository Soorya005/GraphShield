"""Unit tests for deterministic static UPX unpacker helper."""
from pathlib import Path
import struct

from src.models.upx_unpacker import find_upx_binary, is_upx_candidate, safe_upx_unpack


def _minimal_pe_bytes() -> bytes:
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHHHHH", buf, 0x84, 0x8664, 1, 0, 0, 0, 0xF0)
    struct.pack_into("<H", buf, 0x98, 0x22)
    struct.pack_into("<H", buf, 0x9C, 0x020B)
    return bytes(buf)


def test_is_upx_candidate():
    assert is_upx_candidate({"is_pe": True, "is_packed": True, "packed_reason": "packer_section:upx1"})
    assert is_upx_candidate({"is_pe": True, "is_packed": True, "section_names": [".text", "UPX0"]})
    assert not is_upx_candidate({"is_pe": True, "is_packed": False, "packed_reason": "packer_section:upx1"})
    assert not is_upx_candidate({"is_pe": True, "is_packed": True, "packed_reason": "high_entropy_exec"})


def test_safe_upx_unpack_handles_missing_and_mocked_cli(tmp_path: Path, monkeypatch):
    src = tmp_path / "sample.exe"
    src.write_bytes(_minimal_pe_bytes())

    assert not safe_upx_unpack(str(src), str(tmp_path / "w1"), upx_bin="").reason == ""
    res_missing = safe_upx_unpack(str(tmp_path / "nope.exe"), str(tmp_path / "w2"), upx_bin="upx")
    assert not res_missing.ok and res_missing.reason == "source_missing"

    class _FakeProc:
        returncode = 0
        stdout = ""
        stderr = ""

    def _fake_run(cmd, **_kwargs):
        out_idx = cmd.index("-o") + 1
        Path(cmd[out_idx]).write_bytes(_minimal_pe_bytes())
        return _FakeProc()

    monkeypatch.setattr("src.models.upx_unpacker.subprocess.run", _fake_run)
    res = safe_upx_unpack(str(src), str(tmp_path / "w3"), upx_bin="fake_upx")
    assert res.ok and res.reason == "unpacked_clean"
    assert res.unpacked_path and Path(res.unpacked_path).exists()
    assert not (tmp_path / "w3" / "staged_sample.exe").exists()


def test_live_upx_unpack_if_available(tmp_path: Path):
    demo = Path("outputs_v2/demo_upx_samples/upx_packed_demo_1.exe")
    upx = find_upx_binary()
    if not upx or not demo.exists():
        return
    res = safe_upx_unpack(str(demo), str(tmp_path / "live"), upx_bin=upx)
    assert res.ok and res.unpacked_pe_info is not None
    assert not res.unpacked_pe_info.get("is_packed")


def test_pipeline_opt_in_upx_unpack(tmp_path: Path, monkeypatch):
    from src.models.upx_unpacker import UPXUnpackResult
    from src.web.config import WebAppConfig
    from src.web.pipeline import WebAnalysisPipeline

    packed_pe = tmp_path / "packed_upx.exe"
    packed_pe.write_bytes(_minimal_pe_bytes())
    unpacked_pe = tmp_path / "unpacked_upx.exe"
    unpacked_pe.write_bytes(_minimal_pe_bytes())

    cfg = WebAppConfig.load()
    assert cfg.screening.unpack_upx is False
    pipe_default = WebAnalysisPipeline(cfg)

    def _fake_inspect(path: str, max_raw_pe_size_mb: float = 15.0):
        is_packed = Path(path) == packed_pe
        return {
            "is_pe": True,
            "file_size": 512,
            "raw_size_mb": 0.001,
            "too_large": False,
            "is_installer": False,
            "is_frozen_script": False,
            "is_dotnet": False,
            "is_mixed_mode": False,
            "is_dll": False,
            "arch_key": "x64",
            "architecture": "x64",
            "is_packed": is_packed,
            "packed_reason": "packer_section:upx1" if is_packed else None,
            "section_names": ["UPX0", "UPX1"] if is_packed else [".text"],
            "toolchain": {"toolchain_tag": "msvc_rich"},
        }

    monkeypatch.setattr("src.web.pipeline.StaticPEInspector.inspect_pe", _fake_inspect)
    ab = pipe_default.analyze_binary(str(packed_pe))
    assert ab.is_abstention and ab.abstention_code == "PACKED"

    cfg_opt = WebAppConfig.load()
    cfg_opt.screening.unpack_upx = True
    pipe_opt = WebAnalysisPipeline(cfg_opt)

    monkeypatch.setattr(
        "src.web.pipeline.safe_upx_unpack",
        lambda src, wdir, max_unpacked_mb=15.0: UPXUnpackResult(
            ok=True, reason="unpacked_clean", unpacked_path=str(unpacked_pe), unpacked_pe_info=_fake_inspect(str(unpacked_pe))
        ),
    )
    import numpy as np
    seen_paths = []

    def _fake_extract(bundle, *, cfg_dict=None, file_path="", **_kw):
        seen_paths.append(file_path)
        return {
            "x": np.zeros((4, 44), dtype=np.float32),
            "edge_index": np.array([[0, 1, 2], [1, 2, 3]], dtype=np.int64),
            "raw_nodes": [{"address": hex(0x401000 + i * 16), "size": 8, "mnemonics": ["mov", "ret"]} for i in range(4)],
            "angr_time_s": 0.1,
            "featurize_time_s": 0.01,
        }

    monkeypatch.setattr("src.web.pipeline.extract_and_featurize", _fake_extract)
    res = pipe_opt.analyze_binary(str(packed_pe))
    assert res.decision == "PREDICTED"
    assert "UPX_UNPACKED_STATIC" in res.warnings
    assert seen_paths == [str(unpacked_pe)]
