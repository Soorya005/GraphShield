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
