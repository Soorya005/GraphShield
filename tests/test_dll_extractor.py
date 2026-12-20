"""Unit tests for DLL export-seeded CFG extractor."""
from pathlib import Path
import struct

from src.cfg.dll_extractor import extract_dll_export_starts


def test_extract_dll_export_starts_on_minimal_pe(tmp_path: Path):
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x014C, 0, 0, 0, 0, 0xE0, 0x2002)
    struct.pack_into("<HBB", buf, 0x98, 0x010B, 14, 0)
    struct.pack_into("<I", buf, 0xA8, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<I", buf, 0xB4, 0x10000000)  # ImageBase (x86)
    p = tmp_path / "mini.dll"
    p.write_bytes(bytes(buf))
    starts = extract_dll_export_starts(str(p))
    assert starts == [0x10001000]
