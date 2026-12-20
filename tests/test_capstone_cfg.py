"""Unit tests for Capstone fast CFG extractor."""
from pathlib import Path
import struct

from src.cfg.capstone_cfg import extract_capstone_cfg
from src.cfg.reducer import compress_cfg


def _make_x64_code_pe(tmp_path: Path) -> Path:
    # Tiny valid x64 PE with 1 .text section containing: push rbp; jz +2; nop; ret
    code = b"\x55\x74\x02\x90\xc3\x90\xc3"
    buf = bytearray(0x400)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    # Machine=x64, NumSections=1, SizeOptHdr=0xF0, Characteristics=0x22
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    # Optional Header x64 (magic 0x020B), AddressOfEntryPoint=0x1000, ImageBase=0x140000000
    struct.pack_into("<HBB", buf, 0x98, 0x020B, 14, 0)
    struct.pack_into("<I", buf, 0xA8, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<Q", buf, 0xB0, 0x140000000)  # ImageBase
    struct.pack_into("<II", buf, 0xB8, 0x1000, 0x200)  # SectionAlign, FileAlign
    struct.pack_into("<II", buf, 0xD0, 0x2000, 0x200)  # SizeOfImage, SizeOfHeaders
    struct.pack_into("<I", buf, 0x104, 16)  # NumberOfRvaAndSizes
    # Section header at 0x84 + 20 + 0xF0 = 0x188
    sec = 0x188
    buf[sec : sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", buf, sec + 8, len(code), 0x1000, 0x200, 0x200)
    struct.pack_into("<I", buf, sec + 36, 0x60000020)  # CNT_CODE | MEM_EXECUTE | MEM_READ
    buf[0x200 : 0x200 + len(code)] = code
    p = tmp_path / "mini_x64.exe"
    p.write_bytes(bytes(buf))
    return p


def test_extract_capstone_cfg_builds_schema_and_reduces(tmp_path: Path):
    pe_path = _make_x64_code_pe(tmp_path)
    cfg = extract_capstone_cfg(str(pe_path))
    assert cfg["num_nodes"] >= 2
    assert cfg["num_edges"] >= 1
    assert all({"address", "size", "instruction_count", "mnemonics", "is_hooked"} <= set(n) for n in cfg["nodes"])
    red = compress_cfg(cfg)
    assert red["num_nodes"] >= 1
