"""Unit tests for pure-Python .NET CIL CFG extractor."""
from pathlib import Path

from src.cfg.dotnet_cil import _disasm_cil, extract_dotnet_cil_cfg
from src.cfg.reducer import compress_cfg


def test_disasm_cil_handles_branch_call_ret():
    # ldc.i4.1 (0x17); brfalse.s +2 (0x2C 0x02); nop (0x00); ret (0x2A); call MemberRef (0x28 ...); ret (0x2A)
    il = bytes([0x17, 0x2C, 0x02, 0x00, 0x2A, 0x28, 0x01, 0x00, 0x00, 0x0A, 0x2A])
    insns = _disasm_cil(il, 0x1000)
    mnems = [x[2] for x in insns]
    assert mnems == ["ldc.i4.1", "brfalse.s", "nop", "ret", "call", "ret"]
    assert insns[1][3] == 0x1005  # brfalse.s target
    assert insns[4][4] == 0x0A000001


def test_extract_dotnet_cil_cfg_on_framework_binary_if_present():
    sample = Path("/mnt/c/Windows/Microsoft.NET/Framework64/v4.0.30319/InstallUtil.exe")
    if not sample.exists():
        sample = Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe")
    if not sample.exists():
        return
    cfg = extract_dotnet_cil_cfg(str(sample))
    assert cfg["num_nodes"] > 5
    assert cfg["num_edges"] > 5
    red = compress_cfg(cfg)
    assert red["num_nodes"] >= 1
