"""
Month 2-3 Readiness Probe: DLL export-seeded CFGFast & .NET CLR metadata inspection.

Read-only prototype that measures:
1. DLL CFGFast coverage gap between entry-point-only vs export-seeded starting points.
2. .NET CLR COM descriptor presence and native-stub-only limitations using pefile only.
Writes summary JSON to outputs_v5/dll_dotnet_readiness_v6.json.
"""
from __future__ import annotations

import json
import struct
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import pefile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

DEFAULT_OUT = PROJECT_ROOT / "outputs_v5" / "dll_dotnet_readiness_v6.json"
DEFAULT_DLLS = [
    "/mnt/c/Windows/System32/version.dll",
    "/mnt/c/Windows/System32/ws2_32.dll",
]
DEFAULT_DOTNET = [
    "/mnt/c/Windows/Microsoft.NET/Framework64/v4.0.30319/InstallUtil.exe",
    "/mnt/c/Windows/Microsoft.NET/Framework64/v4.0.30319/RegAsm.exe",
]


def probe_dll(dll_path: str, max_exports: int = 256) -> Dict[str, Any]:
    import angr
    from angr.analyses.cfg.cfg_fast import CFGFast

    @staticmethod
    def _safe_cxx(node):
        bs = getattr(node, "byte_string", None)
        return bool(bs) and node.size >= 13 and bs[:13] == b"\x55\x8b\xec\x83\xec\x08\x53\x56\x57\xfc\x89\x45\xfc"

    CFGFast._block_is_cxx_frame_handler3 = _safe_cxx

    pe = pefile.PE(dll_path, fast_load=False)
    image_base = int(pe.OPTIONAL_HEADER.ImageBase)
    exports: List[int] = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if sym.address and not getattr(sym, "forwarder", None):
                exports.append(image_base + int(sym.address))
    pe.close()

    proj = angr.Project(dll_path, auto_load_libs=False)
    t0 = time.perf_counter()
    cfg_entry = proj.analyses.CFGFast(
        normalize=True, data_references=True, resolve_indirect_jumps=True, force_complete_scan=False
    )
    t_entry = round(time.perf_counter() - t0, 3)

    t1 = time.perf_counter()
    starts = sorted(set([proj.entry, *exports[:max_exports]]))
    cfg_exp = proj.analyses.CFGFast(
        normalize=True,
        data_references=True,
        resolve_indirect_jumps=True,
        force_complete_scan=False,
        function_starts=starts,
    )
    t_exp = round(time.perf_counter() - t1, 3)

    return {
        "path": dll_path,
        "file_size": Path(dll_path).stat().st_size,
        "export_count": len(exports),
        "seeded_starts": len(starts),
        "entry_only_nodes": len(cfg_entry.graph.nodes),
        "entry_only_edges": len(cfg_entry.graph.edges),
        "entry_only_s": t_entry,
        "export_seeded_nodes": len(cfg_exp.graph.nodes),
        "export_seeded_edges": len(cfg_exp.graph.edges),
        "export_seeded_s": t_exp,
    }


def probe_dotnet(pe_path: str) -> Dict[str, Any]:
    import angr

    pe = pefile.PE(pe_path, fast_load=False)
    com_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]
    ]
    has_clr = bool(com_dir.VirtualAddress != 0 and com_dir.Size > 0)
    clr_info: Dict[str, Any] = {}
    if has_clr:
        raw_hdr = pe.get_data(com_dir.VirtualAddress, 24)
        _, maj, minv, md_rva, md_size, flags, ep_tok = struct.unpack("<IHHIIII", raw_hdr[:24])
        clr_info = {
            "major_runtime": int(maj),
            "minor_runtime": int(minv),
            "flags": hex(int(flags)),
            "il_only": bool(int(flags) & 0x1),
            "metadata_rva": hex(int(md_rva)),
            "metadata_size": int(md_size),
            "entry_point_token": hex(int(ep_tok)),
        }
    pe.close()
    proj = angr.Project(pe_path, auto_load_libs=False)
    cfg_stub = proj.analyses.CFGFast(normalize=True, force_complete_scan=False)
    return {
        "path": pe_path,
        "file_size": Path(pe_path).stat().st_size,
        "has_clr_descriptor": has_clr,
        "clr": clr_info,
        "angr_native_stub_nodes": len(cfg_stub.graph.nodes),
    }


def main() -> None:
    try:
        __import__("dnfile")
        dnfile_installed = True
    except ImportError:
        dnfile_installed = False

    dll_results = [probe_dll(p) for p in DEFAULT_DLLS if Path(p).exists()]
    dotnet_results = [probe_dotnet(p) for p in DEFAULT_DOTNET if Path(p).exists()]

    out = {
        "dnfile_installed": dnfile_installed,
        "dll_prototype": {
            "results": dll_results,
            "conclusion": (
                "Export-seeded CFGFast works statically via pefile DIRECTORY_ENTRY_EXPORT + angr function_starts; "
                "requires separate DLL-labeled training data (v7) because v5/v6 models are EXE-only."
            ),
        },
        "dotnet_readiness": {
            "results": dotnet_results,
            "conclusion": (
                "CLR metadata and EntryPointToken are detectable via pefile without new dependencies, "
                "but full CIL bytecode CFG extraction requires dnfile/dncil and a dedicated CIL model (v7+)."
            ),
        },
    }
    DEFAULT_OUT.parent.mkdir(parents=True, exist_ok=True)
    DEFAULT_OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2), flush=True)


if __name__ == "__main__":
    main()
