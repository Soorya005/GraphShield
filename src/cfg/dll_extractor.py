"""
Static export-seeded angr CFGFast extractor for Windows native DLLs.

Standalone module (keeps v5.1.0 frozen bundle.py untouched). Reads PE export table RVAs
via pefile and passes sorted ``function_starts`` + entry point into an isolated angr
CFGFast subprocess so unreferenced exported DLL entrypoints are included in the CFG.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pefile


def extract_dll_export_starts(file_path: str, max_exports: int = 512) -> List[int]:
    """Return sorted unique VAs of entry point + non-forwarder PE exports."""
    pe = pefile.PE(file_path, fast_load=False)
    try:
        image_base = int(pe.OPTIONAL_HEADER.ImageBase)
        starts = set()
        ep_rva = int(getattr(pe.OPTIONAL_HEADER, "AddressOfEntryPoint", 0) or 0)
        if ep_rva > 0:
            starts.add(image_base + ep_rva)
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if sym.address and not getattr(sym, "forwarder", None):
                    starts.add(image_base + int(sym.address))
                    if len(starts) >= max_exports:
                        break
        return sorted(starts)
    finally:
        pe.close()


_DLL_ANGR_WORKER = """
import json, sys
import angr
from angr.analyses.cfg.cfg_fast import CFGFast

file_path, out_json, starts_json = sys.argv[1], sys.argv[2], sys.argv[3]
starts = json.loads(starts_json)

@staticmethod
def _safe_cxx_frame_handler3(node):
    bs = getattr(node, "byte_string", None)
    return bool(bs) and node.size >= 13 and bs[:13] == b"\\x55\\x8b\\xec\\x83\\xec\\x08\\x53\\x56\\x57\\xfc\\x89\\x45\\xfc"
CFGFast._block_is_cxx_frame_handler3 = _safe_cxx_frame_handler3

proj = angr.Project(file_path, auto_load_libs=False)
cfg_kwargs = {"normalize": True, "data_references": True, "resolve_indirect_jumps": True}
if starts:
    cfg_kwargs["function_starts"] = sorted(set([proj.entry, *starts]))
cfg = proj.analyses.CFGFast(**cfg_kwargs)
nodes = list(cfg.graph.nodes)
node_map = {n.addr: i for i, n in enumerate(nodes)}
raw_nodes = []
for n in nodes:
    mnems = []
    try:
        blk = proj.factory.block(n.addr, size=n.size)
        mnems = [ins.mnemonic for ins in blk.capstone.insns]
    except Exception:
        pass
    f_name = None
    f_addr = hex(n.function_address) if getattr(n, "function_address", None) is not None else None
    try:
        fn = proj.kb.functions.get(n.function_address, None)
        if fn:
            f_name = fn.name
    except Exception:
        pass
    try:
        is_hooked = bool(proj.is_hooked(n.addr))
    except Exception:
        is_hooked = False
    raw_nodes.append({
        "address": hex(n.addr),
        "size": int(getattr(n, "size", 0) or 0),
        "instruction_count": len(mnems),
        "mnemonics": mnems,
        "function_address": f_addr,
        "function_name": f_name,
        "is_hooked": is_hooked,
    })
raw_edges = []
for u, v in cfg.graph.edges:
    if u.addr in node_map and v.addr in node_map:
        ed = cfg.graph.get_edge_data(u, v) or {}
        raw_edges.append({
            "source": hex(u.addr),
            "target": hex(v.addr),
            "jumpkind": ed.get("jumpkind", "Ijk_Boring"),
        })
out = {
    "file": file_path,
    "entry_point": hex(proj.entry) if getattr(proj, "entry", None) is not None else None,
    "num_nodes": len(raw_nodes),
    "num_edges": len(raw_edges),
    "nodes": raw_nodes,
    "edges": raw_edges,
}
with open(out_json, "w", encoding="utf-8") as fh:
    json.dump(out, fh)
"""


def run_dll_angr_subprocess(
    file_path: str, timeout_s: int = 90, max_exports: int = 512
) -> Tuple[Optional[Dict[str, Any]], float, Optional[str]]:
    """Extract export-seeded DLL CFG in an isolated subprocess."""
    t0 = time.perf_counter()
    starts = extract_dll_export_starts(file_path, max_exports=max_exports)
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        out_json = tf.name
    try:
        proc = subprocess.run(
            [sys.executable, "-c", _DLL_ANGR_WORKER, file_path, out_json, json.dumps(starts)],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        elapsed = round(time.perf_counter() - t0, 3)
        if proc.returncode != 0:
            return None, elapsed, "ANGR_CRASH"
        return json.loads(Path(out_json).read_text(encoding="utf-8")), elapsed, None
    except subprocess.TimeoutExpired:
        return None, round(time.perf_counter() - t0, 3), "TIMEOUT"
    finally:
        Path(out_json).unlink(missing_ok=True)
