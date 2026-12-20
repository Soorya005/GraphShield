"""
Fast static Capstone-based PE Control-Flow Graph extractor (v7 candidate).

Emits the same node/edge JSON schema as ``src.web.bundle:run_angr_subprocess``
(address, size, instruction_count, mnemonics, function_address, function_name, is_hooked)
using ``capstone.Cs.disasm_lite`` so >3 MB Go/Rust/C++ binaries complete in seconds
instead of hitting angr CFGFast 60s/120s timeouts. Never executed standalone; must only be
used in a uniformly extracted v7 model (never mixed into angr-trained v5/v6 models).
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import capstone
import pefile

_IMM_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]+)$")
_MEM_ABS_RE = re.compile(r"\[(?:0x)?([0-9a-fA-F]+)\]")
_RIP_REL_RE = re.compile(r"\[rip\s*([+-])\s*(?:0x)?([0-9a-fA-F]+)\]")
_RET_MNEMS = frozenset({"ret", "retn", "retf", "iret", "iretd", "iretq", "int3"})


def _parse_imm_target(op_str: str) -> Optional[int]:
    m = _IMM_RE.match(op_str.strip())
    return int(m.group(1), 16) if m else None


def _parse_iat_target(op_str: str, insn_end: int, is_x64: bool) -> Optional[int]:
    s = op_str.strip().lower()
    if is_x64:
        m = _RIP_REL_RE.search(s)
        if m:
            off = int(m.group(2), 16)
            return insn_end + off if m.group(1) == "+" else insn_end - off
    m_abs = _MEM_ABS_RE.search(s)
    return int(m_abs.group(1), 16) if m_abs else None


def extract_capstone_cfg(
    file_path: str,
    *,
    max_exec_bytes: int = 8_000_000,
    max_insns: int = 1_200_000,
    seed_exports: bool = True,
) -> Dict[str, Any]:
    """Disassemble PE executable sections with Capstone ``disasm_lite`` and build a CFG dict."""
    pe = pefile.PE(file_path, fast_load=False)
    try:
        machine = int(pe.FILE_HEADER.Machine)
        is_x64 = machine == 0x8664
        image_base = int(pe.OPTIONAL_HEADER.ImageBase)
        entry_va = image_base + int(pe.OPTIONAL_HEADER.AddressOfEntryPoint or 0)

        iat_map: Dict[int, str] = {}
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.address:
                        name = imp.name.decode(errors="ignore") if imp.name else f"ord_{imp.ordinal}"
                        iat_map[int(imp.address)] = name

        export_names: Dict[int, str] = {}
        if seed_exports and hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if sym.address and not getattr(sym, "forwarder", None):
                    va = image_base + int(sym.address)
                    nm = sym.name.decode(errors="ignore") if sym.name else f"export_{sym.ordinal}"
                    export_names[va] = nm

        exec_ranges: List[Tuple[int, int]] = []
        raw_insns: List[Tuple[int, int, str, str]] = []
        mode = capstone.CS_MODE_64 if is_x64 else capstone.CS_MODE_32
        cs = capstone.Cs(capstone.CS_ARCH_X86, mode)
        cs.skipdata = True

        bytes_seen = 0
        for sec in getattr(pe, "sections", []):
            if not (int(sec.Characteristics) & 0x20000000):
                continue
            data = sec.get_data() or b""
            if not data:
                continue
            take = min(len(data), max(0, max_exec_bytes - bytes_seen))
            if take <= 0:
                break
            bytes_seen += take
            sec_va = image_base + int(sec.VirtualAddress)
            exec_ranges.append((sec_va, sec_va + take))
            for addr, sz, mnem, ops in cs.disasm_lite(data[:take], sec_va):
                if mnem == ".byte":
                    continue
                raw_insns.append((addr, sz, mnem, ops))
                if len(raw_insns) >= max_insns:
                    break
            if len(raw_insns) >= max_insns:
                break
    finally:
        pe.close()

    if not raw_insns:
        return {
            "file": str(file_path),
            "entry_point": hex(entry_va),
            "num_nodes": 0,
            "num_edges": 0,
            "nodes": [],
            "edges": [],
        }

    addr_to_idx = {ins[0]: idx for idx, ins in enumerate(raw_insns)}
    leaders: Set[int] = {raw_insns[0][0]}
    if entry_va in addr_to_idx:
        leaders.add(entry_va)
    for eva in export_names:
        if eva in addr_to_idx:
            leaders.add(eva)

    func_starts: Set[int] = set(leaders)
    for idx, (addr, sz, mnem, ops) in enumerate(raw_insns):
        is_call = mnem == "call"
        is_uncond = mnem == "jmp"
        is_jcc = mnem.startswith("j") and not is_uncond
        is_ret = mnem in _RET_MNEMS
        if is_call or is_uncond or is_jcc or is_ret:
            if idx + 1 < len(raw_insns):
                leaders.add(raw_insns[idx + 1][0])
            if is_call or is_uncond or is_jcc:
                tgt = _parse_imm_target(ops)
                if tgt is not None and tgt in addr_to_idx:
                    leaders.add(tgt)
                    if is_call:
                        func_starts.add(tgt)

    sorted_leaders = sorted(leaders)
    leader_set = set(sorted_leaders)

    nodes: List[Dict[str, Any]] = []
    block_starts: Dict[int, int] = {}
    hooked_nodes: Dict[str, int] = {}
    edges: List[Dict[str, str]] = []

    cur_fn_va = entry_va if entry_va in addr_to_idx else raw_insns[0][0]
    i = 0
    n_insns = len(raw_insns)
    while i < n_insns:
        b_addr = raw_insns[i][0]
        if b_addr in func_starts:
            cur_fn_va = b_addr
        mnems: List[str] = []
        b_size = 0
        last_ops = ""
        last_addr = b_addr
        last_sz = 0
        j = i
        while j < n_insns:
            a, sz, m, ops = raw_insns[j]
            if j > i and a in leader_set:
                break
            mnems.append(m)
            b_size += sz
            last_addr, last_sz, last_ops = a, sz, ops
            j += 1
            if m == "call" or m == "jmp" or m.startswith("j") or m in _RET_MNEMS:
                break

        b_idx = len(nodes)
        block_starts[b_addr] = b_idx
        fn_name = export_names.get(cur_fn_va) or ("entry" if cur_fn_va == entry_va else None)
        nodes.append(
            {
                "address": hex(b_addr),
                "size": int(b_size),
                "instruction_count": len(mnems),
                "mnemonics": mnems,
                "function_address": hex(cur_fn_va),
                "function_name": fn_name,
                "is_hooked": False,
            }
        )

        last_m = mnems[-1]
        next_addr = raw_insns[j][0] if j < n_insns else None
        is_contiguous_next = next_addr == (last_addr + last_sz)
        if last_m == "call":
            tgt = _parse_imm_target(last_ops)
            if tgt is not None and tgt in addr_to_idx:
                edges.append({"source": hex(b_addr), "target": hex(tgt), "jumpkind": "Ijk_Call"})
            else:
                iat_va = _parse_iat_target(last_ops, last_addr + last_sz, is_x64)
                if iat_va is not None and iat_va in iat_map:
                    imp_name = iat_map[iat_va]
                    if imp_name not in hooked_nodes:
                        h_va = 0xF0000000 + len(hooked_nodes) * 16
                        hooked_nodes[imp_name] = h_va
                        nodes.append(
                            {
                                "address": hex(h_va),
                                "size": 4,
                                "instruction_count": 1,
                                "mnemonics": [],
                                "function_address": hex(h_va),
                                "function_name": imp_name,
                                "is_hooked": True,
                            }
                        )
                    edges.append({"source": hex(b_addr), "target": hex(hooked_nodes[imp_name]), "jumpkind": "Ijk_Call"})
            if is_contiguous_next and next_addr is not None:
                edges.append({"source": hex(b_addr), "target": hex(next_addr), "jumpkind": "Ijk_FakeRet"})
        elif last_m == "jmp":
            tgt = _parse_imm_target(last_ops)
            if tgt is not None and tgt in addr_to_idx:
                edges.append({"source": hex(b_addr), "target": hex(tgt), "jumpkind": "Ijk_Boring"})
        elif last_m.startswith("j"):
            tgt = _parse_imm_target(last_ops)
            if tgt is not None and tgt in addr_to_idx:
                edges.append({"source": hex(b_addr), "target": hex(tgt), "jumpkind": "Ijk_Boring"})
            if is_contiguous_next and next_addr is not None:
                edges.append({"source": hex(b_addr), "target": hex(next_addr), "jumpkind": "Ijk_Boring"})
        elif last_m not in _RET_MNEMS and is_contiguous_next and next_addr is not None:
            edges.append({"source": hex(b_addr), "target": hex(next_addr), "jumpkind": "Ijk_Boring"})

        i = j

    valid_addrs = {n["address"] for n in nodes}
    clean_edges = [e for e in edges if e["source"] in valid_addrs and e["target"] in valid_addrs]
    return {
        "file": str(file_path),
        "entry_point": hex(entry_va),
        "num_nodes": len(nodes),
        "num_edges": len(clean_edges),
        "nodes": nodes,
        "edges": clean_edges,
    }
