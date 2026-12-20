"""
Pure-Python static .NET CLR / CIL Control-Flow Graph extractor (ECMA-335).

Parses IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR -> BSJB metadata root -> #~/#- tables
(Module/TypeRef/TypeDef/MethodDef/MemberRef) and disassembles CIL method bodies
(Tiny & Fat headers) into the standard GraphShield CFG JSON schema
(address, size, instruction_count, mnemonics, function_address, function_name, is_hooked).
Never executes managed assemblies and requires zero external dependencies beyond pefile.
"""
from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional, Set, Tuple

import pefile

# (mnemonic, operand_bytes) for key 1-byte CIL opcodes (ECMA-335 Partition III).
# Unlisted 1-byte opcodes default to InlineNone (0 bytes) unless listed in operand tables below.
_ONE_BYTE_OPCODES: Dict[int, Tuple[str, int]] = {
    0x00: ("nop", 0), 0x01: ("break", 0), 0x02: ("ldarg.0", 0), 0x03: ("ldarg.1", 0),
    0x04: ("ldarg.2", 0), 0x05: ("ldarg.3", 0), 0x06: ("ldloc.0", 0), 0x07: ("ldloc.1", 0),
    0x08: ("ldloc.2", 0), 0x09: ("ldloc.3", 0), 0x0A: ("stloc.0", 0), 0x0B: ("stloc.1", 0),
    0x0C: ("stloc.2", 0), 0x0D: ("stloc.3", 0), 0x0E: ("ldarg.s", 1), 0x0F: ("ldarga.s", 1),
    0x10: ("starg.s", 1), 0x11: ("ldloc.s", 1), 0x12: ("ldloca.s", 1), 0x13: ("stloc.s", 1),
    0x14: ("ldnull", 0), 0x15: ("ldc.i4.m1", 0), 0x16: ("ldc.i4.0", 0), 0x17: ("ldc.i4.1", 0),
    0x18: ("ldc.i4.2", 0), 0x19: ("ldc.i4.3", 0), 0x1A: ("ldc.i4.4", 0), 0x1B: ("ldc.i4.5", 0),
    0x1C: ("ldc.i4.6", 0), 0x1D: ("ldc.i4.7", 0), 0x1E: ("ldc.i4.8", 0), 0x1F: ("ldc.i4.s", 1),
    0x20: ("ldc.i4", 4), 0x21: ("ldc.i8", 8), 0x22: ("ldc.r4", 4), 0x23: ("ldc.r8", 8),
    0x25: ("dup", 0), 0x26: ("pop", 0), 0x27: ("jmp", 4), 0x28: ("call", 4), 0x29: ("calli", 4),
    0x2A: ("ret", 0),
    0x2B: ("br.s", 1), 0x2C: ("brfalse.s", 1), 0x2D: ("brtrue.s", 1), 0x2E: ("beq.s", 1),
    0x2F: ("bge.s", 1), 0x30: ("bgt.s", 1), 0x31: ("ble.s", 1), 0x32: ("blt.s", 1),
    0x33: ("bne.un.s", 1), 0x34: ("bge.un.s", 1), 0x35: ("bgt.un.s", 1), 0x36: ("ble.un.s", 1),
    0x37: ("blt.un.s", 1),
    0x38: ("br", 4), 0x39: ("brfalse", 4), 0x3A: ("brtrue", 4), 0x3B: ("beq", 4),
    0x3C: ("bge", 4), 0x3D: ("bgt", 4), 0x3E: ("ble", 4), 0x3F: ("blt", 4),
    0x40: ("bne.un", 4), 0x41: ("bge.un", 4), 0x42: ("bgt.un", 4), 0x43: ("ble.un", 4),
    0x44: ("blt.un", 4), 0x45: ("switch", -1),
    0x58: ("add", 0), 0x59: ("sub", 0), 0x5A: ("mul", 0), 0x5B: ("div", 0), 0x5D: ("rem", 0),
    0x5F: ("and", 0), 0x60: ("or", 0), 0x61: ("xor", 0), 0x62: ("shl", 0), 0x63: ("shr", 0),
    0x6F: ("callvirt", 4), 0x70: ("cpobj", 4), 0x71: ("ldobj", 4), 0x72: ("ldstr", 4),
    0x73: ("newobj", 4), 0x74: ("castclass", 4), 0x75: ("isinst", 4), 0x79: ("unbox", 4),
    0x7A: ("throw", 0), 0x7B: ("ldfld", 4), 0x7C: ("ldflda", 4), 0x7D: ("stfld", 4),
    0x7E: ("ldsfld", 4), 0x7F: ("ldsflda", 4), 0x80: ("stsfld", 4), 0x81: ("stobj", 4),
    0x8C: ("box", 4), 0x8D: ("newarr", 4), 0x8E: ("ldlen", 0), 0x8F: ("ldelema", 4),
    0xA3: ("ldelem", 4), 0xA4: ("stelem", 4), 0xA5: ("unbox.any", 4),
    0xC2: ("refanyval", 4), 0xC6: ("mkrefany", 4), 0xD0: ("ldtoken", 4),
    0xDD: ("leave", 4), 0xDE: ("leave.s", 1),
}

_TWO_BYTE_2B_ARG = {0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x19}
_TWO_BYTE_4B_ARG = {0x06, 0x07, 0x15, 0x16, 0x1C}
_TWO_BYTE_NAMES: Dict[int, str] = {
    0x00: "arglist", 0x01: "ceq", 0x02: "cgt", 0x03: "cgt.un", 0x04: "clt", 0x05: "clt.un",
    0x06: "ldftn", 0x07: "ldvirtftn", 0x09: "ldarg", 0x0A: "ldarga", 0x0B: "starg",
    0x0C: "ldloc", 0x0D: "ldloca", 0x0E: "stloc", 0x0F: "localloc", 0x11: "endfilter",
    0x12: "unaligned.", 0x13: "volatile.", 0x14: "tail.", 0x15: "initobj",
    0x16: "constrained.", 0x17: "cpblk", 0x18: "initblk", 0x1A: "rethrow", 0x1C: "sizeof",
}
_TWO_BYTE_1B_ARG = {0x12}

_SHORT_BR = set(range(0x2B, 0x38)) | {0xDE}
_LONG_BR = set(range(0x38, 0x45)) | {0xDD}
_UNCOND_BR = {0x2B, 0x38, 0xDD, 0xDE}
_CALL_OPS = {0x28, 0x29, 0x6F, 0x73}
_TERM_OPS = _UNCOND_BR | {0x27, 0x2A, 0x7A}


def _read_cstr(heap: bytes, off: int) -> str:
    if off <= 0 or off >= len(heap):
        return ""
    end = heap.find(b"\x00", off)
    if end < 0:
        end = len(heap)
    return heap[off:end].decode("utf-8", errors="ignore")


def _idx_sz(n_rows: int) -> int:
    return 4 if n_rows >= 0x10000 else 2


def _coded_sz(rows: Dict[int, int], tables: Tuple[int, ...], tag_bits: int) -> int:
    limit = 1 << (16 - tag_bits)
    return 4 if any(rows.get(t, 0) >= limit for t in tables) else 2


def _table_row_sizes(rows: Dict[int, int], str_sz: int, guid_sz: int, blob_sz: int) -> Dict[int, int]:
    res_scope = _coded_sz(rows, (0x00, 0x1A, 0x23, 0x01), 2)
    td_or_tr = _coded_sz(rows, (0x02, 0x01, 0x1B), 2)
    has_const = _coded_sz(rows, (0x04, 0x08, 0x17), 2)
    has_cattr = _coded_sz(rows, (0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28), 5)
    cattr_type = _coded_sz(rows, (0x06, 0x0A), 3)
    mem_ref_p = _coded_sz(rows, (0x02, 0x01, 0x1A, 0x06, 0x1B), 3)
    return {
        0x00: 2 + str_sz + 3 * guid_sz,  # Module
        0x01: res_scope + 2 * str_sz,     # TypeRef
        0x02: 4 + 2 * str_sz + td_or_tr + _idx_sz(rows.get(0x04, 0)) + _idx_sz(rows.get(0x06, 0)),  # TypeDef
        0x03: _idx_sz(rows.get(0x04, 0)), # FieldPtr
        0x04: 2 + str_sz + blob_sz,       # Field
        0x05: _idx_sz(rows.get(0x06, 0)), # MethodPtr
        0x06: 4 + 2 + 2 + str_sz + blob_sz + _idx_sz(rows.get(0x08, 0)),  # MethodDef
        0x07: _idx_sz(rows.get(0x08, 0)), # ParamPtr
        0x08: 2 + 2 + str_sz,             # Param
        0x09: _idx_sz(rows.get(0x02, 0)) + td_or_tr,  # InterfaceImpl
        0x0A: mem_ref_p + str_sz + blob_sz,           # MemberRef
        0x0B: 2 + has_const + blob_sz,                # Constant
        0x0C: has_cattr + cattr_type + blob_sz,       # CustomAttribute
    }


def _disasm_cil(il_bytes: bytes, base_va: int) -> List[Tuple[int, int, str, Optional[int], Optional[int]]]:
    """Return list of (va, size, mnemonic, branch_target_va_or_None, token_or_None)."""
    insns: List[Tuple[int, int, str, Optional[int], Optional[int]]] = []
    pos = 0
    n = len(il_bytes)
    while pos < n:
        va = base_va + pos
        op = il_bytes[pos]
        if op == 0xFE and pos + 1 < n:
            op2 = il_bytes[pos + 1]
            mn = _TWO_BYTE_NAMES.get(op2, f"fe_{op2:02x}")
            arg_sz = 2 if op2 in _TWO_BYTE_2B_ARG else (4 if op2 in _TWO_BYTE_4B_ARG else (1 if op2 in _TWO_BYTE_1B_ARG else 0))
            sz = 2 + arg_sz
            if pos + sz > n:
                break
            tok = struct.unpack_from("<I", il_bytes, pos + 2)[0] if op2 in _TWO_BYTE_4B_ARG else None
            insns.append((va, sz, mn, None, tok))
            pos += sz
            continue

        mn, arg_sz = _ONE_BYTE_OPCODES.get(op, (f"op_{op:02x}", 0))
        if op == 0x45:  # switch
            if pos + 5 > n:
                break
            cnt = struct.unpack_from("<I", il_bytes, pos + 1)[0]
            sz = 5 + 4 * min(cnt, 4096)
            if pos + sz > n:
                break
            insns.append((va, sz, "switch", None, None))
            pos += sz
            continue

        sz = 1 + arg_sz
        if pos + sz > n:
            break
        br_tgt: Optional[int] = None
        tok: Optional[int] = None
        if op in _SHORT_BR:
            rel = struct.unpack_from("<b", il_bytes, pos + 1)[0]
            br_tgt = va + sz + rel
        elif op in _LONG_BR:
            rel = struct.unpack_from("<i", il_bytes, pos + 1)[0]
            br_tgt = va + sz + rel
        elif op in _CALL_OPS or op in (0x27, 0x72, 0xD0):
            tok = struct.unpack_from("<I", il_bytes, pos + 1)[0]
        insns.append((va, sz, mn, br_tgt, tok))
        pos += sz
    return insns


def extract_dotnet_cil_cfg(file_path: str, *, max_methods: int = 4000) -> Dict[str, Any]:
    """Extract a static CIL CFG from a .NET PE assembly using CLR metadata + IL disasm."""
    pe = pefile.PE(file_path, fast_load=False)
    try:
        com_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
        if com_dir.VirtualAddress == 0 or com_dir.Size == 0:
            return {"file": str(file_path), "entry_point": None, "num_nodes": 0, "num_edges": 0, "nodes": [], "edges": []}

        image_base = int(pe.OPTIONAL_HEADER.ImageBase)
        cor_raw = pe.get_data(com_dir.VirtualAddress, 24)
        _, _, _, md_rva, md_size, _, ep_token = struct.unpack("<IHHIIII", cor_raw[:24])
        md = pe.get_data(md_rva, md_size)
        if len(md) < 16 or md[:4] != b"BSJB":
            return {"file": str(file_path), "entry_point": None, "num_nodes": 0, "num_edges": 0, "nodes": [], "edges": []}

        ver_len = struct.unpack_from("<I", md, 12)[0]
        pos = 16 + ver_len
        if pos % 4:
            pos += 4 - (pos % 4)
        _, n_streams = struct.unpack_from("<HH", md, pos)
        pos += 4

        streams: Dict[str, bytes] = {}
        for _ in range(n_streams):
            off, sz = struct.unpack_from("<II", md, pos)
            pos += 8
            end_name = md.find(b"\x00", pos)
            name = md[pos:end_name].decode("ascii", errors="ignore")
            pos = end_name + 1
            if pos % 4:
                pos += 4 - (pos % 4)
            streams[name] = md[off : off + sz]

        tbl = streams.get("#~") or streams.get("#-") or b""
        strings_heap = streams.get("#Strings", b"")
        if len(tbl) < 24:
            return {"file": str(file_path), "entry_point": None, "num_nodes": 0, "num_edges": 0, "nodes": [], "edges": []}

        _, _, _, heap_sizes, _, valid_mask, _ = struct.unpack_from("<IBBBBQQ", tbl, 0)
        str_sz = 4 if (heap_sizes & 0x01) else 2
        guid_sz = 4 if (heap_sizes & 0x02) else 2
        blob_sz = 4 if (heap_sizes & 0x04) else 2

        t_pos = 24
        rows: Dict[int, int] = {}
        for tid in range(64):
            if (valid_mask >> tid) & 1:
                rows[tid] = struct.unpack_from("<I", tbl, t_pos)[0]
                t_pos += 4

        widths = _table_row_sizes(rows, str_sz, guid_sz, blob_sz)
        methods: List[Tuple[int, int, str]] = []  # (token, rva, name)
        memberrefs: Dict[int, str] = {}

        # Skip tables 0..5 to read 0x06 (MethodDef), then 0x07..0x09 to read 0x0A (MemberRef)
        cur = t_pos
        for tid in range(0x0B):
            cnt = rows.get(tid, 0)
            if tid not in widths:
                break
            w = widths[tid]
            if tid == 0x06:
                for rid in range(1, min(cnt, max_methods) + 1):
                    row_off = cur + (rid - 1) * w
                    rva = struct.unpack_from("<I", tbl, row_off)[0]
                    nm_off = struct.unpack_from("<I" if str_sz == 4 else "<H", tbl, row_off + 8)[0]
                    mname = _read_cstr(strings_heap, nm_off) or f"method_{rid}"
                    if rva > 0:
                        methods.append((0x06000000 | rid, rva, mname))
            elif tid == 0x0A:
                mem_p_sz = _coded_sz(rows, (0x02, 0x01, 0x1A, 0x06, 0x1B), 3)
                for rid in range(1, cnt + 1):
                    row_off = cur + (rid - 1) * w
                    nm_off = struct.unpack_from("<I" if str_sz == 4 else "<H", tbl, row_off + mem_p_sz)[0]
                    mname = _read_cstr(strings_heap, nm_off) or f"memberref_{rid}"
                    memberrefs[0x0A000000 | rid] = mname
            cur += cnt * w

        method_va_by_tok: Dict[int, int] = {}
        method_bodies: List[Tuple[int, int, str, bytes]] = []
        for tok, rva, mname in methods:
            try:
                hdr0 = pe.get_data(rva, 1)[0]
                if (hdr0 & 0x3) == 0x2:  # Tiny
                    csize = hdr0 >> 2
                    il = pe.get_data(rva + 1, csize)
                    il_va = image_base + rva + 1
                elif (hdr0 & 0x3) == 0x3:  # Fat
                    fat = pe.get_data(rva, 12)
                    flags_sz, _, csize, _ = struct.unpack("<HHII", fat)
                    hbytes = ((flags_sz >> 12) & 0xF) * 4
                    il = pe.get_data(rva + hbytes, csize)
                    il_va = image_base + rva + hbytes
                else:
                    continue
                if il:
                    method_va_by_tok[tok] = il_va
                    method_bodies.append((tok, il_va, mname, il))
            except Exception:
                continue
    finally:
        pe.close()

    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, str]] = []
    hooked_nodes: Dict[str, int] = {}

    for tok, il_va, mname, il in method_bodies:
        insns = _disasm_cil(il, il_va)
        if not insns:
            continue
        addr_set = {x[0] for x in insns}
        leaders: Set[int] = {insns[0][0]}
        for idx, (va, sz, mn, br_tgt, _) in enumerate(insns):
            op_byte = il[va - il_va]
            if br_tgt is not None and br_tgt in addr_set:
                leaders.add(br_tgt)
            if (br_tgt is not None or op_byte in _CALL_OPS or op_byte in _TERM_OPS) and idx + 1 < len(insns):
                leaders.add(insns[idx + 1][0])

        i = 0
        while i < len(insns):
            b_va = insns[i][0]
            mnems: List[str] = []
            b_sz = 0
            last_br: Optional[int] = None
            last_tok: Optional[int] = None
            last_op = 0
            j = i
            while j < len(insns):
                va, sz, mn, br_tgt, op_tok = insns[j]
                if j > i and va in leaders:
                    break
                mnems.append(mn)
                b_sz += sz
                last_br, last_tok = br_tgt, op_tok
                last_op = il[va - il_va]
                j += 1
                if br_tgt is not None or last_op in _CALL_OPS or last_op in _TERM_OPS:
                    break

            nodes.append(
                {
                    "address": hex(b_va),
                    "size": int(b_sz),
                    "instruction_count": len(mnems),
                    "mnemonics": mnems,
                    "function_address": hex(il_va),
                    "function_name": mname,
                    "is_hooked": False,
                }
            )
            nxt_va = insns[j][0] if j < len(insns) else None
            if last_op in _CALL_OPS:
                if last_tok in method_va_by_tok:
                    edges.append({"source": hex(b_va), "target": hex(method_va_by_tok[last_tok]), "jumpkind": "Ijk_Call"})
                elif last_tok in memberrefs:
                    api = memberrefs[last_tok]
                    if api not in hooked_nodes:
                        h_va = 0xF1000000 + len(hooked_nodes) * 16
                        hooked_nodes[api] = h_va
                        nodes.append(
                            {
                                "address": hex(h_va),
                                "size": 4,
                                "instruction_count": 1,
                                "mnemonics": [],
                                "function_address": hex(h_va),
                                "function_name": api,
                                "is_hooked": True,
                            }
                        )
                    edges.append({"source": hex(b_va), "target": hex(hooked_nodes[api]), "jumpkind": "Ijk_Call"})
                if nxt_va is not None:
                    edges.append({"source": hex(b_va), "target": hex(nxt_va), "jumpkind": "Ijk_FakeRet"})
            elif last_br is not None and last_br in addr_set:
                edges.append({"source": hex(b_va), "target": hex(last_br), "jumpkind": "Ijk_Boring"})
                if last_op not in _UNCOND_BR and nxt_va is not None:
                    edges.append({"source": hex(b_va), "target": hex(nxt_va), "jumpkind": "Ijk_Boring"})
            elif last_op not in _TERM_OPS and nxt_va is not None:
                edges.append({"source": hex(b_va), "target": hex(nxt_va), "jumpkind": "Ijk_Boring"})
            i = j

    ep_va = method_va_by_tok.get(ep_token)
    return {
        "file": str(file_path),
        "entry_point": hex(ep_va) if ep_va is not None else None,
        "num_nodes": len(nodes),
        "num_edges": len(edges),
        "nodes": nodes,
        "edges": edges,
    }
