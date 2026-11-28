"""
GraphShield Phase 3 -- CFG Parser
==================================

Reads a single CFG JSON artifact (original or reduced) and produces a
ParsedGraph dataclass that all downstream feature extractors consume.

Responsibilities
----------------
- Parse nodes and edges from the verified JSON schema.
- Build a deterministic address -> contiguous-index mapping.
- Convert edge (source, target) decimal integers to contiguous node indices.
- Identify zero-node graphs, hooked nodes, entry nodes, function-entry nodes.
- Expose provenance fields (original_nodes / original_edges) without mixing
  them into model features.
- NEVER modify the source JSON file.
- NEVER raise on zero-node graphs; set is_empty = True instead.

Schema reference
----------------
Top-level keys: file, entry_point, num_nodes, num_edges, timing, quality,
                validation, nodes, edges

Node keys: address (hex str), size (int), instruction_count (int),
           mnemonics (list[str]), function_address (hex str | None),
           function_name (str | None), is_hooked (bool)

Edge keys: source (int or hex str), target (int or hex str), jumpkind (str)
           [reduced only] is_compressed (bool), original_nodes (list[str]),
                          original_edges (list[dict])
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Data containers
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RawNode:
    """Immutable representation of one CFG node from the JSON schema."""
    address: int                       # parsed from hex string to int
    address_hex: str                   # original hex string, e.g. "0x44b7b0"
    size: int
    instruction_count: int
    mnemonics: Tuple[str, ...]         # ordered instruction mnemonics
    function_address: Optional[int]    # None if missing or null
    function_name: Optional[str]
    is_hooked: bool


@dataclass(frozen=True)
class RawEdge:
    """Immutable representation of one CFG edge from the JSON schema."""
    source: int                        # node address (decimal int in JSON)
    target: int
    jumpkind: str
    # Provenance fields from reduced CFGs -- present only when is_compressed=True.
    # NOT used as model features; exposed for audit/explainability only.
    is_compressed: bool
    original_nodes: Tuple[str, ...]    # intermediate node addr strings removed
    original_edges: Tuple[dict, ...]   # sequence of original edge records


@dataclass
class ParsedGraph:
    """
    Clean graph representation extracted from one CFG JSON file.

    Attributes
    ----------
    source_path : str
        Absolute path to the JSON file that was parsed.
    filename : str
        Binary filename reported in the JSON (cfg["file"]).
    entry_point : Optional[int]
        CFG entry-point address as int (None if absent or unparseable).
    nodes : List[RawNode]
        Ordered list of nodes (same order as JSON nodes array).
    edges : List[RawEdge]
        Ordered list of edges (same order as JSON edges array).
    addr_to_idx : Dict[int, int]
        Mapping from node address (int) to contiguous index [0, N-1].
    edge_index : List[Tuple[int, int]]
        Each entry is (src_idx, tgt_idx) in contiguous index space.
        Self-loops are preserved. Reverse edges are NOT added.
    is_empty : bool
        True when the graph has zero nodes.
    has_invalid_edges : bool
        True if any edge endpoint was missing from the node address space.
    invalid_edge_count : int
        Number of edges dropped because an endpoint was not in nodes.
    quality : dict
        Raw quality metadata from the JSON for reference.
    """
    source_path: str
    filename: str
    entry_point: Optional[int]
    nodes: List[RawNode]
    edges: List[RawEdge]
    addr_to_idx: Dict[int, int]
    edge_index: List[Tuple[int, int]]
    is_empty: bool
    has_invalid_edges: bool
    invalid_edge_count: int
    quality: dict = field(default_factory=dict)

    # ------------------------------------------------------------------
    # Convenience properties
    # ------------------------------------------------------------------

    @property
    def N(self) -> int:
        """Number of nodes."""
        return len(self.nodes)

    @property
    def E(self) -> int:
        """Number of valid (retained) edges."""
        return len(self.edge_index)

    @property
    def E_compressed(self) -> int:
        """Number of compressed edges (reduced graphs only)."""
        return sum(1 for e in self.edges if e.is_compressed)


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

def _parse_addr_int(value) -> int:
    """Parse an integer address from int, hex string ('0x...'), or decimal string."""
    if isinstance(value, bool) or value is None:
        raise ValueError(f"Invalid node address: {value!r}")
    if isinstance(value, int):
        return value
    s = str(value).strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s)


def _safe_hex_to_int(value: Optional[str]) -> Optional[int]:
    """Convert an int or hex string like '0x44b7b0' to int. Returns None on failure."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip(), 16)
    except (ValueError, TypeError):
        return None


def _parse_node(raw: dict) -> RawNode:
    """
    Convert one JSON node dict to a RawNode.

    Edge cases handled:
    - Missing or null function_address / function_name -> None.
    - Missing mnemonics -> empty tuple.
    - Missing size / instruction_count -> 0.
    """
    raw_addr = raw["address"]   # required; will raise KeyError if absent
    addr_int: int = raw_addr if isinstance(raw_addr, int) and not isinstance(raw_addr, bool) else int(str(raw_addr).strip(), 16)
    addr_hex: str = hex(addr_int) if isinstance(raw_addr, int) else raw_addr

    fa_raw: Optional[str] = raw.get("function_address")
    fa_int: Optional[int] = _safe_hex_to_int(fa_raw) if fa_raw else None

    mnemonics = raw.get("mnemonics") or []

    return RawNode(
        address=addr_int,
        address_hex=addr_hex,
        size=int(raw.get("size") or 0),
        instruction_count=int(raw.get("instruction_count") or 0),
        mnemonics=tuple(mnemonics),
        function_address=fa_int,
        function_name=raw.get("function_name") or None,
        is_hooked=bool(raw.get("is_hooked", False)),
    )


def _parse_edge(raw: dict) -> RawEdge:
    """
    Convert one JSON edge dict to a RawEdge.

    Provenance fields (original_nodes, original_edges, is_compressed) are
    extracted but not used in downstream model features.
    """
    orig_nodes = raw.get("original_nodes") or []
    orig_edges = raw.get("original_edges") or []
    return RawEdge(
        source=_parse_addr_int(raw["source"]),
        target=_parse_addr_int(raw["target"]),
        jumpkind=raw.get("jumpkind", ""),
        is_compressed=bool(raw.get("is_compressed", False)),
        original_nodes=tuple(orig_nodes),
        original_edges=tuple(dict(e) for e in orig_edges),
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def load_cfg(path: str) -> ParsedGraph:
    """
    Parse a CFG JSON artifact into a ParsedGraph.

    Parameters
    ----------
    path : str
        Path to the .json file.  Must exist and be a valid CFG JSON.

    Returns
    -------
    ParsedGraph
        Clean, immutable graph representation.

    Raises
    ------
    FileNotFoundError
        If path does not exist.
    json.JSONDecodeError
        If the file is not valid JSON.
    KeyError
        If required node keys (address) are absent.
    ValueError
        If any node address is not a valid hex string.
    """
    if not os.path.exists(path):
        raise FileNotFoundError(f"CFG JSON not found: {path}")

    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    # Top-level metadata
    filename: str = data.get("file", os.path.basename(path))
    entry_hex: Optional[str] = data.get("entry_point")
    entry_int: Optional[int] = _safe_hex_to_int(entry_hex)
    quality: dict = dict(data.get("quality") or {})

    # Nodes
    raw_nodes: list = data.get("nodes") or []
    nodes: List[RawNode] = [_parse_node(n) for n in raw_nodes]

    # Build deterministic address -> index mapping.
    # Ordering: preserve the JSON array order (already deterministic per
    # extractor; same binary always produces the same order).
    addr_to_idx: Dict[int, int] = {n.address: i for i, n in enumerate(nodes)}

    is_empty = len(nodes) == 0

    # Edges
    raw_edges: list = data.get("edges") or []
    edges: List[RawEdge] = [_parse_edge(e) for e in raw_edges]

    # Convert to contiguous-index edge list.  Drop edges whose endpoints are
    # not present in the node list (should not occur in verified CFGs, but
    # guard defensively).
    edge_index: List[Tuple[int, int]] = []
    invalid_edge_count = 0

    for e in edges:
        src_idx = addr_to_idx.get(e.source)
        tgt_idx = addr_to_idx.get(e.target)
        if src_idx is None or tgt_idx is None:
            invalid_edge_count += 1
        else:
            edge_index.append((src_idx, tgt_idx))

    has_invalid_edges = invalid_edge_count > 0

    return ParsedGraph(
        source_path=os.path.abspath(path),
        filename=filename,
        entry_point=entry_int,
        nodes=nodes,
        edges=edges,
        addr_to_idx=addr_to_idx,
        edge_index=edge_index,
        is_empty=is_empty,
        has_invalid_edges=has_invalid_edges,
        invalid_edge_count=invalid_edge_count,
        quality=quality,
    )
