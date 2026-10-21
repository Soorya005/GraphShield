"""
GraphShield Phase 3 -- Per-Node Token Generation
=================================================

Builds a per-node text token string for downstream HashingVectorizer
and TruncatedSVD processing.

Token construction rules (approved design)
-------------------------------------------
  is_hooked == True  ->  "API_<function_name>"
                         Falls back to "API_UNKNOWN" if function_name is None.

  is_hooked == False ->  " ".join(mnemonics)
                         Falls back to "" (empty string) if mnemonics is empty.

These token strings are intentionally minimal -- they capture instruction
sequence identity for regular blocks and API-call identity for external stubs.
They are NOT filtered for suspicious mnemonics (that was a Phase 1 diagnostic;
features must be identical for both experimental arms and must not introduce
researcher-imposed bias).
"""

from __future__ import annotations

from typing import List, Sequence

from .cfg_parser import ParsedGraph, RawNode


# Prefix used for all hooked/imported API nodes.
API_PREFIX = "API_"
API_UNKNOWN = "API_UNKNOWN"


def node_token(node: RawNode) -> str:
    """
    Return the single token string for *node*.

    Parameters
    ----------
    node : RawNode
        A parsed CFG node.

    Returns
    -------
    str
        For hooked nodes: "API_<function_name>" or "API_UNKNOWN".
        For regular nodes: space-separated mnemonic sequence or "".
    """
    if node.is_hooked:
        if node.function_name:
            return f"{API_PREFIX}{node.function_name}"
        return API_UNKNOWN
    # Regular basic block: join mnemonics
    if node.mnemonics:
        return " ".join(node.mnemonics)
    return ""


def graph_tokens(graph: ParsedGraph) -> List[str]:
    """
    Return an ordered list of token strings for every node in *graph*.

    The list is in the same node order as graph.nodes (and thus
    graph.addr_to_idx), so index i in the returned list corresponds to
    node index i in the graph.

    Parameters
    ----------
    graph : ParsedGraph
        A parsed CFG (original or reduced).

    Returns
    -------
    List[str]
        Length == graph.N.  Empty list for zero-node graphs.
    """
    return [node_token(n) for n in graph.nodes]
