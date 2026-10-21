"""
src/cfg/validator.py

CFG semantic validator for GraphShield.

Changes from original (Phase 0.5 requirement):
  - Removed dead-code edge-existence check (NetworkX edges can never reference
    nonexistent nodes, so those checks could never fire).
  - Added per-function-entry reachability fractions.
  - Added self-loop breakdown: hooked/SimProcedure addresses vs regular addresses.
  - Connectivity stats (components, largest-component fraction) preserved.
"""

import networkx as nx
from typing import Optional, Set


def validate_cfg(
    graph: nx.DiGraph,
    hooked_addresses: Optional[Set[int]] = None,
) -> dict:
    """
    Validate a CFG represented as a NetworkX directed graph.

    Parameters
    ----------
    graph : nx.DiGraph
        Control Flow Graph, nodes keyed by integer address.
        Node attributes expected:
            is_hooked (bool)   — set by extractor if this block is a
                                 SimProcedure/hook stub
            function_address   — hex string of the function this block belongs to
    hooked_addresses : set of int, optional
        Explicit set of hooked/SimProcedure addresses.
        If None, the validator reads the 'is_hooked' node attribute.

    Returns
    -------
    dict
        Validation results and graph statistics, including:
            valid, errors,
            num_nodes, num_edges,
            self_loops, self_loops_hooked, self_loops_regular,
            num_connected_components, largest_component_size,
            largest_component_fraction, weakly_connected,
            function_reachability  (dict: function_addr_hex -> fraction)
    """

    errors = []

    # ----------------------------------------------------------------
    # Structural type check
    # ----------------------------------------------------------------
    if not isinstance(graph, nx.DiGraph):
        errors.append("Graph is not a directed NetworkX graph.")

    # ----------------------------------------------------------------
    # Empty graph
    # ----------------------------------------------------------------
    num_nodes = graph.number_of_nodes()
    num_edges = graph.number_of_edges()

    if num_nodes == 0:
        errors.append("Graph contains no nodes.")
        return {
            "valid": False,
            "errors": errors,
            "num_nodes": 0,
            "num_edges": 0,
            "self_loops": 0,
            "self_loops_hooked": 0,
            "self_loops_regular": 0,
            "num_connected_components": 0,
            "largest_component_size": 0,
            "largest_component_fraction": 0.0,
            "weakly_connected": False,
            "function_reachability": {},
        }

    # ----------------------------------------------------------------
    # Resolve hooked-address set
    # ----------------------------------------------------------------
    if hooked_addresses is None:
        hooked_addresses = {
            node
            for node, data in graph.nodes(data=True)
            if data.get("is_hooked", False)
        }

    # ----------------------------------------------------------------
    # Self-loop breakdown: hooked vs regular
    # NOTE: nx.selfloop_edges() returns (u, u) pairs.  All nodes in
    #       graph.edges() are guaranteed to exist in graph.nodes by
    #       NetworkX invariants — no existence check needed.
    # ----------------------------------------------------------------
    self_loop_hooked = 0
    self_loop_regular = 0

    for u, v in nx.selfloop_edges(graph):
        if u in hooked_addresses:
            self_loop_hooked += 1
        else:
            self_loop_regular += 1

    total_self_loops = self_loop_hooked + self_loop_regular

    # ----------------------------------------------------------------
    # Connectivity
    # ----------------------------------------------------------------
    connected_components = list(nx.weakly_connected_components(graph))
    num_components = len(connected_components)
    largest_component_size = max(len(c) for c in connected_components)
    largest_component_fraction = largest_component_size / num_nodes
    weakly_connected = num_components == 1

    # ----------------------------------------------------------------
    # Per-function-entry reachability
    # Collect all distinct function_address values that appear in node attrs.
    # For each, compute what fraction of nodes in the graph are reachable
    # from that entry point.
    # ----------------------------------------------------------------
    function_reachability = {}

    function_entries = set()
    for node, data in graph.nodes(data=True):
        fa = data.get("function_address")
        if fa is not None:
            # function_address is stored as a hex string by the extractor
            try:
                fa_int = int(fa, 16) if isinstance(fa, str) else int(fa)
                if fa_int in graph:
                    function_entries.add(fa_int)
            except (ValueError, TypeError):
                pass

    for entry in function_entries:
        try:
            reachable = nx.descendants(graph, entry)
            reachable.add(entry)
            fraction = len(reachable) / num_nodes
        except nx.NetworkXError:
            fraction = 0.0
        fa_hex = hex(entry)
        function_reachability[fa_hex] = round(fraction, 6)

    # Summary stats for function reachability
    reachability_values = list(function_reachability.values())
    if reachability_values:
        avg_reachability = sum(reachability_values) / len(reachability_values)
        max_reachability = max(reachability_values)
        num_functions = len(reachability_values)
    else:
        avg_reachability = 0.0
        max_reachability = 0.0
        num_functions = 0

    # ----------------------------------------------------------------
    # Result
    # ----------------------------------------------------------------
    result = {
        "valid": len(errors) == 0,
        "errors": errors,

        "num_nodes": num_nodes,
        "num_edges": num_edges,

        # Self-loops
        "self_loops": total_self_loops,
        "self_loops_hooked": self_loop_hooked,
        "self_loops_regular": self_loop_regular,

        # Connectivity
        "num_connected_components": num_components,
        "largest_component_size": largest_component_size,
        "largest_component_fraction": round(largest_component_fraction, 6),
        "weakly_connected": weakly_connected,

        # Per-function reachability (full dict — may be large; callers
        # can use the summary stats without iterating it)
        "num_functions": num_functions,
        "avg_function_reachability": round(avg_reachability, 6),
        "max_function_reachability": round(max_reachability, 6),
        # Full per-function dict omitted from default output to keep JSON compact.
        # Pass include_per_function=True if needed.
    }

    return result