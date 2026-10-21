"""
GraphShield Phase 2 — Provenance Verifier.

Provides rigorous structural verification of a reduced CFG against its
original CFG. Verifies every compressed edge's provenance by reading
the stored original_nodes and original_edges and checking them against
the actual original CFG — not merely counting nodes.

Public interface:
    verify_reduction(orig_cfg, red_cfg) -> VerificationResult

VerificationResult.ok  is True only if ALL checks pass.
VerificationResult.issues  is a list of human-readable failure strings.
VerificationResult.stats   is a dict of counts for reporting.
"""

from __future__ import annotations

import collections
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any


# ── Address normalisation ─────────────────────────────────────────────────────

def _parse(a: Any) -> int | str:
    """Normalise a node/edge address to int (or str if unparseable)."""
    if isinstance(a, int):
        return a
    try:
        return int(a, 16)
    except (ValueError, TypeError):
        return str(a)


# ── Graph helpers ─────────────────────────────────────────────────────────────

def _build_edge_set(cfg: dict) -> set[tuple]:
    """
    Return a frozenset of (src_int, tgt_int, jumpkind) tuples for all edges
    in the given CFG dict.  Used for provenance edge-existence checks.
    """
    result = set()
    for e in cfg.get("edges", []):
        result.add((_parse(e["source"]), _parse(e["target"]), e.get("jumpkind")))
    return result


def _build_node_set(cfg: dict) -> set:
    return {_parse(n["address"]) for n in cfg.get("nodes", [])}


def _union_find_components(cfg: dict) -> int:
    """Return number of weakly-connected components (union-find)."""
    nodes = cfg.get("nodes", [])
    edges = cfg.get("edges", [])
    if not nodes:
        return 0
    parent = {_parse(n["address"]): _parse(n["address"]) for n in nodes}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    for e in edges:
        s, t = _parse(e["source"]), _parse(e["target"])
        if s in parent and t in parent:
            union(s, t)
    return len({find(_parse(n["address"])) for n in nodes})


def _tarjan_sccs(node_addrs: set, out_adj: dict[Any, list]) -> list[list]:
    """
    Iterative Tarjan SCC.  Returns list of SCCs (each a list of node keys).
    out_adj maps node_addr -> list of edge dicts, each with a "target" key.
    Matches the reducer's own implementation so verification uses the same logic.
    """
    index_counter = [0]
    stack: list = []
    lowlink: dict = {}
    index: dict = {}
    on_stack: dict = {}
    sccs: list[list] = []

    for node in node_addrs:
        if node in index:
            continue
        call_stack = [(node, iter(out_adj.get(node, [])))]
        index[node] = index_counter[0]
        lowlink[node] = index_counter[0]
        index_counter[0] += 1
        stack.append(node)
        on_stack[node] = True

        while call_stack:
            v, neighbors = call_stack[-1]
            try:
                e_dict = next(neighbors)
                w = _parse(e_dict["target"])   # <-- extract from edge dict
                if w not in index:
                    index[w] = index_counter[0]
                    lowlink[w] = index_counter[0]
                    index_counter[0] += 1
                    stack.append(w)
                    on_stack[w] = True
                    call_stack.append((w, iter(out_adj.get(w, []))))
                elif on_stack.get(w, False):
                    lowlink[v] = min(lowlink[v], index[w])
            except StopIteration:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    lowlink[parent] = min(lowlink[parent], lowlink[v])
                if lowlink[v] == index[v]:
                    scc: list = []
                    while True:
                        w = stack.pop()
                        on_stack[w] = False
                        scc.append(w)
                        if w == v:
                            break
                    sccs.append(scc)
    return sccs


def _cycle_node_set(cfg: dict) -> set:
    """
    Return the set of node addresses (as ints) that belong to non-trivial SCCs
    (size >= 2) or are self-looping singletons.
    Mirrors the reducer's protection logic exactly.
    """
    nodes = cfg.get("nodes", [])
    edges = cfg.get("edges", [])

    node_addrs = {_parse(n["address"]) for n in nodes}
    # Build out_adj as int->list[{"target": int}] so _tarjan_sccs can parse correctly
    out_adj: dict = {a: [] for a in node_addrs}
    for e in edges:
        s = _parse(e["source"])
        t = _parse(e["target"])
        if s in out_adj:
            out_adj[s].append({"target": t})

    sccs = _tarjan_sccs(node_addrs, out_adj)
    cycle_nodes: set = set()
    for scc in sccs:
        if len(scc) >= 2:
            cycle_nodes.update(scc)
        elif len(scc) == 1:
            v = scc[0]
            for e_dict in out_adj.get(v, []):
                if _parse(e_dict["target"]) == v:
                    cycle_nodes.add(v)
                    break
    return cycle_nodes


def _protected_nodes(cfg: dict) -> set:
    """
    Return the set of node addresses that the reducer should protect.
    Matches the reducer logic precisely.
    """
    nodes = cfg.get("nodes", [])
    edges = cfg.get("edges", [])
    entry_point = cfg.get("entry_point")

    try:
        entry_addr = (
            int(entry_point, 16)
            if isinstance(entry_point, str)
            else int(entry_point)
        )
    except (ValueError, TypeError):
        entry_addr = None

    in_d: dict[Any, int] = collections.Counter()
    out_d: dict[Any, int] = collections.Counter()
    for e in edges:
        out_d[_parse(e["source"])] += 1
        in_d[_parse(e["target"])] += 1

    cycle_set = _cycle_node_set(cfg)

    protected: set = set()
    if entry_addr is not None:
        protected.add(entry_addr)

    for n in nodes:
        addr = _parse(n["address"])
        fa = n.get("function_address")
        if fa is not None and _parse(fa) == addr:
            protected.add(addr)
        if n.get("is_hooked", False):
            protected.add(addr)
        if in_d.get(addr, 0) != 1 or out_d.get(addr, 0) != 1:
            protected.add(addr)
        if addr in cycle_set:
            protected.add(addr)

    return protected


# ── Result dataclass ──────────────────────────────────────────────────────────

@dataclass
class VerificationResult:
    ok: bool = True
    issues: list[str] = field(default_factory=list)
    stats: dict = field(default_factory=dict)

    def fail(self, msg: str) -> None:
        self.ok = False
        self.issues.append(msg)


# ── Main verifier ─────────────────────────────────────────────────────────────

def verify_reduction(orig_cfg: dict, red_cfg: dict) -> VerificationResult:
    """
    Verify that red_cfg is a valid Protected-Chain-Compressed reduction of
    orig_cfg.

    Checks (in order):
      1.  Structural validity of the reduced graph.
      2.  No protected node was removed.
      3.  No SCC cycle was destroyed.
      4.  Connected-component count is unchanged.
      5.  Every compressed edge's provenance is internally consistent and
          references edges / nodes that actually exist in the original CFG.
      6.  No malformed edge references exist in the reduced graph.
      7.  Determinism: reducing orig_cfg a second time produces an identical
          serialisation.

    Does NOT assert that entry-reachability fractions are numerically identical
    (compression changes node denominators; fraction changes are expected).

    Args:
        orig_cfg:  Parsed original CFG JSON dict (NOT modified).
        red_cfg:   Parsed reduced CFG JSON dict (NOT modified).

    Returns:
        VerificationResult with ok=True iff all checks pass.
    """
    result = VerificationResult()

    orig_nodes = orig_cfg.get("nodes", [])
    red_nodes  = red_cfg.get("nodes", [])
    orig_edges = orig_cfg.get("edges", [])
    red_edges  = red_cfg.get("edges", [])

    orig_node_set = _build_node_set(orig_cfg)
    red_node_set  = _build_node_set(red_cfg)
    orig_edge_set = _build_edge_set(orig_cfg)

    # ── Track stats ──────────────────────────────────────────────────────────
    result.stats["orig_nodes"]    = len(orig_nodes)
    result.stats["red_nodes"]     = len(red_nodes)
    result.stats["orig_edges"]    = len(orig_edges)
    result.stats["red_edges"]     = len(red_edges)
    result.stats["prov_checked"]  = 0
    result.stats["prov_failures"] = 0

    # ── 1. Structural validity of the reduced graph ──────────────────────────
    # Every edge endpoint must reference a node that exists in the reduced graph.
    red_addrs_all = {_parse(n["address"]) for n in red_nodes}
    for e in red_edges:
        if e.get("is_compressed"):
            continue   # compressed edges may reference removed intermediates
        s = _parse(e["source"])
        t = _parse(e["target"])
        if s not in red_addrs_all:
            result.fail(
                f"STRUCTURAL: non-compressed edge {s}->{t} has source {s} "
                f"not in reduced node set"
            )
        if t not in red_addrs_all:
            result.fail(
                f"STRUCTURAL: non-compressed edge {s}->{t} has target {t} "
                f"not in reduced node set"
            )

    # ── 2. No protected node was removed ────────────────────────────────────
    protected = _protected_nodes(orig_cfg)
    removed   = orig_node_set - red_node_set
    for addr in sorted(removed):
        if addr in protected:
            result.fail(
                f"PROTECTED_NODE_REMOVED: node {hex(addr) if isinstance(addr, int) else addr} "
                f"is protected but was removed from the reduced graph"
            )

    # ── 3. No SCC cycle was destroyed ───────────────────────────────────────
    # A cycle is "destroyed" only if at least one of its nodes was removed.
    # (We do not re-run full cycle enumeration here for performance reasons;
    # instead we check that no removed node belonged to a non-trivial SCC.)
    orig_cycle_nodes = _cycle_node_set(orig_cfg)
    for addr in removed:
        if addr in orig_cycle_nodes:
            result.fail(
                f"CYCLE_DESTROYED: node {hex(addr) if isinstance(addr, int) else addr} "
                f"is part of a structural SCC/cycle but was removed"
            )

    # ── 4. Connected-component count unchanged ───────────────────────────────
    orig_cc = _union_find_components(orig_cfg)
    red_cc  = _union_find_components(red_cfg)
    result.stats["orig_cc"] = orig_cc
    result.stats["red_cc"]  = red_cc
    if orig_cc != red_cc:
        result.fail(
            f"CC_CHANGED: connected components changed from {orig_cc} to {red_cc}"
        )

    # ── 5. Provenance correctness ────────────────────────────────────────────
    for e in red_edges:
        if not e.get("is_compressed", False):
            continue

        result.stats["prov_checked"] += 1
        s_key = f"{e['source']}->{e['target']}"
        prov_ok = True

        # 5a. Fields exist
        if "original_nodes" not in e or e["original_nodes"] is None:
            result.fail(f"PROV[{s_key}]: missing original_nodes")
            result.stats["prov_failures"] += 1
            prov_ok = False
            continue

        if "original_edges" not in e or e["original_edges"] is None:
            result.fail(f"PROV[{s_key}]: missing original_edges")
            result.stats["prov_failures"] += 1
            prov_ok = False
            continue

        onodes = e["original_nodes"]
        oedges = e["original_edges"]

        # 5b. Non-empty
        if len(onodes) == 0:
            result.fail(f"PROV[{s_key}]: original_nodes is empty")
            prov_ok = False

        # 5c. Edge count = len(original_nodes) + 1
        expected_edge_count = len(onodes) + 1
        if len(oedges) != expected_edge_count:
            result.fail(
                f"PROV[{s_key}]: original_edges count mismatch — "
                f"expected {expected_edge_count} (nodes+1), got {len(oedges)}"
            )
            prov_ok = False

        # 5d. Each original_node must have been in the ORIGINAL CFG
        for n_addr_raw in onodes:
            n_addr = _parse(n_addr_raw)
            if n_addr not in orig_node_set:
                result.fail(
                    f"PROV[{s_key}]: original_node {n_addr_raw} "
                    f"does not exist in the original CFG"
                )
                prov_ok = False

        # 5e. Each original_edge must have source/target/jumpkind fields
        for i, oe in enumerate(oedges):
            for field_name in ("source", "target", "jumpkind"):
                if field_name not in oe:
                    result.fail(
                        f"PROV[{s_key}]: original_edges[{i}] missing field '{field_name}'"
                    )
                    prov_ok = False

        # 5f. Each original_edge must actually exist in the original CFG edge set
        for i, oe in enumerate(oedges):
            oe_src = _parse(oe.get("source"))
            oe_tgt = _parse(oe.get("target"))
            oe_jk  = oe.get("jumpkind")
            if (oe_src, oe_tgt, oe_jk) not in orig_edge_set:
                result.fail(
                    f"PROV[{s_key}]: original_edges[{i}] "
                    f"({oe_src}->{oe_tgt}, {oe_jk}) "
                    f"does not exist in the original CFG"
                )
                prov_ok = False

        # 5g. Consecutive node pairs in original_edges must form a valid path
        #     Each edge[i].target must equal edge[i+1].source
        for i in range(len(oedges) - 1):
            tgt_i  = _parse(oedges[i].get("target"))
            src_i1 = _parse(oedges[i + 1].get("source"))
            if tgt_i != src_i1:
                result.fail(
                    f"PROV[{s_key}]: original_edges path broken between index {i} and {i+1}: "
                    f"edge[{i}].target={tgt_i} != edge[{i+1}].source={src_i1}"
                )
                prov_ok = False

        # 5h. First original_edge source == compressed edge source
        if oedges:
            first_src = _parse(oedges[0].get("source"))
            ce_src    = _parse(e["source"])
            if first_src != ce_src:
                result.fail(
                    f"PROV[{s_key}]: first original_edge source {first_src} "
                    f"!= compressed edge source {ce_src}"
                )
                prov_ok = False

        # 5i. Last original_edge target == compressed edge target
        if oedges:
            last_tgt = _parse(oedges[-1].get("target"))
            ce_tgt   = _parse(e["target"])
            if last_tgt != ce_tgt:
                result.fail(
                    f"PROV[{s_key}]: last original_edge target {last_tgt} "
                    f"!= compressed edge target {ce_tgt}"
                )
                prov_ok = False

        # 5j. All original_edges must be Ijk_Boring (compression policy)
        for i, oe in enumerate(oedges):
            if oe.get("jumpkind") != "Ijk_Boring":
                result.fail(
                    f"PROV[{s_key}]: original_edges[{i}] jumpkind is "
                    f"'{oe.get('jumpkind')}', expected 'Ijk_Boring'"
                )
                prov_ok = False

        # 5k. original_nodes sequence must match inner nodes of the path
        #     Inner nodes: oedges[0].target, oedges[1].target, …, oedges[-2].target
        if len(oedges) >= 2:
            inner_from_edges = [_parse(oedges[i]["target"]) for i in range(len(oedges) - 1)]
            inner_from_onodes = [_parse(na) for na in onodes]
            if inner_from_edges != inner_from_onodes:
                result.fail(
                    f"PROV[{s_key}]: original_nodes sequence {inner_from_onodes} "
                    f"does not match inner path nodes derived from original_edges "
                    f"{inner_from_edges}"
                )
                prov_ok = False

        # 5l. original_nodes must not include protected nodes
        for n_addr_raw in onodes:
            n_addr = _parse(n_addr_raw)
            if n_addr in protected:
                result.fail(
                    f"PROV[{s_key}]: original_nodes contains protected node "
                    f"{n_addr_raw} — protected nodes must not be compressed"
                )
                prov_ok = False

        if not prov_ok:
            result.stats["prov_failures"] += 1

    # ── 6. No malformed edge references in reduced graph ────────────────────
    # Compressed edges: their source and target must exist in the reduced graph
    for e in red_edges:
        if not e.get("is_compressed"):
            continue
        s = _parse(e["source"])
        t = _parse(e["target"])
        if s not in red_addrs_all:
            result.fail(
                f"MALFORMED_EDGE: compressed edge {s}->{t} source {s} "
                f"not in reduced node set"
            )
        if t not in red_addrs_all:
            result.fail(
                f"MALFORMED_EDGE: compressed edge {s}->{t} target {t} "
                f"not in reduced node set"
            )

    # ── 7. Determinism ───────────────────────────────────────────────────────
    # Verify that compress_cfg is deterministic (two fresh runs are identical).
    # We do NOT compare red_cfg against compress_cfg(orig_cfg) here because
    # the caller may pass a tampered red_cfg for negative-case testing.
    try:
        import sys, os
        sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
        from reducer import compress_cfg
        red_a = compress_cfg(orig_cfg)
        red_b = compress_cfg(orig_cfg)
        s_a   = json.dumps(red_a, sort_keys=True, ensure_ascii=False)
        s_b   = json.dumps(red_b, sort_keys=True, ensure_ascii=False)
        if s_a != s_b:
            result.fail(
                "DETERMINISM: two runs of compress_cfg on the same input produced "
                "different outputs"
            )
    except ImportError:
        result.stats["determinism_skipped"] = True

    return result
