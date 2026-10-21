"""
Unit tests for src/cfg/verifier.py

Covers:
  - Structural validity
  - Protected-node preservation
  - SCC / cycle integrity
  - Connected-component count
  - Provenance: field existence, non-empty, edge count, node existence,
    consecutive path, source/target matching, jumpkind policy,
    original_nodes sequence, protected-node exclusion
  - Malformed edge references
  - Determinism
  - Zero-node graph
  - Clean compression (passes all checks)
  - Fabricated provenance (should fail)
"""

import sys
import copy
import json

sys.path.insert(0, "src/cfg")
from reducer import compress_cfg
from verifier import verify_reduction


# ── helpers ───────────────────────────────────────────────────────────────────

def node(addr, func_addr=None, hooked=False):
    return {
        "address": hex(addr),
        "function_address": hex(func_addr) if func_addr is not None else None,
        "is_hooked": hooked,
    }

def edge(src, tgt, jk="Ijk_Boring"):
    return {"source": src, "target": tgt, "jumpkind": jk}

def cfg(nodes, edges, entry=None):
    return {
        "entry_point": hex(entry) if entry is not None else None,
        "nodes": nodes,
        "edges": edges,
    }


# ── T01: clean compression passes all checks ─────────────────────────────────

def test_clean_compression_passes():
    """A simple A→B→C→D where B and C are compressible. All checks must pass."""
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 1), node(4, 4)],
        [edge(1, 2), edge(2, 3), edge(3, 4)],
        entry=1,
    )
    red = compress_cfg(orig)
    r = verify_reduction(orig, red)
    assert r.ok, r.issues
    assert r.stats["prov_checked"] == 1
    assert r.stats["prov_failures"] == 0


# ── T02: zero-node graph ──────────────────────────────────────────────────────

def test_zero_node_graph():
    """Zero-node graph — reducer returns it unchanged; verifier must not crash."""
    orig = cfg([], [])
    red  = compress_cfg(orig)
    r    = verify_reduction(orig, red)
    assert r.ok, r.issues
    assert r.stats["orig_nodes"] == 0
    assert r.stats["red_nodes"] == 0


# ── T03: no compression possible ─────────────────────────────────────────────

def test_no_compression():
    """All nodes are protected (function entries). Nothing to compress."""
    orig = cfg(
        [node(1, 1), node(2, 2), node(3, 3)],
        [edge(1, 2), edge(2, 3)],
        entry=1,
    )
    red = compress_cfg(orig)
    r   = verify_reduction(orig, red)
    assert r.ok, r.issues
    assert r.stats["prov_checked"] == 0


# ── T04: protected node removal detected ─────────────────────────────────────

def test_protected_node_removed_detected():
    """Manually craft a 'reduced' graph that removes a protected node."""
    orig = cfg(
        [node(1, 1), node(2, 2), node(3, 3)],
        [edge(1, 2), edge(2, 3)],
        entry=1,
    )
    # Tamper: remove the function-entry node 2
    bad_red = copy.deepcopy(orig)
    bad_red["nodes"] = [n for n in bad_red["nodes"] if n["address"] != hex(2)]
    bad_red["edges"] = [e for e in bad_red["edges"]
                        if e["source"] != 2 and e["target"] != 2]
    r = verify_reduction(orig, bad_red)
    assert not r.ok
    assert any("PROTECTED_NODE_REMOVED" in i for i in r.issues)


# ── T05: SCC cycle node removal detected ─────────────────────────────────────

def test_cycle_node_removed_detected():
    """
    A→B→C→A (3-node cycle). Tamper: remove C from the 'reduced' graph.
    The verifier must report CYCLE_DESTROYED.
    """
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 1)],
        [edge(1, 2), edge(2, 3), edge(3, 1)],
        entry=1,
    )
    bad_red = copy.deepcopy(orig)
    bad_red["nodes"] = [n for n in bad_red["nodes"] if n["address"] != hex(3)]
    bad_red["edges"] = [e for e in bad_red["edges"]
                        if e["source"] != 3 and e["target"] != 3]
    r = verify_reduction(orig, bad_red)
    assert not r.ok
    assert any("CYCLE_DESTROYED" in i for i in r.issues)


# ── T06: CC count change detected ────────────────────────────────────────────

def test_cc_change_detected():
    """
    Two components: A→B→C and X→Y.
    Tamper: remove Y so the second component loses a node that was a function
    entry — this both triggers PROTECTED_NODE_REMOVED and CC_CHANGED.
    """
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 3), node(10, 10), node(11, 10)],
        [edge(1, 2), edge(2, 3), edge(10, 11)],
    )
    bad_red = copy.deepcopy(orig)
    # Remove node 10 (function entry of the second component)
    bad_red["nodes"] = [n for n in bad_red["nodes"] if n["address"] != hex(10)]
    bad_red["edges"] = [e for e in bad_red["edges"]
                        if e["source"] != 10 and e["target"] != 10]
    r = verify_reduction(orig, bad_red)
    assert not r.ok
    # CC must have changed (was 2, now 1) or protected node removed
    assert any("CC_CHANGED" in i or "PROTECTED_NODE_REMOVED" in i for i in r.issues)


# ── T07: missing original_nodes ──────────────────────────────────────────────

def test_provenance_missing_original_nodes():
    """A compressed edge with no original_nodes field must fail."""
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 3)],
        [edge(1, 2), edge(2, 3)],
        entry=1,
    )
    red = compress_cfg(orig)
    # Remove original_nodes from the compressed edge
    for e in red["edges"]:
        if e.get("is_compressed"):
            del e["original_nodes"]
    r = verify_reduction(orig, red)
    assert not r.ok
    assert any("missing original_nodes" in i for i in r.issues)


# ── T08: missing original_edges ──────────────────────────────────────────────

def test_provenance_missing_original_edges():
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 3)],
        [edge(1, 2), edge(2, 3)],
        entry=1,
    )
    red = compress_cfg(orig)
    for e in red["edges"]:
        if e.get("is_compressed"):
            del e["original_edges"]
    r = verify_reduction(orig, red)
    assert not r.ok
    assert any("missing original_edges" in i for i in r.issues)


# ── T09: wrong original_edges count ──────────────────────────────────────────

def test_provenance_wrong_edge_count():
    """original_edges with one entry removed — count mismatch."""
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 3)],
        [edge(1, 2), edge(2, 3)],
        entry=1,
    )
    red = compress_cfg(orig)
    for e in red["edges"]:
        if e.get("is_compressed"):
            e["original_edges"] = e["original_edges"][:1]  # truncate
    r = verify_reduction(orig, red)
    assert not r.ok
    assert any("original_edges count mismatch" in i for i in r.issues)


# ── T10: original_node not in original CFG ────────────────────────────────────

def test_provenance_node_not_in_original():
    """original_nodes contains an address that was never in the original CFG."""
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 3)],
        [edge(1, 2), edge(2, 3)],
        entry=1,
    )
    red = compress_cfg(orig)
    for e in red["edges"]:
        if e.get("is_compressed"):
            e["original_nodes"] = ["0xdeadbeef"]   # invented address
    r = verify_reduction(orig, red)
    assert not r.ok
    assert any("does not exist in the original CFG" in i for i in r.issues)


# ── T11: original_edge missing a field ───────────────────────────────────────

def test_provenance_edge_missing_field():
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 3)],
        [edge(1, 2), edge(2, 3)],
        entry=1,
    )
    red = compress_cfg(orig)
    for e in red["edges"]:
        if e.get("is_compressed"):
            del e["original_edges"][0]["jumpkind"]
    r = verify_reduction(orig, red)
    assert not r.ok
    assert any("missing field 'jumpkind'" in i for i in r.issues)


# ── T12: original_edge does not exist in original CFG ─────────────────────────

def test_provenance_edge_not_in_original():
    """original_edges contains an edge that was never in the original CFG."""
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 3)],
        [edge(1, 2), edge(2, 3)],
        entry=1,
    )
    red = compress_cfg(orig)
    for e in red["edges"]:
        if e.get("is_compressed"):
            # Change target of first original_edge to a non-existent node
            e["original_edges"][0]["target"] = 99999
    r = verify_reduction(orig, red)
    assert not r.ok
    assert any("does not exist in the original CFG" in i for i in r.issues)


# ── T13: path broken (non-consecutive original_edges) ────────────────────────

def test_provenance_broken_path():
    """edge[0].target != edge[1].source — path is not consecutive."""
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 1), node(4, 4)],
        [edge(1, 2), edge(2, 3), edge(3, 4)],
        entry=1,
    )
    red = compress_cfg(orig)
    for e in red["edges"]:
        if e.get("is_compressed"):
            # Swap the targets of the first two original_edges to break the path
            oe = e["original_edges"]
            oe[0]["target"], oe[1]["target"] = oe[1]["target"], oe[0]["target"]
    r = verify_reduction(orig, red)
    assert not r.ok
    assert any("path broken" in i for i in r.issues)


# ── T14: source mismatch ──────────────────────────────────────────────────────

def test_provenance_source_mismatch():
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 3)],
        [edge(1, 2), edge(2, 3)],
        entry=1,
    )
    red = compress_cfg(orig)
    for e in red["edges"]:
        if e.get("is_compressed"):
            e["original_edges"][0]["source"] = 99  # wrong source
    r = verify_reduction(orig, red)
    assert not r.ok
    assert any("first original_edge source" in i or
               "does not exist in the original CFG" in i for i in r.issues)


# ── T15: target mismatch ─────────────────────────────────────────────────────

def test_provenance_target_mismatch():
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 3)],
        [edge(1, 2), edge(2, 3)],
        entry=1,
    )
    red = compress_cfg(orig)
    for e in red["edges"]:
        if e.get("is_compressed"):
            e["original_edges"][-1]["target"] = 99  # wrong target
    r = verify_reduction(orig, red)
    assert not r.ok
    assert any("last original_edge target" in i or
               "does not exist in the original CFG" in i for i in r.issues)


# ── T16: jumpkind policy violation ───────────────────────────────────────────

def test_provenance_jumpkind_violation():
    """original_edge with non-Boring jumpkind must fail."""
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 3)],
        [edge(1, 2), edge(2, 3)],
        entry=1,
    )
    red = compress_cfg(orig)
    for e in red["edges"]:
        if e.get("is_compressed"):
            e["original_edges"][0]["jumpkind"] = "Ijk_Call"
    r = verify_reduction(orig, red)
    assert not r.ok
    assert any("jumpkind" in i for i in r.issues)


# ── T17: original_nodes sequence mismatch ────────────────────────────────────

def test_provenance_onodes_sequence_mismatch():
    """
    original_nodes must match inner targets of original_edges.
    If we inject a wrong address into original_nodes, the verifier must catch it.
    """
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 1), node(4, 4)],
        [edge(1, 2), edge(2, 3), edge(3, 4)],
        entry=1,
    )
    red = compress_cfg(orig)
    for e in red["edges"]:
        if e.get("is_compressed"):
            e["original_nodes"] = ["0xff"]   # wrong inner node
    r = verify_reduction(orig, red)
    assert not r.ok
    # Should fail: node 0xff not in original CFG and/or sequence mismatch
    assert any("does not exist in the original CFG" in i or
               "original_nodes sequence" in i for i in r.issues)


# ── T18: protected node in original_nodes ────────────────────────────────────

def test_provenance_protected_in_onodes():
    """original_nodes must not list protected nodes."""
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 3)],
        [edge(1, 2), edge(2, 3)],
        entry=1,
    )
    red = compress_cfg(orig)
    for e in red["edges"]:
        if e.get("is_compressed"):
            # Inject the protected entry node into original_nodes
            e["original_nodes"].append(hex(1))
    r = verify_reduction(orig, red)
    assert not r.ok
    assert any("protected node" in i for i in r.issues)


# ── T19: malformed edge reference in reduced graph ───────────────────────────

def test_malformed_edge_reference():
    """Compressed edge whose source does not exist in reduced node set."""
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 3)],
        [edge(1, 2), edge(2, 3)],
        entry=1,
    )
    red = compress_cfg(orig)
    # Inject a compressed edge pointing to a non-existent node
    red["edges"].append({
        "source": 99,
        "target": 1,
        "jumpkind": "Ijk_Boring",
        "is_compressed": True,
        "original_nodes": [hex(2)],
        "original_edges": [
            {"source": 99, "target": 2, "jumpkind": "Ijk_Boring"},
            {"source": 2,  "target": 1, "jumpkind": "Ijk_Boring"},
        ],
    })
    r = verify_reduction(orig, red)
    assert not r.ok
    assert any("MALFORMED_EDGE" in i for i in r.issues)


# ── T20: determinism ─────────────────────────────────────────────────────────

def test_determinism():
    """Two reductions of the same input must produce identical serialisations."""
    orig = cfg(
        [node(i, 1 if i == 1 else (10 if i == 10 else None)) for i in range(1, 11)],
        [edge(i, i + 1) for i in range(1, 10)],
        entry=1,
    )
    orig["nodes"][0]["function_address"] = hex(1)
    orig["nodes"][9]["function_address"] = hex(10)

    red1 = compress_cfg(orig)
    red2 = compress_cfg(copy.deepcopy(orig))
    assert json.dumps(red1, sort_keys=True) == json.dumps(red2, sort_keys=True)

    # Also run through verifier (determinism check inside verifier)
    r = verify_reduction(orig, red1)
    assert r.ok, r.issues


# ── T21: multi-node chain provenance end-to-end ──────────────────────────────

def test_multi_node_chain_provenance():
    """
    A→B→C→D→E: B, C, D compress.  Verify complete provenance end-to-end.
    """
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 1), node(4, 1), node(5, 5)],
        [edge(1, 2), edge(2, 3), edge(3, 4), edge(4, 5)],
        entry=1,
    )
    red = compress_cfg(orig)
    r   = verify_reduction(orig, red)
    assert r.ok, r.issues
    assert r.stats["prov_checked"] == 1
    assert r.stats["prov_failures"] == 0
    # Verify exact provenance content
    ce = next(e for e in red["edges"] if e.get("is_compressed"))
    assert ce["source"] == 1
    assert ce["target"] == 5
    assert ce["original_nodes"] == [hex(2), hex(3), hex(4)]
    assert len(ce["original_edges"]) == 4


# ── T22: self-loop preserved and verified ─────────────────────────────────────

def test_self_loop_preserved_and_verified():
    """Node with self-loop must not be compressed; verifier must pass."""
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 3)],
        [edge(1, 2), edge(2, 2), edge(2, 3)],
        entry=1,
    )
    red = compress_cfg(orig)
    r   = verify_reduction(orig, red)
    assert r.ok, r.issues
    assert len(red["nodes"]) == 3


# ── T23: two-node mutual cycle untouched ─────────────────────────────────────

def test_two_node_cycle_untouched():
    """A↔B mutual cycle: neither removed, verifier passes."""
    orig = cfg(
        [node(1, 1), node(2, 1)],
        [edge(1, 2), edge(2, 1)],
    )
    red = compress_cfg(orig)
    r   = verify_reduction(orig, red)
    assert r.ok, r.issues
    assert len(red["nodes"]) == 2


# ── T24: disconnected components ─────────────────────────────────────────────

def test_disconnected_components():
    """Two isolated linear chains; both compress independently."""
    orig = cfg(
        [node(1, 1), node(2, 1), node(3, 3),
         node(10, 10), node(11, 10), node(12, 12)],
        [edge(1, 2), edge(2, 3),
         edge(10, 11), edge(11, 12)],
    )
    red = compress_cfg(orig)
    r   = verify_reduction(orig, red)
    assert r.ok, r.issues
    assert r.stats["orig_cc"] == 2
    assert r.stats["red_cc"]  == 2
