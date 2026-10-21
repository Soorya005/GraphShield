import pytest
import copy
import json
import sys
sys.path.insert(0, "src/cfg")
from reducer import compress_cfg

def create_node(addr, func_addr=None, is_hooked=False):
    return {
        "address": hex(addr),
        "function_address": hex(func_addr) if func_addr is not None else None,
        "is_hooked": is_hooked
    }

def create_edge(src, tgt, jumpkind="Ijk_Boring"):
    return {
        "source": src,
        "target": tgt,
        "jumpkind": jumpkind
    }

def build_cfg(nodes, edges, entry_point=None):
    return {
        "entry_point": hex(entry_point) if entry_point is not None else None,
        "nodes": nodes,
        "edges": edges
    }

def test_linear_compression():
    # A(1) -> B(2) -> C(3)
    # A is function entry, C is function entry. B is compressible.
    nodes = [create_node(1, 1), create_node(2, 1), create_node(3, 3)]
    edges = [create_edge(1, 2), create_edge(2, 3)]
    cfg = build_cfg(nodes, edges, entry_point=1)
    
    reduced = compress_cfg(cfg)
    assert len(reduced["nodes"]) == 2
    assert len(reduced["edges"]) == 1
    
    e = reduced["edges"][0]
    assert e["source"] == 1
    assert e["target"] == 3
    assert e["is_compressed"]
    assert e["original_nodes"] == [hex(2)]
    assert len(e["original_edges"]) == 2

def test_function_entry_preserved():
    # A(1) -> B(2) -> C(3) -> D(4)
    # B is function entry for B. Should not compress B.
    nodes = [create_node(1, 1), create_node(2, 2), create_node(3, 1), create_node(4, 4)]
    edges = [create_edge(1, 2), create_edge(2, 3), create_edge(3, 4)]
    cfg = build_cfg(nodes, edges)
    
    reduced = compress_cfg(cfg)
    # B is preserved, C is compressed.
    # Result: A -> B -> D
    assert len(reduced["nodes"]) == 3
    assert hex(3) not in [n["address"] for n in reduced["nodes"]]
    assert hex(2) in [n["address"] for n in reduced["nodes"]]

def test_branch_preserved():
    # A -> B -> C, B -> D
    # B is a branch (out-degree 2).
    nodes = [create_node(1,1), create_node(2,1), create_node(3,1), create_node(4,1)]
    edges = [create_edge(1,2), create_edge(2,3), create_edge(2,4)]
    cfg = build_cfg(nodes, edges)
    reduced = compress_cfg(cfg)
    assert len(reduced["nodes"]) == 4

def test_merge_preserved():
    # A -> C, B -> C, C -> D
    # C is a merge (in-degree 2).
    nodes = [create_node(1,1), create_node(2,2), create_node(3,1), create_node(4,4)]
    edges = [create_edge(1,3), create_edge(2,3), create_edge(3,4)]
    cfg = build_cfg(nodes, edges)
    reduced = compress_cfg(cfg)
    assert len(reduced["nodes"]) == 4

def test_self_loop_preserved():
    # A -> B, B -> B, B -> C
    nodes = [create_node(1,1), create_node(2,1), create_node(3,3)]
    edges = [create_edge(1,2), create_edge(2,2), create_edge(2,3)]
    cfg = build_cfg(nodes, edges)
    reduced = compress_cfg(cfg)
    assert len(reduced["nodes"]) == 3

def test_two_node_mutual_cycle():
    # A -> B, B -> A
    # If A and B are both candidates (no other edges), they should be preserved.
    nodes = [create_node(1,1), create_node(2,1)]
    edges = [create_edge(1,2), create_edge(2,1)]
    cfg = build_cfg(nodes, edges)
    reduced = compress_cfg(cfg)
    assert len(reduced["nodes"]) == 2
    assert len(reduced["edges"]) == 2

def test_three_node_cycle_with_entry():
    # Entry(1) -> A(2) -> B(3) -> C(4) -> A(2)
    nodes = [create_node(1,1), create_node(2,2), create_node(3,2), create_node(4,2)]
    edges = [create_edge(1,2), create_edge(2,3), create_edge(3,4), create_edge(4,2)]
    cfg = build_cfg(nodes, edges, entry_point=1)
    reduced = compress_cfg(cfg)
    # A is function entry, so it is protected.
    # B and C are candidates. Their chain is A -> B -> C -> A.
    # Because start_node == end_node == A, the cycle should be preserved exactly!
    assert len(reduced["nodes"]) == 4
    assert len(reduced["edges"]) == 4

def test_heterogeneous_jumpkind():
    # A -> B (Boring), B -> C (Call)
    nodes = [create_node(1,1), create_node(2,1), create_node(3,3)]
    edges = [create_edge(1,2, "Ijk_Boring"), create_edge(2,3, "Ijk_Call")]
    cfg = build_cfg(nodes, edges)
    reduced = compress_cfg(cfg)
    assert len(reduced["nodes"]) == 3

def test_hooked_preserved():
    # A -> B -> C, B is hooked
    nodes = [create_node(1,1), create_node(2,1, is_hooked=True), create_node(3,3)]
    edges = [create_edge(1,2), create_edge(2,3)]
    cfg = build_cfg(nodes, edges)
    reduced = compress_cfg(cfg)
    assert len(reduced["nodes"]) == 3

def test_disconnected_components():
    # A -> B -> C and X -> Y -> Z
    nodes = [create_node(1,1), create_node(2,1), create_node(3,3),
             create_node(10,10), create_node(11,10), create_node(12,12)]
    edges = [create_edge(1,2), create_edge(2,3),
             create_edge(10,11), create_edge(11,12)]
    cfg = build_cfg(nodes, edges)
    reduced = compress_cfg(cfg)
    # Both B and Y compress
    assert len(reduced["nodes"]) == 4
    assert len(reduced["edges"]) == 2

def test_zero_node():
    cfg = build_cfg([], [])
    reduced = compress_cfg(cfg)
    assert len(reduced["nodes"]) == 0

def test_isolated_node():
    cfg = build_cfg([create_node(1,1)], [])
    reduced = compress_cfg(cfg)
    assert len(reduced["nodes"]) == 1

def test_long_linear_chain():
    # 1 -> 2 -> 3 -> 4 -> 5 -> 6
    nodes = [create_node(i, 1) for i in range(1, 7)]
    # Protect 1 and 6
    nodes[0]["function_address"] = hex(1)
    nodes[5]["function_address"] = hex(6)
    
    edges = [create_edge(i, i+1) for i in range(1, 6)]
    cfg = build_cfg(nodes, edges, entry_point=1)
    
    reduced = compress_cfg(cfg)
    assert len(reduced["nodes"]) == 2
    assert len(reduced["edges"]) == 1
    
    e = reduced["edges"][0]
    assert e["source"] == 1
    assert e["target"] == 6
    assert e["original_nodes"] == [hex(2), hex(3), hex(4), hex(5)]

def test_determinism():
    nodes = [create_node(i, 1) for i in range(1, 6)]
    nodes[0]["function_address"] = hex(1)
    nodes[4]["function_address"] = hex(5)
    edges = [create_edge(i, i+1) for i in range(1, 5)]
    
    cfg = build_cfg(nodes, edges, entry_point=1)
    
    r1 = compress_cfg(cfg)
    r2 = compress_cfg(cfg)
    
    s1 = json.dumps(r1, sort_keys=True)
    s2 = json.dumps(r2, sort_keys=True)
    assert s1 == s2

def test_self_loop_plus_extra_edges():
    """
    Spec item 9: Self-loop plus additional incoming/outgoing edges.
    Node B has a self-loop B->B AND an incoming edge A->B AND an outgoing edge B->C.
    Degree of B: in-degree = 2 (A->B and B->B), out-degree = 2 (B->B and B->C).
    Therefore B must NOT be a compression candidate.
    Also tests a node D that has ONLY a self-loop (D->D): in=1, out=1 from self-loop.
    The self-loop check in reducer must prevent D from being treated as compressible.
    """
    # Topology: A(1)->B(2), B(2)->B(2) [self-loop], B(2)->C(3)
    nodes = [create_node(1, 1), create_node(2, 1), create_node(3, 3)]
    edges = [create_edge(1, 2), create_edge(2, 2), create_edge(2, 3)]
    cfg = build_cfg(nodes, edges, entry_point=1)
    reduced = compress_cfg(cfg)
    # B has in-degree 2 (A->B, B->B) and out-degree 2 (B->B, B->C): must be protected
    assert len(reduced["nodes"]) == 3
    assert hex(2) in [n["address"] for n in reduced["nodes"]]

    # Isolated self-loop only: D(10)->D(10) — in=1, out=1 but is a self-loop
    nodes2 = [create_node(10, 10)]
    edges2 = [create_edge(10, 10)]
    cfg2 = build_cfg(nodes2, edges2)
    reduced2 = compress_cfg(cfg2)
    assert len(reduced2["nodes"]) == 1
    assert len(reduced2["edges"]) == 1  # self-loop edge preserved


def test_provenance_multi_node_chain():
    """
    Spec item 16: Provenance through multi-node compression.
    Chain: A(1) -> B(2) -> C(3) -> D(4) -> E(5)
    A and E are function entries (protected). B, C, D compress to one edge.
    Verify:
      - original_nodes: [hex(2), hex(3), hex(4)]  (in order)
      - original_edges: 4 entries: A->B, B->C, C->D, D->E  (all preserved)
      - Each original_edge has source, target, jumpkind fields
      - Compressed edge source == A, target == E
    """
    nodes = [create_node(i, i if i in (1, 5) else 1) for i in range(1, 6)]
    edges = [create_edge(i, i + 1) for i in range(1, 5)]
    cfg = build_cfg(nodes, edges, entry_point=1)
    reduced = compress_cfg(cfg)

    assert len(reduced["nodes"]) == 2
    assert len(reduced["edges"]) == 1

    e = reduced["edges"][0]
    assert e["is_compressed"] is True
    assert e["source"] == 1
    assert e["target"] == 5

    # original_nodes must be exactly [hex(2), hex(3), hex(4)] in deterministic order
    assert e["original_nodes"] == [hex(2), hex(3), hex(4)]

    # original_edges must contain 4 entries: A->B, B->C, C->D, D->E
    assert len(e["original_edges"]) == 4
    pairs = [(oe["source"], oe["target"]) for oe in e["original_edges"]]
    assert pairs == [(1, 2), (2, 3), (3, 4), (4, 5)]

    # Each original_edge must have source, target, jumpkind
    for oe in e["original_edges"]:
        assert "source" in oe
        assert "target" in oe
        assert "jumpkind" in oe
        assert oe["jumpkind"] == "Ijk_Boring"


def test_large_synthetic_graph():
    # 50,000 nodes, chunks of 10-node chains
    nodes = []
    edges = []
    for i in range(5000):
        base = i * 10
        for j in range(10):
            n = create_node(base + j, base if j == 0 else None)
            nodes.append(n)
            if j < 9:
                edges.append(create_edge(base + j, base + j + 1))
                
    cfg = build_cfg(nodes, edges)
    reduced = compress_cfg(cfg)
    
    # 5000 start nodes, 5000 end nodes? 
    # Actually, base is protected (func entry). 
    # base+1 to base+8 are compressible.
    # base+9 is out-degree 0 (not a candidate because out-degree is 0).
    # So base+1 to base+8 compress.
    assert len(reduced["nodes"]) == 10000
    assert len(reduced["edges"]) == 5000
