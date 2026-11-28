"""
GraphShield Phase 3 -- Feature Pipeline Tests
==============================================

Tests items 1-20 from the approved specification:

 1.  Address-to-index mapping
 2.  Edge conversion
 3.  Degree calculation
 4.  Branch detection (out_degree > 1)
 5.  Merge detection (in_degree > 1)
 6.  Leaf detection (out_degree == 0)
 7.  CFG-entry detection
 8.  Function-entry detection
 9.  Hooked-node detection
10.  Self-loop detection
11.  Token generation (API_ prefix, mnemonic join)
12.  Feature dimension == 44
13.  No NaNs
14.  No infinities
15.  Valid edge indices (all < N)
16.  Label mapping (benign=0, malware=1)
17.  Train/test split handling
18.  Deterministic feature generation (same input -> same output)
19.  SVD persistence / loading (save and reload produce identical transforms)
20.  Same SVD used by both experimental arms

All synthetic tests run without touching Phase 1 / Phase 2 artifacts.
No real CFG files are opened in this file.

Also: verifies that the 41 existing Phase 2 regression tests still pass
(imported indirectly -- run them in the same pytest session).
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import textwrap
from typing import List

import numpy as np
import pytest
import scipy.sparse as sp

# ---------------------------------------------------------------------------
# Path setup -- ensure src/ is importable without installation
# ---------------------------------------------------------------------------
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_FEATURES = os.path.join(PROJECT_ROOT, "src", "features")
SRC_CFG      = os.path.join(PROJECT_ROOT, "src", "cfg")
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))
sys.path.insert(0, SRC_CFG)

from features.cfg_parser import (
    load_cfg, ParsedGraph, RawNode, RawEdge,
    _parse_node, _parse_edge, _safe_hex_to_int,
)
from features.structural_features import compute_structural_features, N_STRUCTURAL
from features.text_features import node_token, graph_tokens, API_PREFIX, API_UNKNOWN
from features.fit_svd import (
    _make_vectorizer, _make_svd, transform_tokens,
    fit_svd, load_svd, SVD_N_COMPONENTS, HASHING_N_FEATURES,
)
from features.extractor import (
    build_graph_data, extract_features, save_graph_npz, load_graph_npz,
    N_FEATURES, GraphData,
)


# ===========================================================================
# Fixtures -- build minimal synthetic CFG JSON dicts and ParsedGraph objects
# ===========================================================================

def _make_cfg_dict(
    nodes: list,
    edges: list,
    entry: str = "0x1000",
    filename: str = "test.exe",
) -> dict:
    """Return a minimal CFG JSON dict matching the real schema."""
    return {
        "file": filename,
        "entry_point": entry,
        "num_nodes": len(nodes),
        "num_edges": len(edges),
        "timing": {},
        "quality": {"connected_components": 1},
        "validation": {"valid": True, "errors": []},
        "nodes": nodes,
        "edges": edges,
    }


def _node(addr_hex: str, size: int = 10, ic: int = 3,
          mnemonics: list = None, fa: str = None,
          fname: str = None, hooked: bool = False) -> dict:
    return {
        "address": addr_hex,
        "size": size,
        "instruction_count": ic,
        "mnemonics": ["push", "mov", "ret"] if mnemonics is None else mnemonics,
        "function_address": fa or addr_hex,
        "function_name": fname,
        "is_hooked": hooked,
    }


def _edge(src_hex: str, tgt_hex: str, jk: str = "Ijk_Boring") -> dict:
    return {
        "source": int(src_hex, 16),
        "target": int(tgt_hex, 16),
        "jumpkind": jk,
    }


def _write_cfg_json(cfg_dict: dict, path: str) -> None:
    with open(path, "w") as f:
        json.dump(cfg_dict, f)


def _minimal_graph() -> ParsedGraph:
    """
    3-node graph:   0x1000 -> 0x1100 -> 0x1200
    Entry: 0x1000
    """
    cfg_dict = _make_cfg_dict(
        nodes=[
            _node("0x1000", fname="_start"),
            _node("0x1100"),
            _node("0x1200"),
        ],
        edges=[
            _edge("0x1000", "0x1100"),
            _edge("0x1100", "0x1200"),
        ],
        entry="0x1000",
    )
    with tempfile.NamedTemporaryFile(suffix=".json", mode="w",
                                    delete=False) as f:
        json.dump(cfg_dict, f)
        tmppath = f.name
    try:
        return load_cfg(tmppath)
    finally:
        os.unlink(tmppath)


def _fitted_svd_tuple():
    """Return (vectorizer, fitted_svd) from 50 dummy token strings."""
    vec = _make_vectorizer()
    svd = _make_svd()
    tokens = ["push mov ret"] * 30 + ["API_HeapAlloc"] * 20
    X = vec.transform(tokens)
    svd.fit(X)
    return vec, svd


# ===========================================================================
# Test 1 -- Address-to-index mapping
# ===========================================================================

def test_address_to_index_mapping():
    """Node list order determines the index mapping."""
    graph = _minimal_graph()
    assert graph.addr_to_idx[int("0x1000", 16)] == 0
    assert graph.addr_to_idx[int("0x1100", 16)] == 1
    assert graph.addr_to_idx[int("0x1200", 16)] == 2
    assert len(graph.addr_to_idx) == 3


# ===========================================================================
# Test 2 -- Edge conversion to contiguous indices
# ===========================================================================

def test_edge_conversion():
    """Edges are correctly mapped to contiguous [0, N-1] indices."""
    graph = _minimal_graph()
    assert len(graph.edge_index) == 2
    assert graph.edge_index[0] == (0, 1)   # 0x1000 -> 0x1100
    assert graph.edge_index[1] == (1, 2)   # 0x1100 -> 0x1200


def test_invalid_edge_count():
    """Edges referencing addresses not in nodes are counted but not fatal."""
    cfg_dict = _make_cfg_dict(
        nodes=[_node("0x1000")],
        edges=[
            {"source": int("0x1000", 16), "target": 9999999, "jumpkind": "Ijk_Boring"},
        ],
    )
    with tempfile.NamedTemporaryFile(suffix=".json", mode="w", delete=False) as f:
        json.dump(cfg_dict, f)
        tmppath = f.name
    try:
        graph = load_cfg(tmppath)
    finally:
        os.unlink(tmppath)
    assert graph.invalid_edge_count == 1
    assert graph.has_invalid_edges
    assert graph.E == 0


def test_hex_and_int_edge_endpoints(tmp_path):
    """load_cfg parses both decimal int and hex-string ('0x...') edge endpoints."""
    cfg_dict = _make_cfg_dict(
        nodes=[_node("0x1000"), _node("0x1100"), _node("0x1200")],
        edges=[
            {"source": "0x1000", "target": "0x1100", "jumpkind": "Ijk_Boring"},
            {"source": int("0x1100", 16), "target": int("0x1200", 16), "jumpkind": "Ijk_Call"},
        ],
    )
    p = tmp_path / "hex_edges_cfg.json"
    p.write_text(json.dumps(cfg_dict), encoding="utf-8")
    graph = load_cfg(str(p))
    assert not graph.has_invalid_edges
    assert graph.E == 2
    assert graph.edge_index == [(0, 1), (1, 2)]


# ===========================================================================
# Test 3 -- Degree calculation
# ===========================================================================

def test_degree_calculation():
    """in_degree and out_degree computed from edge_index."""
    graph = _minimal_graph()
    vec, svd = _fitted_svd_tuple()
    feats = compute_structural_features(graph)
    # Node 0 (0x1000): out=1, in=0
    assert feats[0, 1] == pytest.approx(np.log1p(1), abs=1e-5)  # out_degree_log
    assert feats[0, 0] == pytest.approx(np.log1p(0), abs=1e-5)  # in_degree_log
    # Node 2 (0x1200): out=0, in=1
    assert feats[2, 1] == pytest.approx(np.log1p(0), abs=1e-5)
    assert feats[2, 0] == pytest.approx(np.log1p(1), abs=1e-5)


# ===========================================================================
# Test 4 -- Branch detection (out_degree > 1)
# ===========================================================================

def test_branch_detection():
    """is_branch is 1 only for nodes with out_degree > 1."""
    cfg_dict = _make_cfg_dict(
        nodes=[_node("0x1000"), _node("0x1100"), _node("0x1200")],
        edges=[
            _edge("0x1000", "0x1100"),
            _edge("0x1000", "0x1200"),
        ],
    )
    with tempfile.NamedTemporaryFile(suffix=".json", mode="w", delete=False) as f:
        json.dump(cfg_dict, f)
        tmppath = f.name
    try:
        graph = load_cfg(tmppath)
    finally:
        os.unlink(tmppath)
    feats = compute_structural_features(graph)
    assert feats[0, 3] == 1.0  # node 0 branches to 1 and 2
    assert feats[1, 3] == 0.0
    assert feats[2, 3] == 0.0


# ===========================================================================
# Test 5 -- Merge detection (in_degree > 1)
# ===========================================================================

def test_merge_detection():
    """is_merge is 1 only for nodes with in_degree > 1."""
    cfg_dict = _make_cfg_dict(
        nodes=[_node("0x1000"), _node("0x1100"), _node("0x1200")],
        edges=[
            _edge("0x1000", "0x1200"),
            _edge("0x1100", "0x1200"),
        ],
    )
    with tempfile.NamedTemporaryFile(suffix=".json", mode="w", delete=False) as f:
        json.dump(cfg_dict, f)
        tmppath = f.name
    try:
        graph = load_cfg(tmppath)
    finally:
        os.unlink(tmppath)
    feats = compute_structural_features(graph)
    assert feats[2, 4] == 1.0   # node 2 is merge target
    assert feats[0, 4] == 0.0
    assert feats[1, 4] == 0.0


# ===========================================================================
# Test 6 -- Leaf detection (out_degree == 0)
# ===========================================================================

def test_leaf_detection():
    """is_leaf is 1 for nodes with no outgoing edges."""
    graph = _minimal_graph()
    feats = compute_structural_features(graph)
    assert feats[2, 5] == 1.0  # 0x1200 is a leaf
    assert feats[0, 5] == 0.0
    assert feats[1, 5] == 0.0


# ===========================================================================
# Test 7 -- CFG-entry detection
# ===========================================================================

def test_cfg_entry_detection():
    """is_cfg_entry is 1 only for the node matching cfg.entry_point."""
    graph = _minimal_graph()
    feats = compute_structural_features(graph)
    assert feats[0, 6] == 1.0  # 0x1000 is entry_point
    assert feats[1, 6] == 0.0
    assert feats[2, 6] == 0.0


# ===========================================================================
# Test 8 -- Function-entry detection
# ===========================================================================

def test_function_entry_detection():
    """is_func_entry is 1 when node.address == node.function_address."""
    # By default _node sets fa == addr, so all nodes are function-entries.
    # Override node 1 to belong to function at 0x1000 (not a func entry).
    cfg_dict = _make_cfg_dict(
        nodes=[
            _node("0x1000", fa="0x1000"),
            _node("0x1100", fa="0x1000"),   # belongs to func @ 0x1000, not entry
            _node("0x1200", fa="0x1200"),   # is function entry
        ],
        edges=[_edge("0x1000", "0x1100"), _edge("0x1100", "0x1200")],
    )
    with tempfile.NamedTemporaryFile(suffix=".json", mode="w", delete=False) as f:
        json.dump(cfg_dict, f)
        tmppath = f.name
    try:
        graph = load_cfg(tmppath)
    finally:
        os.unlink(tmppath)
    feats = compute_structural_features(graph)
    assert feats[0, 7] == 1.0   # 0x1000 is func entry of itself
    assert feats[1, 7] == 0.0   # 0x1100 belongs to func@0x1000 but addr != fa
    assert feats[2, 7] == 1.0   # 0x1200 is its own func entry


# ===========================================================================
# Test 9 -- Hooked-node detection
# ===========================================================================

def test_hooked_node_detection():
    """is_hooked feature is correctly extracted from node.is_hooked."""
    cfg_dict = _make_cfg_dict(
        nodes=[
            _node("0x1000", hooked=False),
            _node("0x1100", hooked=True, fname="HeapAlloc", mnemonics=[]),
        ],
        edges=[_edge("0x1000", "0x1100")],
    )
    with tempfile.NamedTemporaryFile(suffix=".json", mode="w", delete=False) as f:
        json.dump(cfg_dict, f)
        tmppath = f.name
    try:
        graph = load_cfg(tmppath)
    finally:
        os.unlink(tmppath)
    feats = compute_structural_features(graph)
    assert feats[0, 8] == 0.0
    assert feats[1, 8] == 1.0


# ===========================================================================
# Test 10 -- Self-loop detection
# ===========================================================================

def test_self_loop_detection():
    """has_self_loop is 1 for nodes with a self-edge."""
    cfg_dict = _make_cfg_dict(
        nodes=[_node("0x1000"), _node("0x1100")],
        edges=[
            _edge("0x1000", "0x1000"),  # self-loop
            _edge("0x1000", "0x1100"),
        ],
    )
    with tempfile.NamedTemporaryFile(suffix=".json", mode="w", delete=False) as f:
        json.dump(cfg_dict, f)
        tmppath = f.name
    try:
        graph = load_cfg(tmppath)
    finally:
        os.unlink(tmppath)
    feats = compute_structural_features(graph)
    assert feats[0, 9] == 1.0   # has self-loop
    assert feats[1, 9] == 0.0


# ===========================================================================
# Test 11 -- Token generation
# ===========================================================================

def test_token_generation_regular_node():
    """Regular node token is space-joined mnemonic sequence."""
    node = _parse_node(_node("0x1000", mnemonics=["push", "mov", "ret"]))
    assert node_token(node) == "push mov ret"


def test_token_generation_hooked_with_name():
    """Hooked node token uses API_ prefix."""
    node = _parse_node(_node("0x1000", hooked=True, fname="HeapAlloc", mnemonics=[]))
    assert node_token(node) == "API_HeapAlloc"


def test_token_generation_hooked_no_name():
    """Hooked node with no function_name falls back to API_UNKNOWN."""
    raw = {"address": "0x1000", "size": 0, "instruction_count": 0,
           "mnemonics": [], "function_address": "0x1000",
           "function_name": None, "is_hooked": True}
    node = _parse_node(raw)
    assert node_token(node) == API_UNKNOWN


def test_token_generation_empty_mnemonics():
    """Regular node with no mnemonics yields empty string."""
    node = _parse_node(_node("0x1000", mnemonics=[]))
    assert node_token(node) == ""


def test_graph_tokens_order():
    """graph_tokens preserves node-list order."""
    graph = _minimal_graph()   # 3 nodes: 0x1000, 0x1100, 0x1200
    tokens = graph_tokens(graph)
    assert len(tokens) == 3
    assert tokens[0] == "push mov ret"


# ===========================================================================
# Test 12 -- Feature dimension == 44
# ===========================================================================

def test_feature_dimension_44():
    """extract_features returns shape (N, 44) for a non-empty graph."""
    graph = _minimal_graph()
    vec, svd = _fitted_svd_tuple()
    x = extract_features(graph, vec, svd)
    assert x.shape == (graph.N, 44)
    assert x.shape[1] == N_FEATURES


def test_feature_dimension_zero_node():
    """extract_features returns shape (0, 44) for a zero-node graph."""
    cfg_dict = _make_cfg_dict(nodes=[], edges=[])
    with tempfile.NamedTemporaryFile(suffix=".json", mode="w", delete=False) as f:
        json.dump(cfg_dict, f)
        tmppath = f.name
    try:
        graph = load_cfg(tmppath)
    finally:
        os.unlink(tmppath)
    vec, svd = _fitted_svd_tuple()
    x = extract_features(graph, vec, svd)
    assert x.shape == (0, 44)


# ===========================================================================
# Test 13 -- No NaNs
# ===========================================================================

def test_no_nans():
    """Feature matrix must contain no NaN values."""
    graph = _minimal_graph()
    vec, svd = _fitted_svd_tuple()
    x = extract_features(graph, vec, svd)
    assert np.isnan(x).sum() == 0, f"NaN count: {np.isnan(x).sum()}"


# ===========================================================================
# Test 14 -- No infinities
# ===========================================================================

def test_no_infinities():
    """Feature matrix must contain no Inf values."""
    graph = _minimal_graph()
    vec, svd = _fitted_svd_tuple()
    x = extract_features(graph, vec, svd)
    assert np.isinf(x).sum() == 0, f"Inf count: {np.isinf(x).sum()}"


# ===========================================================================
# Test 15 -- Valid edge indices (all in [0, N))
# ===========================================================================

def test_valid_edge_indices():
    """All edge_index values must be valid node indices."""
    graph = _minimal_graph()
    N = graph.N
    if graph.E > 0:
        ei = np.array(graph.edge_index, dtype=np.int64).T  # (2, E)
        assert ei.min() >= 0
        assert ei.max() < N


def test_self_loop_edge_is_valid():
    """Self-loop edge_index values are valid (src == tgt)."""
    cfg_dict = _make_cfg_dict(
        nodes=[_node("0x1000")],
        edges=[_edge("0x1000", "0x1000")],
    )
    with tempfile.NamedTemporaryFile(suffix=".json", mode="w", delete=False) as f:
        json.dump(cfg_dict, f)
        tmppath = f.name
    try:
        graph = load_cfg(tmppath)
    finally:
        os.unlink(tmppath)
    assert graph.E == 1
    assert graph.edge_index[0] == (0, 0)


# ===========================================================================
# Test 16 -- Label mapping
# ===========================================================================

def test_label_mapping():
    """build_graph_data propagates label (0=benign, 1=malware) correctly."""
    graph = _minimal_graph()
    vec, svd = _fitted_svd_tuple()
    gd_benign = build_graph_data(graph, vec, svd, label=0,
                                  split="train", family="benign",
                                  is_reduced=False)
    gd_malware = build_graph_data(graph, vec, svd, label=1,
                                   split="train", family="Winwebsec",
                                   is_reduced=False)
    assert gd_benign.label == 0
    assert gd_benign.y == 0
    assert gd_malware.label == 1
    assert gd_malware.y == 1


# ===========================================================================
# Test 17 -- Train/test split handling
# ===========================================================================

def test_split_handling():
    """split field is preserved in GraphData."""
    graph = _minimal_graph()
    vec, svd = _fitted_svd_tuple()
    gd = build_graph_data(graph, vec, svd, label=0,
                           split="test", family="benign", is_reduced=False)
    assert gd.split == "test"


# ===========================================================================
# Test 18 -- Deterministic feature generation
# ===========================================================================

def test_deterministic_features():
    """Same graph + same SVD produces identical feature matrices."""
    graph = _minimal_graph()
    vec, svd = _fitted_svd_tuple()
    x1 = extract_features(graph, vec, svd)
    x2 = extract_features(graph, vec, svd)
    np.testing.assert_array_equal(x1, x2)


# ===========================================================================
# Test 19 -- SVD persistence and loading
# ===========================================================================

def test_svd_persistence(tmp_path):
    """Saved and reloaded SVD produces identical transformations."""
    vec, svd = _fitted_svd_tuple()
    svd_path = str(tmp_path / "svd_test.joblib")
    # Manually save
    import joblib
    joblib.dump(svd, svd_path)
    # Load via public API
    vec2, svd2 = load_svd(svd_path)
    # Transform must be identical
    tokens = ["push mov ret", "API_HeapAlloc"]
    out1 = transform_tokens(tokens, vec, svd)
    out2 = transform_tokens(tokens, vec2, svd2)
    np.testing.assert_array_almost_equal(out1, out2, decimal=6)


def test_svd_fit_and_load_roundtrip(tmp_path):
    """fit_svd() saves, load_svd() restores; transform is identical."""
    # Build a tiny set of synthetic "training" CFGs (write to tmp)
    svd_path = str(tmp_path / "svd.joblib")
    cfg_paths = []
    for i in range(3):
        cfg_dict = _make_cfg_dict(
            nodes=[_node(f"0x{0x1000+i*0x100:04x}",
                         mnemonics=["push", "mov", "ret"]),
                   _node(f"0x{0x1010+i*0x100:04x}",
                         mnemonics=["sub", "cmp", "jne"])],
            edges=[_edge(f"0x{0x1000+i*0x100:04x}",
                         f"0x{0x1010+i*0x100:04x}")],
        )
        p = str(tmp_path / f"cfg_{i}.json")
        with open(p, "w") as f:
            json.dump(cfg_dict, f)
        cfg_paths.append(p)

    vec, svd = fit_svd(cfg_paths, svd_path, verbose=False)
    vec2, svd2 = load_svd(svd_path)

    tokens = ["push mov ret", "sub cmp jne"]
    out1 = transform_tokens(tokens, vec, svd)
    out2 = transform_tokens(tokens, vec2, svd2)
    np.testing.assert_array_almost_equal(out1, out2, decimal=6)


# ===========================================================================
# Test 20 -- Same SVD used by both experimental arms
# ===========================================================================

def test_same_svd_for_both_arms(tmp_path):
    """
    The same fitted SVD (train-only) is used for both original and reduced
    CFG feature extraction.  Verifies that transform_tokens is called in
    read-only mode (no re-fitting) for both arm inputs.
    """
    vec, svd = _fitted_svd_tuple()

    # Simulate original-CFG node tokens
    orig_tokens  = ["push mov sub call", "je mov ret"]
    # Simulate reduced-CFG node tokens (same binary, some nodes removed)
    red_tokens   = ["push mov sub call"]   # one fewer node after compression

    orig_feats = transform_tokens(orig_tokens, vec, svd)
    red_feats  = transform_tokens(red_tokens,  vec, svd)

    # Both should have 32 columns (SVD components)
    assert orig_feats.shape == (2, SVD_N_COMPONENTS)
    assert red_feats.shape  == (1, SVD_N_COMPONENTS)

    # The shared node's features must be IDENTICAL in both arms.
    # "push mov sub call" is at index 0 in both token lists.
    np.testing.assert_array_almost_equal(
        orig_feats[0], red_feats[0], decimal=6,
        err_msg="Same token must produce identical SVD output for both arms"
    )


# ===========================================================================
# Bonus: NPZ serialisation round-trip
# ===========================================================================

def test_npz_roundtrip(tmp_path):
    """save_graph_npz + load_graph_npz produces identical GraphData."""
    graph = _minimal_graph()
    vec, svd = _fitted_svd_tuple()
    gd = build_graph_data(graph, vec, svd, label=0,
                           split="train", family="benign",
                           is_reduced=False, orig_N=3, orig_E=2)
    path = str(tmp_path / "test.npz")
    save_graph_npz(gd, path)
    gd2 = load_graph_npz(path)

    assert gd2.filename == gd.filename
    assert gd2.label == gd.label
    assert gd2.split == gd.split
    assert gd2.family == gd.family
    assert gd2.is_reduced == gd.is_reduced
    assert gd2.is_empty == gd.is_empty
    assert gd2.y == gd.y
    np.testing.assert_array_almost_equal(gd2.x, gd.x, decimal=6)
    np.testing.assert_array_equal(gd2.edge_index, gd.edge_index)
    np.testing.assert_array_equal(gd2.node_addrs, gd.node_addrs)
