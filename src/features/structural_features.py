"""
GraphShield Phase 3 -- Structural Node Feature Extraction
==========================================================

Computes 12 topology-based float32 features for every node in a ParsedGraph.

Feature index layout (0-indexed):
  0  in_degree_log           = log1p(in_degree)
  1  out_degree_log          = log1p(out_degree)
  2  total_degree_log        = log1p(in_degree + out_degree)
  3  is_branch               = float(out_degree > 1)
  4  is_merge                = float(in_degree > 1)
  5  is_leaf                 = float(out_degree == 0)
  6  is_cfg_entry            = float(node.address == cfg.entry_point)
  7  is_func_entry           = float(node.address == node.function_address)
  8  is_hooked               = float(node.is_hooked)
  9  has_self_loop           = float(node has self-loop edge)
  10 size_log                = log1p(node.size)
  11 instruction_count_log   = log1p(node.instruction_count)

All values are float32.  No normalization is applied here; that is deferred
to any model-specific preprocessing step so both experimental arms (original
CFGs and reduced CFGs) receive identically scaled raw features.
"""

from __future__ import annotations

import numpy as np
from typing import Optional

from .cfg_parser import ParsedGraph

# Number of structural features produced per node.
N_STRUCTURAL = 12


def compute_structural_features(graph: ParsedGraph) -> np.ndarray:
    """
    Compute structural feature matrix for all nodes in *graph*.

    Parameters
    ----------
    graph : ParsedGraph
        A parsed CFG (original or reduced).

    Returns
    -------
    np.ndarray, shape (N, 12), dtype float32
        One row per node, in node-list order (matching graph.addr_to_idx).
        Returns shape (0, 12) for zero-node graphs.

    Notes
    -----
    - Self-loops are counted correctly: a self-loop contributes 1 to both
      in_degree and out_degree for that node (matching standard graph convention
      and agreeing with the verifier's SCC/cycle checks).
    - Features are intentionally un-normalized at this stage to preserve
      identical semantics across both experimental arms.
    """
    N = graph.N
    feats = np.zeros((N, N_STRUCTURAL), dtype=np.float32)

    if N == 0:
        return feats  # (0, 12) -- valid empty matrix

    # ------------------------------------------------------------------ #
    # Degree computation from edge_index                                  #
    # ------------------------------------------------------------------ #
    in_deg  = np.zeros(N, dtype=np.int64)
    out_deg = np.zeros(N, dtype=np.int64)
    self_loop = np.zeros(N, dtype=np.bool_)

    for src_idx, tgt_idx in graph.edge_index:
        out_deg[src_idx] += 1
        in_deg[tgt_idx]  += 1
        if src_idx == tgt_idx:
            self_loop[src_idx] = True

    total_deg = in_deg + out_deg

    # ------------------------------------------------------------------ #
    # Node-level indicators                                               #
    # ------------------------------------------------------------------ #
    is_branch    = (out_deg > 1).astype(np.float32)
    is_merge     = (in_deg  > 1).astype(np.float32)
    is_leaf      = (out_deg == 0).astype(np.float32)

    cfg_entry_int: Optional[int] = graph.entry_point
    is_cfg_entry = np.zeros(N, dtype=np.float32)
    if cfg_entry_int is not None:
        for i, node in enumerate(graph.nodes):
            if node.address == cfg_entry_int:
                is_cfg_entry[i] = 1.0

    is_func_entry = np.zeros(N, dtype=np.float32)
    for i, node in enumerate(graph.nodes):
        if (node.function_address is not None
                and node.address == node.function_address):
            is_func_entry[i] = 1.0

    is_hooked = np.array(
        [float(node.is_hooked) for node in graph.nodes], dtype=np.float32
    )

    # ------------------------------------------------------------------ #
    # Assemble feature matrix                                             #
    # ------------------------------------------------------------------ #
    feats[:, 0]  = np.log1p(in_deg).astype(np.float32)
    feats[:, 1]  = np.log1p(out_deg).astype(np.float32)
    feats[:, 2]  = np.log1p(total_deg).astype(np.float32)
    feats[:, 3]  = is_branch
    feats[:, 4]  = is_merge
    feats[:, 5]  = is_leaf
    feats[:, 6]  = is_cfg_entry
    feats[:, 7]  = is_func_entry
    feats[:, 8]  = is_hooked
    feats[:, 9]  = self_loop.astype(np.float32)
    feats[:, 10] = np.log1p(
        [node.size for node in graph.nodes]
    ).astype(np.float32)
    feats[:, 11] = np.log1p(
        [node.instruction_count for node in graph.nodes]
    ).astype(np.float32)

    return feats
