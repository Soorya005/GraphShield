"""
Compact CFG 2D layout, top-attended block extraction, and hotspot subgraph builder.
Designed for fast CPU execution (<100ms up to 22k nodes) without altering model math.
"""

from __future__ import annotations

from collections import deque
import math
from typing import Any, Dict, List, Set, Tuple

import numpy as np


def compute_degrees(n_nodes: int, edge_index: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    """Return (in_degree, out_degree) int32 arrays of length n_nodes."""
    if n_nodes == 0 or edge_index.size == 0:
        return np.zeros(n_nodes, dtype=np.int32), np.zeros(n_nodes, dtype=np.int32)
    src = edge_index[0]
    dst = edge_index[1]
    valid = (src >= 0) & (src < n_nodes) & (dst >= 0) & (dst < n_nodes)
    out_deg = np.bincount(src[valid], minlength=n_nodes).astype(np.int32)
    in_deg = np.bincount(dst[valid], minlength=n_nodes).astype(np.int32)
    return in_deg, out_deg


def _bfs_layered_layout(
    node_ids: List[int],
    edges: List[Tuple[int, int]],
    in_deg_full: np.ndarray,
    norm_attn: np.ndarray,
) -> Dict[int, Tuple[float, float]]:
    """Fast deterministic layered layout in [0.04, 0.96]^2, wrapping wide layers."""
    m = len(node_ids)
    if m == 0:
        return {}
    if m == 1:
        return {node_ids[0]: (0.5, 0.5)}

    adj: Dict[int, List[int]] = {u: [] for u in node_ids}
    in_loc: Dict[int, int] = {u: 0 for u in node_ids}
    for u, v in edges:
        if u in adj and v in adj and u != v:
            adj[u].append(v)
            in_loc[v] += 1

    # Seed BFS from local roots (sorted by in-degree then descending attention)
    roots = sorted(node_ids, key=lambda u: (in_loc[u], -float(norm_attn[u]), u))
    depth: Dict[int, int] = {}
    q: deque[int] = deque()

    for r in roots:
        if r in depth:
            continue
        depth[r] = 0
        q.append(r)
        while q:
            u = q.popleft()
            du = depth[u]
            for v in adj[u]:
                if v not in depth:
                    depth[v] = du + 1
                    q.append(v)

    by_layer: Dict[int, List[int]] = {}
    for u in node_ids:
        by_layer.setdefault(depth[u], []).append(u)

    # Expand very wide BFS layers into sub-rows so large CFGs stay readable
    rows: List[List[int]] = []
    max_per_row = max(24, min(140, int(math.sqrt(m) * 1.6)))
    for d in sorted(by_layer):
        layer = sorted(by_layer[d], key=lambda u: (-float(norm_attn[u]), int(in_deg_full[u]), u))
        for start in range(0, len(layer), max_per_row):
            rows.append(layer[start : start + max_per_row])

    n_rows = max(1, len(rows))
    coords: Dict[int, Tuple[float, float]] = {}
    for r_idx, row in enumerate(rows):
        y = 0.5 if n_rows == 1 else 0.05 + 0.90 * (r_idx / (n_rows - 1))
        k = len(row)
        for c_idx, u in enumerate(row):
            x = 0.5 if k == 1 else 0.05 + 0.90 * (c_idx / (k - 1))
            coords[u] = (x, y)
    return coords


def _hotspot_spring_layout(
    node_ids: List[int],
    edges: List[Tuple[int, int]],
    in_deg_full: np.ndarray,
    norm_attn: np.ndarray,
) -> Dict[int, Tuple[float, float]]:
    """Clean local force-directed layout initialized from BFS layers (<=100 nodes)."""
    k = len(node_ids)
    if k <= 2:
        return _bfs_layered_layout(node_ids, edges, in_deg_full, norm_attn)

    init = _bfs_layered_layout(node_ids, edges, in_deg_full, norm_attn)
    idx_of = {u: i for i, u in enumerate(node_ids)}
    pos = np.array([init[u] for u in node_ids], dtype=np.float64)

    undir_edges = [(idx_of[u], idx_of[v]) for u, v in edges if u in idx_of and v in idx_of and u != v]
    area = 0.85 * 0.85
    ideal = math.sqrt(area / k)
    temp = 0.12

    for it in range(35):
        disp = np.zeros_like(pos)
        # Pairwise repulsion (k <= 100, so k^2 <= 10k ops — <1ms in NumPy)
        diff = pos[:, None, :] - pos[None, :, :]
        dist2 = np.sum(diff * diff, axis=-1) + 1e-6
        np.fill_diagonal(dist2, 1.0)
        rep = (ideal * ideal) / dist2
        np.fill_diagonal(rep, 0.0)
        disp += np.sum(diff * rep[:, :, None], axis=1)

        # Edge attraction
        for i, j in undir_edges:
            dvec = pos[i] - pos[j]
            d = math.sqrt(float(dvec[0] * dvec[0] + dvec[1] * dvec[1])) + 1e-6
            f = (d * d) / ideal
            step = (dvec / d) * f * 0.5
            disp[i] -= step
            disp[j] += step

        # Mild vertical bias preserving execution flow order
        for i in range(k):
            disp[i, 1] += (init[node_ids[i]][1] - pos[i, 1]) * 0.15

        norms = np.linalg.norm(disp, axis=1, keepdims=True) + 1e-9
        pos += (disp / norms) * np.minimum(norms, temp * (1.0 - it / 40.0))
        pos = np.clip(pos, 0.05, 0.95)

    # Normalize to [0.06, 0.94]
    lo = pos.min(axis=0)
    hi = pos.max(axis=0)
    span = np.where((hi - lo) > 1e-6, hi - lo, 1.0)
    pos = 0.06 + 0.88 * ((pos - lo) / span)
    return {u: (float(pos[i, 0]), float(pos[i, 1])) for i, u in enumerate(node_ids)}


def build_cfg_explainability(
    *,
    raw_nodes: List[Dict[str, Any]],
    edge_index: np.ndarray,
    mean_attn: np.ndarray,
    top_k_blocks: int = 15,
    max_full_nodes: int = 22000,
    max_full_edges: int = 75000,
    hotspot_target: int = 80,
) -> Dict[str, Any]:
    """Build top-attended blocks, compact full-CFG graph, and hotspot subgraph."""
    n_nodes = int(mean_attn.shape[0])
    in_deg, out_deg = compute_degrees(n_nodes, edge_index)
    max_a = float(mean_attn.max()) if n_nodes > 0 else 1.0
    norm_attn = (mean_attn / max(1e-12, max_a)).astype(np.float32)

    def _node_addr(nid: int) -> str:
        if nid < len(raw_nodes):
            return str(raw_nodes[nid].get("address") or hex(nid))
        return hex(nid)

    def _node_hooked(nid: int) -> bool:
        return bool(raw_nodes[nid].get("is_hooked", False)) if nid < len(raw_nodes) else False

    def _node_func(nid: int) -> str | None:
        if nid < len(raw_nodes):
            fn = raw_nodes[nid].get("function_name")
            return str(fn) if fn else None
        return None

    # 1. Top attended blocks
    order_desc = np.argsort(-mean_attn, kind="mergesort")
    top_blocks: List[Dict[str, Any]] = []
    for nid in order_desc[:top_k_blocks]:
        i = int(nid)
        rn = raw_nodes[i] if i < len(raw_nodes) else {}
        ic = rn.get("instruction_count")
        if ic is None:
            ic = len(rn.get("mnemonics") or [])
        top_blocks.append(
            {
                "node_id": i,
                "address": _node_addr(i),
                "attention": round(float(mean_attn[i]), 6),
                "norm_attention": round(float(norm_attn[i]), 4),
                "instruction_count": int(ic),
                "size_bytes": int(rn.get("size") or 0),
                "in_degree": int(in_deg[i]),
                "out_degree": int(out_deg[i]),
                "is_hooked": _node_hooked(i),
                "function_name": _node_func(i),
            }
        )

    # Undirected adjacency for hotspot expansion
    undir: List[List[int]] = [[] for _ in range(n_nodes)]
    all_edges: List[Tuple[int, int]] = []
    if edge_index.size > 0:
        for u_raw, v_raw in edge_index.T:
            u, v = int(u_raw), int(v_raw)
            if 0 <= u < n_nodes and 0 <= v < n_nodes:
                all_edges.append((u, v))
                if u != v:
                    undir[u].append(v)
                    undir[v].append(u)

    # 2. Hotspot subgraph (~60-100 nodes around top-attended blocks)
    hotspot_limit = min(n_nodes, max(60, min(100, hotspot_target)))
    hotspot_set: Set[int] = set()
    hq: deque[int] = deque()
    for nid in order_desc[: min(10, n_nodes)]:
        i = int(nid)
        if i not in hotspot_set:
            hotspot_set.add(i)
            hq.append(i)
    while hq and len(hotspot_set) < hotspot_limit:
        u = hq.popleft()
        nbrs = sorted(undir[u], key=lambda v: -float(norm_attn[v]))
        for v in nbrs:
            if v not in hotspot_set:
                hotspot_set.add(v)
                hq.append(v)
                if len(hotspot_set) >= hotspot_limit:
                    break
    if len(hotspot_set) < hotspot_limit:
        for nid in order_desc:
            i = int(nid)
            if i not in hotspot_set:
                hotspot_set.add(i)
                if len(hotspot_set) >= hotspot_limit:
                    break

    hotspot_ids = sorted(hotspot_set)
    hotspot_edges = [(u, v) for u, v in all_edges if u in hotspot_set and v in hotspot_set]
    hotspot_coords = _hotspot_spring_layout(hotspot_ids, hotspot_edges, in_deg, norm_attn)

    # 3. Full CFG (soft cap at max_full_nodes)
    truncated = n_nodes > max_full_nodes
    if not truncated:
        full_ids = list(range(n_nodes))
    else:
        kept: Set[int] = set(hotspot_ids)
        for nid in order_desc[:200]:
            i = int(nid)
            kept.add(i)
            for v in undir[i]:
                kept.add(v)
                if len(kept) >= max_full_nodes // 2:
                    break
            if len(kept) >= max_full_nodes // 2:
                break
        for i in range(n_nodes):
            if _node_hooked(i) and len(kept) < int(max_full_nodes * 0.65):
                kept.add(i)
        if len(kept) < max_full_nodes:
            stride = max(1, n_nodes // max(1, max_full_nodes - len(kept)))
            for i in range(0, n_nodes, stride):
                kept.add(i)
                if len(kept) >= max_full_nodes:
                    break
        full_ids = sorted(kept)

    full_set = set(full_ids)
    full_edges = [(u, v) for u, v in all_edges if u in full_set and v in full_set]
    if len(full_edges) > max_full_edges:
        full_edges.sort(key=lambda uv: -(float(norm_attn[uv[0]]) + float(norm_attn[uv[1]])))
        full_edges = full_edges[:max_full_edges]

    full_coords = _bfs_layered_layout(full_ids, full_edges, in_deg, norm_attn)

    def _pack_nodes(ids: List[int], coords: Dict[int, Tuple[float, float]]) -> List[List[Any]]:
        out: List[List[Any]] = []
        for i in ids:
            cx, cy = coords[i]
            out.append([i, round(cx, 4), round(cy, 4), round(float(norm_attn[i]), 4), 1 if _node_hooked(i) else 0])
        return out

    api_names = {
        str(i): fn
        for i in full_ids
        if (fn := _node_func(i)) is not None
    }
    node_addrs = {str(i): _node_addr(i) for i in full_ids}

    return {
        "top_attended_blocks": top_blocks,
        "cfg_graph": {
            "total_nodes": n_nodes,
            "total_edges": len(all_edges),
            "truncated": truncated,
            "full": {
                "nodes": _pack_nodes(full_ids, full_coords),
                "edges": [[u, v] for u, v in full_edges],
            },
            "hotspot": {
                "nodes": _pack_nodes(hotspot_ids, hotspot_coords),
                "edges": [[u, v] for u, v in hotspot_edges],
            },
            "addrs": node_addrs,
            "api_names": api_names,
        },
        "in_deg": in_deg,
        "out_deg": out_deg,
        "norm_attn": norm_attn,
    }
