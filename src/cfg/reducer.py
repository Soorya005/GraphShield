"""
GraphShield Phase 2 — Protected Chain Compression.

Implements cycle-safe, jumpkind-safe, provenance-preserving CFG compression.

CYCLE SAFETY: Uses Tarjan's SCC algorithm to identify all nodes participating
in non-trivial strongly-connected components (size >= 2). Such nodes are
unconditionally protected — even if they have in-degree=1 and out-degree=1 —
because they are part of a structural cycle.

JUMPKIND SAFETY: Only Ijk_Boring edges are compressed.

COMPRESSION: Deterministic maximal-chain discovery. A chain is walked from its
head (first candidate whose predecessor is non-candidate) to the first
non-candidate tail. Full provenance is attached to every compressed edge.
"""
import copy


# ── Tarjan's SCC (iterative to avoid Python recursion limit) ─────────────────

def _tarjan_sccs(node_addrs, out_edges_int):
    """
    Compute strongly connected components using Tarjan's algorithm (iterative).
    Returns a set of node addresses that belong to non-trivial SCCs (size >= 2),
    i.e., nodes that are in a cycle with at least one other node.
    """
    index_counter = [0]
    stack = []
    lowlink = {}
    index = {}
    on_stack = {}
    sccs = []

    def strongconnect(v):
        index[v] = index_counter[0]
        lowlink[v] = index_counter[0]
        index_counter[0] += 1
        stack.append(v)
        on_stack[v] = True

        for e in out_edges_int.get(v, []):
            w = _parse_addr_internal(e["target"])
            if w not in index:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif on_stack.get(w, False):
                lowlink[v] = min(lowlink[v], index[w])

        if lowlink[v] == index[v]:
            scc = []
            while True:
                w = stack.pop()
                on_stack[w] = False
                scc.append(w)
                if w == v:
                    break
            sccs.append(scc)

    # Iterative DFS to avoid Python recursion limit on large graphs
    for node in node_addrs:
        if node not in index:
            # Iterative Tarjan using explicit call stack
            call_stack = [(node, iter(out_edges_int.get(node, [])))]
            index[node] = index_counter[0]
            lowlink[node] = index_counter[0]
            index_counter[0] += 1
            stack.append(node)
            on_stack[node] = True

            while call_stack:
                v, neighbors = call_stack[-1]
                try:
                    e = next(neighbors)
                    w = _parse_addr_internal(e["target"])
                    if w not in index:
                        index[w] = index_counter[0]
                        lowlink[w] = index_counter[0]
                        index_counter[0] += 1
                        stack.append(w)
                        on_stack[w] = True
                        call_stack.append((w, iter(out_edges_int.get(w, []))))
                    elif on_stack.get(w, False):
                        lowlink[v] = min(lowlink[v], index[w])
                except StopIteration:
                    call_stack.pop()
                    if call_stack:
                        parent = call_stack[-1][0]
                        lowlink[parent] = min(lowlink[parent], lowlink[v])
                    if lowlink[v] == index[v]:
                        scc = []
                        while True:
                            w = stack.pop()
                            on_stack[w] = False
                            scc.append(w)
                            if w == v:
                                break
                        sccs.append(scc)

    # Return all nodes that are in non-trivial SCCs (cycles)
    cycle_nodes = set()
    for scc in sccs:
        if len(scc) >= 2:
            cycle_nodes.update(scc)
        elif len(scc) == 1:
            # A single-node SCC with a self-loop is also a cycle
            v = scc[0]
            for e in out_edges_int.get(v, []):
                if _parse_addr_internal(e["target"]) == v:
                    cycle_nodes.add(v)
                    break
    return cycle_nodes


def _parse_addr_internal(a):
    if isinstance(a, int):
        return a
    try:
        return int(a, 16)
    except (ValueError, TypeError):
        return str(a)


# ── Main public interface ─────────────────────────────────────────────────────

def compress_cfg(cfg_data):
    """
    Implements Protected Chain Compression on a CFG JSON dictionary.

    Returns a NEW dictionary with the compressed graph.
    Does NOT modify the original dictionary.

    Protection rules (a node is NOT compressible if it is):
      - CFG entry node
      - Function-entry node (address == function_address)
      - Hooked node (is_hooked == True)
      - Branch node (out-degree >= 2)
      - Merge/join node (in-degree >= 2)
      - Isolated node (in-degree == 0 or out-degree == 0)
      - Part of a non-trivial SCC (i.e., on any structural cycle), detected by
        Tarjan's SCC algorithm — this covers all multi-node back-edge cycles
        that are invisible to simple degree checks.

    Compression rule:
      - Only Ijk_Boring edges are compressed (both incoming AND outgoing).
      - Maximal chains are discovered deterministically (sorted addresses).
      - Every compressed edge carries full provenance: original_nodes (ordered
        list of removed addresses) and original_edges (ordered list of
        {source, target, jumpkind} dicts for all spanned edges).
    """
    cfg = copy.deepcopy(cfg_data)

    nodes = cfg.get("nodes", [])
    edges = cfg.get("edges", [])
    entry_point = cfg.get("entry_point")

    if not nodes:
        return cfg  # Zero-node graph — safe no-op

    # ── Parse entry point ────────────────────────────────────────────────────
    try:
        entry_addr = (
            int(entry_point, 16)
            if isinstance(entry_point, str)
            else int(entry_point)
        )
    except (ValueError, TypeError):
        entry_addr = None

    # ── Normalize all addresses to int internally ────────────────────────────
    parse_addr = _parse_addr_internal

    in_edges_int = {}
    out_edges_int = {}
    node_by_int = {}

    for n in nodes:
        addr = parse_addr(n["address"])
        node_by_int[addr] = n
        in_edges_int[addr] = []
        out_edges_int[addr] = []

    for e in edges:
        src = parse_addr(e["source"])
        tgt = parse_addr(e["target"])
        if src in out_edges_int:
            out_edges_int[src].append(e)
        if tgt in in_edges_int:
            in_edges_int[tgt].append(e)

    # ── Identify cycle nodes via Tarjan's SCC ────────────────────────────────
    cycle_node_set = _tarjan_sccs(set(node_by_int.keys()), out_edges_int)

    # ── Identify protected nodes ─────────────────────────────────────────────
    protected = set()

    if entry_addr is not None:
        protected.add(entry_addr)

    for addr, n in node_by_int.items():
        # Function entry: node's own address matches its function_address
        func_addr = n.get("function_address")
        if func_addr is not None:
            if parse_addr(func_addr) == addr:
                protected.add(addr)

        # Hooked node
        if n.get("is_hooked", False):
            protected.add(addr)

        # Degree constraints (branch, merge, isolated)
        in_d = len(in_edges_int[addr])
        out_d = len(out_edges_int[addr])
        if in_d != 1 or out_d != 1:
            protected.add(addr)

        # SCC cycle membership — unconditionally protect
        if addr in cycle_node_set:
            protected.add(addr)

    # ── Identify compression candidates ─────────────────────────────────────
    candidates = set()
    for addr in node_by_int:
        if addr in protected:
            continue

        in_edge  = in_edges_int[addr][0]
        out_edge = out_edges_int[addr][0]

        # Both incident edges must be Ijk_Boring
        if (in_edge.get("jumpkind") == "Ijk_Boring"
                and out_edge.get("jumpkind") == "Ijk_Boring"):
            # Redundant self-loop guard (already caught by SCC, but be explicit)
            if (parse_addr(in_edge["source"]) == addr
                    or parse_addr(out_edge["target"]) == addr):
                continue
            candidates.add(addr)

    # ── Deterministic maximal-chain discovery ────────────────────────────────
    # A chain head is a candidate whose predecessor is NOT a candidate.
    chain_heads = []
    for addr in sorted(candidates):
        pred = parse_addr(in_edges_int[addr][0]["source"])
        if pred not in candidates:
            chain_heads.append(addr)

    removed_nodes   = set()
    new_edges       = []
    processed_edges = set()  # track by id() — safe since we deepcopied

    for head in chain_heads:
        if head in removed_nodes:
            continue

        # Walk the maximal chain
        chain = []
        curr  = head
        while curr in candidates:
            # Safety: candidates should never cycle (SCC protection guarantees this),
            # but guard against unexpected re-visits anyway.
            if curr in chain:
                chain = []   # abandon — unexpected cycle, fail closed
                break
            chain.append(curr)
            curr = parse_addr(out_edges_int[curr][0]["target"])

        if not chain:
            continue   # abandoned or empty

        start_node = parse_addr(in_edges_int[head][0]["source"])
        end_node   = curr

        # Collect original edges in chain order:
        #   start → chain[0], chain[0] → chain[1], …, chain[-1] → end
        orig_edges_seq = []
        orig_edges_seq.append(in_edges_int[head][0])
        processed_edges.add(id(in_edges_int[head][0]))

        for i in range(len(chain) - 1):
            e = out_edges_int[chain[i]][0]
            orig_edges_seq.append(e)
            processed_edges.add(id(e))

        last_e = out_edges_int[chain[-1]][0]
        orig_edges_seq.append(last_e)
        processed_edges.add(id(last_e))

        # Build provenance — flatten any nested provenance (future-proofing for
        # hypothetical multi-pass use, harmless in single-pass context)
        flat_orig_nodes = []
        flat_orig_edges = []

        for e in orig_edges_seq:
            if "original_edges" in e:
                flat_orig_edges.extend(e["original_edges"])
            else:
                flat_orig_edges.append({
                    "source":   e["source"],
                    "target":   e["target"],
                    "jumpkind": e.get("jumpkind"),
                })

        for n_addr in chain:
            flat_orig_nodes.append(node_by_int[n_addr]["address"])

        compressed_edge = {
            "source":         start_node,
            "target":         end_node,
            "jumpkind":       "Ijk_Boring",
            "is_compressed":  True,
            "original_nodes": flat_orig_nodes,
            "original_edges": flat_orig_edges,
        }
        new_edges.append(compressed_edge)
        removed_nodes.update(chain)

    # ── Rebuild nodes and edges ──────────────────────────────────────────────
    final_nodes = [
        n for n in nodes
        if parse_addr(n["address"]) not in removed_nodes
    ]
    final_edges = [e for e in edges if id(e) not in processed_edges]
    final_edges.extend(new_edges)

    cfg["nodes"]     = final_nodes
    cfg["edges"]     = final_edges
    cfg["num_nodes"] = len(final_nodes)
    cfg["num_edges"] = len(final_edges)

    if "validation" in cfg:
        cfg["validation"]["num_nodes"] = len(final_nodes)
        cfg["validation"]["num_edges"] = len(final_edges)

    return cfg
