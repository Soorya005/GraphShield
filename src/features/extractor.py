"""
GraphShield Phase 3 -- Node Feature Extractor
===============================================

Combines structural features (12 dims) and textual/SVD features (32 dims)
into the approved 44-dimensional float32 node feature matrix.

Feature layout (0-indexed columns):
  [0:12]  structural features (from structural_features.py)
  [12:44] SVD-transformed token features (from fit_svd.py)

Output formats
--------------
  extract_features()      -> np.ndarray [N, 44] float32 (in-memory)
  build_graph_data()      -> GraphData dataclass with x, edge_index, y
  save_graph_npz()        -> save a GraphData to a .npz file
  load_graph_npz()        -> load a .npz file back into a GraphData
  to_pyg_data()           -> convert GraphData to torch_geometric.data.Data
                             (only when torch is available)

Zero-node policy
----------------
  Graphs with N==0 are represented as GraphData with:
    x            shape (0, 44) float32
    edge_index   shape (2, 0)  int64
    y            int64 label scalar
    is_empty     True
  They are kept in the dataset manifest but should be excluded from
  GNN training batches (a model cannot propagate messages over 0 nodes).
  The is_empty flag in GraphData allows downstream loaders to filter them
  with a documented, explicit decision.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional

import numpy as np
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import HashingVectorizer

from .cfg_parser import ParsedGraph
from .structural_features import compute_structural_features, N_STRUCTURAL
from .text_features import graph_tokens
from .fit_svd import transform_tokens, SVD_N_COMPONENTS

# Total feature dimension -- the approved constant.
N_FEATURES = N_STRUCTURAL + SVD_N_COMPONENTS   # 12 + 32 = 44
assert N_FEATURES == 44, "Feature dimension mismatch -- check configuration."


# ---------------------------------------------------------------------------
# Output container
# ---------------------------------------------------------------------------

@dataclass
class GraphData:
    """
    In-memory representation of one graph ready for GNN training.

    Attributes
    ----------
    filename : str
        Source binary filename (e.g. "7z.exe").
    label : int
        0 = benign, 1 = malware.
    split : str
        "train" or "test" (from manifest official_split).
    family : str
        Malware family label or "benign".
    is_reduced : bool
        True if this graph came from the reduced-CFG arm.
    is_empty : bool
        True if the graph has zero nodes.
    x : np.ndarray, shape (N, 44), dtype float32
        Node feature matrix.  Shape (0, 44) for zero-node graphs.
    edge_index : np.ndarray, shape (2, E), dtype int64
        Directed edge index in COO format.  Shape (2, 0) for edgeless graphs.
    node_addrs : np.ndarray, shape (N,), dtype int64
        Original node addresses (decimal int) in node-index order.
    y : int
        Graph-level label scalar (same as self.label).
    orig_N : int
        Node count reported in the original (non-reduced) Phase 2 metrics.
        Equals N for original-CFG graphs.
    orig_E : int
        Edge count from original CFG.
    """
    filename: str
    label: int
    split: str
    family: str
    is_reduced: bool
    is_empty: bool
    x: np.ndarray          # (N, 44) float32
    edge_index: np.ndarray # (2, E) int64
    node_addrs: np.ndarray # (N,) int64
    y: int
    orig_N: int = 0
    orig_E: int = 0


# ---------------------------------------------------------------------------
# Core extraction
# ---------------------------------------------------------------------------

def extract_features(
    graph: ParsedGraph,
    vectorizer: HashingVectorizer,
    svd: TruncatedSVD,
) -> np.ndarray:
    """
    Build the [N, 44] float32 node feature matrix for *graph*.

    Parameters
    ----------
    graph : ParsedGraph
        A parsed CFG (original or reduced).
    vectorizer : HashingVectorizer
        Stateless hashing vectorizer (identical config for all calls).
    svd : TruncatedSVD
        Fitted SVD (train-only; must NOT be re-fitted here).

    Returns
    -------
    np.ndarray, shape (N, 44), dtype float32.
    Returns shape (0, 44) for zero-node graphs.

    Raises
    ------
    ValueError
        If the concatenated matrix does not have shape (N, 44).
    AssertionError
        If np.isfinite fails (NaN or Inf present).
    """
    N = graph.N

    # Structural: (N, 12)
    struct_feats = compute_structural_features(graph)

    # Textual/SVD: (N, 32)
    tokens = graph_tokens(graph)
    svd_feats = transform_tokens(tokens, vectorizer, svd)

    # Concatenate: (N, 44)
    if N == 0:
        x = np.zeros((0, N_FEATURES), dtype=np.float32)
    else:
        x = np.concatenate([struct_feats, svd_feats], axis=1)
        x = x.astype(np.float32)

    # Sanity checks
    if x.shape != (N, N_FEATURES):
        raise ValueError(
            f"Feature matrix shape mismatch: got {x.shape}, "
            f"expected ({N}, {N_FEATURES})"
        )
    if not np.isfinite(x).all():
        nan_count = np.isnan(x).sum()
        inf_count = np.isinf(x).sum()
        raise ValueError(
            f"Feature matrix contains non-finite values: "
            f"NaN={nan_count}, Inf={inf_count}"
        )

    return x


def build_graph_data(
    graph: ParsedGraph,
    vectorizer: HashingVectorizer,
    svd: TruncatedSVD,
    label: int,
    split: str,
    family: str,
    is_reduced: bool,
    orig_N: int = 0,
    orig_E: int = 0,
) -> GraphData:
    """
    Build a GraphData object from a ParsedGraph.

    Parameters
    ----------
    graph : ParsedGraph
        Parsed CFG.
    vectorizer, svd : pipeline components (see extract_features).
    label : int
        0=benign, 1=malware.
    split : str
        "train" or "test".
    family : str
        Family label string.
    is_reduced : bool
        True for the reduced-CFG experimental arm.
    orig_N, orig_E : int
        Node/edge counts from the original (pre-reduction) CFG, for reference.

    Returns
    -------
    GraphData
    """
    x = extract_features(graph, vectorizer, svd)

    N = graph.N
    E = graph.E

    # edge_index: (2, E) int64
    if E > 0:
        ei = np.array(graph.edge_index, dtype=np.int64).T  # (2, E)
    else:
        ei = np.zeros((2, 0), dtype=np.int64)

    node_addrs = np.array(
        [node.address for node in graph.nodes], dtype=np.int64
    )

    return GraphData(
        filename=graph.filename,
        label=label,
        split=split,
        family=family,
        is_reduced=is_reduced,
        is_empty=graph.is_empty,
        x=x,
        edge_index=ei,
        node_addrs=node_addrs,
        y=label,
        orig_N=orig_N,
        orig_E=orig_E,
    )


# ---------------------------------------------------------------------------
# Serialisation / deserialisation
# ---------------------------------------------------------------------------

_META_KEYS = ("filename", "label", "split", "family",
              "is_reduced", "is_empty", "y", "orig_N", "orig_E")


def save_graph_npz(data: GraphData, path: str) -> None:
    """
    Atomically save a GraphData to a compressed .npz file.

    Arrays stored:
      x          float32 (N, 44)
      edge_index int64   (2, E)
      node_addrs int64   (N,)
      y          int64   scalar (stored as shape (1,))

    Metadata stored as scalar arrays with dtype object:
      filename, label, split, family, is_reduced, is_empty, orig_N, orig_E
    """
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    # Build kwargs dict for np.savez_compressed
    kwargs = {
        "x":          data.x,
        "edge_index": data.edge_index,
        "node_addrs": data.node_addrs,
        "y":          np.array([data.y], dtype=np.int64),
        # Metadata as length-1 object arrays so np.savez can store them
        "filename":   np.array([data.filename]),
        "label":      np.array([data.label], dtype=np.int64),
        "split":      np.array([data.split]),
        "family":     np.array([data.family]),
        "is_reduced": np.array([data.is_reduced]),
        "is_empty":   np.array([data.is_empty]),
        "orig_N":     np.array([data.orig_N], dtype=np.int64),
        "orig_E":     np.array([data.orig_E], dtype=np.int64),
    }
    # Write to a temp file in the same directory then rename for atomicity
    import tempfile, shutil
    dir_ = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=dir_, suffix=".tmp.npz")
    os.close(fd)
    try:
        np.savez_compressed(tmp, **kwargs)
        shutil.move(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load_graph_npz(path: str) -> GraphData:
    """
    Load a GraphData from a .npz file produced by save_graph_npz().

    Parameters
    ----------
    path : str
        Path to .npz file.

    Returns
    -------
    GraphData
    """
    with np.load(path, allow_pickle=True) as npz:
        return GraphData(
            filename  = str(npz["filename"][0]),
            label     = int(npz["label"][0]),
            split     = str(npz["split"][0]),
            family    = str(npz["family"][0]),
            is_reduced= bool(npz["is_reduced"][0]),
            is_empty  = bool(npz["is_empty"][0]),
            x         = npz["x"].astype(np.float32),
            edge_index= npz["edge_index"].astype(np.int64),
            node_addrs= npz["node_addrs"].astype(np.int64),
            y         = int(npz["y"][0]),
            orig_N    = int(npz["orig_N"][0]),
            orig_E    = int(npz["orig_E"][0]),
        )


# ---------------------------------------------------------------------------
# Optional PyTorch Geometric converter
# ---------------------------------------------------------------------------

def to_pyg_data(data: GraphData):
    """
    Convert a GraphData to a torch_geometric.data.Data object.

    PyTorch and PyTorch Geometric are NOT imported at module level.
    This function raises ImportError if they are unavailable.

    Parameters
    ----------
    data : GraphData

    Returns
    -------
    torch_geometric.data.Data
    """
    import torch                            # noqa: PLC0415
    from torch_geometric.data import Data   # noqa: PLC0415

    return Data(
        x=torch.from_numpy(data.x),
        edge_index=torch.from_numpy(data.edge_index),
        y=torch.tensor(data.y, dtype=torch.long),
    )
