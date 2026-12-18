"""
GraphShield Phase 3 -- Train-Only SVD Fitting
===============================================

Fits a TruncatedSVD(32) on hashed token representations of nodes from
the TRAINING graphs ONLY, then persists the fitted transformer.

The same fitted SVD is used to transform:
  - Training graphs (original CFG arm)
  - Test graphs (original CFG arm)
  - Training graphs (reduced CFG arm)
  - Test graphs (reduced CFG arm)

This guarantees that the graph reduction step is the single experimental
variable between the two arms.

Pipeline
--------
  node token string
      -> HashingVectorizer(n_features=1024, norm=None, alternate_sign=False)
      -> sparse [N_train_total, 1024]
      -> TruncatedSVD(n_components=32, random_state=42)
      -> dense [N_train_total, 32]

Memory strategy
---------------
  HashingVectorizer produces fixed 1024-dimensional sparse vectors and
  DOES NOT learn any vocabulary, so it can be applied to any token on the fly.

  TruncatedSVD requires seeing a matrix to fit its components.
  With ~35M training nodes, loading a dense (35M x 1024) float32 matrix
  would require ~143 GB -- far beyond the 16 GB RAM constraint.

  Solution: Use scipy sparse CSR matrix format and stream graphs in chunks.
  HashingVectorizer naturally outputs scipy.sparse matrices.  We accumulate
  these sparse row blocks (each block is one graph's nodes) and vstack them
  before calling svd.fit().  A full sparse (N x 1024) matrix with N=20M
  uses approximately:
    - data array: typically ~5 non-zeros/token * 20M rows * 8 bytes ~ 800 MB
    - indices:    same count * 4 bytes ~ 400 MB
  This is well within 16 GB for the training subset (~20M training nodes).

  If available RAM becomes a concern, the fallback chunked approach using
  scipy.sparse.vstack with a row-count limit is also implemented as
  fit_svd_chunked().

Public API
----------
  fit_svd(train_cfg_paths, svd_path)
      -> TruncatedSVD  (also saves to svd_path)

  load_svd(svd_path)
      -> TruncatedSVD

  transform_tokens(tokens, vectorizer, svd)
      -> np.ndarray [N, 32] float32
"""

from __future__ import annotations

import os
from typing import Any, Iterable, List, Optional, Tuple

import joblib
import numpy as np
import scipy.sparse as sp
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import HashingVectorizer

from .cfg_parser import load_cfg
from .text_features import graph_tokens

# -------------------------------------------------------------------------
# Fixed configuration -- must never change between experimental arms
# -------------------------------------------------------------------------
HASHING_N_FEATURES: int = 1024
SVD_N_COMPONENTS: int   = 32
SVD_RANDOM_STATE: int   = 42

VECTORIZER_CONFIG = dict(
    n_features=HASHING_N_FEATURES,
    norm=None,
    alternate_sign=False,
)


def _make_vectorizer() -> HashingVectorizer:
    """Return a fresh HashingVectorizer with the approved fixed configuration."""
    return HashingVectorizer(**VECTORIZER_CONFIG)


def _make_svd() -> TruncatedSVD:
    """Return a fresh (unfitted) TruncatedSVD with the approved configuration."""
    return TruncatedSVD(n_components=SVD_N_COMPONENTS,
                        random_state=SVD_RANDOM_STATE)


# -------------------------------------------------------------------------
# Fitting
# -------------------------------------------------------------------------

def fit_svd(
    train_cfg_paths: List[str],
    svd_path: str,
    progress_every: int = 500,
    verbose: bool = True,
    max_nodes_per_graph: Optional[int] = None,
) -> Tuple[HashingVectorizer, TruncatedSVD]:
    """
    Fit TruncatedSVD on node tokens from training CFG files ONLY.

    Parameters
    ----------
    train_cfg_paths : List[str]
        Paths to CFG JSON files belonging to the TRAINING split.
        MUST NOT include any test-split files.
    svd_path : str
        Where to persist the fitted SVD (joblib format).
        The HashingVectorizer is stateless (no vocabulary) and is
        reconstructed from VECTORIZER_CONFIG -- only the SVD is saved.
    progress_every : int
        Print progress every N graphs.
    verbose : bool
        Whether to print progress and summary information.

    Returns
    -------
    (HashingVectorizer, TruncatedSVD)
        The stateless vectorizer and the fitted SVD.

    Notes
    -----
    - Zero-node graphs are skipped silently (no rows contributed to the fit).
    - The SVD is fitted once and must not be refitted for the reduced-graph arm.
    - Memory usage: sparse accumulation via scipy.sparse.vstack.
    """
    vectorizer = _make_vectorizer()
    svd        = _make_svd()

    if verbose:
        print(f"[fit_svd] Collecting token vectors from {len(train_cfg_paths)} "
              f"training graphs...")

    # Accumulate sparse matrices from each graph
    blocks: List[sp.csr_matrix] = []
    total_nodes = 0
    skipped_empty = 0

    for i, path in enumerate(train_cfg_paths, 1):
        try:
            graph = load_cfg(path)
        except Exception as exc:
            if verbose:
                print(f"  [warn] Could not load {path}: {exc}")
            continue

        if graph.is_empty:
            skipped_empty += 1
            continue

        tokens = graph_tokens(graph)
        if max_nodes_per_graph is not None and len(tokens) > max_nodes_per_graph:
            rng = np.random.default_rng(SVD_RANDOM_STATE + i)
            sel = np.sort(rng.choice(len(tokens), size=max_nodes_per_graph, replace=False))
            tokens = [tokens[int(idx)] for idx in sel]
        # HashingVectorizer expects an iterable of strings.
        # It returns a sparse [N_nodes, 1024] matrix.
        block: sp.csr_matrix = vectorizer.transform(tokens)
        blocks.append(block)
        total_nodes += block.shape[0]

        if verbose and (i % progress_every == 0):
            print(f"  [{i}/{len(train_cfg_paths)}] "
                  f"accumulated {total_nodes:,} node vectors")

    if total_nodes == 0:
        raise ValueError(
            "fit_svd: no training nodes found -- cannot fit TruncatedSVD."
        )

    if verbose:
        print(f"[fit_svd] Vstacking {len(blocks)} sparse blocks "
              f"({total_nodes:,} rows, {HASHING_N_FEATURES} cols)...")

    X_train: sp.csr_matrix = sp.vstack(blocks, format="csr")
    del blocks  # free memory before fitting

    if verbose:
        nnz = X_train.nnz
        print(f"[fit_svd] Sparse matrix: "
              f"shape={X_train.shape}, nnz={nnz:,}, "
              f"density={nnz / (X_train.shape[0] * X_train.shape[1]):.6f}")
        print(f"[fit_svd] Fitting TruncatedSVD(n_components={SVD_N_COMPONENTS}, "
              f"random_state={SVD_RANDOM_STATE})...")

    svd.fit(X_train)
    del X_train  # free the large matrix

    if verbose:
        explained = svd.explained_variance_ratio_.sum()
        print(f"[fit_svd] Explained variance ratio (32 components): "
              f"{explained:.4f}")
        print(f"[fit_svd] Skipped empty graphs: {skipped_empty}")

    # Persist SVD (vectorizer is stateless; no need to persist it)
    os.makedirs(os.path.dirname(os.path.abspath(svd_path)), exist_ok=True)
    joblib.dump(svd, svd_path)
    if verbose:
        print(f"[fit_svd] SVD saved to: {svd_path}")

    return vectorizer, svd


# -------------------------------------------------------------------------
# Loading
# -------------------------------------------------------------------------

class _NpzSVD:
    """Pickle-free TruncatedSVD projection backed by saved components_."""

    def __init__(self, components: np.ndarray):
        self.components_ = np.asarray(components, dtype=np.float64)

    def transform(self, X: sp.csr_matrix) -> np.ndarray:
        return X @ self.components_.T


def load_svd(svd_path: str) -> Tuple[HashingVectorizer, Any]:
    """
    Load a previously fitted TruncatedSVD (.joblib or components .npz) and
    reconstruct the stateless HashingVectorizer.
    """
    if not os.path.exists(svd_path):
        raise FileNotFoundError(f"Fitted SVD not found: {svd_path}")
    if svd_path.endswith(".npz"):
        with np.load(svd_path) as data:
            svd: Any = _NpzSVD(data["components_"])
    else:
        svd = joblib.load(svd_path)
    vectorizer = _make_vectorizer()  # stateless; always identical
    return vectorizer, svd


# -------------------------------------------------------------------------
# Inference: token string -> [N, 32] float32
# -------------------------------------------------------------------------

def transform_tokens(
    tokens: List[str],
    vectorizer: HashingVectorizer,
    svd: TruncatedSVD,
) -> np.ndarray:
    """
    Transform a list of per-node token strings into a [N, 32] float32 matrix.

    Parameters
    ----------
    tokens : List[str]
        Per-node token strings (length == number of nodes in the graph).
    vectorizer : HashingVectorizer
        The stateless vectorizer (created by _make_vectorizer or load_svd).
    svd : TruncatedSVD
        The FITTED SVD (must be the one saved by fit_svd).

    Returns
    -------
    np.ndarray, shape (N, 32), dtype float32
        Returns shape (0, 32) when tokens is empty (zero-node graph).

    Notes
    -----
    - The HashingVectorizer is stateless: it produces identical output for
      the same input regardless of what data it has previously seen.
    - The SVD is applied in transform-only mode: svd.transform(X).
    - This function MUST NOT call svd.fit() or svd.fit_transform().
    """
    if len(tokens) == 0:
        return np.zeros((0, SVD_N_COMPONENTS), dtype=np.float32)

    X_sparse: sp.csr_matrix = vectorizer.transform(tokens)
    X_dense: np.ndarray = svd.transform(X_sparse)   # read-only, no re-fitting
    return X_dense.astype(np.float32)
