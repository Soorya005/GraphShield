"""
GraphShield Phase 5 / R2 -- Stochastic Graph Augmentations
============================================================

Implements stochastic graph data augmentations for training:
1. DropEdge: Stochastic edge removal to simulate CFG branch variations and regularize message passing.
2. Feature Masking: Stochastic zero-masking to prevent memorization of token artifacts.
3. Feature Jitter: Zero-mean Gaussian perturbation on continuous structural/topological dimensions (0..11)
   with non-negative clamping.
4. Clone Defense: Strictly applies defensive data.clone() so cached in-memory PyG datasets are never mutated in-place.
"""

from __future__ import annotations

from typing import Optional, Union

import torch
from torch_geometric.data import Batch, Data

try:
    from torch_geometric.utils import dropout_edge
except ImportError:
    dropout_edge = None


def augment_graph_batch(
    data: Union[Data, Batch],
    p_edge: float = 0.15,
    p_mask: float = 0.10,
    noise_std: float = 0.05,
    continuous_dim: int = 12,
    training: bool = True,
) -> Union[Data, Batch]:
    """Applies stochastic DropEdge and node feature perturbation during training.

    Parameters
    ----------
    data : Data or Batch
        PyG Data or Batch instance.
    p_edge : float, default=0.15
        Probability of dropping an edge via Bernoulli sampling.
    p_mask : float, default=0.10
        Probability of zero-masking feature dimensions.
    noise_std : float, default=0.05
        Standard deviation of Gaussian jitter added to continuous structural features.
    continuous_dim : int, default=12
        Number of leading feature columns corresponding to continuous structural features.
    training : bool, default=True
        Whether the model is in training mode. If False, returns original data unchanged.

    Returns
    -------
    Data or Batch
        Stochastically augmented graph data (new cloned instance during training).
    """
    if not training:
        return data

    # Defensive clone: prevent mutating cached PyG dataset objects in-place
    augmented = data.clone()

    # 1. Stochastic DropEdge
    if p_edge > 0.0 and augmented.edge_index is not None and augmented.edge_index.size(1) > 0:
        if dropout_edge is not None:
            new_edge_index, _ = dropout_edge(
                augmented.edge_index, p=p_edge, training=True
            )
            augmented.edge_index = new_edge_index
        else:
            # Fallback manual Bernoulli drop if dropout_edge is unavailable
            mask = torch.rand(augmented.edge_index.size(1), device=augmented.edge_index.device) >= p_edge
            augmented.edge_index = augmented.edge_index[:, mask]

    # 2. Stochastic Node Feature Perturbation
    if augmented.x is not None and augmented.x.size(0) > 0:
        x = augmented.x.clone()

        # Random zero-masking
        if p_mask > 0.0:
            mask = torch.rand_like(x) < p_mask
            x[mask] = 0.0

        # Continuous structural feature jitter (first continuous_dim columns, clamped >= 0.0)
        if noise_std > 0.0 and continuous_dim > 0:
            n_cols = min(continuous_dim, x.size(1))
            noise = torch.randn_like(x[:, :n_cols]) * noise_std
            # Continuous topological features (degrees, component sizes, depths) are strictly non-negative
            x[:, :n_cols] = torch.clamp(x[:, :n_cols] + noise, min=0.0)

        augmented.x = x

    return augmented


class GraphAugmentor:
    """Callable transform object for PyG datasets / DataLoader pipelines."""

    def __init__(
        self,
        p_edge: float = 0.15,
        p_mask: float = 0.10,
        noise_std: float = 0.05,
        continuous_dim: int = 12,
        training: bool = True,
    ):
        self.p_edge = p_edge
        self.p_mask = p_mask
        self.noise_std = noise_std
        self.continuous_dim = continuous_dim
        self.training = training

    def __call__(self, data: Union[Data, Batch]) -> Union[Data, Batch]:
        return augment_graph_batch(
            data,
            p_edge=self.p_edge,
            p_mask=self.p_mask,
            noise_std=self.noise_std,
            continuous_dim=self.continuous_dim,
            training=self.training,
        )

    def train(self, mode: bool = True) -> GraphAugmentor:
        self.training = mode
        return self

    def eval(self) -> GraphAugmentor:
        self.training = False
        return self
