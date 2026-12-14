"""GraphShield Data Package.

Exports dataset loaders and stochastic graph augmentation transforms.
"""

try:
    from .graph_dataset import MalwareGraphDataset, build_datasets
    from .augmentations import augment_graph_batch, GraphAugmentor
except (ImportError, ValueError):
    try:
        from data.graph_dataset import MalwareGraphDataset, build_datasets
        from data.augmentations import augment_graph_batch, GraphAugmentor
    except (ImportError, ValueError):
        from src.data.graph_dataset import MalwareGraphDataset, build_datasets
        from src.data.augmentations import augment_graph_batch, GraphAugmentor

__all__ = [
    "MalwareGraphDataset",
    "build_datasets",
    "augment_graph_batch",
    "GraphAugmentor",
]
