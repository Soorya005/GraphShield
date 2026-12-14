"""GraphShield Models Package.

Exports baseline and improved GNN architectures, abstention classifiers,
and explanation modules.
"""

try:
    from .graphsage import (
        MalwareGraphSAGE,
        ImprovedGraphShield,
        ResidualSAGEBlock,
        AttentionalGraphReadout,
        SizeInvariantPooling,
    )
    from .abstention import (
        AbstainingClassifier,
        AbstentionVerdict,
        AbstentionReason,
    )
    from .explainer import GraphShieldExplainer
except (ImportError, ValueError):
    try:
        from models.graphsage import (
            MalwareGraphSAGE,
            ImprovedGraphShield,
            ResidualSAGEBlock,
            AttentionalGraphReadout,
            SizeInvariantPooling,
        )
        from models.abstention import (
            AbstainingClassifier,
            AbstentionVerdict,
            AbstentionReason,
        )
        from models.explainer import GraphShieldExplainer
    except (ImportError, ValueError):
        from src.models.graphsage import (
            MalwareGraphSAGE,
            ImprovedGraphShield,
            ResidualSAGEBlock,
            AttentionalGraphReadout,
            SizeInvariantPooling,
        )
        from src.models.abstention import (
            AbstainingClassifier,
            AbstentionVerdict,
            AbstentionReason,
        )
        from src.models.explainer import GraphShieldExplainer

__all__ = [
    "MalwareGraphSAGE",
    "ImprovedGraphShield",
    "ResidualSAGEBlock",
    "AttentionalGraphReadout",
    "SizeInvariantPooling",
    "AbstainingClassifier",
    "AbstentionVerdict",
    "AbstentionReason",
    "GraphShieldExplainer",
]
