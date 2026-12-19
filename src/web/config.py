"""
Configuration Loader & Schema Validation for GraphShield Web Application
==========================================================================
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class ModelConfig:
    name: str
    checkpoint_path: str
    scaler_path: Optional[str] = None
    svd_path: Optional[str] = "models_v5/fitted_svd_32_v5.joblib"
    checkpoint_paths: List[str] = field(default_factory=list)
    scaler_paths: List[str] = field(default_factory=list)
    in_channels: int = 44
    hidden_dim: int = 64
    num_classes: int = 2
    bundle_version: str = "v5.0.0"


@dataclass
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 8000
    max_upload_size_mb: int = 50
    debug: bool = False


@dataclass
class InferenceConfig:
    decision_threshold_tau: float = 0.50
    raw_logit_threshold: float = 0.00
    default_arm: str = "reduced"
    device: str = "cpu"
    angr_timeout_x86_s: int = 60
    angr_timeout_x64_s: int = 120
    memory_cap_mb: int = 4096
    thresholds_by_arch: Dict[str, Dict[str, float]] = field(
        default_factory=lambda: {
            "x86": {"low": -1.3534, "high": 3.3894},
            "x64": {"low": -3.0552, "high": 2.9423},
        }
    )
    spread_cutoffs_by_arch: Dict[str, Optional[float]] = field(
        default_factory=lambda: {"x86": None, "x64": 2.5}
    )


@dataclass
class ScreeningConfig:
    abstain_on_managed_dotnet: bool = True
    abstain_on_mixed_mode_cli: bool = True
    abstain_on_dll: bool = True
    abstain_on_installer: bool = True
    abstain_on_frozen_script: bool = True
    abstain_on_packed: bool = True
    unpack_upx: bool = False
    abstain_on_unsupported_arch: bool = True
    abstain_on_empty_cfg: bool = True
    abstain_on_degenerate_stub: bool = True
    max_raw_pe_size_mb: float = 15.0
    warning_extreme_ood_node_count: int = 20000
    max_nodes_abstain: int = 150000
    warning_extreme_ood_edge_ratio: float = 5.0
    show_unseen_family_notice: bool = True


@dataclass
class WebAppConfig:
    server: ServerConfig
    models: Dict[str, ModelConfig]
    inference: InferenceConfig
    screening: ScreeningConfig
    notices: Dict[str, str]

    @classmethod
    def load(cls, config_path: Optional[str] = None) -> WebAppConfig:
        if config_path is None:
            config_path = os.environ.get(
                "GRAPHSHIELD_CONFIG",
                str(Path(__file__).resolve().parent.parent.parent / "config" / "webapp_config.json"),
            )
        p = Path(config_path)
        if not p.exists():
            raise FileNotFoundError(f"Configuration file not found: {p}")

        with open(p, "r", encoding="utf-8") as fh:
            data = json.load(fh)

        models = {}
        for arm, m_data in data.get("models", {}).items():
            models[arm] = ModelConfig(**m_data)

        return cls(
            server=ServerConfig(**data.get("server", {})),
            models=models,
            inference=InferenceConfig(**data.get("inference", {})),
            screening=ScreeningConfig(**data.get("screening", {})),
            notices=data.get("notices", {}),
        )
