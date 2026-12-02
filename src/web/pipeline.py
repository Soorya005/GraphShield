"""
GraphShield Web Inference Pipeline (v2 Bundle)
==============================================
Coordinates end-to-end binary analysis with strict one-at-a-time queueing:
1. Static PE pre-screening (PE format, .NET, CLI, DLL, Arch, Packed + INFO toolchain)
2. Shared extract_and_featurize() (cached CFG JSON or timeout/memory-capped angr -> PCC -> SVD)
3. Versioned ImprovedGraphShield + TemperatureScaler inference (timed separately)
4. Per-arch 3-way triage (BENIGN / REVIEW / MALWARE) using pooled-OOF raw logits + toolchain routing
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import torch
import torch.nn.functional as F

from src.models.abstention import (
    AbstentionReason,
    GraphStructuralScreener,
    StaticPEInspector,
)
from src.models.explainer import GraphShieldExplainer
from .bundle import VersionedBundle, extract_and_featurize
from .config import WebAppConfig

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


@dataclass
class AnalysisResult:
    filename: str
    arm_used: str
    decision: str  # "PREDICTED", "ABSTAINED"
    verdict: Optional[str]  # "BENIGN", "REVIEW", "MALWARE", or None if abstained
    confidence: Optional[float]
    probability_malware: Optional[float]
    probability_benign: Optional[float]
    raw_logit_malware: Optional[float]
    raw_logit_benign: Optional[float]
    delta_z: Optional[float]
    tau_threshold: float
    is_abstention: bool
    abstention_code: Optional[str]
    abstention_reason: Optional[str]
    warnings: List[str]
    graph_metrics: Dict[str, Any]
    pe_info: Dict[str, Any]
    unseen_family_notice: Optional[str]
    elapsed_time_s: float
    angr_time_s: float = 0.0
    featurize_time_s: float = 0.0
    model_time_ms: float = 0.0
    bundle_version: str = "v2.0.0"
    review_reasons: List[str] = field(default_factory=list)
    toolchain_info: Dict[str, Any] = field(default_factory=dict)
    sha256: str = ""
    cache_hit: bool = False
    why_no_verdict: Optional[str] = None
    scope_note: str = "Scope: Trained on known unpacked native x86/x64 malware families, not PUA/cracks or wrappers."
    stages_completed: List[str] = field(default_factory=list)


class WebAnalysisPipeline:
    def __init__(self, config: Optional[WebAppConfig] = None):
        self.config = config or WebAppConfig.load()
        self.screener = GraphStructuralScreener(
            min_nodes=3,
            min_edges=1,
            max_nodes=self.config.screening.warning_extreme_ood_node_count,
        )
        self.bundles: Dict[str, VersionedBundle] = {}
        self.loaded_models: Dict[str, torch.nn.Module] = {}
        self.explainers: Dict[str, GraphShieldExplainer] = {}
        self._result_cache: Dict[Tuple[str, str, str], AnalysisResult] = {}
        self._job_lock = threading.Lock()
        self._load_checkpoints()

    @staticmethod
    def _resolve_path(raw_path: Optional[str]) -> Optional[Path]:
        if not raw_path:
            return None
        p = Path(raw_path)
        return p if p.is_absolute() else (PROJECT_ROOT / p)

    def _load_checkpoints(self) -> None:
        device = self.config.inference.device
        for arm_key, m_cfg in self.config.models.items():
            ckpt_path = self._resolve_path(m_cfg.checkpoint_path)
            scaler_path = self._resolve_path(m_cfg.scaler_path)
            svd_path = self._resolve_path(m_cfg.svd_path)

            if ckpt_path and ckpt_path.exists() and svd_path and svd_path.exists():
                bundle = VersionedBundle.load_v2(
                    model_path=ckpt_path,
                    scaler_path=scaler_path,
                    svd_path=svd_path,
                    thresholds_by_arch=self.config.inference.thresholds_by_arch,
                    version=m_cfg.bundle_version,
                    device=device,
                    hidden_dim=m_cfg.hidden_dim,
                )
                self.bundles[arm_key] = bundle
                self.loaded_models[arm_key] = bundle.model
                print(
                    f"[GraphShield Pipeline] Loaded bundle {m_cfg.bundle_version} ({m_cfg.name}) from {ckpt_path.name}"
                )
            else:
                print(f"[GraphShield Pipeline] Warning: Bundle artifacts missing for {arm_key}: {ckpt_path} / {svd_path}")

    def _abstain_result(
        self,
        *,
        filename: str,
        arm: str,
        code: str,
        reason: str,
        pe_info: Dict[str, Any],
        warnings: Optional[List[str]] = None,
        graph_metrics: Optional[Dict[str, Any]] = None,
        t0: float,
        angr_time_s: float = 0.0,
        featurize_time_s: float = 0.0,
        sha256: str = "",
        stages_completed: Optional[List[str]] = None,
    ) -> AnalysisResult:
        return AnalysisResult(
            filename=filename,
            arm_used=arm,
            decision="ABSTAINED",
            verdict=None,
            confidence=None,
            probability_malware=None,
            probability_benign=None,
            raw_logit_malware=None,
            raw_logit_benign=None,
            delta_z=None,
            tau_threshold=self.config.inference.decision_threshold_tau,
            is_abstention=True,
            abstention_code=code,
            abstention_reason=reason,
            warnings=warnings or [code],
            graph_metrics=graph_metrics or {"num_nodes": 0, "num_edges": 0, "edge_node_ratio": 0.0, "density": 0.0},
            pe_info=pe_info,
            unseen_family_notice=None,
            elapsed_time_s=round(time.perf_counter() - t0, 3),
            angr_time_s=angr_time_s,
            featurize_time_s=featurize_time_s,
            model_time_ms=0.0,
            toolchain_info=dict(pe_info.get("toolchain") or {}),
            sha256=sha256,
            why_no_verdict=reason,
            stages_completed=stages_completed or ["pe_check"],
        )

    def _find_cached_cfg(self, file_path: Path) -> Tuple[Optional[dict], bool]:
        """Look up pre-extracted CFG JSON by sha256 or filename stem in data_v3 / outputs."""
        sha = hashlib.sha256(file_path.read_bytes()).hexdigest().lower() if file_path.exists() else ""
        stem = file_path.stem

        candidates: List[Tuple[Path, bool]] = []
        if sha:
            candidates.extend([
                (PROJECT_ROOT / "data_v3" / "reduced" / "benign" / f"{sha}_cfg_reduced.json", True),
                (PROJECT_ROOT / "data_v3" / "reduced" / "malware" / f"{sha}_cfg_reduced.json", True),
                (PROJECT_ROOT / "data_v3" / "processed" / "cfgs_pcc" / f"{sha}.json", True),
                (PROJECT_ROOT / "data_v3" / "processed" / "benign" / f"{sha}_cfg.json", False),
                (PROJECT_ROOT / "data_v3" / "processed" / "malware" / f"{sha}_cfg.json", False),
            ])
        candidates.extend([
            (PROJECT_ROOT / "outputs" / "demo_cfgs" / f"{stem}_cfg_reduced.json", True),
            (PROJECT_ROOT / "outputs" / "recent_malware_test" / "cfgs" / f"{stem}_reduced_cfg.json", True),
            (PROJECT_ROOT / "outputs" / "recent_malware_test" / "cfgs" / f"{stem}_orig_cfg.json", False),
        ])
        for p, is_red in candidates:
            if p.exists():
                try:
                    with open(p, "r", encoding="utf-8") as fh:
                        return json.load(fh), is_red
                except Exception:
                    pass
        return None, False

    def analyze_binary(
        self,
        file_path: str,
        arm: Optional[str] = None,
        provided_graph: Optional[Tuple[np.ndarray, np.ndarray]] = None,
    ) -> AnalysisResult:
        with self._job_lock:
            return self._analyze_binary_locked(file_path, arm=arm, provided_graph=provided_graph)

    def _analyze_binary_locked(
        self,
        file_path: str,
        arm: Optional[str] = None,
        provided_graph: Optional[Tuple[np.ndarray, np.ndarray]] = None,
    ) -> AnalysisResult:
        t0 = time.perf_counter()
        arm = arm or self.config.inference.default_arm
        p = Path(file_path)
        filename = p.name
        model_arm_key = f"{arm}_arm" if not arm.endswith("_arm") else arm
        bundle = self.bundles.get(model_arm_key)
        if bundle is None:
            raise RuntimeError(f"Model bundle '{model_arm_key}' not loaded.")

        sha256 = hashlib.sha256(p.read_bytes()).hexdigest().lower() if p.exists() else ""
        cache_key = (sha256, model_arm_key, bundle.version)
        if provided_graph is None and sha256 and cache_key in self._result_cache:
            cached_res = self._result_cache[cache_key]
            from dataclasses import replace
            return replace(
                cached_res,
                filename=filename,
                cache_hit=True,
                elapsed_time_s=round(time.perf_counter() - t0, 3),
                warnings=list(dict.fromkeys([*cached_res.warnings, "SHA256_CACHE_HIT"])),
            )

        # 1. Static PE Pre-Screening (INFO + early abstention gates)
        pe_info = StaticPEInspector.inspect_pe(str(p))
        if not pe_info.get("is_pe", False):
            return self._abstain_result(
                filename=filename, arm=arm, code="UNSUPPORTED_FORMAT",
                reason=f"Invalid PE binary: {pe_info.get('error', 'Missing MZ header')}.",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )

        raw_size_mb = float(pe_info.get("raw_size_mb") or (pe_info.get("file_size", 0) / (1024.0 * 1024.0)))
        if raw_size_mb > self.config.screening.max_raw_pe_size_mb:
            return self._abstain_result(
                filename=filename, arm=arm, code="TOO_LARGE",
                reason=f"Binary raw size ({raw_size_mb:.1f} MB) exceeds {self.config.screening.max_raw_pe_size_mb:.0f} MB pre-check limit; skipping angr extraction.",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )
        if pe_info.get("is_installer", False) and self.config.screening.abstain_on_installer:
            return self._abstain_result(
                filename=filename, arm=arm, code="INSTALLER",
                reason=f"Installer wrapper ({pe_info.get('installer_type')}) detected — payload not analyzed directly.",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )
        if pe_info.get("is_frozen_script", False) and self.config.screening.abstain_on_frozen_script:
            return self._abstain_result(
                filename=filename, arm=arm, code="FROZEN_SCRIPT",
                reason=f"Frozen script wrapper ({pe_info.get('frozen_script_type')}) detected — bootloader CFG is uninformative.",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )

        is_dotnet = bool(pe_info.get("is_dotnet", False))
        is_mixed_mode = bool(pe_info.get("is_mixed_mode", False))
        if is_dotnet and not is_mixed_mode and self.config.screening.abstain_on_managed_dotnet:
            return self._abstain_result(
                filename=filename, arm=arm, code="DOTNET",
                reason=self.config.notices.get("dotnet_abstention_notice") or "Managed .NET CLR assembly.",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )
        if is_mixed_mode and self.config.screening.abstain_on_mixed_mode_cli:
            return self._abstain_result(
                filename=filename, arm=arm, code="MIXED_MODE_CLI",
                reason="Mixed-mode C++/CLI binary contains managed IL alongside native code.",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )
        if pe_info.get("is_dll", False) and self.config.screening.abstain_on_dll:
            return self._abstain_result(
                filename=filename, arm=arm, code="DLL",
                reason="Dynamic-Link Library (DLL) excluded from executable-only training/evaluation scope.",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )
        arch_key = str(pe_info.get("arch_key", "unsupported"))
        if arch_key not in ("x86", "x64") and self.config.screening.abstain_on_unsupported_arch:
            return self._abstain_result(
                filename=filename, arm=arm, code="UNSUPPORTED_ARCH",
                reason=f"Unsupported architecture ({pe_info.get('architecture')}); only x86 and x64 are supported.",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )
        if pe_info.get("is_packed", False) and self.config.screening.abstain_on_packed:
            return self._abstain_result(
                filename=filename, arm=arm, code="PACKED",
                reason=f"Packed/high-entropy binary detected ({pe_info.get('packed_reason')}).",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )

        # 2. Shared CFG Acquisition & Featurization
        angr_time_s, featurize_time_s = 0.0, 0.0
        extra_warnings: List[str] = []
        if provided_graph is not None:
            x, edge_index = provided_graph
        else:
            cached_cfg, is_red = self._find_cached_cfg(p)
            timeout_s = (
                self.config.inference.angr_timeout_x86_s
                if arch_key == "x86"
                else self.config.inference.angr_timeout_x64_s
            )
            feat_res = extract_and_featurize(
                bundle,
                cfg_dict=cached_cfg,
                file_path=str(p),
                reduce_pcc=("reduced" in arm),
                is_already_reduced=is_red,
                timeout_s=timeout_s,
                memory_cap_mb=self.config.inference.memory_cap_mb,
                max_nodes_abstain=self.config.screening.max_nodes_abstain,
            )
            angr_time_s = float(feat_res.get("angr_time_s", 0.0))
            featurize_time_s = float(feat_res.get("featurize_time_s", 0.0))
            if feat_res.get("error_code"):
                return self._abstain_result(
                    filename=filename, arm=arm,
                    code=str(feat_res["error_code"]),
                    reason=str(feat_res["error_reason"]),
                    pe_info=pe_info, t0=t0,
                    angr_time_s=angr_time_s, featurize_time_s=featurize_time_s,
                )
            x = feat_res["x"]
            edge_index = feat_res["edge_index"]
            if cached_cfg is not None:
                extra_warnings.append("CACHED_CFG_USED")
            else:
                extra_warnings.append(f"LIVE_ANGR_EXTRACTED ({angr_time_s}s)")

        n_nodes = int(x.shape[0])
        n_edges = int(edge_index.shape[1])
        graph_metrics = {
            "num_nodes": n_nodes,
            "num_edges": n_edges,
            "edge_node_ratio": round(n_edges / max(1, n_nodes), 3),
            "density": round(2 * n_edges / max(1, n_nodes * (n_nodes - 1)), 6) if n_nodes > 1 else 0.0,
        }

        fatal_reason, fatal_explanation, warnings = self.screener.screen(
            num_nodes=n_nodes, num_edges=n_edges,
            is_dotnet=is_dotnet, is_mixed_mode=is_mixed_mode, is_pe=True,
        )
        warnings.extend(extra_warnings)
        if fatal_reason is not None:
            code = "ZERO_NODES" if fatal_reason == AbstentionReason.EMPTY_CFG else fatal_reason.name
            return self._abstain_result(
                filename=filename, arm=arm, code=code,
                reason=fatal_explanation or code, pe_info=pe_info,
                warnings=warnings, graph_metrics=graph_metrics, t0=t0,
                angr_time_s=angr_time_s, featurize_time_s=featurize_time_s,
            )

        # 3. Neural Inference (timed separately from angr)
        t_mod0 = time.perf_counter()
        with torch.no_grad():
            x_t = torch.from_numpy(x.astype(np.float32))
            ei_t = torch.from_numpy(edge_index.astype(np.int64))
            batch_t = torch.zeros(n_nodes, dtype=torch.long)
            raw_logits = bundle.model(x_t, ei_t, batch_t)
            scaled_logits = bundle.scaler(raw_logits) if bundle.scaler is not None else raw_logits
            probs = F.softmax(scaled_logits, dim=1).squeeze(0)

            z0 = float(raw_logits[0, 0].item())
            z1 = float(raw_logits[0, 1].item())
            delta_z = z1 - z0
            p_benign = float(probs[0].item())
            p_malware = float(probs[1].item())
        model_time_ms = round((time.perf_counter() - t_mod0) * 1000.0, 3)

        # 4. 3-way Triage (per-arch pooled-OOF raw-logit thresholds + toolchain routing INFO)
        toolchain_info = dict(pe_info.get("toolchain") or {})
        verdict, review_reasons = bundle.triage_from_logits(
            delta_z=delta_z,
            arch_key=arch_key,
            toolchain_tag=toolchain_info.get("toolchain_tag"),
        )
        confidence = p_malware if verdict == "MALWARE" else (p_benign if verdict == "BENIGN" else max(p_malware, p_benign))
        if review_reasons:
            warnings.extend(review_reasons)

        lofo_notice = self.config.notices.get("unseen_family_notice") if self.config.screening.show_unseen_family_notice else None

        res = AnalysisResult(
            filename=filename,
            arm_used=arm,
            decision="PREDICTED",
            verdict=verdict,
            confidence=round(confidence, 4),
            probability_malware=round(p_malware, 4),
            probability_benign=round(p_benign, 4),
            raw_logit_malware=round(z1, 4),
            raw_logit_benign=round(z0, 4),
            delta_z=round(delta_z, 4),
            tau_threshold=self.config.inference.decision_threshold_tau,
            is_abstention=False,
            abstention_code=None,
            abstention_reason=None,
            warnings=warnings,
            graph_metrics=graph_metrics,
            pe_info=pe_info,
            unseen_family_notice=lofo_notice,
            elapsed_time_s=round(time.perf_counter() - t0, 3),
            angr_time_s=angr_time_s,
            featurize_time_s=featurize_time_s,
            model_time_ms=model_time_ms,
            bundle_version=bundle.version,
            review_reasons=review_reasons,
            toolchain_info=toolchain_info,
            sha256=sha256,
            cache_hit=False,
            why_no_verdict=None,
            stages_completed=["pe_check", "cfg_extraction", "pcc_featurize", "gnn_inference"],
        )
        if provided_graph is None and sha256:
            self._result_cache[cache_key] = res
        return res

    def get_explainer(self, arm: str) -> GraphShieldExplainer:
        model_arm_key = f"{arm}_arm" if not arm.endswith("_arm") else arm
        if model_arm_key not in self.bundles:
            raise RuntimeError(f"Model bundle '{model_arm_key}' not loaded.")
        if model_arm_key not in self.explainers:
            self.explainers[model_arm_key] = GraphShieldExplainer(self.bundles[model_arm_key].model, epochs=40)
        return self.explainers[model_arm_key]

    def explain_binary(self, file_path: str, arm: Optional[str] = None) -> Dict[str, Any]:
        with self._job_lock:
            arm = arm or self.config.inference.default_arm
            p = Path(file_path)
            model_arm_key = f"{arm}_arm" if not arm.endswith("_arm") else arm
            bundle = self.bundles.get(model_arm_key)
            if bundle is None:
                raise RuntimeError(f"Model bundle '{model_arm_key}' not loaded.")

            pe_info = StaticPEInspector.inspect_pe(str(p))
            if not pe_info.get("is_pe", False):
                return {"error": "Invalid PE binary.", "is_abstention": True, "abstention_code": "UNSUPPORTED_FORMAT"}

            cached_cfg, is_red = self._find_cached_cfg(p)
            feat_res = extract_and_featurize(
                bundle, cfg_dict=cached_cfg, file_path=str(p),
                reduce_pcc=("reduced" in arm), is_already_reduced=is_red,
            )
            if feat_res.get("error_code"):
                return {"error": feat_res["error_reason"], "is_abstention": True, "abstention_code": feat_res["error_code"]}

            explainer = self.get_explainer(arm)
            res = explainer.explain(
                x=feat_res["x"],
                edge_index=feat_res["edge_index"],
                sample_name=p.name,
                raw_nodes=feat_res["raw_nodes"],
                raw_edges=feat_res["raw_edges"],
                max_subgraph_nodes=25,
            )
            return res.to_dict()
