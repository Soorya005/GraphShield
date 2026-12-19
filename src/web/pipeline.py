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
import tempfile
import threading
import time
import uuid
from collections import OrderedDict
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
from src.models.upx_unpacker import is_upx_candidate, safe_upx_unpack
from .bundle import VersionedBundle, extract_and_featurize, predict_ensemble_with_attention
from .cfg_viz import build_cfg_explainability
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
    thresholds: Dict[str, Any] = field(default_factory=dict)
    seed_delta_zs: List[float] = field(default_factory=list)
    scan_id: str = ""
    top_attended_blocks: List[Dict[str, Any]] = field(default_factory=list)
    cfg_graph: Dict[str, Any] = field(default_factory=dict)


SCAN_CACHE_TTL_S = 900.0
SCAN_CACHE_MAX = 32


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
        self._result_cache: OrderedDict[Tuple[str, str, str, str], Tuple[float, AnalysisResult]] = OrderedDict()
        self._scan_cache: OrderedDict[str, Dict[str, Any]] = OrderedDict()
        self._scan_cache_lock = threading.Lock()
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
            raw_ckpts = m_cfg.checkpoint_paths or ([m_cfg.checkpoint_path] if m_cfg.checkpoint_path else [])
            raw_scalers = m_cfg.scaler_paths or ([m_cfg.scaler_path] if m_cfg.scaler_path else [])
            ckpt_paths = [p for raw in raw_ckpts if (p := self._resolve_path(raw)) is not None and p.exists()]
            scaler_paths: List[Optional[Path]] = [
                p if (p := self._resolve_path(raw)) is not None and p.exists() else None
                for raw in raw_scalers
            ]
            svd_path = self._resolve_path(m_cfg.svd_path)

            if ckpt_paths and len(ckpt_paths) == len(raw_ckpts) and svd_path and svd_path.exists():
                bundle = VersionedBundle.load_ensemble(
                    model_paths=ckpt_paths,
                    scaler_paths=scaler_paths,
                    svd_path=svd_path,
                    thresholds_by_arch=self.config.inference.thresholds_by_arch,
                    spread_cutoffs_by_arch=self.config.inference.spread_cutoffs_by_arch,
                    version=m_cfg.bundle_version,
                    device=device,
                    hidden_dim=m_cfg.hidden_dim,
                )
                self.bundles[arm_key] = bundle
                self.loaded_models[arm_key] = bundle.model
                print(
                    f"[GraphShield Pipeline] Loaded bundle {m_cfg.bundle_version} ({m_cfg.name}) [{len(ckpt_paths)} checkpoints]"
                )
            else:
                print(f"[GraphShield Pipeline] Warning: Bundle artifacts missing for {arm_key}: {raw_ckpts} / {svd_path}")

    def _purge_expired_scans_locked(self, now: float) -> None:
        expired = [k for k, v in self._scan_cache.items() if (now - v["created_at"]) > SCAN_CACHE_TTL_S]
        for k in expired:
            self._scan_cache.pop(k, None)
        while len(self._scan_cache) > SCAN_CACHE_MAX:
            self._scan_cache.popitem(last=False)

    def _put_scan_cache(self, scan_id: str, payload: Dict[str, Any]) -> None:
        now = time.monotonic()
        with self._scan_cache_lock:
            self._purge_expired_scans_locked(now)
            self._scan_cache[scan_id] = {"created_at": now, **payload}
            self._scan_cache.move_to_end(scan_id)

    def _touch_scan_cache(self, scan_id: str) -> bool:
        if not scan_id:
            return False
        now = time.monotonic()
        with self._scan_cache_lock:
            self._purge_expired_scans_locked(now)
            if scan_id not in self._scan_cache:
                return False
            self._scan_cache[scan_id]["created_at"] = now
            self._scan_cache.move_to_end(scan_id)
            return True

    def get_block_detail(self, scan_id: str, node_id: int) -> Optional[Dict[str, Any]]:
        """Lazy per-block disassembly & structural detail lookup from TTL scan cache."""
        now = time.monotonic()
        with self._scan_cache_lock:
            self._purge_expired_scans_locked(now)
            entry = self._scan_cache.get(scan_id)
            if entry is None:
                return None
            entry["created_at"] = now
            self._scan_cache.move_to_end(scan_id)
            raw_nodes = entry["raw_nodes"]
            n_nodes = entry["n_nodes"]
            if node_id < 0 or node_id >= n_nodes:
                return None
            rn = raw_nodes[node_id] if node_id < len(raw_nodes) else {}
            in_deg = int(entry["in_deg"][node_id])
            out_deg = int(entry["out_deg"][node_id])
            attn = float(entry["mean_attn"][node_id])
            norm_attn = float(entry["norm_attn"][node_id])
            x_row = entry["x_struct"][node_id]
            mnems = list(rn.get("mnemonics") or [])
            ic = rn.get("instruction_count")
            if ic is None:
                ic = len(mnems)
            return {
                "scan_id": scan_id,
                "node_id": int(node_id),
                "address": str(rn.get("address") or hex(node_id)),
                "function_name": rn.get("function_name"),
                "is_hooked": bool(rn.get("is_hooked", False)),
                "size_bytes": int(rn.get("size") or 0),
                "instruction_count": int(ic),
                "in_degree": in_deg,
                "out_degree": out_deg,
                "attention": round(attn, 6),
                "norm_attention": round(norm_attn, 4),
                "mnemonics": mnems,
                "structural_features": {
                    "is_branch": bool(x_row[3] > 0.5),
                    "is_merge": bool(x_row[4] > 0.5),
                    "is_leaf": bool(x_row[5] > 0.5),
                    "is_cfg_entry": bool(x_row[6] > 0.5),
                    "is_func_entry": bool(x_row[7] > 0.5),
                    "has_self_loop": bool(x_row[9] > 0.5),
                },
            }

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

    @staticmethod
    def _sha256_file(file_path: Path) -> str:
        h = hashlib.sha256()
        with open(file_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest().lower()

    def _get_result_cache(self, cache_key: Tuple[str, str, str, str]) -> Optional[AnalysisResult]:
        now = time.monotonic()
        expired = [k for k, (ts, _) in self._result_cache.items() if (now - ts) > SCAN_CACHE_TTL_S]
        for k in expired:
            self._result_cache.pop(k, None)
        entry = self._result_cache.get(cache_key)
        if entry is None:
            return None
        self._result_cache.move_to_end(cache_key)
        self._result_cache[cache_key] = (now, entry[1])
        return entry[1]

    def _put_result_cache(self, cache_key: Tuple[str, str, str, str], res: AnalysisResult) -> None:
        now = time.monotonic()
        expired = [k for k, (ts, _) in self._result_cache.items() if (now - ts) > SCAN_CACHE_TTL_S]
        for k in expired:
            self._result_cache.pop(k, None)
        self._result_cache[cache_key] = (now, res)
        self._result_cache.move_to_end(cache_key)
        while len(self._result_cache) > SCAN_CACHE_MAX:
            self._result_cache.popitem(last=False)

    def _find_cached_cfg(self, file_path: Path, sha256: str = "") -> Tuple[Optional[dict], bool]:
        """Look up pre-extracted CFG JSON by exact SHA-256 hash in data_v3."""
        sha = sha256.lower() if sha256 else (self._sha256_file(file_path) if file_path.exists() else "")
        if not sha:
            return None, False

        candidates: List[Tuple[Path, bool]] = [
            (PROJECT_ROOT / "data_v3" / "reduced" / "benign" / f"{sha}_cfg_reduced.json", True),
            (PROJECT_ROOT / "data_v3" / "reduced" / "malware" / f"{sha}_cfg_reduced.json", True),
            (PROJECT_ROOT / "data_v3" / "processed" / "cfgs_pcc" / f"{sha}.json", True),
            (PROJECT_ROOT / "data_v3" / "processed" / "benign" / f"{sha}_cfg.json", False),
            (PROJECT_ROOT / "data_v3" / "processed" / "malware" / f"{sha}_cfg.json", False),
        ]
        for p, is_red in candidates:
            if p.exists():
                try:
                    with open(p, "r", encoding="utf-8") as fh:
                        return json.load(fh), is_red
                except Exception:
                    pass
        return None, False

    def _prescreen_binary(
        self, p: Path, arm: str, t0: float, sha256: str
    ) -> Tuple[Dict[str, Any], Optional[AnalysisResult]]:
        """Run StaticPEInspector + early abstention gates shared by analyze and explain."""
        filename = p.name
        scr = self.config.screening
        pe_info = StaticPEInspector.inspect_pe(str(p), max_raw_pe_size_mb=scr.max_raw_pe_size_mb)
        if not pe_info.get("is_pe", False):
            return pe_info, self._abstain_result(
                filename=filename, arm=arm, code="UNSUPPORTED_FORMAT",
                reason=f"Invalid PE binary: {pe_info.get('error', 'Missing MZ header')}.",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )

        raw_size_mb = float(pe_info.get("raw_size_mb") or (pe_info.get("file_size", 0) / (1024.0 * 1024.0)))
        if raw_size_mb > scr.max_raw_pe_size_mb:
            return pe_info, self._abstain_result(
                filename=filename, arm=arm, code="TOO_LARGE",
                reason=f"Binary raw size ({raw_size_mb:.1f} MB) exceeds {scr.max_raw_pe_size_mb:.0f} MB pre-check limit; skipping angr extraction.",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )
        if pe_info.get("is_installer", False) and scr.abstain_on_installer:
            return pe_info, self._abstain_result(
                filename=filename, arm=arm, code="INSTALLER",
                reason=f"Installer wrapper ({pe_info.get('installer_type')}) detected — payload not analyzed directly.",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )
        if pe_info.get("is_frozen_script", False) and scr.abstain_on_frozen_script:
            return pe_info, self._abstain_result(
                filename=filename, arm=arm, code="FROZEN_SCRIPT",
                reason=f"Frozen script wrapper ({pe_info.get('frozen_script_type')}) detected — bootloader CFG is uninformative.",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )

        is_dotnet = bool(pe_info.get("is_dotnet", False))
        is_mixed_mode = bool(pe_info.get("is_mixed_mode", False))
        if is_dotnet and not is_mixed_mode and scr.abstain_on_managed_dotnet:
            return pe_info, self._abstain_result(
                filename=filename, arm=arm, code="DOTNET",
                reason=self.config.notices.get("dotnet_abstention_notice") or "Managed .NET CLR assembly.",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )
        if is_mixed_mode and scr.abstain_on_mixed_mode_cli:
            return pe_info, self._abstain_result(
                filename=filename, arm=arm, code="MIXED_MODE_CLI",
                reason="Mixed-mode C++/CLI binary contains managed IL alongside native code.",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )
        if pe_info.get("is_dll", False) and scr.abstain_on_dll:
            return pe_info, self._abstain_result(
                filename=filename, arm=arm, code="DLL",
                reason="Dynamic-Link Library (DLL) excluded from executable-only training/evaluation scope.",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )
        arch_key = str(pe_info.get("arch_key", "unsupported"))
        if arch_key not in ("x86", "x64") and scr.abstain_on_unsupported_arch:
            return pe_info, self._abstain_result(
                filename=filename, arm=arm, code="UNSUPPORTED_ARCH",
                reason=f"Unsupported architecture ({pe_info.get('architecture')}); only x86 and x64 are supported.",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )
        if pe_info.get("is_packed", False) and scr.abstain_on_packed:
            return pe_info, self._abstain_result(
                filename=filename, arm=arm, code="PACKED",
                reason=f"Packed/high-entropy binary detected ({pe_info.get('packed_reason')}).",
                pe_info=pe_info, t0=t0, sha256=sha256,
            )
        return pe_info, None

    @staticmethod
    def _apply_triage(
        bundle: VersionedBundle,
        *,
        delta_z: float,
        p_benign: float,
        p_malware: float,
        arch_key: str,
        toolchain_tag: Optional[str],
        seed_delta_zs: List[float],
        triage_mode: str,
    ) -> Tuple[str, List[str], float, float, float, List[str]]:
        if triage_mode == "direct":
            verdict = "MALWARE" if delta_z >= 0.0 else "BENIGN"
            conf = p_malware if verdict == "MALWARE" else p_benign
            return (
                verdict,
                [],
                0.0,
                0.0,
                conf,
                ["Direct model mode (delta_z >= 0; no REVIEW or toolchain overrides)."],
            )
        thr_pair = bundle.thresholds_by_arch.get(arch_key, bundle.thresholds_by_arch["x64"])
        verdict, review_reasons = bundle.triage_from_logits(
            delta_z=delta_z,
            arch_key=arch_key,
            toolchain_tag=toolchain_tag,
            seed_delta_zs=seed_delta_zs,
        )
        conf = p_malware if verdict == "MALWARE" else (p_benign if verdict == "BENIGN" else max(p_malware, p_benign))
        return verdict, review_reasons, float(thr_pair["low"]), float(thr_pair["high"]), conf, list(review_reasons)

    def analyze_binary(
        self,
        file_path: str,
        arm: Optional[str] = None,
        provided_graph: Optional[Tuple[np.ndarray, np.ndarray]] = None,
        triage_mode: str = "calibrated",
    ) -> AnalysisResult:
        if triage_mode not in ("calibrated", "direct"):
            raise ValueError(f"Unsupported triage_mode '{triage_mode}'; use 'calibrated' or 'direct'.")
        with self._job_lock:
            return self._analyze_binary_locked(
                file_path, arm=arm, provided_graph=provided_graph, triage_mode=triage_mode
            )

    def _analyze_binary_locked(
        self,
        file_path: str,
        arm: Optional[str] = None,
        provided_graph: Optional[Tuple[np.ndarray, np.ndarray]] = None,
        triage_mode: str = "calibrated",
    ) -> AnalysisResult:
        t0 = time.perf_counter()
        arm = arm or self.config.inference.default_arm
        p = Path(file_path)
        filename = p.name
        model_arm_key = f"{arm}_arm" if not arm.endswith("_arm") else arm
        bundle = self.bundles.get(model_arm_key)
        if bundle is None:
            raise RuntimeError(f"Model bundle '{model_arm_key}' not loaded.")

        sha256 = ""
        if p.exists():
            try:
                sha256 = self._sha256_file(p)
            except OSError as exc:
                return self._abstain_result(
                    filename=filename, arm=arm, code="UNSUPPORTED_FORMAT",
                    reason=f"Cannot read binary (OS/AV lock): {exc}.",
                    pe_info={"is_pe": False, "error": str(exc)}, t0=t0,
                )
        cache_key = (sha256, model_arm_key, bundle.version, triage_mode)
        if provided_graph is None and sha256:
            cached_res = self._get_result_cache(cache_key)
            if cached_res is not None and ((not cached_res.scan_id) or self._touch_scan_cache(cached_res.scan_id)):
                from dataclasses import replace
                return replace(
                    cached_res,
                    filename=filename,
                    cache_hit=True,
                    elapsed_time_s=round(time.perf_counter() - t0, 3),
                    warnings=list(dict.fromkeys([*cached_res.warnings, "SHA256_CACHE_HIT"])),
                )

        # 1. Static PE Pre-Screening (INFO + early abstention gates + opt-in static UPX unpack)
        extra_warnings: List[str] = []
        tmp_ctx: Optional[tempfile.TemporaryDirectory] = None
        analysis_path = p
        cfg_sha = sha256
        try:
            pe_info, abstain_res = self._prescreen_binary(p, arm=arm, t0=t0, sha256=sha256)
            if (
                abstain_res is not None
                and abstain_res.abstention_code == "PACKED"
                and self.config.screening.unpack_upx
                and provided_graph is None
                and is_upx_candidate(pe_info)
            ):
                tmp_ctx = tempfile.TemporaryDirectory(prefix="gs_upx_")
                upx_res = safe_upx_unpack(
                    str(p), tmp_ctx.name, max_unpacked_mb=self.config.screening.max_raw_pe_size_mb
                )
                if upx_res.ok and upx_res.unpacked_path:
                    analysis_path = Path(upx_res.unpacked_path)
                    cfg_sha = self._sha256_file(analysis_path)
                    extra_warnings.append("UPX_UNPACKED_STATIC")
                    pe_info, abstain_res = self._prescreen_binary(
                        analysis_path, arm=arm, t0=t0, sha256=sha256
                    )
                    if abstain_res is not None:
                        abstain_res.filename = filename
                        abstain_res.warnings = list(dict.fromkeys([*abstain_res.warnings, *extra_warnings]))
                        return abstain_res
                else:
                    extra_warnings.append(f"UPX_UNPACK_SKIPPED ({upx_res.reason})")
                    abstain_res.warnings = list(dict.fromkeys([*abstain_res.warnings, *extra_warnings]))
                    return abstain_res
            if abstain_res is not None:
                return abstain_res
            is_dotnet = bool(pe_info.get("is_dotnet", False))
            is_mixed_mode = bool(pe_info.get("is_mixed_mode", False))
            arch_key = str(pe_info.get("arch_key", "unsupported"))

            # 2. Shared CFG Acquisition & Featurization
            angr_time_s, featurize_time_s = 0.0, 0.0
            raw_nodes: List[Dict[str, Any]] = []
            if provided_graph is not None:
                x, edge_index = provided_graph
            else:
                cached_cfg, is_red = self._find_cached_cfg(analysis_path, sha256=cfg_sha)
                timeout_s = (
                    self.config.inference.angr_timeout_x86_s
                    if arch_key == "x86"
                    else self.config.inference.angr_timeout_x64_s
                )
                feat_res = extract_and_featurize(
                    bundle,
                    cfg_dict=cached_cfg,
                    file_path=str(analysis_path),
                    reduce_pcc=True,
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
                        pe_info=pe_info, warnings=list(extra_warnings), t0=t0,
                        angr_time_s=angr_time_s, featurize_time_s=featurize_time_s,
                    )
                x = feat_res["x"]
                edge_index = feat_res["edge_index"]
                raw_nodes = feat_res.get("raw_nodes") or []
                if cached_cfg is not None:
                    extra_warnings.append("CACHED_CFG_USED")
                else:
                    extra_warnings.append(f"LIVE_ANGR_EXTRACTED ({angr_time_s}s)")
        finally:
            if tmp_ctx is not None:
                tmp_ctx.cleanup()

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

        # 3. Neural Inference (3-seed ensemble + mean AttentionalGraphReadout weights)
        t_mod0 = time.perf_counter()
        pred = predict_ensemble_with_attention(bundle, x, edge_index)
        z0 = pred["mean_z0"]
        z1 = pred["mean_z1"]
        delta_z = pred["mean_delta_z"]
        p_benign = pred["mean_p_ben"]
        p_malware = pred["mean_p_mal"]
        mean_attn = pred["mean_attention"]
        model_time_ms = round((time.perf_counter() - t_mod0) * 1000.0, 3)

        # 4. Triage (calibrated v5.1 3-zone vs direct delta_z >= 0 model decision)
        toolchain_info = dict(pe_info.get("toolchain") or {})
        verdict, review_reasons, thr_low, thr_high, confidence, triage_warnings = self._apply_triage(
            bundle,
            delta_z=delta_z,
            p_benign=p_benign,
            p_malware=p_malware,
            arch_key=arch_key,
            toolchain_tag=toolchain_info.get("toolchain_tag"),
            seed_delta_zs=pred["seed_delta_zs"],
            triage_mode=triage_mode,
        )
        if triage_warnings:
            warnings.extend(triage_warnings)
        if arch_key == "x64":
            warnings.append(
                self.config.notices.get("x64_confidence_notice")
                or "x64 verdicts are lower-confidence (requires cross-seed spread < 2.5)."
            )

        viz = build_cfg_explainability(
            raw_nodes=raw_nodes,
            edge_index=edge_index,
            mean_attn=mean_attn,
        )
        scan_id = f"{(sha256 or 'graph')[:12]}_{arm}_{uuid.uuid4().hex[:8]}"
        self._put_scan_cache(
            scan_id,
            {
                "n_nodes": n_nodes,
                "raw_nodes": raw_nodes,
                "in_deg": viz["in_deg"],
                "out_deg": viz["out_deg"],
                "mean_attn": mean_attn,
                "norm_attn": viz["norm_attn"],
                "x_struct": np.array(x[:, :12], dtype=np.float32, copy=True),
            },
        )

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
            thresholds={"arch": arch_key, "low": thr_low, "high": thr_high},
            seed_delta_zs=pred["seed_delta_zs"],
            scan_id=scan_id,
            top_attended_blocks=viz["top_attended_blocks"],
            cfg_graph=viz["cfg_graph"],
        )
        if provided_graph is None and sha256:
            self._put_result_cache(cache_key, res)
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
            t0 = time.perf_counter()
            arm = arm or self.config.inference.default_arm
            p = Path(file_path)
            model_arm_key = f"{arm}_arm" if not arm.endswith("_arm") else arm
            bundle = self.bundles.get(model_arm_key)
            if bundle is None:
                raise RuntimeError(f"Model bundle '{model_arm_key}' not loaded.")

            sha256 = self._sha256_file(p) if p.exists() else ""
            pe_info, abstain_res = self._prescreen_binary(p, arm=arm, t0=t0, sha256=sha256)
            if abstain_res is not None:
                return {
                    "error": abstain_res.abstention_reason,
                    "is_abstention": True,
                    "abstention_code": abstain_res.abstention_code,
                }

            arch_key = str(pe_info.get("arch_key", "unsupported"))
            timeout_s = (
                self.config.inference.angr_timeout_x86_s
                if arch_key == "x86"
                else self.config.inference.angr_timeout_x64_s
            )
            cached_cfg, is_red = self._find_cached_cfg(p, sha256=sha256)
            feat_res = extract_and_featurize(
                bundle,
                cfg_dict=cached_cfg,
                file_path=str(p),
                reduce_pcc=True,
                is_already_reduced=is_red,
                timeout_s=timeout_s,
                memory_cap_mb=self.config.inference.memory_cap_mb,
                max_nodes_abstain=self.config.screening.max_nodes_abstain,
            )
            if feat_res.get("error_code"):
                return {"error": feat_res["error_reason"], "is_abstention": True, "abstention_code": feat_res["error_code"]}

            fatal_reason, fatal_explanation, _ = self.screener.screen(
                num_nodes=int(feat_res["x"].shape[0]),
                num_edges=int(feat_res["edge_index"].shape[1]),
                is_dotnet=bool(pe_info.get("is_dotnet", False)),
                is_mixed_mode=bool(pe_info.get("is_mixed_mode", False)),
                is_pe=True,
            )
            if fatal_reason is not None:
                code = "ZERO_NODES" if fatal_reason == AbstentionReason.EMPTY_CFG else fatal_reason.name
                return {"error": fatal_explanation or code, "is_abstention": True, "abstention_code": code}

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
