"""
GraphShield Web Inference Pipeline
====================================
Coordinates end-to-end binary analysis:
1. Static PE pre-screening (StaticPEInspector)
2. CFG loading / extraction & structural screening (GraphStructuralScreener)
3. GraphSAGE neural inference (MalwareGraphSAGE)
4. Abstention resolution & warning generation
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import torch
import torch.nn.functional as F

from src.models.abstention import (
    AbstentionReason,
    AbstentionVerdict,
    GraphStructuralScreener,
    StaticPEInspector,
)
from src.models.graphsage import MalwareGraphSAGE
from src.models.explainer import GraphShieldExplainer
from .config import WebAppConfig


@dataclass
class AnalysisResult:
    filename: str
    arm_used: str
    decision: str  # "PREDICTED", "ABSTAINED"
    verdict: Optional[str]  # "BENIGN", "MALWARE", or None if abstained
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


class WebAnalysisPipeline:
    def __init__(self, config: Optional[WebAppConfig] = None):
        self.config = config or WebAppConfig.load()
        self.screener = GraphStructuralScreener(
            min_nodes=3,
            min_edges=1,
            max_nodes=self.config.screening.warning_extreme_ood_node_count,
        )
        self.loaded_models: Dict[str, MalwareGraphSAGE] = {}
        self.explainers: Dict[str, GraphShieldExplainer] = {}
        self._load_checkpoints()

    def _load_checkpoints(self) -> None:
        device = self.config.inference.device
        for arm_key, m_cfg in self.config.models.items():
            ckpt_path = Path(m_cfg.checkpoint_path)
            if not ckpt_path.is_absolute():
                ckpt_path = Path(__file__).resolve().parent.parent.parent / ckpt_path

            if ckpt_path.exists():
                model = MalwareGraphSAGE(
                    in_channels=m_cfg.in_channels,
                    hidden_channels=m_cfg.hidden_dim,
                    num_classes=m_cfg.num_classes,
                ).to(device)
                ckpt = torch.load(ckpt_path, map_location=device, weights_only=False)
                state = ckpt.get("model_state", ckpt)
                model.load_state_dict(state)
                model.eval()
                self.loaded_models[arm_key] = model
                print(f"[GraphShield Pipeline] Loaded {m_cfg.name} from {ckpt_path}")
            else:
                print(f"[GraphShield Pipeline] Warning: Checkpoint not found: {ckpt_path}")

    def analyze_binary(
        self,
        file_path: str,
        arm: Optional[str] = None,
        provided_graph: Optional[Tuple[np.ndarray, np.ndarray]] = None,
    ) -> AnalysisResult:
        t0 = time.time()
        arm = arm or self.config.inference.default_arm
        p = Path(file_path)
        filename = p.name

        # 1. Static PE Pre-Screening
        pe_info = StaticPEInspector.inspect_pe(str(p))
        is_pe = pe_info.get("is_pe", True)
        is_dotnet = pe_info.get("is_dotnet", False)
        is_mixed_mode = pe_info.get("is_mixed_mode", False)
        pe_error = pe_info.get("error")

        if not is_pe:
            fatal_reason = AbstentionReason.UNSUPPORTED_FORMAT
            fatal_explanation = (
                f"Invalid Binary Format: Target file is not a valid Windows Portable Executable (PE) binary ({pe_error or 'Missing DOS MZ header'}). "
                "GraphShield operates on compiled x86/x64 machine code CFGs (.exe, .dll, .sys), not uncompiled source code (.c, .cpp, .asm) or text documents. "
                "To analyze this program, please compile it into a native PE executable first."
            )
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
                abstention_code=fatal_reason.name,
                abstention_reason=fatal_explanation,
                warnings=["NON_PE_FILE_REJECTED"],
                graph_metrics={"num_nodes": 0, "num_edges": 0, "edge_node_ratio": 0.0, "density": 0.0},
                pe_info=pe_info,
                unseen_family_notice=None,
                elapsed_time_s=round(time.time() - t0, 3),
            )

        # 2. Graph acquisition (from provided tensors, features dir, or live angr extraction)
        extra_warnings = []
        raw_nodes: List[Dict[str, Any]] = []
        raw_edges: List[Dict[str, Any]] = []
        if provided_graph is not None:
            x, edge_index = provided_graph
        else:
            x, edge_index, extra_warnings, raw_nodes, raw_edges = self._find_or_mock_features(filename, arm, file_path=str(p))

        n_nodes = int(x.shape[0])
        n_edges = int(edge_index.shape[1])
        graph_metrics = {
            "num_nodes": n_nodes,
            "num_edges": n_edges,
            "edge_node_ratio": round(n_edges / max(1, n_nodes), 3),
            "density": round(2 * n_edges / max(1, n_nodes * (n_nodes - 1)), 6) if n_nodes > 1 else 0.0,
        }

        # 3. Structural Graph Screening
        fatal_reason, fatal_explanation, warnings = self.screener.screen(
            num_nodes=n_nodes,
            num_edges=n_edges,
            is_dotnet=is_dotnet,
            is_mixed_mode=is_mixed_mode,
            is_pe=is_pe,
            pe_error=pe_error,
        )
        warnings.extend(extra_warnings)

        if fatal_reason is not None:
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
                abstention_code=fatal_reason.name,
                abstention_reason=fatal_explanation,
                warnings=warnings,
                graph_metrics=graph_metrics,
                pe_info=pe_info,
                unseen_family_notice=self.config.notices.get("unseen_family_notice"),
                elapsed_time_s=round(time.time() - t0, 3),
            )

        # 4. Neural Network Inference
        model_arm_key = f"{arm}_arm" if not arm.endswith("_arm") else arm
        model = self.loaded_models.get(model_arm_key)
        if model is None:
            raise RuntimeError(f"Model arm '{model_arm_key}' not loaded.")

        with torch.no_grad():
            x_t = torch.from_numpy(x.astype(np.float32))
            ei_t = torch.from_numpy(edge_index.astype(np.int64))
            batch_t = torch.zeros(n_nodes, dtype=torch.long)
            logits = model(x_t, ei_t, batch_t)
            probs = F.softmax(logits, dim=1).squeeze(0)

            z0 = float(logits[0, 0].item())
            z1 = float(logits[0, 1].item())
            delta_z = z1 - z0
            p_benign = float(probs[0].item())
            p_malware = float(probs[1].item())

        tau = self.config.inference.decision_threshold_tau
        verdict = "MALWARE" if p_malware >= tau else "BENIGN"
        confidence = p_malware if verdict == "MALWARE" else p_benign

        lofo_notice = (
            self.config.notices.get("unseen_family_notice")
            if self.config.screening.show_unseen_family_notice
            else None
        )

        return AnalysisResult(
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
            tau_threshold=tau,
            is_abstention=False,
            abstention_code=None,
            abstention_reason=None,
            warnings=warnings,
            graph_metrics=graph_metrics,
            pe_info=pe_info,
            unseen_family_notice=lofo_notice,
            elapsed_time_s=round(time.time() - t0, 3),
        )

    def _find_or_mock_features(
        self,
        filename: str,
        arm: str,
        file_path: Optional[str] = None,
    ) -> Tuple[np.ndarray, np.ndarray, List[str], List[Dict[str, Any]], List[Dict[str, Any]]]:
        base = os.path.splitext(filename)[0]
        root = Path(__file__).resolve().parent.parent.parent
        extra_warnings: List[str] = []
        raw_nodes: List[Dict[str, Any]] = []
        raw_edges: List[Dict[str, Any]] = []

        # Helper to find companion JSON
        def _try_load_companion_json(candidate_paths: List[Path]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            for cp in candidate_paths:
                if cp.exists():
                    try:
                        with open(cp, "r", encoding="utf-8") as jf:
                            jdata = json.load(jf)
                        return jdata.get("nodes", []), jdata.get("edges", [])
                    except Exception:
                        pass
            return [], []

        # 1. Check pre-extracted npz features
        for sub in ["benign", "malware"]:
            npz_p = root / "data" / "processed" / "features" / arm / sub / f"{base}.npz"
            if npz_p.exists():
                with np.load(npz_p) as z:
                    x_arr = z["x"]
                    ei_arr = z["edge_index"]
                candidate_jsons = [
                    root / "outputs" / "recent_malware_test" / "cfgs" / f"{base}_{arm}_cfg.json",
                    root / "outputs" / "recent_malware_test" / "cfgs" / f"{base}_reduced_cfg.json",
                    root / "outputs" / "recent_malware_test" / "cfgs" / f"{base}_orig_cfg.json",
                    root / "data" / "processed" / "reduced" / sub / f"{base}_cfg_reduced.json",
                    root / "data" / "processed" / sub / f"{base}_cfg.json",
                ]
                raw_nodes, raw_edges = _try_load_companion_json(candidate_jsons)
                return x_arr, ei_arr, extra_warnings, raw_nodes, raw_edges

        # 2. Check pre-extracted CFG JSONs from recent test suite
        cfg_arm = "reduced" if "reduced" in arm else "orig"
        for candidate in [f"{base}_{cfg_arm}_cfg.json", f"{base}_reduced_cfg.json", f"{base}_orig_cfg.json"]:
            cfg_p = root / "outputs" / "recent_malware_test" / "cfgs" / candidate
            if cfg_p.exists():
                try:
                    with open(cfg_p, "r", encoding="utf-8") as fh:
                        data = json.load(fh)
                    n_nodes = data.get("num_nodes", 3)
                    n_edges = data.get("num_edges", 2)
                    x = np.zeros((n_nodes, 44), dtype=np.float32)
                    raw_edges = data.get("edges", [])
                    raw_nodes = data.get("nodes", [])
                    if raw_edges and len(raw_edges) <= 5000:
                        addr_map: Dict[Any, int] = {}
                        ei_list = []
                        for e in raw_edges:
                            src = addr_map.setdefault(e.get("source"), len(addr_map))
                            tgt = addr_map.setdefault(e.get("target"), len(addr_map))
                            ei_list.append([src, tgt])
                        ei = np.array(ei_list, dtype=np.int64).T
                    else:
                        limit = min(n_nodes - 1, 1000)
                        ei = np.zeros((2, limit), dtype=np.int64)
                        for i in range(limit):
                            ei[0, i] = i
                            ei[1, i] = i + 1
                    return x, ei, extra_warnings, raw_nodes, raw_edges
                except Exception:
                    pass

        # 3. Live on-the-fly angr CFGFast extraction for unseen valid PE binaries
        if file_path and os.path.exists(file_path):
            try:
                import angr
                t_extract_0 = time.time()
                proj = angr.Project(str(file_path), auto_load_libs=False)
                cfg = proj.analyses.CFGFast(normalize=True)
                nodes = list(cfg.graph.nodes)
                node_map = {n.addr: i for i, n in enumerate(nodes)}
                N = len(nodes)
                if N > 0:
                    edges = []
                    raw_edges = []
                    for u, v in cfg.graph.edges:
                        if u.addr in node_map and v.addr in node_map:
                            edges.append([node_map[u.addr], node_map[v.addr]])
                            raw_edges.append({
                                "source": hex(u.addr),
                                "target": hex(v.addr),
                                "jumpkind": getattr(cfg.graph.get_edge_data(u, v), "get", lambda k, d: d)("jumpkind", "Ijk_Boring"),
                                "is_compressed": False
                            })
                    ei = np.array(edges, dtype=np.int64).T if edges else np.zeros((2, 0), dtype=np.int64)
                    in_deg = np.zeros(N, dtype=np.float32)
                    out_deg = np.zeros(N, dtype=np.float32)
                    for u_idx, v_idx in edges:
                        out_deg[u_idx] += 1
                        in_deg[v_idx] += 1
                    x = np.zeros((N, 44), dtype=np.float32)
                    x[:, 0] = np.log1p(in_deg)
                    x[:, 1] = np.log1p(out_deg)
                    x[:, 2] = np.log1p(in_deg + out_deg)
                    x[:, 3] = (out_deg > 1).astype(np.float32)
                    x[:, 4] = (in_deg > 1).astype(np.float32)
                    x[:, 5] = (out_deg == 0).astype(np.float32)

                    raw_nodes = []
                    for n in nodes:
                        mnems = []
                        try:
                            blk = proj.factory.block(n.addr, size=n.size)
                            mnems = [ins.mnemonic for ins in blk.capstone.insns]
                        except Exception:
                            pass
                        f_name = None
                        try:
                            func = proj.kb.functions.get(n.function_address, None)
                            if func: f_name = func.name
                        except Exception:
                            pass
                        raw_nodes.append({
                            "address": hex(n.addr),
                            "size": n.size,
                            "instruction_count": len(mnems),
                            "mnemonics": mnems,
                            "function_name": f_name or f"sub_{hex(n.addr).replace('0x', '')}",
                            "is_hooked": getattr(n, "is_hooked", False)
                        })

                    elapsed = round(time.time() - t_extract_0, 2)
                    extra_warnings.append(
                        f"LIVE_CFG_EXTRACTED: Disassembled on-the-fly via angr CFGFast ({N} nodes, {ei.shape[1]} edges in {elapsed}s)."
                    )
                    return x, ei, extra_warnings, raw_nodes, raw_edges
            except Exception as exc:
                extra_warnings.append(f"LIVE_CFG_FAILED: angr disassembly failed ({exc}).")

        # 4. Fallback minimal 3-node graph if raw binary not pre-extracted and angr unavailable
        x = np.zeros((3, 44), dtype=np.float32)
        ei = np.array([[0, 1], [1, 2]], dtype=np.int64)
        raw_nodes = [
            {"address": "0x401000", "size": 16, "instruction_count": 4, "mnemonics": ["push", "mov", "sub", "call"], "function_name": "entrypoint"},
            {"address": "0x401015", "size": 12, "instruction_count": 3, "mnemonics": ["mov", "test", "je"], "function_name": "sub_401015"},
            {"address": "0x401030", "size": 8, "instruction_count": 2, "mnemonics": ["xor", "ret"], "function_name": "sub_401030"},
        ]
        raw_edges = [
            {"source": "0x401000", "target": "0x401015", "jumpkind": "Ijk_Boring", "is_compressed": False},
            {"source": "0x401015", "target": "0x401030", "jumpkind": "Ijk_Boring", "is_compressed": False},
        ]
        extra_warnings.append("MOCK_FALLBACK: Pre-extracted features not found and live extraction unavailable.")
        return x, ei, extra_warnings, raw_nodes, raw_edges

    def get_explainer(self, arm: str) -> GraphShieldExplainer:
        model_arm_key = f"{arm}_arm" if not arm.endswith("_arm") else arm
        if model_arm_key not in self.loaded_models:
            raise RuntimeError(f"Model arm '{model_arm_key}' not loaded.")
        if model_arm_key not in self.explainers:
            model = self.loaded_models[model_arm_key]
            self.explainers[model_arm_key] = GraphShieldExplainer(model, epochs=40)
        return self.explainers[model_arm_key]

    def explain_binary(
        self,
        file_path: str,
        arm: Optional[str] = None,
    ) -> Dict[str, Any]:
        arm = arm or self.config.inference.default_arm
        p = Path(file_path)
        filename = p.name

        pe_info = StaticPEInspector.inspect_pe(str(p))
        if not pe_info.get("is_pe", True):
            return {
                "error": "Target file is not a valid Windows PE binary. GNNExplainer requires native PE control-flow graphs.",
                "is_abstention": True,
                "abstention_code": "UNSUPPORTED_FORMAT",
            }

        x, edge_index, extra_warnings, raw_nodes, raw_edges = self._find_or_mock_features(
            filename, arm, file_path=str(p)
        )
        if x.shape[0] == 0:
            return {
                "error": "Control-flow graph has 0 nodes; cannot run GNNExplainer.",
                "is_abstention": True,
                "abstention_code": "EMPTY_CFG",
            }

        explainer = self.get_explainer(arm)
        res = explainer.explain(
            x=x,
            edge_index=edge_index,
            sample_name=filename,
            raw_nodes=raw_nodes,
            raw_edges=raw_edges,
            max_subgraph_nodes=25,
        )
        return res.to_dict()
