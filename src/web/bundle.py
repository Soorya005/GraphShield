"""
Versioned v2 Inference Bundle & Shared extract_and_featurize()
================================================================
Packages SVD + HashingVectorizer + ImprovedGraphShield + TemperatureScaler +
pooled-OOF per-arch raw-logit thresholds into a single versioned bundle.

Strictly enforces Ground Rule 4:
  Rich Header and toolchain tags NEVER enter node features or model logits;
  they are returned as INFO metadata and used strictly for REVIEW routing.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

from src.cfg.reducer import compress_cfg
from src.features.cfg_parser import parse_cfg_dict
from src.features.fit_svd import load_svd, transform_tokens
from src.features.structural_features import compute_structural_features
from src.features.text_features import graph_tokens
from src.models.improved_graphsage import ImprovedGraphShield

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

DEFAULT_THRESHOLDS_BY_ARCH: Dict[str, Dict[str, float]] = {
    # Selected strictly on 5-fold cross-fitted 3-seed v5 OOF (seeds 43, 44, 45)
    # under accepted FPR <= 2% and accepted TPR >= 95% (wide x64 CIs).
    "x86": {"low": -1.3534, "high": 3.3894},
    "x64": {"low": -3.0552, "high": 2.9423},
}

DEFAULT_SPREAD_CUTOFFS_BY_ARCH: Dict[str, Optional[float]] = {
    "x86": None,
    "x64": 2.5,
}

REVIEW_TOOLCHAIN_TAGS = {
    "gcc_mingw": "GNU/MinGW toolchain signature",
    "msys2_dll": "MSYS2 POSIX runtime import (msys-2.0.dll)",
    "go_buildinfo": "Go toolchain signature (go buildinfo)",
}


class TemperatureScaler(nn.Module):
    def __init__(self):
        super().__init__()
        self.temperature = nn.Parameter(torch.ones(1) * 1.5)

    def forward(self, logits: torch.Tensor) -> torch.Tensor:
        temp = torch.clamp(self.temperature, min=0.05, max=10.0)
        return logits / temp


@dataclass
class VersionedBundle:
    version: str
    model: nn.Module
    scaler: Optional[TemperatureScaler]
    svd: Any
    hasher: Any
    thresholds_by_arch: Dict[str, Dict[str, float]] = field(
        default_factory=lambda: dict(DEFAULT_THRESHOLDS_BY_ARCH)
    )
    spread_cutoffs_by_arch: Dict[str, Optional[float]] = field(
        default_factory=lambda: dict(DEFAULT_SPREAD_CUTOFFS_BY_ARCH)
    )
    device: str = "cpu"
    ensemble_models: List[nn.Module] = field(default_factory=list)
    ensemble_scalers: List[Optional[TemperatureScaler]] = field(default_factory=list)

    @staticmethod
    def _load_single_model_and_scaler(
        model_path: Path,
        scaler_path: Optional[Path],
        device: str,
        hidden_dim: int,
    ) -> Tuple[nn.Module, Optional[TemperatureScaler]]:
        ckpt = torch.load(model_path, map_location=device, weights_only=False)
        state = ckpt.get("model_state", ckpt) if isinstance(ckpt, dict) else ckpt
        model = ImprovedGraphShield(
            in_channels=44, hidden_channels=hidden_dim, num_classes=2, num_layers=3, dropout=0.5
        ).to(device)
        model.load_state_dict(state)
        model.eval()

        scaler: Optional[TemperatureScaler] = None
        if scaler_path is not None and scaler_path.exists():
            scaler = TemperatureScaler().to(device)
            s_state = torch.load(scaler_path, map_location=device, weights_only=False)
            scaler.load_state_dict(s_state)
            scaler.eval()
        return model, scaler

    @classmethod
    def load_v2(
        cls,
        model_path: Path,
        scaler_path: Optional[Path],
        svd_path: Path,
        thresholds_by_arch: Optional[Dict[str, Dict[str, float]]] = None,
        spread_cutoffs_by_arch: Optional[Dict[str, Optional[float]]] = None,
        version: str = "v5.1.0",
        device: str = "cpu",
        hidden_dim: int = 64,
    ) -> VersionedBundle:
        return cls.load_ensemble(
            model_paths=[model_path],
            scaler_paths=[scaler_path] if scaler_path is not None else [],
            svd_path=svd_path,
            thresholds_by_arch=thresholds_by_arch,
            spread_cutoffs_by_arch=spread_cutoffs_by_arch,
            version=version,
            device=device,
            hidden_dim=hidden_dim,
        )

    @classmethod
    def load_ensemble(
        cls,
        model_paths: List[Path],
        scaler_paths: List[Optional[Path]],
        svd_path: Path,
        thresholds_by_arch: Optional[Dict[str, Dict[str, float]]] = None,
        spread_cutoffs_by_arch: Optional[Dict[str, Optional[float]]] = None,
        version: str = "v5.1.0",
        device: str = "cpu",
        hidden_dim: int = 64,
    ) -> VersionedBundle:
        if not model_paths:
            raise ValueError("model_paths must contain at least one checkpoint path")
        models: List[nn.Module] = []
        scalers: List[Optional[TemperatureScaler]] = []
        for idx, mp in enumerate(model_paths):
            sp = scaler_paths[idx] if idx < len(scaler_paths) else None
            m, sc = cls._load_single_model_and_scaler(mp, sp, device=device, hidden_dim=hidden_dim)
            models.append(m)
            scalers.append(sc)

        hasher, svd = load_svd(str(svd_path))
        return cls(
            version=version,
            model=models[0],
            scaler=scalers[0] if scalers else None,
            svd=svd,
            hasher=hasher,
            thresholds_by_arch=thresholds_by_arch or dict(DEFAULT_THRESHOLDS_BY_ARCH),
            spread_cutoffs_by_arch=(
                spread_cutoffs_by_arch
                if spread_cutoffs_by_arch is not None
                else dict(DEFAULT_SPREAD_CUTOFFS_BY_ARCH)
            ),
            device=device,
            ensemble_models=models,
            ensemble_scalers=scalers,
        )

    def triage_from_logits(
        self,
        delta_z: float,
        arch_key: str,
        toolchain_tag: Optional[str] = None,
        seed_delta_zs: Optional[List[float]] = None,
    ) -> Tuple[str, List[str]]:
        """3-way triage (BENIGN / REVIEW / MALWARE) using per-arch OOF logits, toolchain & seed-spread gates."""
        thr = self.thresholds_by_arch.get(arch_key, self.thresholds_by_arch["x64"])
        low, high = float(thr["low"]), float(thr["high"])
        reasons: List[str] = []

        if delta_z >= high:
            verdict = "MALWARE"
        elif delta_z >= low:
            verdict = "REVIEW"
            reasons.append(f"Borderline raw logit diff ({delta_z:.3f} in [{low:.3f}, {high:.3f}))")
        else:
            verdict = "BENIGN"

        if toolchain_tag in REVIEW_TOOLCHAIN_TAGS:
            reasons.append(f"Toolchain review flag: {REVIEW_TOOLCHAIN_TAGS[toolchain_tag]}")
            if verdict == "BENIGN":
                verdict = "REVIEW"

        if verdict in ("BENIGN", "MALWARE") and seed_delta_zs and len(seed_delta_zs) >= 2:
            spread = float(max(seed_delta_zs) - min(seed_delta_zs))
            sc = self.spread_cutoffs_by_arch.get(arch_key)
            if sc is not None and spread >= float(sc):
                verdict = "REVIEW"
                reasons.append(f"Cross-seed logit spread ({spread:.3f} >= {float(sc):.3f} for {arch_key})")

        return verdict, reasons


def predict_ensemble_with_attention(
    bundle: VersionedBundle,
    x: np.ndarray,
    edge_index: np.ndarray,
) -> Dict[str, Any]:
    """Run all loaded ensemble checkpoints and return mean logits, probs, and node attention."""
    models = bundle.ensemble_models or [bundle.model]
    scalers = bundle.ensemble_scalers or [bundle.scaler] * len(models)

    n_nodes = int(x.shape[0])
    x_t = torch.from_numpy(x.astype(np.float32, copy=False)).to(bundle.device)
    ei_t = torch.from_numpy(edge_index.astype(np.int64, copy=False)).to(bundle.device)
    batch_t = torch.zeros(n_nodes, dtype=torch.long, device=bundle.device)

    z0s: List[float] = []
    z1s: List[float] = []
    dzs: List[float] = []
    pmals: List[float] = []
    attn_sum = np.zeros(n_nodes, dtype=np.float64)

    for idx, model in enumerate(models):
        scaler = scalers[idx] if idx < len(scalers) else None
        captured: List[torch.Tensor] = []

        def _capture_gate(_mod: nn.Module, _inp: Any, out: torch.Tensor) -> None:
            captured.append(out.detach())

        gate_mod = getattr(getattr(getattr(model, "att_readout", None), "attention_pool", None), "gate_nn", None)
        handle = gate_mod.register_forward_hook(_capture_gate) if gate_mod is not None else None
        try:
            with torch.no_grad():
                raw_logits = model(x_t, ei_t, batch_t)
                scaled_logits = scaler(raw_logits) if scaler is not None else raw_logits
                probs = F.softmax(scaled_logits, dim=1).squeeze(0)
                z0 = float(raw_logits[0, 0].item())
                z1 = float(raw_logits[0, 1].item())
                p_mal = float(probs[1].item())
        finally:
            if handle is not None:
                handle.remove()

        z0s.append(z0)
        z1s.append(z1)
        dzs.append(z1 - z0)
        pmals.append(p_mal)
        if captured:
            attn_t = F.softmax(captured[0].squeeze(-1), dim=0)
            attn_sum += attn_t.cpu().numpy().astype(np.float64)
        else:
            attn_sum += 1.0 / max(1, n_nodes)

    mean_attn = (attn_sum / max(1, len(models))).astype(np.float32)
    mean_p_mal = float(np.mean(pmals))
    return {
        "mean_z0": float(np.mean(z0s)),
        "mean_z1": float(np.mean(z1s)),
        "mean_delta_z": float(np.mean(dzs)),
        "seed_delta_zs": [round(float(v), 4) for v in dzs],
        "mean_p_mal": mean_p_mal,
        "mean_p_ben": 1.0 - mean_p_mal,
        "mean_attention": mean_attn,
    }


import re

def sanitize_filename(name: str) -> str:
    """Strip directory traversal and unsafe characters from uploaded filenames."""
    base = Path(name).name or "upload.bin"
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).lstrip(".")
    return cleaned or "upload.bin"


_ANGR_WORKER_CODE = """
import json, sys
file_path, out_json, mem_mb = sys.argv[1], sys.argv[2], int(sys.argv[3])
if sys.platform == "win32":
    try:
        import ctypes, ctypes.wintypes as wt
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.restype = wt.HANDLE
        k32.GetCurrentProcess.restype = wt.HANDLE
        k32.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]
        k32.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
        class _JOB_BASIC(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", wt.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wt.DWORD),
                        ("Affinity", ctypes.c_size_t), ("PriorityClass", wt.DWORD), ("SchedulingClass", wt.DWORD)]
        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [("r", ctypes.c_uint64), ("w", ctypes.c_uint64), ("o", ctypes.c_uint64),
                        ("rt", ctypes.c_uint64), ("wt", ctypes.c_uint64), ("ot", ctypes.c_uint64)]
        class _JOB_EXT(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", _JOB_BASIC), ("IoInfo", _IO_COUNTERS),
                        ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]
        _job = k32.CreateJobObjectW(None, None)
        if _job:
            _info = _JOB_EXT()
            _info.BasicLimitInformation.LimitFlags = 0x100
            _info.ProcessMemoryLimit = mem_mb * 1024 * 1024
            if k32.SetInformationJobObject(_job, 9, ctypes.byref(_info), ctypes.sizeof(_info)):
                k32.AssignProcessToJobObject(_job, k32.GetCurrentProcess())
    except Exception:
        pass
else:
    try:
        import resource
        lim = mem_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (lim, lim))
    except Exception:
        pass
import angr
from angr.analyses.cfg.cfg_fast import CFGFast

# Safe guard for angr 9.2.213 NoneType byte_string crash on x86 hooked/simprocedure blocks;
# bit-identical on all nodes where node.byte_string is present.
@staticmethod
def _safe_cxx_frame_handler3(node):
    bs = getattr(node, "byte_string", None)
    return bool(bs) and node.size >= 13 and bs[:13] == b"\\x55\\x8b\\xec\\x83\\xec\\x08\\x53\\x56\\x57\\xfc\\x89\\x45\\xfc"

CFGFast._block_is_cxx_frame_handler3 = _safe_cxx_frame_handler3

proj = angr.Project(file_path, auto_load_libs=False)
cfg = proj.analyses.CFGFast(normalize=True)
nodes = list(cfg.graph.nodes)
node_map = {n.addr: i for i, n in enumerate(nodes)}
raw_nodes = []
for n in nodes:
    mnems = []
    try:
        blk = proj.factory.block(n.addr, size=n.size)
        mnems = [ins.mnemonic for ins in blk.capstone.insns]
    except Exception:
        pass
    f_name = None
    f_addr = hex(n.function_address) if getattr(n, "function_address", None) is not None else None
    try:
        fn = proj.kb.functions.get(n.function_address, None)
        if fn:
            f_name = fn.name
    except Exception:
        pass
    try:
        is_hooked = bool(proj.is_hooked(n.addr))
    except Exception:
        is_hooked = False
    raw_nodes.append({
        "address": hex(n.addr),
        "size": int(getattr(n, "size", 0) or 0),
        "instruction_count": len(mnems),
        "mnemonics": mnems,
        "function_address": f_addr,
        "function_name": f_name,
        "is_hooked": is_hooked,
    })
raw_edges = []
for u, v in cfg.graph.edges:
    if u.addr in node_map and v.addr in node_map:
        ed = cfg.graph.get_edge_data(u, v) or {}
        raw_edges.append({
            "source": hex(u.addr),
            "target": hex(v.addr),
            "jumpkind": ed.get("jumpkind", "Ijk_Boring"),
        })
out = {
    "file": file_path,
    "entry_point": hex(proj.entry) if getattr(proj, "entry", None) is not None else None,
    "num_nodes": len(raw_nodes),
    "num_edges": len(raw_edges),
    "nodes": raw_nodes,
    "edges": raw_edges,
}
with open(out_json, "w", encoding="utf-8") as fh:
    json.dump(out, fh)
"""


def run_angr_subprocess(
    file_path: str, timeout_s: int = 60, memory_cap_mb: int = 4096
) -> Tuple[Optional[dict], float, Optional[str], Optional[str]]:
    """Run angr CFGFast(normalize=True) in an isolated subprocess with timeout & memory limit."""
    t0 = time.perf_counter()
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        out_json = tf.name
    try:
        proc = subprocess.run(
            [sys.executable, "-c", _ANGR_WORKER_CODE, file_path, out_json, str(memory_cap_mb)],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        angr_time = round(time.perf_counter() - t0, 3)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()[-400:]
            return None, angr_time, "ANGR_CRASH", f"angr CFGFast failed: {err}"
        with open(out_json, "r", encoding="utf-8") as fh:
            cfg_dict = json.load(fh)
        return cfg_dict, angr_time, None, None
    except subprocess.TimeoutExpired:
        angr_time = round(time.perf_counter() - t0, 3)
        return None, angr_time, "TIMEOUT", f"angr CFGFast exceeded {timeout_s}s timeout."
    except Exception as exc:
        angr_time = round(time.perf_counter() - t0, 3)
        return None, angr_time, "ANGR_CRASH", f"angr worker error: {exc}"
    finally:
        Path(out_json).unlink(missing_ok=True)


def extract_and_featurize(
    bundle: VersionedBundle,
    *,
    cfg_dict: Optional[dict] = None,
    file_path: Optional[str] = None,
    reduce_pcc: bool = True,
    is_already_reduced: bool = False,
    timeout_s: int = 60,
    memory_cap_mb: int = 4096,
    max_nodes_abstain: int = 150000,
) -> Dict[str, Any]:
    """
    Single shared CFG acquisition + PCC reduction + Stage-1/2 featurization entrypoint.
    Always returns exact [N, 44] float32 matrix and [2, E] int64 edge_index matching training.
    """
    angr_time_s = 0.0
    if cfg_dict is None:
        if not file_path:
            return {"error_code": "ANGR_CRASH", "error_reason": "Neither cfg_dict nor file_path supplied."}
        cfg_dict, angr_time_s, err_code, err_reason = run_angr_subprocess(
            file_path, timeout_s=timeout_s, memory_cap_mb=memory_cap_mb
        )
        if err_code is not None or cfg_dict is None:
            return {
                "error_code": err_code or "ANGR_CRASH",
                "error_reason": err_reason or "Unknown angr error",
                "angr_time_s": angr_time_s,
                "featurize_time_s": 0.0,
            }

    t_feat0 = time.perf_counter()
    work_cfg = cfg_dict
    if reduce_pcc and not is_already_reduced:
        work_cfg = compress_cfg(dict(cfg_dict))

    parsed = parse_cfg_dict(work_cfg, source_path=file_path or "<cached_cfg>")
    if parsed.N == 0 or parsed.is_empty:
        return {
            "error_code": "ZERO_NODES",
            "error_reason": "CFG contains 0 basic blocks after disassembly/reduction.",
            "angr_time_s": angr_time_s,
            "featurize_time_s": round(time.perf_counter() - t_feat0, 3),
        }
    if parsed.N > max_nodes_abstain:
        return {
            "error_code": "TOO_LARGE",
            "error_reason": f"CFG has {parsed.N} nodes, exceeding safety limit ({max_nodes_abstain}).",
            "angr_time_s": angr_time_s,
            "featurize_time_s": round(time.perf_counter() - t_feat0, 3),
        }

    struct_feats = compute_structural_features(parsed)
    tokens = graph_tokens(parsed)
    svd_feats = transform_tokens(tokens, bundle.hasher, bundle.svd)
    x = np.hstack([struct_feats, svd_feats]).astype(np.float32, copy=False)
    if parsed.E > 0:
        ei = np.array(parsed.edge_index, dtype=np.int64).T
    else:
        ei = np.zeros((2, 0), dtype=np.int64)

    featurize_time_s = round(time.perf_counter() - t_feat0, 3)
    return {
        "x": x,
        "edge_index": ei,
        "raw_nodes": work_cfg.get("nodes") or [],
        "raw_edges": work_cfg.get("edges") or [],
        "angr_time_s": angr_time_s,
        "featurize_time_s": featurize_time_s,
        "error_code": None,
        "error_reason": None,
    }
