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

import joblib
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

from src.cfg.reducer import compress_cfg
from src.features.cfg_parser import parse_cfg_dict
from src.features.fit_svd import _make_vectorizer, transform_tokens
from src.features.structural_features import compute_structural_features
from src.features.text_features import graph_tokens
from src.models.improved_graphsage import ImprovedGraphShield

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

DEFAULT_THRESHOLDS_BY_ARCH: Dict[str, Dict[str, float]] = {
    # Derived from pooled OOF v2 raw_logit_diff excluding MSYS2 and CobaltStrike:
    # low  ~ target FPR <= 5% (high benign recall boundary)
    # high ~ target FPR <= 1% (high malware precision boundary)
    "x86": {"low": -0.3122, "high": 1.4025},
    "x64": {"low": -0.1746, "high": 1.3149},
}

REVIEW_TOOLCHAIN_TAGS = {
    "nsis_inno": "Installer stub signature (NSIS/Inno)",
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
    device: str = "cpu"

    @classmethod
    def load_v2(
        cls,
        model_path: Path,
        scaler_path: Optional[Path],
        svd_path: Path,
        thresholds_by_arch: Optional[Dict[str, Dict[str, float]]] = None,
        version: str = "v2.0.0",
        device: str = "cpu",
        hidden_dim: int = 64,
    ) -> VersionedBundle:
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

        svd = joblib.load(svd_path)
        hasher = _make_vectorizer()
        return cls(
            version=version,
            model=model,
            scaler=scaler,
            svd=svd,
            hasher=hasher,
            thresholds_by_arch=thresholds_by_arch or dict(DEFAULT_THRESHOLDS_BY_ARCH),
            device=device,
        )

    def triage_from_logits(
        self,
        delta_z: float,
        arch_key: str,
        toolchain_tag: Optional[str] = None,
    ) -> Tuple[str, List[str]]:
        """3-way triage (BENIGN / REVIEW / MALWARE) using per-arch OOF raw logits + routing info."""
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

        return verdict, reasons


import re

def sanitize_filename(name: str) -> str:
    """Strip directory traversal and unsafe characters from uploaded filenames."""
    base = Path(name).name or "upload.bin"
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).lstrip(".")
    return cleaned or "upload.bin"


_ANGR_WORKER_CODE = """
import json, sys
file_path, out_json, mem_mb = sys.argv[1], sys.argv[2], int(sys.argv[3])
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
