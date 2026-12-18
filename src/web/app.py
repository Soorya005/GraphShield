"""
GraphShield Web Application Server (FastAPI)
==============================================
Provides REST endpoints and interactive UI for malware classification,
calibrated abstention, and out-of-distribution warnings.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .bundle import sanitize_filename
from .config import WebAppConfig
from .pipeline import AnalysisResult, WebAnalysisPipeline

app = FastAPI(
    title="GraphShield Malware Analysis Service",
    description="Control-Flow Graph Neural Network Detection with Calibrated 3-Zone Triage",
    version="5.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize configuration and inference pipeline
config = WebAppConfig.load()
pipeline = WebAnalysisPipeline(config)

# Mount static files
static_dir = Path(__file__).resolve().parent / "static"
if static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


@app.get("/")
def get_index():
    index_path = static_dir / "index.html"
    if index_path.exists():
        return FileResponse(index_path)
    return {"message": "GraphShield API Online. Please place static files in src/web/static."}


@app.get("/api/health")
def health_check():
    loaded_arms = list(pipeline.loaded_models.keys())
    return {
        "status": "healthy",
        "service": "GraphShield",
        "version": "5.1.0",
        "loaded_models": loaded_arms,
        "ensemble_sizes": {k: len(b.ensemble_models) for k, b in pipeline.bundles.items()},
        "device": config.inference.device,
        "tau_threshold": config.inference.decision_threshold_tau,
        "thresholds_by_arch": config.inference.thresholds_by_arch,
        "spread_cutoffs_by_arch": config.inference.spread_cutoffs_by_arch,
    }


@app.get("/api/config")
def get_config():
    return {
        "models": {k: v.__dict__ for k, v in config.models.items()},
        "inference": config.inference.__dict__,
        "screening": config.screening.__dict__,
        "notices": config.notices,
    }


@app.get("/api/samples")
def list_demo_samples():
    """Returns a list of pre-configured demo binaries available for testing."""
    root = Path(__file__).resolve().parent.parent.parent
    demo_samples = [
        {
            "id": "addinprocess",
            "name": "AddInProcess.exe (Managed .NET)",
            "expected_type": "ABSTAIN",
            "cfg_source": "live_static_gate",
            "path": r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\AddInProcess.exe",
            "category": "Live Static Gate · Managed .NET (2-node CLR Thunk)",
        },
        {
            "id": "upx_packed_demo",
            "name": "UPX-Packed Holdout Benign (upx -9)",
            "expected_type": "ABSTAIN",
            "cfg_source": "live_static_gate",
            "path": str(root / "outputs_v2" / "demo_upx_samples" / "upx_packed_demo_1.exe"),
            "category": "Live Static Gate · UPX Packed PE (packer_section:upx1)",
        },
        {
            "id": "procmon",
            "name": "Process Monitor (Sysinternals)",
            "expected_type": "BENIGN",
            "cfg_source": "cached",
            "path": str(root / "outputs" / "recent_malware_test" / "quarantine" / "procmon.exe"),
            "category": "Cached CFG · Native Clean Utility (65k nodes)",
        },
        {
            "id": "autoruns",
            "name": "Autoruns (Sysinternals)",
            "expected_type": "BENIGN",
            "cfg_source": "cached",
            "path": str(root / "outputs" / "recent_malware_test" / "quarantine" / "autoruns.exe"),
            "category": "Cached CFG · Native Clean Utility (26k nodes)",
        },
        {
            "id": "tcpview",
            "name": "TCPView (Sysinternals)",
            "expected_type": "BENIGN",
            "cfg_source": "cached",
            "path": str(root / "outputs" / "recent_malware_test" / "quarantine" / "tcpview.exe"),
            "category": "Cached CFG · Native Clean Utility (5k nodes)",
        },
        {
            "id": "runas_x64",
            "name": "runas.exe (Windows x64 Utility)",
            "expected_type": "BENIGN",
            "cfg_source": "live",
            "path": r"C:\Windows\System32\runas.exe",
            "category": "Live angr · Native Clean x64 Utility (BENIGN)",
        },
        {
            "id": "cmd_x86",
            "name": "cmd.exe (Windows SysWOW64 x86)",
            "expected_type": "BENIGN",
            "cfg_source": "live",
            "path": r"C:\Windows\SysWOW64\cmd.exe",
            "category": "Live angr · Native Clean x86 Utility (BENIGN)",
        },
        {
            "id": "fareit",
            "name": "Win32.Fareit (Sealed Unseen Malware)",
            "expected_type": "MALWARE",
            "cfg_source": "cached",
            "path": str(root / "data_v3" / "raw" / "malware" / "Win32.Fareit" / "a474534bf4185fc604b66396b69fb3a032c9f47b38bcf5ab4e9104d25cfe1054"),
            "category": "Cached/Live Uniform · Sealed Unseen x86 Malware (MALWARE)",
        },
        {
            "id": "csgo",
            "name": "CSGO Executable (2017 non_rich_other)",
            "expected_type": "BENIGN",
            "cfg_source": "cached",
            "path": str(root / "data" / "raw" / "benign" / "csgo.exe"),
            "category": "Cached CFG · Clean 2017 non_rich_other Binary (21.6k nodes, known FP)",
        },
        {
            "id": "cmd",
            "name": "Windows Command Processor (cmd.exe)",
            "expected_type": "BENIGN",
            "cfg_source": "cached",
            "path": r"C:\Windows\System32\cmd.exe",
            "category": "Cached CFG · Windows Native System Utility",
        },
        {
            "id": "notepad",
            "name": "Windows Notepad (notepad.exe)",
            "expected_type": "BENIGN",
            "cfg_source": "live",
            "path": r"C:\Windows\System32\notepad.exe",
            "category": "Live angr · Windows Native System Utility",
        },
        {
            "id": "wiper_sapp",
            "name": "Wiper.SAPP.IC (OOF Held-Out, Fold 0 Test)",
            "expected_type": "MALWARE",
            "cfg_source": "live",
            "selection_note": "selected because it stays MALWARE under live scoring; not representative",
            "path": str(root / "data_v3" / "raw" / "malware" / "Wiper.SAPP.IC" / "92cbccda50de3beb1626b0bf16ed0efd9c0c74c09fc4a39ed40726dce8311189"),
            "category": "Live angr · OOF Fold 0 Test Malware (selected because it stays MALWARE under live scoring; not representative)",
        },
    ]
    # Filter to existing files
    valid_samples = []
    for s in demo_samples:
        if os.path.exists(s["path"]):
            valid_samples.append(s)
    return valid_samples


def _resolve_upload_or_sample(
    file: Optional[UploadFile],
    sample_id: Optional[str],
    prefix: str,
) -> Tuple[str, Optional[str]]:
    """Stream an upload up to max_upload_size_mb or resolve a demo sample_id."""
    if file is not None and file.filename:
        max_bytes = int(config.server.max_upload_size_mb * 1024 * 1024)
        temp_dir = tempfile.mkdtemp(prefix=prefix)
        target_path = os.path.join(temp_dir, sanitize_filename(file.filename))
        total = 0
        try:
            with open(target_path, "wb") as buffer:
                while True:
                    chunk = file.file.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise HTTPException(
                            status_code=413,
                            detail=f"Uploaded file exceeds {config.server.max_upload_size_mb} MB limit.",
                        )
                    buffer.write(chunk)
        except Exception:
            shutil.rmtree(temp_dir, ignore_errors=True)
            raise
        return target_path, temp_dir
    if sample_id:
        samples = {s["id"]: s["path"] for s in list_demo_samples()}
        if sample_id not in samples:
            raise HTTPException(status_code=404, detail=f"Sample '{sample_id}' not found.")
        return samples[sample_id], None
    raise HTTPException(status_code=400, detail="Must provide either an uploaded file or a sample_id.")


def _validate_arm(arm: Optional[str]) -> str:
    chosen = arm or config.inference.default_arm
    arm_key = chosen if chosen.endswith("_arm") else f"{chosen}_arm"
    if arm_key not in pipeline.bundles:
        raise HTTPException(status_code=400, detail=f"Unsupported arm '{chosen}'.")
    return chosen


def _validate_triage_mode(mode: Optional[str]) -> str:
    chosen = mode or "calibrated"
    if chosen not in ("calibrated", "direct"):
        raise HTTPException(status_code=400, detail=f"Unsupported mode '{chosen}'; use 'calibrated' or 'direct'.")
    return chosen


@app.post("/api/analyze")
async def analyze_file(
    file: Optional[UploadFile] = File(None),
    sample_id: Optional[str] = Form(None),
    arm: Optional[str] = Form("reduced"),
    mode: Optional[str] = Form("calibrated"),
):
    temp_dir = None
    try:
        chosen_arm = _validate_arm(arm)
        chosen_mode = _validate_triage_mode(mode)
        target_path, temp_dir = _resolve_upload_or_sample(file, sample_id, "graphshield_upload_")
        res = pipeline.analyze_binary(target_path, arm=chosen_arm, triage_mode=chosen_mode)
        return res.__dict__
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))
    finally:
        if temp_dir and os.path.exists(temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)


@app.post("/api/explain")
async def explain_file(
    file: Optional[UploadFile] = File(None),
    sample_id: Optional[str] = Form(None),
    arm: Optional[str] = Form("reduced"),
):
    temp_dir = None
    try:
        chosen_arm = _validate_arm(arm)
        target_path, temp_dir = _resolve_upload_or_sample(file, sample_id, "graphshield_explain_")
        return pipeline.explain_binary(target_path, arm=chosen_arm)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))
    finally:
        if temp_dir and os.path.exists(temp_dir):
            shutil.rmtree(temp_dir, ignore_errors=True)


@app.get("/api/block/{scan_id}/{node_id}")
def get_block_detail(scan_id: str, node_id: int):
    """Lazy disassembly & structural feature lookup for any node in a scanned CFG."""
    detail = pipeline.get_block_detail(scan_id, node_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Block {node_id} for scan '{scan_id}' not found or expired.")
    return detail

