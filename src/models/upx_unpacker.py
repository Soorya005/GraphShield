"""
Deterministic, static-only UPX unpacker helper for GraphShield (Month 2 prototype).

Decompresses UPX-packed PEs via the external ``upx -d`` CLI without executing
the target binary. Kept standalone until v6 multi-layer pre-screen rollout so
v5.1.0 frozen PACKED abstention behavior remains unchanged.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import shutil
import subprocess
from typing import Any, Dict, Optional

from src.models.abstention import StaticPEInspector


@dataclass
class UPXUnpackResult:
    ok: bool
    reason: str
    unpacked_path: Optional[str] = None
    unpacked_pe_info: Optional[Dict[str, Any]] = None


def find_upx_binary() -> Optional[str]:
    return shutil.which("upx")


def is_upx_candidate(pe_info: Dict[str, Any]) -> bool:
    if not pe_info.get("is_pe") or not pe_info.get("is_packed"):
        return False
    reason = str(pe_info.get("packed_reason") or "").lower()
    sections = [str(s).lower() for s in (pe_info.get("section_names") or [])]
    return "upx" in reason or any("upx" in s for s in sections)


def safe_upx_unpack(
    src_path: str,
    work_dir: str,
    *,
    timeout_s: int = 15,
    max_unpacked_mb: float = 20.0,
    upx_bin: Optional[str] = None,
) -> UPXUnpackResult:
    """Copy ``src_path`` into ``work_dir`` and attempt static ``upx -d`` decompression."""
    upx = upx_bin or find_upx_binary()
    if not upx:
        return UPXUnpackResult(ok=False, reason="upx_binary_not_found")

    src = Path(src_path)
    if not src.exists():
        return UPXUnpackResult(ok=False, reason="source_missing")

    wdir = Path(work_dir)
    wdir.mkdir(parents=True, exist_ok=True)
    staged = wdir / f"staged_{src.name}"
    out_pe = wdir / f"unpacked_{src.name}"
    shutil.copy2(src, staged)

    try:
        proc = subprocess.run(
            [upx, "-d", "-q", "-o", str(out_pe), str(staged)],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        return UPXUnpackResult(ok=False, reason="upx_timeout")
    finally:
        staged.unlink(missing_ok=True)

    if proc.returncode != 0 or not out_pe.exists():
        out_pe.unlink(missing_ok=True)
        msg = (proc.stderr or proc.stdout or f"rc={proc.returncode}").strip().splitlines()[0]
        return UPXUnpackResult(ok=False, reason=f"upx_failed:{msg[:120]}")

    size_mb = out_pe.stat().st_size / (1024.0 * 1024.0)
    if size_mb <= 0.0 or size_mb > max_unpacked_mb:
        out_pe.unlink(missing_ok=True)
        return UPXUnpackResult(ok=False, reason=f"unpacked_size_out_of_bounds:{size_mb:.2f}MB")

    pe_info = StaticPEInspector.inspect_pe(str(out_pe), max_raw_pe_size_mb=max_unpacked_mb)
    if not pe_info.get("is_pe"):
        out_pe.unlink(missing_ok=True)
        return UPXUnpackResult(ok=False, reason="unpacked_not_valid_pe")

    return UPXUnpackResult(
        ok=True,
        reason="unpacked_still_packed" if pe_info.get("is_packed") else "unpacked_clean",
        unpacked_path=str(out_pe),
        unpacked_pe_info=pe_info,
    )
