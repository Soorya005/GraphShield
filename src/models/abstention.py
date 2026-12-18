"""
GraphShield - Abstention and Selective Classification Module
============================================================

This module provides an abstention layer for the GraphShield malware classification
pipeline. Instead of forcing an arbitrary binary prediction on invalid, unrepresentable,
or out-of-distribution inputs (e.g. managed .NET CLR thunks, zero-node graphs, or
sub-threshold confidence scores), this module allows the system to emit a formal
ABSTAIN / UNSUPPORTED verdict.

IMPORTANT METHODOLOGICAL NOTE
----------------------------
The confidence margin threshold tau (`confidence_margin`) is an uncalibrated operational
parameter representing deployment risk tolerance. It is explicitly NOT fitted, calibrated,
or fixed using any test set, validation split, or external evaluation cohort.

Motivation & Architectural Rules
--------------------------------
1. Managed .NET Assemblies:
   Binaries written in C# / VB.NET / F# (such as Bladabindi and Jigsaw variants) contain
   Common Intermediate Language (CIL) bytecode executed by the Common Language Runtime (CLR).
   Native disassemblers like angr CFGFast only parse the minimal 2-node PE entrypoint
   thunk jumping to `_CorExeMain` in `mscoree.dll`. Passing a 2-node stub to a Graph Neural
   Network trained on native x86/x64 control flow graphs leads to arbitrary predictions.
   These samples require formal abstention and routing to a managed CIL decompiler (dnSpy/ILSpy)
   or dynamic sandbox.

2. Mixed-Mode C++/CLI Binaries:
   Executables containing both native x86 machine instructions and a CLR COM descriptor header
   are detected and flagged with `MIXED_MODE_CLI`.

3. Zero-Node and Minimal Graphs:
   Extraction failures, corrupted headers, or non-disassembled packed sections produce 0-node
   or 1-2 node trivial graphs where message passing is undefined.

4. Extreme Graph Outliers:
   Extreme graph scale (nodes > 150,000) emits a non-fatal warning (`EXTREME_OOD_GRAPH`) in the
   verdict metadata, but does NOT force an abstention, allowing inference to proceed.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

try:
    import pefile
except ImportError:
    pefile = None


class AbstentionReason(str, Enum):
    """Enumeration of reasons why the system abstained from a binary verdict."""
    NONE = "none"
    MANAGED_DOTNET = "managed_dotnet_assembly"
    DOTNET = "managed_dotnet_assembly"
    MIXED_MODE_CLI = "mixed_mode_cpp_cli"
    EMPTY_CFG = "empty_cfg_zero_nodes"
    ZERO_NODES = "empty_cfg_zero_nodes"
    TRIVIAL_THUNK_STUB = "trivial_entry_thunk_stub"
    UNSUPPORTED_FORMAT = "unsupported_binary_format"
    UNSUPPORTED_ARCH = "unsupported_cpu_architecture"
    DLL = "dll_library_excluded"
    INSTALLER = "installer_wrapper_not_analyzed"
    FROZEN_SCRIPT = "frozen_script_wrapper"
    TOO_LARGE = "cfg_too_large_exceeds_limit"
    TIMEOUT = "cfg_extraction_timeout"
    EXTRACTION_TIMEOUT = "cfg_extraction_timeout"
    ANGR_CRASH = "angr_cfg_extraction_crash"
    PACKED = "packed_or_encrypted_code_section"
    PACKED_NON_DISASSEMBLED = "packed_or_encrypted_code_section"
    LOW_CONFIDENCE = "low_prediction_confidence"


@dataclass
class AbstentionVerdict:
    """Detailed verdict returned by the abstention-aware classification pipeline."""
    should_abstain: bool
    verdict: str  # "BENIGN", "MALWARE", or "ABSTAIN"
    reason: AbstentionReason
    confidence: float
    logits: Optional[Tuple[float, float]] = None
    probabilities: Optional[Tuple[float, float]] = None
    recommended_action: str = ""
    warnings: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "should_abstain": self.should_abstain,
            "verdict": self.verdict,
            "reason": self.reason.value,
            "confidence": round(self.confidence, 4),
            "logits": [round(l, 4) for l in self.logits] if self.logits else None,
            "probabilities": [round(p, 4) for p in self.probabilities] if self.probabilities else None,
            "recommended_action": self.recommended_action,
            "warnings": self.warnings,
            "metadata": self.metadata,
        }


class StaticPEInspector:
    """Inspects raw PE binary headers to detect managed .NET code or structural issues."""

    @staticmethod
    def inspect_pe(binary_path: Union[str, Path], max_raw_pe_size_mb: Optional[float] = None) -> Dict[str, Any]:
        """
        Inspect PE headers for CLR directories, native code, and mixed-mode indicators.
        
        Checks:
        1. IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR (Directory Entry 14) in OptionalHeader.
        2. Import of `_CorExeMain` or `_CorDllMain` from `mscoree.dll`.
        3. Presence of native machine-code entry point vs pure MSIL metadata.
        """
        if pefile is None:
            raise ImportError("pefile is required to inspect PE binary headers.")

        binary_path = Path(binary_path)
        if not binary_path.exists():
            return {
                "is_pe": False,
                "error": "file_not_found",
                "is_dotnet": False,
                "is_mixed_mode": False,
                "architecture": "Unknown",
                "file_size": 0,
            }

        file_size = binary_path.stat().st_size
        if file_size < 64:
            return {
                "is_pe": False,
                "error": "File size too small (<64 bytes) to be a valid PE executable",
                "is_dotnet": False,
                "is_mixed_mode": False,
                "architecture": "Non-PE / Truncated",
                "file_size": file_size,
            }

        # Validate DOS MZ magic header (0x5A4D)
        try:
            with open(binary_path, "rb") as fh:
                magic = fh.read(2)
            if magic != b"MZ":
                return {
                    "is_pe": False,
                    "error": f"Invalid DOS header magic: expected 'MZ' (0x5A4D), found {repr(magic)} (not a compiled Windows PE executable)",
                    "is_dotnet": False,
                    "is_mixed_mode": False,
                    "architecture": "Non-PE / Source Code",
                    "file_size": file_size,
                }
        except Exception as exc:
            return {
                "is_pe": False,
                "error": f"Failed reading file header: {exc}",
                "is_dotnet": False,
                "is_mixed_mode": False,
                "architecture": "Unknown",
                "file_size": file_size,
            }

        raw_size_mb = round(file_size / (1024.0 * 1024.0), 3)
        if max_raw_pe_size_mb is not None and file_size > max_raw_pe_size_mb * 1024.0 * 1024.0:
            return {
                "is_pe": True,
                "too_large": True,
                "file_size": file_size,
                "raw_size_mb": raw_size_mb,
                "architecture": "Skipped (>size cap)",
                "arch_key": "unsupported",
                "is_dotnet": False,
                "is_mixed_mode": False,
                "is_dll": False,
                "is_installer": False,
                "is_frozen_script": False,
                "is_packed": False,
                "toolchain": {},
            }

        try:
            pe = pefile.PE(str(binary_path), fast_load=True)
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            ])

            # Determine architecture from PE machine header
            arch = "Unknown"
            arch_key = "unsupported"
            is_dll = False
            pe_timestamp_year = None
            if hasattr(pe, "FILE_HEADER"):
                machine = pe.FILE_HEADER.Machine
                timestamp = int(pe.FILE_HEADER.TimeDateStamp)
                if timestamp:
                    pe_timestamp_year = datetime.fromtimestamp(timestamp, tz=timezone.utc).year
                is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
                if machine == 0x014c:
                    arch = "x86 (32-bit)"
                    arch_key = "x86"
                elif machine == 0x8664:
                    arch = "AMD64 (64-bit)"
                    arch_key = "x64"
                elif machine == 0x0200:
                    arch = "IA64"
                elif machine == 0xaa64:
                    arch = "ARM64"
                else:
                    arch = f"Machine 0x{machine:04x}"

            has_rich_header = getattr(pe, "RICH_HEADER", None) is not None
            if not has_rich_header:
                try:
                    # pefile fast_load=True skips parse_rich_header(); parse explicitly without changing fast_load.
                    has_rich_header = bool(pe.parse_rich_header())
                except Exception:
                    has_rich_header = False
            linker_ver = ""
            if hasattr(pe, "OPTIONAL_HEADER"):
                linker_ver = f"{pe.OPTIONAL_HEADER.MajorLinkerVersion}.{pe.OPTIONAL_HEADER.MinorLinkerVersion}"

            # Section entropy & known packer signatures (INFO / abstention gate)
            max_sec_entropy = 0.0
            packed_reason = None
            packer_markers = ("upx", "aspack", "mpress", ".enigma", "themida", ".vmp")
            for sec in getattr(pe, "sections", []):
                sec_name = sec.Name.decode(errors="ignore").rstrip("\x00").lower()
                ent = float(sec.get_entropy())
                if sec_name != ".rsrc" and ent > max_sec_entropy:
                    max_sec_entropy = ent
                if any(m in sec_name for m in packer_markers):
                    packed_reason = f"packer_section:{sec_name}"
                elif (sec.Characteristics & 0x20000000) and ent >= 7.2:
                    packed_reason = packed_reason or f"high_entropy_exec:{ent:.2f}"
            is_packed = packed_reason is not None or max_sec_entropy >= 7.5

            has_clr_header = False
            try:
                com_desc_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]
                ]
                if com_desc_dir.VirtualAddress != 0 and com_desc_dir.Size > 0:
                    has_clr_header = True
            except (AttributeError, IndexError):
                has_clr_header = False

            has_corexe_import = False
            imports_msys2_dll = False
            imports_vb6_dll = False
            mscoree_imports = []
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode(errors="ignore").lower()
                    if "msys-2.0.dll" in dll_name:
                        imports_msys2_dll = True
                    if "msvbvm60" in dll_name or "msvbvm50" in dll_name:
                        imports_vb6_dll = True
                    if "mscoree" in dll_name:
                        for imp in entry.imports:
                            if imp.name:
                                func_name = imp.name.decode(errors="ignore")
                                mscoree_imports.append(func_name)
                                if func_name in ("_CorExeMain", "_CorDllMain"):
                                    has_corexe_import = True

            # Mixed-mode check: has CLR header but also imports native CRT or has non-trivial native entry code
            is_dotnet = has_clr_header or has_corexe_import
            is_mixed_mode = False
            if is_dotnet and hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                native_dlls = [
                    entry.dll.decode(errors="ignore").lower()
                    for entry in pe.DIRECTORY_ENTRY_IMPORT
                    if "mscoree" not in entry.dll.decode(errors="ignore").lower()
                ]
                if len(native_dlls) > 3:  # Imports substantial native APIs alongside CLR
                    is_mixed_mode = True

            pe.close()

            # Toolchain & wrapper INFO / routing only (NEVER fed into model features)
            raw_bytes = binary_path.read_bytes()
            low_bytes = raw_bytes.lower()
            has_nsis_inno = bool(
                b"nullsoftinst" in low_bytes or b"nullsoft.nsis" in low_bytes or b"nsis error" in low_bytes or b"inno setup" in low_bytes or b"jr.inno" in low_bytes
            )

            # Installer wrapper detection (payload not analyzed)
            installer_type = None
            if b"nullsoftinst" in low_bytes or b"nullsoft.nsis" in low_bytes or b"nsis error" in low_bytes:
                installer_type = "NSIS"
            elif b"inno setup" in low_bytes or b"jr.inno" in low_bytes:
                installer_type = "Inno Setup"
            elif b"installshield" in low_bytes:
                installer_type = "InstallShield"
            elif b"windows installer xml" in low_bytes or b"wix toolset" in low_bytes or b"wixburn" in low_bytes:
                installer_type = "WiX"
            elif b";!@install@!utf-8!" in low_bytes or b"7-zip sfx" in low_bytes:
                installer_type = "7z SFX"
            is_installer = installer_type is not None

            # Frozen script wrapper detection (bootloader CFG uninformative)
            frozen_script_type = None
            if b"pyinstaller" in low_bytes or b"pyi-windows-manifest" in low_bytes or b"pyz-00.pyz" in low_bytes or b"mei\x0c\x0b\x0a\x0b\x0e" in low_bytes:
                frozen_script_type = "PyInstaller"
            elif b"pythonscript" in low_bytes or b"py2exe" in low_bytes:
                frozen_script_type = "py2exe"
            elif b"__nuitka_version__" in low_bytes or b"nuitka" in low_bytes:
                frozen_script_type = "Nuitka"
            elif b"au3!ea06" in low_bytes or b"autoit v3" in low_bytes:
                frozen_script_type = "AutoIt"
            elif imports_vb6_dll or b"msvbvm60.dll" in low_bytes or b"msvbvm50.dll" in low_bytes:
                frozen_script_type = "VB6"
            is_frozen_script = frozen_script_type is not None

            has_go_buildinfo = bool(
                b"go buildinfo" in raw_bytes or b"\xff go buildinf:" in low_bytes or b"runtime.main" in raw_bytes
            )
            has_gcc_mingw = bool(
                b"mingw" in low_bytes or b"gcc: (" in low_bytes or b"libgcc_s" in low_bytes or b"cygwin" in low_bytes or b"msys-2.0.dll" in low_bytes
            )
            if imports_msys2_dll:
                toolchain_tag = "msys2_dll"
            elif has_go_buildinfo:
                toolchain_tag = "go_buildinfo"
            elif has_nsis_inno:
                toolchain_tag = "nsis_inno"
            elif has_gcc_mingw:
                toolchain_tag = "gcc_mingw"
            elif has_rich_header:
                toolchain_tag = "msvc_rich"
            else:
                toolchain_tag = "non_rich_other"

            return {
                "is_pe": True,
                "architecture": arch,
                "arch_key": arch_key,
                "pe_timestamp_year": pe_timestamp_year,
                "file_size": file_size,
                "raw_size_mb": round(file_size / (1024.0 * 1024.0), 3),
                "is_dll": is_dll,
                "is_installer": is_installer,
                "installer_type": installer_type,
                "is_frozen_script": is_frozen_script,
                "frozen_script_type": frozen_script_type,
                "is_packed": is_packed,
                "packed_reason": packed_reason,
                "max_section_entropy": round(max_sec_entropy, 3),
                "is_dotnet": is_dotnet,
                "is_mixed_mode": is_mixed_mode,
                "has_clr_header": has_clr_header,
                "has_corexe_import": has_corexe_import,
                "mscoree_imports": mscoree_imports,
                "toolchain": {
                    "has_rich_header": has_rich_header,
                    "linker_ver": linker_ver,
                    "has_nsis_inno": has_nsis_inno,
                    "has_go_buildinfo": has_go_buildinfo,
                    "has_gcc_mingw": has_gcc_mingw,
                    "imports_msys2_dll": imports_msys2_dll,
                    "toolchain_tag": toolchain_tag,
                },
            }

        except Exception as exc:
            return {
                "is_pe": False,
                "error": str(exc),
                "is_dotnet": False,
                "is_mixed_mode": False,
                "architecture": "Corrupted PE / Non-PE",
                "file_size": file_size,
            }


class GraphStructuralScreener:
    """Pre-inference screener checking graph topology constraints."""

    def __init__(self, min_nodes: int = 3, min_edges: int = 2, max_nodes: int = 150_000):
        self.min_nodes = min_nodes
        self.min_edges = min_edges
        self.max_nodes = max_nodes

    def screen(
        self,
        num_nodes: int,
        num_edges: int,
        is_dotnet: bool = False,
        is_mixed_mode: bool = False,
        is_pe: bool = True,
        pe_error: Optional[str] = None,
    ) -> Tuple[Optional[AbstentionReason], Optional[str], List[str]]:
        """
        Screen graph structure before feeding into the GNN.
        
        Returns:
            (fatal_reason, explanation, warnings_list)
            If fatal_reason is not None, the pipeline MUST abstain.
            If fatal_reason is None, inference proceeds (warnings are logged).
        """
        warnings = []

        if not is_pe:
            return (
                AbstentionReason.UNSUPPORTED_FORMAT,
                f"Invalid file format: Target is not a valid Windows Portable Executable (PE) binary ({pe_error or 'Missing DOS MZ header'}). "
                "GraphShield analyzes compiled x86/x64 native machine code CFGs (.exe, .dll, .sys), "
                "not uncompiled source code (.c, .cpp, .asm) or non-PE documents.",
                warnings,
            )

        if is_dotnet and not is_mixed_mode:
            return (
                AbstentionReason.MANAGED_DOTNET,
                "Pure managed .NET assembly detected. Control flow is represented in CIL bytecode, "
                "not native CFG. Routing to managed decompiler recommended.",
                warnings,
            )

        if is_mixed_mode:
            return (
                AbstentionReason.MIXED_MODE_CLI,
                "Mixed-mode C++/CLI binary detected (contains both native code and CLR metadata). "
                "Dual analysis recommended.",
                warnings,
            )

        if num_nodes == 0:
            return (
                AbstentionReason.EMPTY_CFG,
                "CFG has 0 nodes (disassembly failed or empty entrypoint).",
                warnings,
            )

        if num_nodes < self.min_nodes or num_edges < self.min_edges:
            return (
                AbstentionReason.TRIVIAL_THUNK_STUB,
                f"Trivial stub graph (nodes={num_nodes}, edges={num_edges}). "
                "Insufficient structural context for GraphSAGE message passing.",
                warnings,
            )

        # Warning only: EXTREME_OOD_GRAPH is NOT an abstention
        if num_nodes > self.max_nodes:
            warnings.append(
                f"EXTREME_OOD_GRAPH: Graph scale (nodes={num_nodes}) exceeds upper bound ({self.max_nodes}). "
                "Inference will proceed, but prediction may be susceptible to out-of-distribution distortion."
            )

        return None, None, warnings


class AbstainingClassifier(nn.Module):
    """
    Abstention-aware wrapper around a binary classification model (e.g. MalwareGraphSAGE).
    
    Combines:
    1. Pre-inference static/structural screening (rejects .NET stubs and trivial graphs).
    2. Non-fatal scale warning for extreme graphs (> 150,000 nodes).
    3. Post-inference confidence margin screening (abstains when |P_malware - 0.5| < margin_threshold).
    """

    def __init__(
        self,
        base_model: Optional[nn.Module] = None,
        confidence_margin: float = 0.15,
        min_nodes: int = 3,
        min_edges: int = 2,
        max_nodes: int = 150_000,
    ):
        super(AbstainingClassifier, self).__init__()
        self.base_model = base_model
        self.confidence_margin = confidence_margin
        self.screener = GraphStructuralScreener(
            min_nodes=min_nodes, min_edges=min_edges, max_nodes=max_nodes
        )

    def forward(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor,
        batch: torch.Tensor,
        num_nodes: Optional[int] = None,
        num_edges: Optional[int] = None,
        is_dotnet: bool = False,
        is_mixed_mode: bool = False,
    ) -> AbstentionVerdict:
        """
        Evaluates a graph sample and returns an AbstentionVerdict.
        """
        n = num_nodes if num_nodes is not None else x.size(0)
        e = num_edges if num_edges is not None else edge_index.size(1)

        # 1. Structural pre-screening
        fatal_reason, explanation, warnings = self.screener.screen(
            num_nodes=n, num_edges=e, is_dotnet=is_dotnet, is_mixed_mode=is_mixed_mode
        )
        if fatal_reason is not None:
            action = (
                "Route to IL/CIL static decompiler (e.g. dnSpy, ILSpy) or dynamic sandbox."
                if fatal_reason in (AbstentionReason.MANAGED_DOTNET, AbstentionReason.MIXED_MODE_CLI)
                else "Route to dynamic analysis or unpacking engine."
            )
            return AbstentionVerdict(
                should_abstain=True,
                verdict="ABSTAIN",
                reason=fatal_reason,
                confidence=0.0,
                recommended_action=action,
                warnings=warnings,
                metadata={"num_nodes": n, "num_edges": e, "explanation": explanation},
            )

        # 2. Base model forward pass
        if self.base_model is None:
            raise ValueError("Base model must be provided for inference.")

        self.base_model.eval()
        with torch.no_grad():
            logits_tensor = self.base_model(x, edge_index, batch)
            probs_tensor = F.softmax(logits_tensor, dim=-1)

        logits = (float(logits_tensor[0, 0].item()), float(logits_tensor[0, 1].item()))
        probs = (float(probs_tensor[0, 0].item()), float(probs_tensor[0, 1].item()))
        p_malware = probs[1]
        p_benign = probs[0]

        # 3. Post-inference confidence check
        margin = abs(p_malware - 0.5)
        if margin < self.confidence_margin:
            return AbstentionVerdict(
                should_abstain=True,
                verdict="ABSTAIN",
                reason=AbstentionReason.LOW_CONFIDENCE,
                confidence=margin,
                logits=logits,
                probabilities=probs,
                recommended_action="Prediction confidence is ambiguous (|P - 0.5| < margin). Route to secondary verification.",
                warnings=warnings,
                metadata={"margin": margin, "threshold": self.confidence_margin, "num_nodes": n, "num_edges": e},
            )

        # 4. Decisive classification
        predicted_class = "MALWARE" if p_malware >= 0.5 else "BENIGN"
        confidence = max(p_malware, p_benign)

        return AbstentionVerdict(
            should_abstain=False,
            verdict=predicted_class,
            reason=AbstentionReason.NONE,
            confidence=confidence,
            logits=logits,
            probabilities=probs,
            recommended_action="Actionable prediction accepted.",
            warnings=warnings,
            metadata={"margin": margin, "num_nodes": n, "num_edges": e},
        )
