"""Build the DikeDataset PE evaluation cohort manifest with leakage checks.

Reads the staged raw PEs under ``<data-root>/dikedataset/raw/{benign,malware}``
and their official label rows, runs the production static PE inspector, checks
SHA-256 leakage against the frozen GraphShield v5 protocol and all existing
data_v3 manifests, and writes a manifest CSV + summary JSON into the isolated
project folder ``data_v5_public_eval/manifests/``.

This script never writes into data_v3.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))
sys.path.insert(0, str(PROJECT_ROOT))

from src.models.abstention import StaticPEInspector  # noqa: E402

DEFAULT_DATA_ROOT = Path("/home/sungod/v5_public_eval")
DEFAULT_MANIFEST_DIR = PROJECT_ROOT / "data_v5_public_eval" / "manifests"
SPLITS_V5 = PROJECT_ROOT / "data_v3" / "manifests" / "protocol_splits_v5.csv"
MANIFESTS_DIR = PROJECT_ROOT / "data_v3" / "manifests"
WEBAPP_CONFIG = PROJECT_ROOT / "config" / "webapp_config.json"

SOFT_FAMILY_COLS = (
    "generic",
    "trojan",
    "ransomware",
    "worm",
    "backdoor",
    "spyware",
    "rootkit",
    "encrypter",
    "downloader",
)
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def load_label_rows(labels_dir: Path) -> Dict[str, Dict[str, Dict[str, str]]]:
    out: Dict[str, Dict[str, Dict[str, str]]] = {}
    for cls in ("benign", "malware"):
        csv_path = labels_dir / f"{cls}.csv"
        rows: Dict[str, Dict[str, str]] = {}
        with csv_path.open("r", encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                if str(row.get("type", "")).strip() != "0":
                    continue
                sha = str(row.get("hash", "")).strip().lower()
                if sha:
                    rows[sha] = row
        out[cls] = rows
    return out


def collect_known_hashes() -> Dict[str, Set[str]]:
    """Collect SHA-256 values from the frozen v5 protocol and all data_v3 manifests."""
    v5_hashes: Set[str] = set()
    if SPLITS_V5.exists():
        df = pd.read_csv(SPLITS_V5, usecols=["sha256"])
        v5_hashes = {str(x).strip().lower() for x in df["sha256"].dropna()}
    any_hashes: Set[str] = set(v5_hashes)
    for p in sorted(MANIFESTS_DIR.glob("*.csv")):
        if p.name == SPLITS_V5.name:
            continue
        try:
            # Only inspect a headered CSV; skip unreadable/large-bad files gracefully.
            df = pd.read_csv(p, dtype=str, low_memory=False)
        except Exception:
            continue
        for col in df.columns:
            cl = str(col).lower()
            if "sha" not in cl and "hash" not in cl:
                continue
            for val in df[col].dropna().astype(str).head(200000):
                v = val.strip().lower()
                if HEX64_RE.match(v):
                    any_hashes.add(v)
    return {"v5_hashes": v5_hashes, "any_manifest_hashes": any_hashes}


def prescreen_code(pe_info: Dict[str, Any], cfg: Dict[str, Any]) -> str:
    """Mirror pipeline.py pre-screening gate ordering for cohort bookkeeping."""
    screening = cfg.get("screening", {})
    if not pe_info.get("is_pe", False):
        return "UNSUPPORTED_FORMAT"
    raw_size_mb = float(pe_info.get("raw_size_mb") or (pe_info.get("file_size", 0) / (1024.0 * 1024.0)))
    if raw_size_mb > float(screening.get("max_raw_pe_size_mb", 15.0)):
        return "TOO_LARGE"
    if pe_info.get("is_installer", False) and screening.get("abstain_on_installer", True):
        return "INSTALLER"
    if pe_info.get("is_frozen_script", False) and screening.get("abstain_on_frozen_script", True):
        return "FROZEN_SCRIPT"
    is_dotnet = bool(pe_info.get("is_dotnet", False))
    is_mixed_mode = bool(pe_info.get("is_mixed_mode", False))
    if is_dotnet and not is_mixed_mode and screening.get("abstain_on_managed_dotnet", True):
        return "DOTNET"
    if is_mixed_mode and screening.get("abstain_on_mixed_mode_cli", True):
        return "MIXED_MODE_CLI"
    if pe_info.get("is_dll", False) and screening.get("abstain_on_dll", True):
        return "DLL"
    arch_key = str(pe_info.get("arch_key", "unsupported"))
    if arch_key not in ("x86", "x64") and screening.get("abstain_on_unsupported_arch", True):
        return "UNSUPPORTED_ARCH"
    if pe_info.get("is_packed", False) and screening.get("abstain_on_packed", True):
        return "PACKED"
    return ""


def _family_fields(row: Optional[Dict[str, str]], cls: str) -> Dict[str, Any]:
    if cls == "benign" or row is None:
        return {
            "family_primary": "benign" if cls == "benign" else "unknown",
            "family_confidence": 1.0 if cls == "benign" else 0.0,
            "malice": 0.0 if cls == "benign" else float(row.get("malice", 0.0)) if row else 0.0,
        }
    vals = {c: float(row.get(c, 0.0) or 0.0) for c in SOFT_FAMILY_COLS if c in row}
    if not vals or max(vals.values(), default=0.0) <= 0:
        primary = "unknown"
        conf = 0.0
    else:
        primary = max(vals.items(), key=lambda kv: (kv[1], kv[0]))[0]
        conf = float(vals[primary])
    return {
        "family_primary": primary,
        "family_confidence": round(conf, 6),
        "malice": float(row.get("malice", 0.0) or 0.0),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, default=DEFAULT_DATA_ROOT)
    parser.add_argument("--manifest-dir", type=Path, default=DEFAULT_MANIFEST_DIR)
    parser.add_argument("--pilot-per-class", type=int, default=50)
    parser.add_argument("--pilot-seed", type=int, default=43)
    args = parser.parse_args()

    data_root = args.data_root.expanduser()
    ds_root = data_root / "dikedataset"
    raw_root = ds_root / "raw"
    labels_dir = ds_root / "labels"
    if not (labels_dir / "malware.csv").exists():
        labels_dir = ds_root / "repo" / "labels"
    label_rows = load_label_rows(labels_dir)
    known = collect_known_hashes()
    v5_hashes = known["v5_hashes"]
    any_hashes = known["any_manifest_hashes"]
    cfg = json.loads(WEBAPP_CONFIG.read_text(encoding="utf-8"))

    print(
        f"[Prepare] Known hashes: protocol_v5={len(v5_hashes)} | any_data_v3_manifest={len(any_hashes)}",
        flush=True,
    )

    records: List[Dict[str, Any]] = []
    seen_sha: Set[str] = set()
    duplicate_files = 0
    for cls, y in (("benign", 0), ("malware", 1)):
        raw_dir = raw_root / cls
        files = sorted(raw_dir.glob("*.exe"))
        print(f"[Prepare] Inspecting {cls}: {len(files)} raw files", flush=True)
        for idx, p in enumerate(files, 1):
            file_sha = sha256_file(p)
            stem_sha = p.stem.lower()
            if file_sha in seen_sha:
                duplicate_files += 1
                continue
            seen_sha.add(file_sha)
            row = label_rows[cls].get(file_sha)
            pe_info = StaticPEInspector.inspect_pe(str(p))
            fam = _family_fields(row, cls)
            rec: Dict[str, Any] = {
                "sha256": file_sha,
                "label": y,
                "class": cls,
                "source": "DikeDataset",
                "filename_matches_sha256": file_sha == stem_sha,
                "label_row_found": row is not None,
                "raw_path": str(p.relative_to(data_root)),
                "file_size": int(pe_info.get("file_size", p.stat().st_size)),
                "architecture": str(pe_info.get("architecture", "Unknown")),
                "arch_key": str(pe_info.get("arch_key", "unsupported")),
                "is_pe": bool(pe_info.get("is_pe", False)),
                "pe_error": str(pe_info.get("error", "")),
                "is_dll": bool(pe_info.get("is_dll", False)),
                "is_dotnet": bool(pe_info.get("is_dotnet", False)),
                "is_mixed_mode": bool(pe_info.get("is_mixed_mode", False)),
                "is_packed": bool(pe_info.get("is_packed", False)),
                "packed_reason": str(pe_info.get("packed_reason") or ""),
                "max_section_entropy": pe_info.get("max_section_entropy", None),
                "is_installer": bool(pe_info.get("is_installer", False)),
                "installer_type": str(pe_info.get("installer_type") or ""),
                "is_frozen_script": bool(pe_info.get("is_frozen_script", False)),
                "frozen_script_type": str(pe_info.get("frozen_script_type") or ""),
                "raw_size_mb": float(pe_info.get("raw_size_mb", 0.0) or 0.0),
                "toolchain_tag": str((pe_info.get("toolchain") or {}).get("toolchain_tag", "")),
                "has_rich_header": bool((pe_info.get("toolchain") or {}).get("has_rich_header", False)),
                "linker_ver": str((pe_info.get("toolchain") or {}).get("linker_ver", "")),
                **fam,
                "leak_in_protocol_v5": file_sha in v5_hashes,
                "leak_in_any_manifest": file_sha in any_hashes,
                "prescreen_abstention_code": prescreen_code(pe_info, cfg),
            }
            records.append(rec)
            if idx % 1000 == 0:
                print(f"  [{cls}] {idx}/{len(files)} inspected", flush=True)

    # Deterministic pilot selection: stratify by class, exclude manifest leakage.
    rng = np.random.RandomState(args.pilot_seed)
    pilot_shas: Set[str] = set()
    for cls in ("benign", "malware"):
        pool = sorted(
            r["sha256"] for r in records if r["class"] == cls and not r["leak_in_any_manifest"]
        )
        if len(pool) <= args.pilot_per_class:
            chosen = pool
        else:
            idx = rng.choice(len(pool), size=args.pilot_per_class, replace=False)
            chosen = [pool[i] for i in sorted(idx)]
        pilot_shas.update(chosen)
    for r in records:
        r["pilot_selected"] = r["sha256"] in pilot_shas

    args.manifest_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = args.manifest_dir / "dike_cohort_manifest.csv"
    df = pd.DataFrame(records).sort_values(["label", "sha256"]).reset_index(drop=True)
    df.to_csv(manifest_path, index=False)

    def _counts(sub: pd.DataFrame, col: str) -> Dict[str, int]:
        return {str(k): int(v) for k, v in sub[col].fillna("").value_counts().items()}

    summary: Dict[str, Any] = {
        "data_root": str(data_root),
        "manifest_path": str(manifest_path),
        "total_raw_files": len(records),
        "duplicate_raw_hashes": duplicate_files,
        "label_rows_total": {k: len(v) for k, v in label_rows.items()},
        "label_row_not_found": int((~df["label_row_found"]).sum()),
        "filename_mismatch": int((~df["filename_matches_sha256"]).sum()),
        "class_counts": _counts(df, "class"),
        "overlap_protocol_v5": int(df["leak_in_protocol_v5"].sum()),
        "overlap_any_data_v3_manifest": int(df["leak_in_any_manifest"].sum()),
        "arch_counts": _counts(df, "arch_key"),
        "arch_by_class": {
            cls: _counts(sub, "arch_key") for cls, sub in df.groupby("class")
        },
        "pe_by_class": {
            cls: int(sub["is_pe"].sum()) for cls, sub in df.groupby("class")
        },
        "prescreen_codes_by_class": {
            cls: _counts(sub, "prescreen_abstention_code") for cls, sub in df.groupby("class")
        },
        "toolchain_by_class": {
            cls: _counts(sub, "toolchain_tag") for cls, sub in df.groupby("class")
        },
        "top_primary_families_malware": _counts(
            df[df["class"] == "malware"], "family_primary"
        ),
        "size_buckets_by_class": {},
        "pilot": {
            "seed": args.pilot_seed,
            "per_class": args.pilot_per_class,
            "class_counts": _counts(df[df["pilot_selected"]], "class"),
            "prescreen_codes": _counts(df[df["pilot_selected"]], "prescreen_abstention_code"),
            "arch_counts": _counts(df[df["pilot_selected"]], "arch_key"),
        },
    }
    for cls, sub in df.groupby("class"):
        bins = pd.cut(
            sub["file_size"],
            bins=[-1, 100_000, 1_000_000, 5_000_000, 15_000_000, float("inf")],
            labels=["<100KB", "100KB-1MB", "1-5MB", "5-15MB", ">15MB"],
        )
        summary["size_buckets_by_class"][cls] = {
            str(k): int(v) for k, v in bins.value_counts().sort_index().items()
        }

    summary_path = args.manifest_dir / "dike_cohort_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2), flush=True)
    print(f"[Prepare] Saved {manifest_path} and {summary_path}", flush=True)


if __name__ == "__main__":
    main()
