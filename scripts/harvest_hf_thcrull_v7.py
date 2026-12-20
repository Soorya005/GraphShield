"""
Harvest the remaining unseen `Thcrull/win-exe-malware-analysis` (TU Delft 2026, MIT) zips
into isolated WSL2 ext4 CFG stores for GraphShield v7 — zero API key, zero execution, deletes
every zip and extracted PE in finally.

Excludes every SHA-256 in v5, v6, v7, DikeDataset, AND the already-evaluated 310-sample
blind test (outputs_v6/external_hf_thcrull_predictions.csv).
Assigns a frozen deterministic 70/30 train/blind-test split (`hf26_v1`):
    u = int(sha256("hf26_v1|" + sha)[:16], 16) / 2**64
    u < 0.30 -> hf26_blind_test (NEVER used for training); else -> hf26_train
Tracks extracted with fast uniform extractors:
  - native (x86/x64, unpacked, non-installer/frozen) -> Capstone seed_exports=True + PCC
  - dotnet (CLR, unpacked) -> ECMA-335 CIL CFG + PCC
  - dll (x86/x64, unpacked, non-.NET) -> Capstone seed_exports=True + PCC
Writes data_v3/manifests/v7_hf_thcrull_manifest.csv and outputs_v6/v7_hf_thcrull_summary.json.
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import shutil
import sys
import threading
import time
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.collect_v3_toolchain_benign import detect_actual_compiler  # noqa: E402
from scripts.retrieve_and_extract_v3_malware import (  # noqa: E402
    _assert_ext4_path,
    _find_7zz,
    _unpack_infected_zip,
)
from src.cfg.capstone_cfg import extract_capstone_cfg  # noqa: E402
from src.cfg.dotnet_cil import extract_dotnet_cil_cfg  # noqa: E402
from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.abstention import StaticPEInspector  # noqa: E402

HF_API = "https://huggingface.co/api/datasets/Thcrull/win-exe-malware-analysis"
HF_RAW = "https://huggingface.co/datasets/Thcrull/win-exe-malware-analysis/resolve/main/"
WSL_ROOT = Path.home() / "graphshield_v7" / "hf26"
STAGING = WSL_ROOT / "staging"
CFG_NATIVE = WSL_ROOT / "cfgs_native_capstone"
CFG_DOTNET = WSL_ROOT / "cfgs_dotnet"
CFG_DLL = WSL_ROOT / "cfgs_dll_capstone"
OUT_CSV = PROJECT_ROOT / "data_v3" / "manifests" / "v7_hf_thcrull_manifest.csv"
OUT_JSON = PROJECT_ROOT / "outputs_v6" / "v7_hf_thcrull_summary.json"

_LOCK = threading.Lock()


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for ch in iter(lambda: fh.read(65536), b""):
            h.update(ch)
    return h.hexdigest().lower()


def _hf26_partition(sha: str) -> str:
    u = int(hashlib.sha256(f"hf26_v1|{sha}".encode("utf-8")).hexdigest()[:16], 16) / float(1 << 64)
    return "hf26_blind_test" if u < 0.30 else "hf26_train"


def _load_exclusions() -> Set[str]:
    known: Set[str] = set()
    for p in (
        *(PROJECT_ROOT / "data_v3" / "manifests").glob("*.csv"),
        PROJECT_ROOT / "data_v5_public_eval" / "manifests" / "dike_cohort_manifest.csv",
        PROJECT_ROOT / "outputs_v6" / "external_hf_thcrull_predictions.csv",
    ):
        if not p.exists():
            continue
        try:
            df = pd.read_csv(p, usecols=["sha256"], low_memory=False)
            known.update(df["sha256"].dropna().astype(str).str.strip().str.lower())
        except Exception:
            continue
    return known


def _unpack_any(zip_p: Path, dest: Path, sevenzz: Optional[str]) -> List[Path]:
    dest.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(zip_p) as zf:
            if not any(i.flag_bits & 1 for i in zf.infolist()):
                out = []
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    tgt = dest / Path(info.filename).name
                    with zf.open(info) as src, tgt.open("wb") as fh:
                        shutil.copyfileobj(src, fh)
                    out.append(tgt)
                return out
    except Exception:
        pass
    return _unpack_infected_zip(zip_p, dest, sevenzz)


def _save_reduced(cfg: Dict[str, Any], out_p: Path) -> Tuple[int, int]:
    red = compress_cfg(cfg) if int(cfg.get("num_nodes", 0)) > 0 else cfg
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(red), encoding="utf-8")
    return int(red.get("num_nodes", 0)), int(red.get("num_edges", 0))


def _worker(args: Tuple[int, str, int, str, Optional[str], Set[str]]) -> Dict[str, Any]:
    idx, src, lbl, rel, sevenzz, prev_shas = args
    tid = threading.get_ident()
    zip_p = STAGING / f"z_{idx}_{tid}.zip"
    up_d = STAGING / f"u_{idx}_{tid}"
    rec: Dict[str, Any] = {
        "source": src, "label": lbl, "rel_path": rel, "sha256": "", "partition": "",
        "bucket": "ERROR", "arch": "", "toolchain": "", "file_size": 0,
        "nodes": 0, "edges": 0, "note": "",
    }
    try:
        url = HF_RAW + urllib.parse.quote(rel, safe="/")
        req = urllib.request.Request(url, headers={"User-Agent": "GraphShield-Research/1.0"})
        with urllib.request.urlopen(req, timeout=25) as resp:
            cl = resp.headers.get("Content-Length")
            if cl and int(cl) > 8 * 1024 * 1024:
                rec["bucket"] = "SKIP_ZIP_GT8MB"
                return rec
            total = 0
            with zip_p.open("wb") as fh:
                while True:
                    ch = resp.read(65536)
                    if not ch:
                        break
                    total += len(ch)
                    if total > 8 * 1024 * 1024:
                        rec["bucket"] = "SKIP_ZIP_GT8MB"
                        return rec
                    fh.write(ch)
        files = _unpack_any(zip_p, up_d, sevenzz)
        pes = [f for f in files if f.is_file() and f.stat().st_size > 1000]
        if not pes:
            rec["bucket"] = "UNPACK_FAIL"
            return rec
        pe_p = pes[0]
        sha = _sha256_file(pe_p)
        rec["sha256"] = sha
        rec["file_size"] = int(pe_p.stat().st_size)
        with _LOCK:
            if sha in prev_shas:
                rec["bucket"] = "SKIP_OVERLAP"
                return rec
            prev_shas.add(sha)
        rec["partition"] = _hf26_partition(sha)
        if rec["file_size"] > 6 * 1024 * 1024:
            rec["bucket"] = "SKIP_GT6MB"
            return rec

        ins = StaticPEInspector.inspect_pe(str(pe_p), max_raw_pe_size_mb=15.0)
        arch = str(ins.get("arch_key") or "unsupported")
        rec["arch"] = arch
        if not ins.get("is_pe"):
            rec["bucket"] = "NOT_PE"
            return rec
        if ins.get("is_installer"):
            rec["bucket"] = "INSTALLER"
            return rec
        if ins.get("is_frozen_script"):
            rec["bucket"] = "FROZEN_SCRIPT"
            return rec
        if ins.get("is_dotnet") and not ins.get("is_mixed_mode"):
            if ins.get("is_packed"):
                rec["bucket"] = "DOTNET_PACKED"
                return rec
            cfg = extract_dotnet_cil_cfg(str(pe_p))
            if int(cfg.get("num_nodes", 0)) < 3:
                rec["bucket"] = "DOTNET_EMPTY"
                return rec
            sub = "malware" if lbl == 1 else "benign"
            nn, ne = _save_reduced(cfg, CFG_DOTNET / sub / f"{sha}_reduced_cfg.json")
            rec["nodes"], rec["edges"], rec["bucket"] = nn, ne, "DOTNET_OK"
            return rec
        if ins.get("is_dll"):
            if ins.get("is_packed") or arch not in ("x86", "x64"):
                rec["bucket"] = "DLL_SKIP"
                return rec
            cfg = extract_capstone_cfg(str(pe_p), seed_exports=True)
            if int(cfg.get("num_nodes", 0)) < 3:
                rec["bucket"] = "DLL_EMPTY"
                return rec
            sub = "malware" if lbl == 1 else "benign"
            nn, ne = _save_reduced(cfg, CFG_DLL / sub / f"{sha}_reduced_cfg.json")
            rec["nodes"], rec["edges"], rec["bucket"] = nn, ne, "DLL_OK"
            return rec
        if ins.get("is_packed"):
            rec["bucket"] = "PACKED"
            return rec
        if arch not in ("x86", "x64"):
            rec["bucket"] = "UNSUPPORTED_ARCH"
            return rec
        rec["toolchain"] = str(detect_actual_compiler(pe_p, ins, pe_p.name) or "")
        cfg = extract_capstone_cfg(str(pe_p), seed_exports=True)
        if int(cfg.get("num_nodes", 0)) < 3:
            rec["bucket"] = "EMPTY_CFG"
            return rec
        sub = "malware" if lbl == 1 else "benign"
        nn, ne = _save_reduced(cfg, CFG_NATIVE / sub / f"{sha}_reduced_cfg.json")
        rec["nodes"], rec["edges"], rec["bucket"] = nn, ne, "NATIVE_OK"
        return rec
    except Exception as exc:
        rec["note"] = str(exc)[:100]
        return rec
    finally:
        zip_p.unlink(missing_ok=True)
        shutil.rmtree(up_d, ignore_errors=True)


def main() -> None:
    _assert_ext4_path(WSL_ROOT)
    for d in (STAGING, CFG_NATIVE, CFG_DOTNET, CFG_DLL):
        d.mkdir(parents=True, exist_ok=True)

    meta = json.loads(urllib.request.urlopen(HF_API, timeout=20).read().decode())
    zips = [s["rfilename"] for s in meta.get("siblings", []) if s["rfilename"].endswith(".zip")]
    prev_shas = _load_exclusions()
    sevenzz = _find_7zz()

    prev_blind_rels: Set[str] = set()
    bp = PROJECT_ROOT / "outputs_v6" / "external_hf_thcrull_predictions.csv"
    if bp.exists():
        prev_blind_rels = set(pd.read_csv(bp, usecols=["rel_path"])["rel_path"].dropna().astype(str))

    tasks: List[Tuple[int, str, int, str, Optional[str], Set[str]]] = []
    idx = 0
    for z in zips:
        if z in prev_blind_rels:
            continue
        if z.startswith("malware_samples/"):
            sha = Path(z).stem.lower()
            if sha in prev_shas:
                continue
            idx += 1
            tasks.append((idx, "hf26_malware", 1, z, sevenzz, prev_shas))
        elif z.startswith("benign_samples/Benign-NET-netwindows/"):
            idx += 1
            tasks.append((idx, "hf26_benign_net", 0, z, sevenzz, prev_shas))
        elif z.startswith("benign_samples/PortableApps/"):
            idx += 1
            tasks.append((idx, "hf26_portable", 0, z, sevenzz, prev_shas))

    print(f"[HF26] Harvesting {len(tasks)} remaining zips (4 workers, max zip=8MB, 0 overlap w/ v5/v6/v7/Dike/blind310)", flush=True)
    rows: List[Dict[str, Any]] = []
    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        for done_i, rec in enumerate(ex.map(_worker, tasks), 1):
            rows.append(rec)
            if done_i % 100 == 0 or done_i == len(tasks):
                pd.DataFrame(rows).to_csv(OUT_CSV, index=False)
                ok_c = sum(1 for r in rows if r["bucket"].endswith("_OK"))
                print(f"[HF26] {done_i}/{len(tasks)} | ok={ok_c} | elapsed={time.perf_counter()-t0:.0f}s", flush=True)

    df = pd.DataFrame(rows)
    df.to_csv(OUT_CSV, index=False)
    ok = df[df["bucket"].str.endswith("_OK")]
    summary = {
        "total_attempted": int(len(df)),
        "elapsed_s": round(time.perf_counter() - t0, 1),
        "leftover_raw_files": sum(1 for _ in STAGING.rglob("*") if _.is_file()),
        "bucket_counts": {f"y{k[0]}_{k[1]}": int(v) for k, v in df.groupby(["label", "bucket"]).size().to_dict().items()},
        "ok_by_partition_bucket_arch": {
            f"{k[0]}|{k[1]}|y{k[2]}|{k[3]}": int(v)
            for k, v in ok.groupby(["partition", "bucket", "label", "arch"]).size().to_dict().items()
        },
        "native_ok_by_toolchain": {
            f"y{k[0]}|{k[1]}": int(v)
            for k, v in ok[ok["bucket"] == "NATIVE_OK"].groupby(["label", "toolchain"]).size().to_dict().items()
        },
    }
    OUT_JSON.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
