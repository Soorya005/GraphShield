"""
Close the 3 remaining v7 data confounds (strictly WSL2 ext4, zero execution, deletes raw files):
  1. --track dotnet_benign : Local read-only non-Dike .NET benign assemblies (Windows .NET Framework
                             + local Program Files CLR binaries) -> uniform ECMA-335 CIL CFGs.
  2. --track dll_x64       : MalwareBazaar x64 native .DLL malware -> uniform export-seeded Capstone CFGs.
  3. --track native_x64    : MalwareBazaar non-v5/non-CobaltStrike x64 EXEs using bounded limit=400/500
                             tag queries (retrying rust/64/x64 that timed out at limit=1000).
Writes incremental manifests in data_v3/manifests/v7_confound_{track}.csv and summary JSON in
outputs_v6/v7_confound_collection_summary.json. Never prints or persists the API key.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import shutil
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

import pandas as pd
import pefile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.collect_v3_toolchain_benign import detect_actual_compiler  # noqa: E402
from scripts.collect_v4_malware_expansion import _mb_post_json, _read_api_key  # noqa: E402
from scripts.collect_v6_malware import (  # noqa: E402
    MAX_DEFAULT_EXE_BYTES,
    MAX_TOOLCHAIN_EXE_BYTES,
    SKIP_TAG_HINTS,
    TARGET_NON_MSVC_TOOLCHAINS,
    TOOLCHAIN_HINTS,
    X64_HINTS,
    _alnum,
    _family_is_excluded,
    load_v6_malware_exclusions,
    norm_family_key,
)
from scripts.retrieve_and_extract_v3_malware import (  # noqa: E402
    _assert_ext4_path,
    _download_mb_sha,
    _find_7zz,
    _next_mb_failure_streak,
    _unpack_infected_zip,
)
from src.cfg.capstone_cfg import extract_capstone_cfg  # noqa: E402
from src.cfg.dotnet_cil import extract_dotnet_cil_cfg  # noqa: E402
from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.abstention import StaticPEInspector  # noqa: E402

MANIFESTS = PROJECT_ROOT / "data_v3" / "manifests"
OUTPUTS_V6 = PROJECT_ROOT / "outputs_v6"
WSL_V7_ROOT = Path.home() / "graphshield_v7"
STAGING_DIR = WSL_V7_ROOT / "raw" / "staging_c"

DLL_X64_QUERIES: List[Tuple[str, Dict[str, str]]] = [
    ("tag:dll:500", {"query": "get_taginfo", "tag": "dll", "limit": "500"}),
    ("tag:64:400", {"query": "get_taginfo", "tag": "64", "limit": "400"}),
    ("tag:x64:400", {"query": "get_taginfo", "tag": "x64", "limit": "400"}),
    ("tag:win64:400", {"query": "get_taginfo", "tag": "win64", "limit": "400"}),
    ("sig:Latrodectus:500", {"query": "get_siginfo", "signature": "Latrodectus", "limit": "500"}),
    ("sig:DarkGate:500", {"query": "get_siginfo", "signature": "DarkGate", "limit": "500"}),
    ("sig:Pikabot:500", {"query": "get_siginfo", "signature": "Pikabot", "limit": "500"}),
    ("sig:HijackLoader:500", {"query": "get_siginfo", "signature": "HijackLoader", "limit": "500"}),
    ("sig:Bumblebee:500", {"query": "get_siginfo", "signature": "Bumblebee", "limit": "500"}),
    ("sig:CobaltStrike:500", {"query": "get_siginfo", "signature": "CobaltStrike", "limit": "500"}),
    ("sig:IcedID:500", {"query": "get_siginfo", "signature": "IcedID", "limit": "500"}),
    ("sig:QakBot:500", {"query": "get_siginfo", "signature": "QakBot", "limit": "500"}),
    ("sig:TrickBot:500", {"query": "get_siginfo", "signature": "TrickBot", "limit": "500"}),
    ("sig:Dridex:500", {"query": "get_siginfo", "signature": "Dridex", "limit": "500"}),
    ("sig:Emotet:500", {"query": "get_siginfo", "signature": "Emotet", "limit": "500"}),
    ("sig:Gozi:500", {"query": "get_siginfo", "signature": "Gozi", "limit": "500"}),
    ("sig:Zloader:500", {"query": "get_siginfo", "signature": "Zloader", "limit": "500"}),
    ("sig:SystemBC:500", {"query": "get_siginfo", "signature": "SystemBC", "limit": "500"}),
    ("sig:Sliver:500", {"query": "get_siginfo", "signature": "Sliver", "limit": "500"}),
    ("sig:BruteRatel:500", {"query": "get_siginfo", "signature": "BruteRatel", "limit": "500"}),
]

NATIVE_X64_QUERIES: List[Tuple[str, Dict[str, str]]] = [
    ("tag:rust:400", {"query": "get_taginfo", "tag": "rust", "limit": "400"}),
    ("tag:64:400", {"query": "get_taginfo", "tag": "64", "limit": "400"}),
    ("tag:x64:400", {"query": "get_taginfo", "tag": "x64", "limit": "400"}),
    ("tag:win64:400", {"query": "get_taginfo", "tag": "win64", "limit": "400"}),
    ("tag:golang:400", {"query": "get_taginfo", "tag": "golang", "limit": "400"}),
    ("tag:go:400", {"query": "get_taginfo", "tag": "go", "limit": "400"}),
    ("tag:mingw:400", {"query": "get_taginfo", "tag": "mingw", "limit": "400"}),
    ("tag:cpp:400", {"query": "get_taginfo", "tag": "cpp", "limit": "400"}),
    ("tag:nim:400", {"query": "get_taginfo", "tag": "nim", "limit": "400"}),
    ("sig:Latrodectus:400", {"query": "get_siginfo", "signature": "Latrodectus", "limit": "400"}),
    ("sig:Sliver:400", {"query": "get_siginfo", "signature": "Sliver", "limit": "400"}),
    ("sig:HijackLoader:400", {"query": "get_siginfo", "signature": "HijackLoader", "limit": "400"}),
    ("sig:Hive:400", {"query": "get_siginfo", "signature": "Hive", "limit": "400"}),
    ("sig:LockBit:400", {"query": "get_siginfo", "signature": "LockBit", "limit": "400"}),
    ("sig:BlackBasta:400", {"query": "get_siginfo", "signature": "BlackBasta", "limit": "400"}),
    ("sig:Akira:400", {"query": "get_siginfo", "signature": "Akira", "limit": "400"}),
    ("sig:Qilin:400", {"query": "get_siginfo", "signature": "Qilin", "limit": "400"}),
    ("sig:BianLian:400", {"query": "get_siginfo", "signature": "BianLian", "limit": "400"}),
    ("sig:Rhysida:400", {"query": "get_siginfo", "signature": "Rhysida", "limit": "400"}),
    ("sig:Medusa:400", {"query": "get_siginfo", "signature": "Medusa", "limit": "400"}),
    ("sig:Conti:400", {"query": "get_siginfo", "signature": "Conti", "limit": "400"}),
    ("sig:Babuk:400", {"query": "get_siginfo", "signature": "Babuk", "limit": "400"}),
    ("sig:Cactus:400", {"query": "get_siginfo", "signature": "Cactus", "limit": "400"}),
    ("sig:AuroraStealer:400", {"query": "get_siginfo", "signature": "AuroraStealer", "limit": "400"}),
    ("sig:RansomHub:400", {"query": "get_siginfo", "signature": "RansomHub", "limit": "400"}),
    ("sig:DragonForce:400", {"query": "get_siginfo", "signature": "DragonForce", "limit": "400"}),
    ("sig:Interlock:400", {"query": "get_siginfo", "signature": "Interlock", "limit": "400"}),
    ("sig:Mallox:400", {"query": "get_siginfo", "signature": "Mallox", "limit": "400"}),
    ("sig:REvil:400", {"query": "get_siginfo", "signature": "REvil", "limit": "400"}),
    ("sig:Dharma:400", {"query": "get_siginfo", "signature": "Dharma", "limit": "400"}),
]


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def _pe_arch_and_linker(pe_path: Path) -> Tuple[str, str]:
    try:
        pe = pefile.PE(str(pe_path), fast_load=True)
        try:
            m = int(pe.FILE_HEADER.Machine)
            arch = "x64" if m == 0x8664 else ("x86" if m == 0x14C else f"0x{m:x}")
            lv = f"{int(pe.OPTIONAL_HEADER.MajorLinkerVersion)}.{int(pe.OPTIONAL_HEADER.MinorLinkerVersion)}"
            return arch, lv
        finally:
            pe.close()
    except Exception:
        return "", ""


def _save_reduced(cfg: Dict[str, Any], out_p: Path) -> Tuple[int, int]:
    red = compress_cfg(cfg)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(red), encoding="utf-8")
    return int(red.get("num_nodes", 0)), int(red.get("num_edges", 0))


def _load_known_shas(extra_csv: Path) -> Set[str]:
    known, _ = load_v6_malware_exclusions()
    for p in MANIFESTS.glob("v7_*.csv"):
        df = pd.read_csv(p, low_memory=False)
        if "sha256" in df.columns:
            known.update(df["sha256"].dropna().astype(str).str.strip().str.lower())
    for p in (MANIFESTS / "v6_malware_manifest.csv", extra_csv):
        if p.exists():
            df = pd.read_csv(p, low_memory=False)
            if "sha256" in df.columns:
                known.update(df["sha256"].dropna().astype(str).str.strip().str.lower())
    return known


def run_dotnet_benign(target: int = 160) -> Dict[str, Any]:
    out_dir = WSL_V7_ROOT / "processed" / "cfgs_dotnet" / "benign_local"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_csv = MANIFESTS / "v7_confound_dotnet_benign.csv"
    roots = [
        ("win_dotnet_fw64", Path("/mnt/c/Windows/Microsoft.NET/Framework64/v4.0.30319")),
        ("win_dotnet_fw32", Path("/mnt/c/Windows/Microsoft.NET/Framework/v4.0.30319")),
        ("win_ps_mod", Path("/mnt/c/Windows/System32/WindowsPowerShell/v1.0")),
    ]
    cands: List[Tuple[str, Path]] = []
    for src, root in roots:
        if not root.exists():
            continue
        for pat in ("*.exe", "*.dll"):
            for p in sorted(root.glob(pat)):
                try:
                    sz = p.stat().st_size
                except OSError:
                    continue
                if 8_000 <= sz <= 4_000_000:
                    cands.append((src, p))
    rng = random.Random(43)
    rng.shuffle(cands)

    # Load Dike SHAs to ensure zero overlap with Dike benign
    dike_m = PROJECT_ROOT / "data_v5_public_eval" / "manifests" / "dike_cohort_manifest.csv"
    dike_shas: Set[str] = set()
    if dike_m.exists():
        dike_shas = set(pd.read_csv(dike_m, usecols=["sha256"])["sha256"].dropna().astype(str).str.lower())

    rows: List[Dict[str, Any]] = []
    seen_sha: Set[str] = set()
    seen_stem: Set[str] = set()
    ok = 0
    for src, p in cands:
        if ok >= target:
            break
        stem_k = p.stem.lower()
        if stem_k in seen_stem:
            continue
        try:
            info = StaticPEInspector.inspect_pe(str(p), max_raw_pe_size_mb=15.0)
            if not (info.get("is_pe") and info.get("is_dotnet") and not info.get("is_packed")):
                continue
            sha = _sha256_file(p)
            if sha in seen_sha or sha in dike_shas:
                continue
            cfg = extract_dotnet_cil_cfg(str(p))
            if int(cfg.get("num_nodes", 0)) < 5:
                continue
            nn, ne = _save_reduced(cfg, out_dir / f"{sha}_reduced_cfg.json")
            arch, lv = _pe_arch_and_linker(p)
            seen_sha.add(sha)
            seen_stem.add(stem_k)
            rows.append({
                "sha256": sha, "label": 0, "source": src, "name": p.name,
                "architecture": arch, "linker_ver": lv, "nodes": nn, "edges": ne,
                "status": "SUCCESS",
            })
            ok += 1
            if ok % 25 == 0:
                print(f"[dotnet_benign] {ok}/{target} extracted (last={src}:{p.name}, nodes={nn})", flush=True)
        except Exception:
            continue

    df = pd.DataFrame(rows)
    df.to_csv(out_csv, index=False)
    return {
        "track": "dotnet_benign", "n_success": int(len(df)),
        "by_source": df["source"].value_counts().to_dict() if len(df) else {},
        "by_arch": df["architecture"].value_counts().to_dict() if len(df) else {},
    }


def _run_mb_track(track: str, queries: List[Tuple[str, Dict[str, str]]], target: int, max_per_family: int) -> Dict[str, Any]:
    _assert_ext4_path(WSL_V7_ROOT)
    STAGING_DIR.mkdir(parents=True, exist_ok=True)
    out_csv = MANIFESTS / f"v7_confound_{track}.csv"
    api_key = _read_api_key()
    seven_zip = _find_7zz()
    inspector = StaticPEInspector()

    known_shas = _load_known_shas(out_csv)
    _, excluded_fams = load_v6_malware_exclusions()
    excluded_alnum = {_alnum(f) for f in excluded_fams if f}

    seen: Set[str] = set()
    cands: List[Dict[str, Any]] = []
    for label, payload in queries:
        try:
            resp = _mb_post_json(payload, api_key)
        except Exception as exc:
            print(f"[{track}] {label} err: {str(exc)[:80]}", flush=True)
            continue
        data = resp.get("data")
        if not isinstance(data, list):
            print(f"[{track}] {label} status={resp.get('query_status')}", flush=True)
            continue
        kept = 0
        for rec in data:
            if not isinstance(rec, dict):
                continue
            sha = str(rec.get("sha256_hash") or "").strip().lower()
            if len(sha) != 64 or sha in seen or sha in known_shas:
                continue
            ftype = str(rec.get("file_type") or "").strip().lower()
            if track == "dll_x64" and ftype != "dll":
                continue
            if track == "native_x64" and ftype != "exe":
                continue
            fsize = int(rec.get("file_size") or 0)
            tags = {str(t).strip().lower() for t in (rec.get("tags") or [])}
            if tags & SKIP_TAG_HINTS:
                continue
            is_x64_h = bool(tags & X64_HINTS)
            is_tc_h = bool(tags & TOOLCHAIN_HINTS)
            if ("32" in tags or "x86" in tags or "win32" in tags) and not is_x64_h:
                continue
            cap_sz = MAX_TOOLCHAIN_EXE_BYTES if (is_tc_h or track == "dll_x64") else MAX_DEFAULT_EXE_BYTES
            if fsize < 12_000 or fsize > cap_sz:
                continue
            sig = str(rec.get("signature") or "").strip()
            fam = norm_family_key(sig) or "unnamed"
            if track == "native_x64" and _family_is_excluded(sig, excluded_fams, excluded_alnum):
                continue
            seen.add(sha)
            cands.append({
                "sha256": sha, "family": fam, "signature": sig, "file_size": fsize,
                "first_seen": str(rec.get("first_seen") or ""), "source_query": label,
                "_prio": 0 if is_x64_h else (1 if is_tc_h else 2),
            })
            kept += 1
        print(f"[{track}] {label:22s} total={len(data):3d} kept={kept:3d}", flush=True)
        time.sleep(0.2)

    cands.sort(key=lambda r: (r["_prio"], r["family"] in ("unnamed", "none", ""), r["family"], r["file_size"]))
    print(f"[{track}] Discovered {len(cands)} unique prioritized candidates", flush=True)

    out_dir = WSL_V7_ROOT / "processed" / ("cfgs_dll_capstone/malware_x64" if track == "dll_x64" else "cfgs_native_capstone/malware")
    out_dir.mkdir(parents=True, exist_ok=True)
    rows: List[Dict[str, Any]] = []
    if out_csv.exists():
        rows = pd.read_csv(out_csv, low_memory=False).to_dict(orient="records")
    fam_counts: Counter = Counter(r["family"] for r in rows if r.get("status") == "SUCCESS")
    succ = sum(1 for r in rows if r.get("status") == "SUCCESS")
    streak = 0

    for idx, c in enumerate(cands, 1):
        if succ >= target:
            break
        fam = c["family"]
        cap_f = max_per_family if fam not in ("unnamed", "none", "") else max(20, max_per_family * 2)
        if fam_counts[fam] >= cap_f:
            continue
        sha = c["sha256"]
        zip_p = STAGING_DIR / f"{sha}.zip"
        up_d = STAGING_DIR / f"u_{sha[:12]}"
        rec: Dict[str, Any] = {
            "track": track, "sha256": sha, "family": fam, "signature": c["signature"],
            "file_size": c["file_size"], "first_seen": c["first_seen"],
            "source_query": c["source_query"], "status": "SKIPPED",
            "architecture": "", "linker_ver": "", "toolchain_tag": "",
            "primary_nodes": 0, "primary_edges": 0, "note": "",
        }
        try:
            ok_dl, dl_st, _ = _download_mb_sha(sha, api_key, zip_p)
            if not ok_dl:
                rec["status"], rec["note"] = "DOWNLOAD_FAIL", dl_st
                streak = _next_mb_failure_streak(streak, dl_st)
                if streak >= 15:
                    print(f"[{track}] Stopping after {streak} consecutive MB failures", flush=True)
                    break
                continue
            streak = 0
            ex = _unpack_infected_zip(zip_p, up_d, seven_zip)
            if not ex:
                rec["status"] = "UNPACK_FAIL"
                continue
            pe_p = ex[0]
            if _sha256_file(pe_p) != sha:
                rec["status"] = "SHA_MISMATCH"
                continue
            arch, lv = _pe_arch_and_linker(pe_p)
            rec["architecture"], rec["linker_ver"] = arch, lv
            if arch != "x64":
                rec["status"] = "REJECT_NOT_X64"
                continue
            ins = inspector.inspect_pe(str(pe_p))
            is_dll, is_dn, is_pk, is_inst = bool(ins.get("is_dll")), bool(ins.get("is_dotnet")), bool(ins.get("is_packed")), bool(ins.get("is_installer"))
            if track == "dll_x64":
                if not is_dll or is_dn or is_pk:
                    rec["status"] = "REJECT_DLL_GATE"
                    continue
            else:
                if is_dll or is_dn or is_pk or is_inst:
                    rec["status"] = "REJECT_STATIC_GATE"
                    continue
                rec["toolchain_tag"] = str(detect_actual_compiler(pe_p, ins, pe_p.name) or "")
            cfg = extract_capstone_cfg(str(pe_p), seed_exports=True)
            if int(cfg.get("num_nodes", 0)) < 10:
                rec["status"] = "EMPTY_CFG"
                continue
            nn, ne = _save_reduced(cfg, out_dir / f"{sha}_reduced_cfg.json")
            rec["primary_nodes"], rec["primary_edges"], rec["status"] = nn, ne, "SUCCESS"
            fam_counts[fam] += 1
            succ += 1
        except Exception as exc:
            rec["status"], rec["note"] = "ERROR", str(exc)[:100]
        finally:
            zip_p.unlink(missing_ok=True)
            shutil.rmtree(up_d, ignore_errors=True)
            rows.append(rec)
            if idx % 20 == 0 or rec["status"] == "SUCCESS":
                pd.DataFrame(rows).to_csv(out_csv, index=False)
                if idx % 20 == 0 or succ in (1, 10, 25, 50, 75, 100, target):
                    print(f"[{track}] {idx}/{len(cands)} | SUCCESS={succ}/{target} | last={rec['status']} ({fam}, {arch if 'arch' in locals() else ''}, n={rec['primary_nodes']})", flush=True)

    df = pd.DataFrame(rows)
    df.to_csv(out_csv, index=False)
    s = df[df["status"] == "SUCCESS"]
    return {
        "track": track, "total_attempted": int(len(df)),
        "status_counts": df["status"].value_counts().to_dict(),
        "n_success": int(len(s)),
        "n_families": int(s["family"].nunique()) if len(s) else 0,
        "by_toolchain": s["toolchain_tag"].value_counts().to_dict() if len(s) and "toolchain_tag" in s else {},
        "leftover_raw_files": sum(1 for _ in STAGING_DIR.rglob("*") if _.is_file()),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--track", choices=["dotnet_benign", "dll_x64", "native_x64", "all"], required=True)
    ap.add_argument("--target", type=int, default=120)
    args = ap.parse_args()

    out_p = OUTPUTS_V6 / "v7_confound_collection_summary.json"
    summary = json.loads(out_p.read_text(encoding="utf-8")) if out_p.exists() else {}
    tracks = ["dotnet_benign", "dll_x64", "native_x64"] if args.track == "all" else [args.track]
    for t in tracks:
        if t == "dotnet_benign":
            summary[t] = run_dotnet_benign(160 if args.track == "all" else args.target)
        elif t == "dll_x64":
            summary[t] = _run_mb_track("dll_x64", DLL_X64_QUERIES, 100 if args.track == "all" else args.target, 12)
        else:
            summary[t] = _run_mb_track("native_x64", NATIVE_X64_QUERIES, 150 if args.track == "all" else args.target, 10)
        out_p.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(json.dumps(summary[t], indent=2), flush=True)


if __name__ == "__main__":
    main()
