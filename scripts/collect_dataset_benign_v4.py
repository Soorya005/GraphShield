"""
Collect & extract a clean, non-colliding, vendor-capped third-party benign subset
from C:\\Users\\SOORYA\\projects\\major project\\Dataset\\Benign into WSL2 ext4 CFGs.

Excludes holdout/sealed binary names & vendor keywords, Microsoft Corporation,
GIMP wrappers, GNU coreutils, Valve tools, and demo binaries; caps at <= 10 EXEs
per vendor/suite; assigns vendor-disjoint 5-fold CV splits (CV only, zero holdout
edits); and extracts uniform CFGs via src.web.bundle.run_angr_subprocess.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import shutil
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import pandas as pd
import pefile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.collect_v3_toolchain_benign import detect_actual_compiler  # noqa: E402
from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.abstention import StaticPEInspector  # noqa: E402
from src.web.bundle import run_angr_subprocess  # noqa: E402

DEFAULT_DATASET_WIN = Path(r"C:\Users\SOORYA\projects\major project\Dataset\Benign")
DEFAULT_DATASET_WSL = Path("/mnt/c/Users/SOORYA/projects/major project/Dataset/Benign")
STAGE_DIR = Path.home() / "v4_dataset_benign_staging"
OUT_CFG_DIR = PROJECT_ROOT / "data_v3" / "processed" / "cfgs_v3_uniform" / "benign_dataset_v4"
MANIFEST_NAME = "dataset_benign_v4_manifest.csv"
COHORT_NAME = "dataset_benign_v4_2018"
BATCH_ID = "v4_dataset_benign_2026-12-12"
SEED = 42
MAX_PER_VENDOR = 10
MAX_EXE_MB = 4.0

EXTRACTION_SETTINGS = {
    "angr_version": "9.2.213",
    "capstone_version": "5.0.6",
    "normalize": True,
    "data_references": True,
    "resolve_indirect_jumps": True,
    "auto_load_libs": False,
}

GNU_COREUTILS_EXES = {
    "basename.exe", "cat.exe", "chmod.exe", "cmp.exe", "comm.exe", "cp.exe", "cut.exe",
    "date.exe", "diff.exe", "diff3.exe", "dirname.exe", "echo.exe", "env.exe", "expr.exe",
    "false.exe", "find.exe", "oldfind.exe", "fold.exe", "gawk.exe", "gawk-3.1.7.exe",
    "pgawk.exe", "pgawk-3.1.7.exe", "awk.exe", "grep.exe", "egrep.exe", "fgrep.exe",
    "gzip.exe", "head.exe", "hostname.exe", "id.exe", "install.exe", "join.exe", "ln.exe",
    "ls.exe", "md5sum.exe", "mkdir.exe", "mv.exe", "od.exe", "paste.exe", "patch.exe",
    "printf.exe", "pwd.exe", "rm.exe", "rmdir.exe", "sdiff.exe", "sed.exe", "sleep.exe",
    "sort.exe", "split.exe", "stty.exe", "tail.exe", "tar.exe", "tee.exe", "touch.exe",
    "tr.exe", "true.exe", "uname.exe", "uniq.exe", "wc.exe", "units.exe", "wget.exe",
    "info.exe", "less.exe", "lesskey.exe",
}
DEMO_OR_EXCLUDED_EXES = {
    "7z.exe", "vlc.exe", "notepad++.exe", "putty.exe", "ffmpeg.exe", "ffplay.exe",
    "ffprobe.exe", "x86_64-w64-mingw32-pkg-config.exe", "pkg-config.exe", "bash.exe",
}
VALVE_SOURCE_EXES = {
    "csgo.exe", "dota2cfg.exe", "dmxconvert.exe", "vpcf_to_kv3.exe",
    "resourcecompiler.exe", "resourcecopy.exe", "resourceinfo.exe",
    "shadercompiler.exe", "mapcompiler.exe", "modelcompiler.exe",
    "texturecompiler.exe", "fontcompiler.exe", "animationcompiler.exe",
    "usresourcecompiler.exe",
}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for ch in iter(lambda: fh.read(1 << 20), b""):
            h.update(ch)
    return h.hexdigest().lower()


def _load_locked_constraints(manifests_dir: Path) -> Tuple[Set[str], Set[str], Set[str]]:
    """Return locked SHA-256s (excluding this cohort), holdout/sealed exe names, and vendor keywords."""
    known_shas: Set[str] = set()
    holdout_exes: Set[str] = set(GNU_COREUTILS_EXES) | DEMO_OR_EXCLUDED_EXES | VALVE_SOURCE_EXES
    holdout_keywords: Set[str] = set()

    sp_path = manifests_dir / "protocol_splits_v4.csv"
    if not sp_path.exists():
        sp_path = manifests_dir / "protocol_splits_v3.csv"
    if sp_path.exists():
        df = pd.read_csv(sp_path)
        for _, r in df.iterrows():
            if str(r.get("v3_cohort", "")) == COHORT_NAME:
                continue
            known_shas.add(str(r["sha256"]).lower())
            sp = str(r.get("split", ""))
            if sp.startswith(("holdout_", "sealed_")) and int(r.get("label", -1)) == 0:
                vg = str(r.get("vendor_group", "")).lower()
                if "|" in vg:
                    holdout_exes.add(vg.split("|", 1)[1].strip())
                if vg.startswith("vendor:"):
                    tok = vg.split("vendor:", 1)[1].replace("scoop_", "").split()[0].split("_")[0]
                    if len(tok) >= 3:
                        holdout_keywords.add(tok)
    return known_shas, holdout_exes, holdout_keywords


def infer_dataset_vendor(
    fn_low: str,
    comp_low: str,
    prod_low: str,
    holdout_exes: Set[str],
    holdout_keywords: Set[str],
) -> Optional[str]:
    """Return normalized vendor_group string or None if excluded."""
    stem = fn_low[:-4] if fn_low.endswith(".exe") else fn_low
    if fn_low in holdout_exes or stem in holdout_exes:
        return None
    if any(kw in comp_low or kw in prod_low or kw == stem for kw in holdout_keywords):
        return None

    if comp_low:
        if any(bad in comp_low for bad in ("microsoft", "gimp", "oracle", "videolan", "igor pavlov", "free software foundation")):
            return None
        if "adobe" in comp_low:
            return "vendor:ds_adobe"
        if "mathworks" in comp_low:
            return "vendor:ds_mathworks"
        if "vmware" in comp_low:
            return "vendor:ds_vmware"
        if "corel" in comp_low:
            return "vendor:ds_corel"
        if "nvidia" in comp_low:
            return "vendor:ds_nvidia"
        if "apache" in comp_low:
            return "vendor:ds_apache"
        if "david harris" in comp_low:
            return "vendor:ds_david_harris"
        if "digia" in comp_low:
            return "vendor:ds_qt5"
        c = re.sub(r"[^a-z0-9]+", "_", comp_low).strip("_")[:28]
        return f"vendor:ds_{c}" if c else None

    prefix_groups = (
        (("bsql", "datacopy", "defncopy", "freebcp", "tdspool", "tsql"), "vendor:ds_freetds"),
        (("applygeo", "cs2cs", "geod", "geotifcp", "invgeod", "invproj", "listgeo", "nad2bin", "proj"), "vendor:ds_proj_geotiff"),
        (("h5", "gif2h5"), "vendor:ds_hdf5"),
        (("qconvex", "qdelaunay", "qhalf", "qhull", "qvoronoi", "rbox"), "vendor:ds_qhull"),
        (("octave", "mkoctfile"), "vendor:ds_octave"),
        (("fc-", "gdbus", "gsettings", "glib-", "gio-", "gobject-", "gresource", "gspawn-", "pango-", "gimptool"), "vendor:ds_gtk_glib_fc"),
        (("dbus-",), "vendor:ds_dbus"),
        (("gcc-", "gcov", "gdbserver", "x86_64-w64-mingw32", "readelf", "elfedit", "dllwrap", "collect2", "fixincl", "cloog"), "vendor:ds_gcc_binutils"),
        (("gnutls-", "certtool", "ocsptool", "psktool", "srptool"), "vendor:ds_gnutls"),
        (("nccopy", "ncdump", "ncgen"), "vendor:ds_netcdf"),
        (("lconvert", "lrelease", "lupdate", "qdbus", "qhelpconverter", "qml", "uic", "pylupdate5", "idc", "dumpcpp", "dumpdoc"), "vendor:ds_qt5"),
        (("perl", "a2p"), "vendor:ds_perl"),
        (("python", "wininst-", "t32", "t64", "w32", "w64"), "vendor:ds_python"),
        (("zip", "unzip", "funzip", "bzip2"), "vendor:ds_infozip"),
        (("mwdot", "mwneato", "mwtwopi"), "vendor:ds_graphviz"),
        (("lburg", "lcclib", "lccmake"), "vendor:ds_lcc"),
        (("nvcamera", "nvsmartmax"), "vendor:ds_nvidia"),
        (("matlab", "mathworks"), "vendor:ds_mathworks"),
        (("leagueclient", "lol", "garenatalk"), "vendor:ds_riot_garena"),
    )
    for prefixes, vg in prefix_groups:
        if fn_low.startswith(prefixes):
            return vg
    if fn_low in ("dos2unix.exe", "unix2dos.exe", "d2u.exe", "u2d.exe", "mac2unix.exe", "unix2mac.exe"):
        return "vendor:ds_dos2unix"
    return f"vendor:ds_app_{stem[:20]}"


def _read_pe_version_and_sig(path: Path) -> Tuple[str, str, bool]:
    comp, prod, signed = "", "", False
    try:
        pe = pefile.PE(str(path), fast_load=False)
        dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        signed = len(dd) > 4 and dd[4].VirtualAddress != 0 and dd[4].Size != 0
        for fi in getattr(pe, "FileInfo", []):
            for entry in (fi if isinstance(fi, list) else [fi]):
                if hasattr(entry, "StringTable"):
                    for st in entry.StringTable:
                        for k, v in st.entries.items():
                            if k == b"CompanyName":
                                comp = v.decode("utf-8", "ignore").strip()
                            elif k == b"ProductName":
                                prod = v.decode("utf-8", "ignore").strip()
        pe.close()
    except Exception:
        pass
    return comp, prod, signed


def discover_and_select(
    dataset_root: Path,
    manifests_dir: Path,
    max_per_vendor: int = MAX_PER_VENDOR,
    seed: int = SEED,
) -> pd.DataFrame:
    """Scan dataset_root, apply static gate & collision exclusions, cap per vendor, assign CV folds."""
    known_shas, holdout_exes, holdout_keywords = _load_locked_constraints(manifests_dir)
    by_vendor: Dict[str, List[Dict[str, Any]]] = {}

    for ep in sorted(dataset_root.rglob("*.exe")):
        info = StaticPEInspector.inspect_pe(ep)
        if not info.get("is_pe") or info.get("arch_key") not in ("x86", "x64"):
            continue
        if any(info.get(k) for k in ("is_dll", "is_dotnet", "is_mixed_mode", "is_packed", "is_installer", "is_frozen_script")):
            continue
        raw_mb = float(info.get("raw_size_mb") or 0.0)
        if raw_mb <= 0.0 or raw_mb > MAX_EXE_MB:
            continue

        comp, prod, is_signed = _read_pe_version_and_sig(ep)
        vg = infer_dataset_vendor(ep.name.lower(), comp.lower(), prod.lower(), holdout_exes, holdout_keywords)
        if not vg:
            continue

        sha = _sha256_file(ep)
        if sha in known_shas:
            continue
        known_shas.add(sha)

        tc = info.get("toolchain") or {}
        actual_tc = detect_actual_compiler(ep, info, ep.name)
        by_vendor.setdefault(vg, []).append({
            "sha256": sha,
            "label": 0,
            "family": "Benign",
            "source": f"Dataset2018 ({ep.parent.name})",
            "architecture": info["arch_key"],
            "file_size": int(info.get("file_size") or ep.stat().st_size),
            "is_dll": False,
            "is_packed_guess": False,
            "label_confidence": 1.0 if is_signed else 0.9,
            "is_legacy": False,
            "group_id": vg,
            "vendor_group": vg,
            "report_bucket": "V4_DATASET_BENIGN_CV",
            "toolchain_tag": actual_tc,
            "has_rich_header": bool(tc.get("has_rich_header", False)),
            "linker_ver": str(tc.get("linker_ver") or ""),
            "cell_weight": 1.0,
            "v3_cohort": COHORT_NAME,
            "filename": ep.name,
            "rel_path": ep.relative_to(dataset_root).as_posix(),
            "src_path": str(ep),
            "is_signed": is_signed,
        })

    selected: List[Dict[str, Any]] = []
    for vg in sorted(by_vendor):
        items = sorted(by_vendor[vg], key=lambda r: r["sha256"])[:max_per_vendor]
        selected.extend(items)
    if not selected:
        return pd.DataFrame()

    df = pd.DataFrame(selected)
    vendors = sorted(df["vendor_group"].unique())
    rng = random.Random(seed)
    rng.shuffle(vendors)
    fold_to_split = {0: "test", 1: "val", 2: "train", 3: "train", 4: "train"}
    assign = {v: (fold_to_split[i % 5], i % 5) for i, v in enumerate(vendors)}
    df["split"] = df["vendor_group"].map(lambda v: assign[v][0])
    df["cv_fold"] = df["vendor_group"].map(lambda v: assign[v][1])
    return df


def _extract_one(rec: Dict[str, Any], out_cfg_dir: Path, stage_dir: Path, dataset_root: Path) -> Dict[str, Any]:
    sha = str(rec["sha256"]).lower()
    timeout_s = 60 if rec["architecture"] == "x86" else 120
    out_cfg = out_cfg_dir / f"{sha}_cfg.json"
    prev_st = str(rec.get("extraction_status") or "")

    if out_cfg.exists():
        d = json.loads(out_cfg.read_text(encoding="utf-8"))
        st, nn, ne, es = "SUCCESS", len(d.get("nodes", [])), len(d.get("edges", [])), float(rec.get("elapsed_s") or 0.0)
    elif prev_st in ("TIMEOUT", "ANGR_CRASH"):
        st, nn, ne, es = prev_st, int(rec.get("num_nodes") or 0), int(rec.get("num_edges") or 0), float(rec.get("elapsed_s") or timeout_s)
    else:
        rel_p = str(rec.get("rel_path") or "")
        src = (dataset_root / rel_p) if rel_p and (dataset_root / rel_p).exists() else Path(rec["src_path"])
        staged = stage_dir / f"{sha}.exe"
        staged.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, staged)
        try:
            raw_cfg, es, err_code, _ = run_angr_subprocess(str(staged), timeout_s=timeout_s, memory_cap_mb=4096)
            if err_code or raw_cfg is None:
                st, nn, ne = (err_code or "ANGR_CRASH"), 0, 0
            else:
                red = compress_cfg(raw_cfg)
                out_cfg.write_text(json.dumps(red), encoding="utf-8")
                st, nn, ne = "SUCCESS", len(red.get("nodes", [])), len(red.get("edges", []))
        finally:
            staged.unlink(missing_ok=True)
            shutil.rmtree(Path(f"{staged}_angr_rtdb"), ignore_errors=True)

    return {
        **rec,
        "batch_id": BATCH_ID,
        **EXTRACTION_SETTINGS,
        "timeout_s": timeout_s,
        "extraction_status": st,
        "num_nodes": nn,
        "num_edges": ne,
        "elapsed_s": es,
    }


def main() -> None:
    default_ds = DEFAULT_DATASET_WSL if DEFAULT_DATASET_WSL.exists() else DEFAULT_DATASET_WIN
    p = argparse.ArgumentParser()
    p.add_argument("--dataset-root", type=Path, default=default_ds)
    p.add_argument("--discover-only", action="store_true")
    p.add_argument("--extract", action="store_true")
    p.add_argument("--workers", type=int, default=2)
    args = p.parse_args()

    manifests_dir = PROJECT_ROOT / "data_v3" / "manifests"
    man_path = manifests_dir / MANIFEST_NAME
    if man_path.exists() and not args.discover_only:
        df = pd.read_csv(man_path)
    else:
        df = discover_and_select(args.dataset_root, manifests_dir)
        df.to_csv(man_path, index=False)

    print(f"[DatasetBenign] Selected={len(df)} | Vendors={df['vendor_group'].nunique()} | Splits={df['split'].value_counts().to_dict()}")
    print("  Arch:", df["architecture"].value_counts().to_dict())
    print("  Toolchain:", df["toolchain_tag"].value_counts().to_dict())
    print("  Linker 14.x:", df["linker_ver"].astype(str).str.startswith("14.").value_counts().to_dict())
    print("  Signed:", df["is_signed"].value_counts().to_dict())

    if args.discover_only or not args.extract:
        print(f"Saved manifest -> {man_path}")
        return

    if str(STAGE_DIR).startswith("/mnt/"):
        raise RuntimeError(f"Staging dir must be on WSL2 ext4, got {STAGE_DIR}")
    OUT_CFG_DIR.mkdir(parents=True, exist_ok=True)
    STAGE_DIR.mkdir(parents=True, exist_ok=True)

    records = df.to_dict(orient="records")
    results: Dict[int, Dict[str, Any]] = {}
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = {pool.submit(_extract_one, rec, OUT_CFG_DIR, STAGE_DIR, args.dataset_root): idx for idx, rec in enumerate(records)}
        done_n = 0
        for fut in as_completed(futs):
            idx = futs[fut]
            results[idx] = fut.result()
            done_n += 1
            if done_n % 20 == 0 or done_n == len(records):
                ok_cnt = sum(1 for r in results.values() if r["extraction_status"] == "SUCCESS")
                to_cnt = sum(1 for r in results.values() if r["extraction_status"] == "TIMEOUT")
                print(f"  [Extract {done_n}/{len(records)}] SUCCESS={ok_cnt} TIMEOUT={to_cnt} ({time.perf_counter()-t0:.1f}s)", flush=True)
                merged = [results[i] if i in results else records[i] for i in range(len(records))]
                pd.DataFrame(merged).to_csv(man_path, index=False)

    shutil.rmtree(STAGE_DIR, ignore_errors=True)
    final_df = pd.DataFrame([results[i] for i in range(len(records))])
    final_df.to_csv(man_path, index=False)
    print("Final extraction_status:", final_df["extraction_status"].value_counts().to_dict())


if __name__ == "__main__":
    main()
