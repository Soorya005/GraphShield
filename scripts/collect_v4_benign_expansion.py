"""
Collect verified official third-party / standalone benign Windows EXEs (v4 expansion).

Uses SHA-256 pinned official release manifests (ScoopInstaller/Main archive, zero API
rate limit) inside WSL2 ext4 only, never executes binaries, strictly excludes all
locked holdout/sealed/v3 vendors, keeps <= 4 native non-DLL non-packed EXEs <= 4.0 MB
per vendor, freezes a SEED=42 vendor-disjoint 80/20 CV/holdout split BEFORE extraction,
and extracts uniform CFGs via src.web.bundle.run_angr_subprocess.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import random
import re
import shutil
import sys
import tarfile
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.error import HTTPError, URLError

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.collect_v3_toolchain_benign import detect_actual_compiler  # noqa: E402
from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.abstention import StaticPEInspector  # noqa: E402
from src.web.bundle import run_angr_subprocess  # noqa: E402

WIN_ROOT = Path("/mnt/c/Users/SOORYA/projects/major project/malware")
DOWNLOAD_DIR = Path.home() / "v4_benign_downloads"
OUT_CFG_DIR = PROJECT_ROOT / "data_v3" / "processed" / "cfgs_v3_uniform" / "benign_v4"
SCOOP_BUCKETS = {
    "main": "https://github.com/ScoopInstaller/Main/archive/refs/heads/master.zip",
    "extras": "https://github.com/ScoopInstaller/Extras/archive/refs/heads/master.zip",
}
SEED = 42
MAX_PES_PER_VENDOR = 4
MAX_EXE_MB = 4.0
MAX_ARCHIVE_MB = 12.0

EXTRACTION_SETTINGS = {
    "angr_version": "9.2.213",
    "capstone_version": "5.0.6",
    "normalize": True,
    "data_references": True,
    "resolve_indirect_jumps": True,
    "auto_load_libs": False,
}

# Hard-exclude locked holdout/sealed vendors, already-collected v3 vendors, dual-use/packer tools
EXCLUDED_APPS = {
    # Holdout / sealed / v3 locked
    "putty", "busybox", "diffutils", "ffmpeg", "ffmpeg-shared", "ffmpeg-nightly", "flameshot",
    "peazip", "peazip-np", "ripgrep", "fd", "hyperfine", "just", "pastel", "procs", "sd",
    "typos", "watchexec", "websocat", "yq", "bottom", "efm-langserver", "grex", "lazydocker",
    "lf", "sysinternals", "procdump", "psexec", "handle", "sigcheck", "accesschk", "pslist",
    "openvpn", "virtualbox", "openjdk", "steam", "bat", "choose", "doublecmd", "duf", "fzf",
    "hexyl", "jq", "llvm-mingw", "lsd", "micro", "svu", "zoxide", "eza", "dust", "starship",
    "ruff", "keepassxc", "delta", "vivid", "age", "lazygit", "gum", "miniserve", "glow",
    # Packers / RE / offensive / dual-use tools to avoid ambiguous labels
    "upx", "nmap", "masscan", "hydra", "john", "hashcat", "aircrack-ng", "nikto",
    "sqlmap", "radare2", "cutter", "ghidra", "x64dbg", "processhacker", "systeminformer",
    "mimikatz", "netcat", "ncat", "socat", "chisel", "frp", "ngrok", "mitmproxy",
    "wireshark", "tcpdump", "ettercap", "responder", "impacket", "rubeus", "sharphound",
    "nirlauncher", "nirsoft", "cheatengine", "pestudio", "detect-it-easy", "die",
    "dnspy", "ilspy", "x32dbg", "ollydbg", "ida-free", "binaryninja", "fiddler", "proxifier",
    "rufus-portable-malware-false", "mobaxterm", "termius", "sysinternals-suite",
}

# Preferred clean native C / C++ / MinGW / portable utilities (fast angr extraction, diverse linkers)
PREFERRED_CLEAN_APPS = [
    "7zip", "aria2", "autoconf", "automake", "bc", "bison", "brotli", "bzip2", "ccache",
    "cmake", "coreutils", "cppcheck", "ctags", "curl", "dos2unix", "doxygen", "ed", "expat",
    "fastfetch", "file", "findutils", "flac", "flex", "gawk", "gifsicle", "gnumake", "make",
    "gnuplot", "graphviz", "grep", "gzip", "iconv", "imagemagick", "iperf3", "lame",
    "less", "libarchive", "libjpeg-turbo", "libwebp", "llvm", "lz4", "lzip", "m4",
    "mediainfo", "mingw", "mingw-winlibs", "mupdf", "nasm", "ncdu", "ninja", "optipng",
    "opus-tools", "oxipng", "patch", "patchelf", "pkgconf", "pngquant", "poppler",
    "premake", "pv", "re2c", "rsync", "sed", "shfmt", "sox", "sqlite", "sqlite-with-icu",
    "swig", "tar", "tcc", "tesseract", "time", "tokei", "tree", "unzip", "vim", "wget",
    "wget2", "which", "winflexbison", "winlibs", "xmake", "xxd", "xz", "yasm", "zip",
    "zstd", "cloc", "cmatrix", "colm", "cowsay", "cpuid", "cscope", "delta-cli",
    "dirstat", "enca", "exiftool", "exiv2", "f2", "figlet", "fping", "fx", "gdb",
    "gettext", "ghostscript", "gifski", "glab", "gnu-units", "gperf", "groff", "grpcurl",
    "gsl", "help2man", "hexedit", "httrack", "hurl", "indent", "innoextract", "jo",
    "jhead", "jpegoptim", "kdiff3", "lcov", "ldns", "lf-cli", "libiconv", "libxml2",
    "links", "lrzsz", "lua", "luajit", "lynx", "lzop", "md5sum", "meson", "minizip",
    "most", "mtools", "multitail", "ncompress", "netpbm", "nnn", "nq", "objconv",
    "openssl", "par2", "pcre2", "pdfgrep", "pdftk", "pigz", "pkg-config", "plzip",
    "pngcrush", "povray", "procyon", "pugixml", "qrencode", "ragel", "rhash", "rlwrap",
    "rpm", "sdcv", "sharutils", "sleuthkit", "smartmontools", "snap7", "sqlitebrowser",
    "squashfs-tools", "sstrip", "stunnel", "sumatrapdf", "svgo", "tcl", "tidy",
    "tiff", "tig", "tmux", "translate-shell", "unrar", "unrtf", "vcpkg", "vorbis-tools",
    "w3m", "watch", "wdiff", "webm", "winmerge", "xdelta3", "xmlstarlet", "yq-go", "zopfli",
]


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for ch in iter(lambda: fh.read(1 << 20), b""):
            h.update(ch)
    return h.hexdigest().lower()


def _parse_sha256(val: Any) -> Optional[str]:
    if isinstance(val, list):
        val = val[0] if val else None
    if not isinstance(val, str):
        return None
    s = val.strip().lower()
    if s.startswith("sha256:"):
        s = s.split(":", 1)[1]
    return s if re.fullmatch(r"[0-9a-f]{64}", s) else None


def _is_supported_url(url: str) -> bool:
    u = url.split("#", 1)[0].split("?", 1)[0].lower()
    if "sourceforge.net" in u:
        return False
    return u.endswith((".zip", ".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".exe"))


def _fetch_scoop_specs(bucket_name: str = "main", max_apps: int = 120) -> List[dict]:
    DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
    zip_cache = DOWNLOAD_DIR / f"scoop_{bucket_name}_master.zip"
    bucket_url = SCOOP_BUCKETS[bucket_name]
    if not zip_cache.exists() or (time.time() - zip_cache.stat().st_mtime > 86400):
        req = urllib.request.Request(bucket_url, headers={"User-Agent": "GraphShield-Research/1.0"})
        with urllib.request.urlopen(req, timeout=60) as resp, open(zip_cache, "wb") as fh:
            shutil.copyfileobj(resp, fh)

    specs: List[dict] = []
    seen_apps = set()
    pref_set = set(PREFERRED_CLEAN_APPS)
    with zipfile.ZipFile(zip_cache, "r") as zf:
        names = sorted(n for n in zf.namelist() if "/bucket/" in n and n.endswith(".json"))
        # Process preferred apps first, then any remaining clean non-excluded apps up to max_apps
        names.sort(key=lambda n: (0 if Path(n).stem.lower() in pref_set else 1, n))
        for name in names:
            app = Path(name).stem.lower()
            if app in EXCLUDED_APPS or app in seen_apps:
                continue
            if len(seen_apps) >= max_apps:
                break
            try:
                man = json.loads(zf.read(name).decode("utf-8", errors="replace"))
            except Exception:
                continue
            ver = str(man.get("version") or "latest")
            arch_block = man.get("architecture") or {}
            cand_entries: List[Tuple[str, Any, Any]] = []
            for ak in ("64bit", "32bit"):
                if ak in arch_block and isinstance(arch_block[ak], dict):
                    cand_entries.append((ak, arch_block[ak].get("url"), arch_block[ak].get("hash")))
            if not cand_entries and man.get("url") and man.get("hash"):
                cand_entries.append(("top", man.get("url"), man.get("hash")))

            app_specs = []
            for ak, url_val, hash_val in cand_entries:
                u = url_val[0] if isinstance(url_val, list) else url_val
                sha = _parse_sha256(hash_val)
                if not isinstance(u, str) or not sha or not _is_supported_url(u):
                    continue
                clean_u = u.split("#", 1)[0]
                app_specs.append({
                    "app": app,
                    "vendor": f"vendor:scoop_{app}",
                    "release": ver,
                    "arch_hint": ak,
                    "url": clean_u,
                    "asset_name": Path(clean_u.split("?", 1)[0]).name or f"{app}_{ak}.zip",
                    "expected_sha256": sha,
                    "sha_source": f"ScoopInstaller/{bucket_name.title()}/{app}.json",
                })
            if app_specs:
                seen_apps.add(app)
                specs.extend(app_specs)
    return specs


def _download_verified(url: str, dest: Path, expected_sha: str) -> bool:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and _sha256_file(dest) == expected_sha:
        return True
    req = urllib.request.Request(url, headers={"User-Agent": "GraphShield-Research/1.0"})
    dl_t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            cl = resp.headers.get("Content-Length")
            if cl and int(cl) > MAX_ARCHIVE_MB * 1024 * 1024:
                return False
            total = 0
            with open(dest, "wb") as out:
                while True:
                    if time.perf_counter() - dl_t0 > 25.0:
                        out.close()
                        dest.unlink(missing_ok=True)
                        return False
                    ch = resp.read(256 * 1024)
                    if not ch:
                        break
                    total += len(ch)
                    if total > MAX_ARCHIVE_MB * 1024 * 1024:
                        out.close()
                        dest.unlink(missing_ok=True)
                        return False
                    out.write(ch)
    except (HTTPError, URLError, TimeoutError, OSError):
        dest.unlink(missing_ok=True)
        return False
    if _sha256_file(dest) != expected_sha:
        dest.unlink(missing_ok=True)
        return False
    return True


def _safe_extract_zip(zf: zipfile.ZipFile, dest: Path) -> None:
    root = dest.resolve()
    for m in zf.infolist():
        if m.is_dir():
            continue
        tgt = (dest / m.filename).resolve()
        if str(tgt).startswith(str(root)):
            zf.extract(m, dest)


def _safe_extract_tar(tf: tarfile.TarFile, dest: Path) -> None:
    root = dest.resolve()
    for m in tf.getmembers():
        if not (m.isfile() or m.isdir()):
            continue
        tgt = (dest / m.name).resolve()
        if str(tgt).startswith(str(root)):
            tf.extract(m, dest)


def _unpack_archive(arc_path: Path, unpack_dir: Path) -> List[Path]:
    low = arc_path.name.lower()
    if low.endswith(".exe"):
        return [arc_path]
    if not unpack_dir.exists():
        unpack_dir.mkdir(parents=True, exist_ok=True)
        try:
            if low.endswith(".zip"):
                with zipfile.ZipFile(arc_path, "r") as zf:
                    _safe_extract_zip(zf, unpack_dir)
            elif low.endswith((".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2")):
                with tarfile.open(arc_path, "r:*") as tf:
                    _safe_extract_tar(tf, unpack_dir)
            else:
                return []
        except Exception:
            shutil.rmtree(unpack_dir, ignore_errors=True)
            return []
    return sorted(p for p in unpack_dir.rglob("*") if p.is_file() and p.suffix.lower() == ".exe")


def _load_locked_and_known() -> Tuple[set, set]:
    m_dir = PROJECT_ROOT / "data_v3" / "manifests"
    sp3 = pd.read_csv(m_dir / "protocol_splits_v3.csv")
    known_shas = set(sp3["sha256"].astype(str).str.lower())
    locks = sp3[sp3["split"].isin(["holdout_v2_third_party", "holdout_v3_toolchain", "sealed_benign", "sealed_malware"])]
    locked_vendors = set(locks["vendor_group"].astype(str).str.lower())
    return known_shas, locked_vendors


def _collect_new_pes(
    specs: List[dict], locked_vendors: set, existing_vendors: set, known_shas: set
) -> Dict[str, List[dict]]:
    candidates_by_vendor: Dict[str, List[dict]] = {}
    dl_ok, dl_skip = 0, 0
    for idx, sp in enumerate(specs, 1):
        v = sp["vendor"]
        if v.lower() in locked_vendors or v.lower() in existing_vendors or f"vendor:{sp['app']}" in locked_vendors:
            continue
        bucket = candidates_by_vendor.setdefault(v, [])
        if len(bucket) >= MAX_PES_PER_VENDOR:
            continue
        dl_dir = DOWNLOAD_DIR / sp["app"]
        arc_path = dl_dir / sp["asset_name"]
        if not _download_verified(sp["url"], arc_path, sp["expected_sha256"]):
            dl_skip += 1
            continue
        dl_ok += 1
        exes = _unpack_archive(arc_path, dl_dir / f"unpacked_{arc_path.stem}")
        exes.sort(key=lambda ep: (ep.stat().st_size, ep.name.lower()))
        for ep in exes:
            if len(bucket) >= MAX_PES_PER_VENDOR:
                break
            sha = _sha256_file(ep)
            if sha in known_shas:
                continue
            pe_info = StaticPEInspector.inspect_pe(str(ep))
            if not pe_info.get("is_pe") or pe_info.get("arch_key") not in ("x86", "x64"):
                continue
            if pe_info.get("is_dll") or pe_info.get("is_dotnet") or pe_info.get("is_packed") or pe_info.get("is_installer") or pe_info.get("is_frozen_script"):
                continue
            raw_mb = float(pe_info.get("raw_size_mb") or 0.0)
            if raw_mb <= 0.0 or raw_mb > MAX_EXE_MB:
                continue
            tc = pe_info.get("toolchain") or {}
            actual_tc = detect_actual_compiler(ep, pe_info, sp["asset_name"])
            known_shas.add(sha)
            bucket.append({
                "sha256": sha,
                "label": 0,
                "family": "Benign",
                "source": f"{v} ({sp['release']})",
                "architecture": pe_info["arch_key"],
                "file_size": int(pe_info.get("file_size") or ep.stat().st_size),
                "is_dll": False,
                "is_packed_guess": False,
                "label_confidence": 1.0,
                "is_legacy": False,
                "group_id": v,
                "vendor_group": v,
                "toolchain_tag": actual_tc,
                "has_rich_header": bool(tc.get("has_rich_header", False)),
                "linker_ver": str(tc.get("linker_ver") or ""),
                "cell_weight": 1.0,
                "v3_cohort": "v4_benign_expansion_2026",
                "filename": ep.name,
                "staged_path": str(ep),
                "download_url": sp["url"],
                "archive_sha256": sp["expected_sha256"],
            })
        if idx % 10 == 0 or idx == len(specs):
            tot_exes = sum(len(b) for b in candidates_by_vendor.values())
            print(f"  [Collect {idx}/{len(specs)}] dl_ok={dl_ok} skip={dl_skip} valid_exes={tot_exes}", flush=True)
    return candidates_by_vendor


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--bucket", choices=("main", "extras"), default="main")
    p.add_argument("--discover-only", action="store_true")
    p.add_argument("--max-apps", type=int, default=180)
    p.add_argument("--download-only", action="store_true")
    p.add_argument("--extract", action="store_true")
    p.add_argument("--extract-only", action="store_true")
    args = p.parse_args()

    m_dir = PROJECT_ROOT / "data_v3" / "manifests"
    man_path = m_dir / "v4_benign_expansion_manifest.csv"
    existing_df = pd.read_csv(man_path) if man_path.exists() else pd.DataFrame()
    OUT_CFG_DIR.mkdir(parents=True, exist_ok=True)
    if args.extract_only:
        if existing_df.empty:
            raise RuntimeError(f"Missing staged manifest: {man_path}")
        df = existing_df.copy()
    else:
        known_shas, locked_vendors = _load_locked_and_known()
        existing_vendors = set()
        if not existing_df.empty:
            known_shas.update(existing_df["sha256"].astype(str).str.lower())
            existing_vendors.update(existing_df["vendor_group"].astype(str).str.lower())

        specs = _fetch_scoop_specs(bucket_name=args.bucket, max_apps=args.max_apps)
        pref_set = set(PREFERRED_CLEAN_APPS)
        n_pref = len({s["app"] for s in specs if s["app"] in pref_set})
        print(f"[Discover {args.bucket}] Found {len(specs)} SHA-256 verified release assets across {len({s['app'] for s in specs})} apps ({n_pref} curated).")
        if args.discover_only:
            return

        candidates_by_vendor = _collect_new_pes(specs, locked_vendors, existing_vendors, known_shas)
        rows = [r for v in sorted(candidates_by_vendor) for r in candidates_by_vendor[v]]
        df_new = pd.DataFrame(rows)
        if df_new.empty and existing_df.empty:
            raise RuntimeError("No valid PEs collected!")

        if not df_new.empty:
            vendors = sorted(df_new["vendor_group"].unique())
            rng = random.Random(SEED + len(existing_vendors))
            rng.shuffle(vendors)
            n_ho = max(1, round(0.20 * len(vendors)))
            ho_vendors = set(vendors[:n_ho])
            cv_vendors = vendors[n_ho:]
            assign = {v: ("holdout_v4_third_party", -1) for v in ho_vendors}
            for i, v in enumerate(cv_vendors):
                f = i % 5
                sp_name = "test" if f == 0 else ("val" if f == 1 else "train")
                assign[v] = (sp_name, f)
            df_new["split"] = df_new["vendor_group"].map(lambda v: assign[v][0])
            df_new["cv_fold"] = df_new["vendor_group"].map(lambda v: assign[v][1])
            df_new["report_bucket"] = df_new["split"].map(lambda s: "HOLDOUT_V4_THIRD_PARTY" if s == "holdout_v4_third_party" else "V4_BENIGN_CV")

        df = pd.concat([existing_df, df_new], ignore_index=True) if not existing_df.empty else df_new
        print(f"\n[Collected Total] PEs={len(df)} | Vendors={df['vendor_group'].nunique()} | Splits={df['split'].value_counts().to_dict()}")
        print("Toolchain tags:", df["toolchain_tag"].value_counts().to_dict())
        print("Linker 14.x:", (df["linker_ver"].astype(str).str.startswith("14.")).value_counts().to_dict())
        if args.download_only or not args.extract:
            df.to_csv(man_path, index=False)
            print(f"Saved staged manifest -> {man_path}")
            return

    # Uniform CFG extraction inside WSL2 ext4 (preserving already-extracted rows)
    t0 = time.perf_counter()
    records = df.to_dict(orient="records")
    ext_rows = []
    for i, rec in enumerate(records, 1):
        sha = rec["sha256"]
        out_cfg = OUT_CFG_DIR / f"{sha}_cfg.json"
        timeout_s = 60 if rec["architecture"] == "x86" else 120
        prev_st = str(rec.get("extraction_status") or "")
        if out_cfg.exists():
            d = json.loads(out_cfg.read_text(encoding="utf-8"))
            st, nn, ne, es = "SUCCESS", len(d.get("nodes", [])), len(d.get("edges", [])), float(rec.get("elapsed_s") or 0.0)
        elif prev_st in ("TIMEOUT", "ANGR_CRASH"):
            st, nn, ne, es = prev_st, int(rec.get("num_nodes") or 0), int(rec.get("num_edges") or 0), float(rec.get("elapsed_s") or timeout_s)
        else:
            raw_cfg, es, err_code, _ = run_angr_subprocess(rec["staged_path"], timeout_s=timeout_s, memory_cap_mb=4096)
            shutil.rmtree(Path(f"{rec['staged_path']}_angr_rtdb"), ignore_errors=True)
            if err_code or raw_cfg is None:
                st, nn, ne = (err_code or "ANGR_CRASH"), 0, 0
            else:
                red = compress_cfg(raw_cfg)
                out_cfg.write_text(json.dumps(red), encoding="utf-8")
                st, nn, ne = "SUCCESS", len(red.get("nodes", [])), len(red.get("edges", []))
        rec.update({"batch_id": "v4_benign_2026-12-11", **EXTRACTION_SETTINGS, "timeout_s": timeout_s,
                    "extraction_status": st, "num_nodes": nn, "num_edges": ne, "elapsed_s": es})
        ext_rows.append(rec)
        if i % 20 == 0 or i == len(records):
            ok_cnt = sum(1 for r in ext_rows if r["extraction_status"] == "SUCCESS")
            print(f"  [Extract {i}/{len(records)}] SUCCESS={ok_cnt} ({time.perf_counter()-t0:.1f}s)", flush=True)
            pd.DataFrame(ext_rows + records[i:]).to_csv(man_path, index=False)

    out_df = pd.DataFrame(ext_rows)
    out_df.to_csv(man_path, index=False)
    print(f"[Done] Extracted -> {man_path} | Status={out_df['extraction_status'].value_counts().to_dict()}")


if __name__ == "__main__":
    main()
