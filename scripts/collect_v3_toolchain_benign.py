"""Collect official non-MSVC benign releases inside WSL2 ext4, verify SHA-256 digests,
unpack without execution, tag by actual compiler, extract uniform v3 CFGs, freeze
a 50/50 vendor-disjoint split (train vs holdout_v3_toolchain, SEED=42) BEFORE any scoring,
and in a separate step (--score-holdout-v2) record frozen v2 baseline FPR on holdout_v3_toolchain.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile
from typing import Dict, List, Optional, Tuple
from urllib.error import HTTPError, URLError

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.cfg.reducer import compress_cfg
from src.models.abstention import StaticPEInspector
from src.web.bundle import run_angr_subprocess

EXTRACTION_SETTINGS = {
    "angr_version": "9.2.213",
    "capstone_version": "5.0.6",
    "normalize": True,
    "data_references": True,
    "resolve_indirect_jumps": True,
    "auto_load_libs": False,
}

WIN_ROOT = Path("/mnt/c/Users/SOORYA/projects/major project/malware")
DOWNLOAD_DIR = Path.home() / "v3_toolchain_downloads"
OUT_CFG_DIR = PROJECT_ROOT / "data_v3/processed/cfgs_v3_uniform/benign_toolchain"
SEED = 42
MAX_PES_PER_VENDOR = 4
MAX_SIZE_MB = 15.0
MIN_VENDOR_TARGET_COUNT = 40

GITHUB_VENDORS = [
    {"vendor": "vendor:ffmpeg", "repo": "BtbN/FFmpeg-Builds", "patterns": [r"win64-gpl-shared.*\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:llvm_mingw", "repo": "mstorsjo/llvm-mingw", "patterns": [r"ucrt-x86_64\.zip$"], "exclude_exe": [], "prefer_exes": ["clang.exe", "lld.exe", "llvm-nm.exe", "llvm-objdump.exe"]},
    {"vendor": "vendor:ripgrep", "repo": "BurntSushi/ripgrep", "patterns": [r"x86_64-pc-windows-gnu\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:fd", "repo": "sharkdp/fd", "patterns": [r"x86_64-pc-windows-gnu\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:eza", "repo": "eza-community/eza", "patterns": [r"x86_64-pc-windows-gnu\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:dust", "repo": "bootandy/dust", "patterns": [r"x86_64-pc-windows-gnu\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:bat", "repo": "sharkdp/bat", "patterns": [r"x86_64-pc-windows-msvc\.zip$", r"i686-pc-windows-msvc\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:hyperfine", "repo": "sharkdp/hyperfine", "patterns": [r"x86_64-pc-windows-msvc\.zip$", r"i686-pc-windows-msvc\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:zoxide", "repo": "ajeetdsouza/zoxide", "patterns": [r"x86_64-pc-windows-msvc\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:starship", "repo": "starship/starship", "patterns": [r"x86_64-pc-windows-msvc\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:just", "repo": "casey/just", "patterns": [r"x86_64-pc-windows-msvc\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:ruff", "repo": "astral-sh/ruff", "patterns": [r"x86_64-pc-windows-msvc\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:procs", "repo": "dalance/procs", "patterns": [r"x86_64-windows\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:flameshot", "repo": "flameshot-org/flameshot", "patterns": [r"flameshot-.*-win64\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:keepassxc", "repo": "keepassxreboot/keepassxc", "patterns": [r"KeePassXC-.*-Win64\.zip$", r"KeePassXC-.*-x64\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:peazip", "repo": "peazip/PeaZip", "patterns": [r"peazip_portable-.*\.WIN64\.zip$", r"peazip_portable-.*\.WINDOWS\.zip$"], "exclude_exe": ["7z.exe", "7zg.exe", "7zfm.exe", "brotli.exe", "zstd.exe", "upx.exe"]},
    {"vendor": "vendor:doublecmd", "repo": "doublecmd/doublecmd", "patterns": [r"doublecmd-.*\.i386-win32\.zip$"], "exclude_exe": ["7z.exe"]},
    {"vendor": "vendor:yq", "repo": "mikefarah/yq", "patterns": [r"^yq_windows_amd64\.zip$", r"^yq_windows_386\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:fzf", "repo": "junegunn/fzf", "patterns": [r"windows_amd64\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:age", "repo": "FiloSottile/age", "patterns": [r"windows-amd64\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:lazygit", "repo": "jesseduffield/lazygit", "patterns": [r"windows_x86_64\.zip$", r"windows_32-bit\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:hexyl", "repo": "sharkdp/hexyl", "patterns": [r"hexyl-.*-x86_64-pc-windows-msvc\.zip$", r"hexyl-.*-i686-pc-windows-msvc\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:sd", "repo": "chmln/sd", "patterns": [r"sd-.*-x86_64-pc-windows-msvc\.zip$", r"sd-.*-x86_64-pc-windows-gnu\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:delta", "repo": "dandavison/delta", "patterns": [r"delta-.*-x86_64-pc-windows-msvc\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:bottom", "repo": "ClementTsang/bottom", "patterns": [r"bottom_x86_64-pc-windows-msvc\.zip$", r"bottom_x86_64-pc-windows-gnu\.zip$", r"bottom_i686-pc-windows-msvc\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:lsd", "repo": "peltoche/lsd", "patterns": [r"lsd-.*-x86_64-pc-windows-msvc\.zip$", r"lsd-.*-x86_64-pc-windows-gnu\.zip$", r"lsd-.*-i686-pc-windows-msvc\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:vivid", "repo": "sharkdp/vivid", "patterns": [r"vivid-.*-x86_64-pc-windows-msvc\.zip$", r"vivid-.*-x86_64-pc-windows-gnu\.zip$", r"vivid-.*-i686-pc-windows-msvc\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:jq", "repo": "jqlang/jq", "patterns": [r"^jq-windows-amd64\.exe$", r"^jq-windows-i386\.exe$"], "exclude_exe": []},
    {"vendor": "vendor:duf", "repo": "muesli/duf", "patterns": [r"duf_.*_windows_x86_64\.zip$", r"duf_.*_windows_i386\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:lf", "repo": "gokcehan/lf", "patterns": [r"lf-windows-amd64\.zip$", r"lf-windows-386\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:lazydocker", "repo": "jesseduffield/lazydocker", "patterns": [r"lazydocker_.*_Windows_x86_64\.zip$", r"lazydocker_.*_Windows_x86\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:typos", "repo": "crate-ci/typos", "patterns": [r"typos-.*-x86_64-pc-windows-msvc\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:micro", "repo": "zyedidia/micro", "patterns": [r"micro-.*-win64\.zip$", r"micro-.*-win32\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:gum", "repo": "charmbracelet/gum", "patterns": [r"gum_.*_Windows_x86_64\.zip$", r"gum_.*_Windows_i386\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:grex", "repo": "pemistahl/grex", "patterns": [r"grex-.*-x86_64-pc-windows-msvc\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:pastel", "repo": "sharkdp/pastel", "patterns": [r"pastel-.*-x86_64-pc-windows-msvc\.zip$", r"pastel-.*-x86_64-pc-windows-gnu\.zip$", r"pastel-.*-i686-pc-windows-msvc\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:websocat", "repo": "vi/websocat", "patterns": [r"websocat\.x86_64-pc-windows-gnu\.exe$", r"websocat\.i686-pc-windows-gnu\.exe$"], "exclude_exe": []},
    {"vendor": "vendor:svu", "repo": "caarlos0/svu", "patterns": [r"svu_.*_windows_amd64\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:miniserve", "repo": "svenstaro/miniserve", "patterns": [r"miniserve-.*-x86_64-pc-windows-msvc\.exe$", r"miniserve-.*-i686-pc-windows-msvc\.exe$"], "exclude_exe": []},
    {"vendor": "vendor:efm_langserver", "repo": "mattn/efm-langserver", "patterns": [r"efm-langserver_.*_windows_amd64\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:choose", "repo": "theryangeary/choose", "patterns": [r"choose-x86_64-pc-windows-gnu\.exe$"], "exclude_exe": []},
    {"vendor": "vendor:watchexec", "repo": "watchexec/watchexec", "patterns": [r"watchexec-.*-x86_64-pc-windows-msvc\.zip$"], "exclude_exe": []},
    {"vendor": "vendor:glow", "repo": "charmbracelet/glow", "patterns": [r"glow_.*_Windows_(x86_64|i386)\.zip$"], "exclude_exe": []},
]


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for ch in iter(lambda: fh.read(1 << 20), b""):
            h.update(ch)
    return h.hexdigest().lower()


def _fetch_text(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "GraphShield-Research/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _download_verified(url: str, dest: Path, expected_sha: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and _sha256_file(dest) == expected_sha:
        return
    req = urllib.request.Request(url, headers={"User-Agent": "GraphShield-Research/1.0"})
    with urllib.request.urlopen(req, timeout=180) as resp, open(dest, "wb") as out:
        while True:
            ch = resp.read(1 << 20)
            if not ch:
                break
            out.write(ch)
    actual = _sha256_file(dest)
    if actual != expected_sha:
        dest.unlink(missing_ok=True)
        raise RuntimeError(f"SHA-256 mismatch for {dest.name}: expected {expected_sha}, got {actual}")


def detect_actual_compiler(pe_path: Path, pe_info: dict, asset_name: str = "") -> str:
    tc = pe_info.get("toolchain") or {}
    if tc.get("imports_msys2_dll"):
        return "msys2_dll"
    if tc.get("has_go_buildinfo"):
        return "go_buildinfo"

    raw = pe_path.read_bytes()
    low = raw.lower()
    has_rich = bool(tc.get("has_rich_header"))
    has_mingw = bool(
        tc.get("has_gcc_mingw")
        or b"mingw-w64" in low
        or b"libwinpthread" in low
        or b"libstdc++-6.dll" in low
        or b"libc++.dll" in low
        or b"libunwind.dll" in low
        or (b"compiler: clang" in low and not has_rich)
    )
    is_rust = bool(b"rustc/" in raw or b".rustc" in raw or b"__rust_alloc" in raw or b"panicked at" in raw)
    if is_rust:
        if "-windows-gnu" in asset_name.lower() or (has_mingw and not has_rich):
            return "rust_gnu"
        return "rust_msvc"

    is_delphi_fpc = bool(
        b"free pascal" in low or b"fpc " in low or b"lazarus" in low
        or b"embarcadero" in low or b"borland" in low or b"codegear" in low
    )
    if is_delphi_fpc:
        return "delphi_fpc"

    if has_mingw:
        return "gcc_mingw"

    is_qt = bool(b"qt6core.dll" in low or b"qt5core.dll" in low or b"qapplication" in low)
    if is_qt:
        return "qt_cpp"

    if has_rich:
        return "msvc_rich"
    return "non_rich_other"


def _gather_official_assets() -> List[dict]:
    specs: List[dict] = []

    # 1. PuTTY (direct EXEs + sha256sums)
    putty_sums = _fetch_text("https://the.earth.li/~sgtatham/putty/latest/sha256sums")
    for line in putty_sums.splitlines():
        m = re.match(r"^([0-9a-fA-F]{64})\s+w64/(putty|plink|pscp|pageant)\.exe$", line.strip())
        if m:
            fname = f"{m.group(2)}.exe"
            specs.append({
                "vendor": "vendor:putty",
                "release": "latest",
                "url": f"https://the.earth.li/~sgtatham/putty/latest/w64/{fname}",
                "asset_name": fname,
                "expected_sha256": m.group(1).lower(),
                "sha_source": "https://the.earth.li/~sgtatham/putty/latest/sha256sums",
                "exclude_exe": [],
                "prefer_exes": [],
            })

    # 2. BusyBox-w32 (direct EXEs + SHA256SUM; x64 builds + 32-bit deduped against v2)
    bb_sums = _fetch_text("https://frippery.org/files/busybox/SHA256SUM")
    for line in bb_sums.splitlines():
        m = re.match(r"^([0-9a-fA-F]{64})\s+(busybox(?:64|64u)?\.exe)$", line.strip())
        if m:
            fname = m.group(2)
            specs.append({
                "vendor": "vendor:busybox_w32",
                "release": "latest",
                "url": f"https://frippery.org/files/busybox/{fname}",
                "asset_name": fname,
                "expected_sha256": m.group(1).lower(),
                "sha_source": "https://frippery.org/files/busybox/SHA256SUM",
                "exclude_exe": [],
                "prefer_exes": [],
            })

    # 3. curl for Windows (latest zip + .zip.txt)
    curl_html = _fetch_text("https://curl.se/windows/")
    curl_zips = re.findall(r'href="(dl-[^"]+/curl-[^"]+-win64-mingw\.zip)"', curl_html)
    if curl_zips:
        rel_zip = curl_zips[0]
        sha_txt = _fetch_text(f"https://curl.se/windows/{rel_zip}.txt")
        m = re.search(r"([0-9a-fA-F]{64})", sha_txt)
        if m:
            specs.append({
                "vendor": "vendor:curl",
                "release": rel_zip.split("/")[0],
                "url": f"https://curl.se/windows/{rel_zip}",
                "asset_name": Path(rel_zip).name,
                "expected_sha256": m.group(1).lower(),
                "sha_source": f"https://curl.se/windows/{rel_zip}.txt",
                "exclude_exe": [],
                "prefer_exes": ["curl.exe"],
            })

    # 4. GitHub vendors (reuse /tmp/probe_v3_win.json or cache; HTML fallback avoids API rate limit)
    DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
    cache_path = DOWNLOAD_DIR / "github_releases_cache.json"
    gh_cache = json.loads(cache_path.read_text(encoding="utf-8")) if cache_path.exists() else {}
    probe_path = Path("/tmp/probe_v3_win.json")
    probe_cache = json.loads(probe_path.read_text(encoding="utf-8")) if probe_path.exists() else {}

    for v in GITHUB_VENDORS:
        repo = v["repo"]
        if repo in gh_cache:
            rel = gh_cache[repo]
        elif repo in probe_cache and "assets" in probe_cache[repo]:
            rel = {"tag_name": probe_cache[repo]["tag"], "assets": [
                {"name": a["name"], "digest": a.get("digest"), "browser_download_url": a["url"]}
                for a in probe_cache[repo]["assets"]
            ]}
        else:
            try:
                gh_cache[repo] = json.loads(_fetch_text(f"https://api.github.com/repos/{repo}/releases/latest"))
                cache_path.write_text(json.dumps(gh_cache), encoding="utf-8")
            except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as exc:
                print(f"  [release metadata skipped] {repo}: {exc}", file=sys.stderr)
                continue
            rel = gh_cache[repo]
        tag = rel.get("tag_name", "latest")
        if repo == "keepassxreboot/keepassxc" and not any(a["name"].endswith(".zip") and ("Win64" in a["name"] or "x64" in a["name"]) for a in rel.get("assets", [])):
            # Fetch KeePassXC Win64 zip + DIGEST directly from release expanded_assets HTML (no API call)
            try:
                ea_html = _fetch_text(f"https://github.com/{repo}/releases/expanded_assets/{tag}")
                z_m = re.search(rf'href="([^"]*{repo}/releases/download/{re.escape(tag)}/KeePassXC-[^"]*Win64\.zip)"', ea_html)
                d_m = re.search(rf'href="([^"]*{repo}/releases/download/{re.escape(tag)}/KeePassXC-[^"]*Win64\.zip\.DIGEST)"', ea_html)
                if z_m and d_m:
                    rel["assets"].append({"name": Path(z_m.group(1)).name, "digest": None, "browser_download_url": "https://github.com" + z_m.group(1)})
                    rel["assets"].append({"name": Path(d_m.group(1)).name, "digest": None, "browser_download_url": "https://github.com" + d_m.group(1)})
            except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as exc:
                print(f"  [release asset fallback skipped] {repo}: {exc}", file=sys.stderr)
        specs_before_repo = len(specs)
        for pat in v["patterns"]:
            matched = [a for a in rel.get("assets", []) if re.search(pat, a["name"], re.I)]
            if not matched:
                continue
            asset = matched[0]
            digest = asset.get("digest") or ""
            if digest.startswith("sha256:"):
                exp_sha = digest.split(":", 1)[-1].lower()
                sha_src = f"GitHub release digest ({repo} {tag})"
            else:
                # Try companion checksum file
                cand_sha = [
                    a for a in rel.get("assets", [])
                    if a["name"].startswith(asset["name"]) and any(s in a["name"].lower() for s in ("sha256", "digest"))
                ]
                if not cand_sha:
                    print(f"  [release asset skipped] {repo}/{asset['name']}: no SHA-256 digest or companion checksum")
                    continue
                txt = _fetch_text(cand_sha[0]["browser_download_url"])
                m = re.search(r"\b([0-9a-fA-F]{64})\b", txt)
                if not m:
                    print(f"  [release asset skipped] {repo}/{asset['name']}: companion checksum has no SHA-256 value")
                    continue
                exp_sha = m.group(1).lower()
                sha_src = cand_sha[0]["browser_download_url"]
            specs.append({
                "vendor": v["vendor"],
                "release": tag,
                "url": asset["browser_download_url"],
                "asset_name": asset["name"],
                "expected_sha256": exp_sha,
                "sha_source": sha_src,
                "exclude_exe": [x.lower() for x in v.get("exclude_exe", [])],
                "prefer_exes": [x.lower() for x in v.get("prefer_exes", [])],
            })
        if len(specs) == specs_before_repo:
            print(f"  [release vendor skipped] {repo}: no matching checksum-verifiable Windows asset for tag {tag}")
    return specs


def _assign_vendor_splits(df: pd.DataFrame) -> pd.DataFrame:
    """Deterministic SEED=42 50/50 vendor-disjoint split stratified by primary toolchain_tag."""
    rng = random.Random(SEED)
    v_meta = (
        df.groupby("vendor_group")
        .agg(primary_tc=("toolchain_tag", lambda s: s.value_counts().index[0]))
        .reset_index()
    )
    holdout_vendors: set[str] = set()
    train_vendors: List[str] = []

    for tc, grp in v_meta.groupby("primary_tc"):
        v_list = sorted(grp["vendor_group"].tolist())
        rng.shuffle(v_list)
        if len(v_list) == 1:
            # Keep singletons in train or alternate deterministically? Hold if tc has >=2 overall, else put in holdout if odd?
            # Put singletons into holdout_v3_toolchain so rare compiler toolchains are tested? Better: balance total count!
            if len(holdout_vendors) <= len(train_vendors):
                holdout_vendors.add(v_list[0])
            else:
                train_vendors.append(v_list[0])
        else:
            n_ho = len(v_list) // 2
            holdout_vendors.update(v_list[:n_ho])
            train_vendors.extend(v_list[n_ho:])

    # Assign 5 CV folds (0..4) across train_vendors
    train_vendors = sorted(train_vendors)
    rng.shuffle(train_vendors)
    fold_map = {v: i % 5 for i, v in enumerate(train_vendors)}

    df = df.copy()
    df["split"] = df["vendor_group"].map(lambda v: "holdout_v3_toolchain" if v in holdout_vendors else "train")
    df["cv_fold"] = df["vendor_group"].map(lambda v: -1 if v in holdout_vendors else fold_map[v])
    df["report_bucket"] = df["split"].map(lambda s: "HOLDOUT_V3_TOOLCHAIN" if s == "holdout_v3_toolchain" else "V3_TOOLCHAIN_TRAIN")
    return df


def _assign_new_vendor_splits(df: pd.DataFrame, frozen_rows: pd.DataFrame) -> pd.DataFrame:
    """Assign new vendors without changing existing split or fold assignments."""
    rng = random.Random(SEED)
    if not frozen_rows.empty:
        assignment_counts = frozen_rows.groupby("vendor_group").agg(
            split_count=("split", "nunique"),
            fold_count=("cv_fold", "nunique"),
        )
        if (
            (assignment_counts["split_count"] > 1).any()
            or (assignment_counts["fold_count"] > 1).any()
        ):
            raise ValueError("Frozen vendor has conflicting split or fold assignments")
    frozen_vendors = (
        frozen_rows.groupby("vendor_group")
        .agg(
            split=("split", "first"),
            cv_fold=("cv_fold", "first"),
            primary_tc=("toolchain_tag", lambda values: values.value_counts().index[0]),
        )
        .reset_index()
    )
    assignments: Dict[str, Tuple[str, int]] = {}
    old_primary: Dict[str, str] = {}
    fold_counts = {fold: 0 for fold in range(5)}

    if not frozen_vendors.empty:
        for rec in frozen_vendors.itertuples(index=False):
            vendor = str(rec.vendor_group)
            split_name = str(rec.split)
            fold = int(rec.cv_fold)
            assignments[vendor] = (split_name, fold)
            old_primary[vendor] = str(rec.primary_tc)
            if split_name == "train" and fold in fold_counts:
                fold_counts[fold] += 1

    new_meta = (
        df.groupby("vendor_group")
        .agg(primary_tc=("toolchain_tag", lambda values: values.value_counts().index[0]))
        .reset_index()
    )
    if set(new_meta["vendor_group"]) & set(assignments):
        raise ValueError("New-vendor split input includes a vendor already in the frozen split")

    new_train: List[str] = []
    for tc, group in new_meta.groupby("primary_tc"):
        vendors = sorted(str(vendor) for vendor in group["vendor_group"].tolist())
        rng.shuffle(vendors)
        old_same_tc = [vendor for vendor, old_tc in old_primary.items() if old_tc == str(tc)]
        old_holdout = sum(assignments[vendor][0] == "holdout_v3_toolchain" for vendor in old_same_tc)
        target_holdout = round((len(old_same_tc) + len(vendors)) / 2)
        holdout_count = min(len(vendors), max(0, target_holdout - old_holdout))
        for vendor in vendors[:holdout_count]:
            assignments[vendor] = ("holdout_v3_toolchain", -1)
        new_train.extend(vendors[holdout_count:])

    rng.shuffle(new_train)
    for vendor in new_train:
        fold = min(fold_counts, key=fold_counts.get)
        assignments[vendor] = ("train", fold)
        fold_counts[fold] += 1

    result = df.copy()
    result["split"] = result["vendor_group"].map(lambda vendor: assignments[str(vendor)][0])
    result["cv_fold"] = result["vendor_group"].map(lambda vendor: assignments[str(vendor)][1])
    result["report_bucket"] = result["split"].map(
        lambda split_name: "HOLDOUT_V3_TOOLCHAIN" if split_name == "holdout_v3_toolchain" else "V3_TOOLCHAIN_TRAIN"
    )
    return result


def collect_and_freeze() -> int:
    DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
    OUT_CFG_DIR.mkdir(parents=True, exist_ok=True)
    attempt_manifest = DOWNLOAD_DIR / "v3_toolchain_collection_attempt_manifest.csv"
    m_dir = (WIN_ROOT / "data_v3/manifests") if (WIN_ROOT / "data_v3/manifests").exists() else (PROJECT_ROOT / "data_v3/manifests")
    tc_manifest = m_dir / "v3_toolchain_collection_manifest.csv"
    if tc_manifest.exists():
        existing_df = pd.read_csv(tc_manifest)
        existing_df = existing_df[existing_df["v3_cohort"] == "v3_expansion_2026"].copy()
    else:
        existing_df = pd.DataFrame()
    split_path = m_dir / "protocol_splits_v3.csv"
    split_df = pd.read_csv(split_path)
    if not existing_df.empty:
        frozen_split_rows = split_df[split_df["v3_cohort"] == "v3_expansion_2026"]
        manifest_assignments = {
            str(rec.sha256).lower(): (str(rec.vendor_group), str(rec.split), int(rec.cv_fold))
            for rec in existing_df.itertuples(index=False)
        }
        split_assignments = {
            str(rec.sha256).lower(): (str(rec.vendor_group), str(rec.split), int(rec.cv_fold))
            for rec in frozen_split_rows.itertuples(index=False)
        }
        if (
            len(manifest_assignments) != len(existing_df)
            or len(split_assignments) != len(frozen_split_rows)
            or manifest_assignments != split_assignments
        ):
            raise ValueError("Collection manifest and protocol split disagree; refusing to reassign frozen vendors")
    existing_vendors = set(existing_df["vendor_group"].astype(str)) if not existing_df.empty else set()
    known_shas = set(existing_df["sha256"].astype(str).str.lower()) if not existing_df.empty else set()

    sp2 = pd.read_csv(m_dir / "protocol_splits_v2.csv")
    known_shas.update(sp2["sha256"].astype(str).str.lower())

    specs = _gather_official_assets()
    specs = [spec for spec in specs if spec["vendor"] not in existing_vendors]
    print(f"Discovered {len(specs)} new verified official download specs across {len(set(s['vendor'] for s in specs))} new vendors.")
    if not specs:
        raise RuntimeError("No new verified official-release assets found; refusing to treat an empty collection as success.")

    candidates_by_vendor: Dict[str, List[dict]] = {}
    for sp in specs:
        v = sp["vendor"]
        slug = v.split(":", 1)[-1]
        dl_dir = DOWNLOAD_DIR / slug
        arc_path = dl_dir / sp["asset_name"]
        print(f"  [fetch/verify] {v} -> {sp['asset_name']}")
        _download_verified(sp["url"], arc_path, sp["expected_sha256"])

        unpack_dir = dl_dir / f"unpacked_{arc_path.stem}"
        if arc_path.suffix.lower() == ".exe":
            exe_list = [arc_path]
        elif arc_path.suffix.lower() == ".zip":
            if not unpack_dir.exists():
                unpack_dir.mkdir(parents=True, exist_ok=True)
                with zipfile.ZipFile(arc_path, "r") as zf:
                    zf.extractall(unpack_dir)
            exe_list = sorted(p for p in unpack_dir.rglob("*") if p.is_file() and p.suffix.lower() == ".exe")
        else:
            continue

        pref = sp.get("prefer_exes") or []
        if pref:
            exe_list = [p for p in exe_list if p.name.lower() in pref] or exe_list
        exe_list = sorted(
            exe_list,
            key=lambda path: (
                path.stat().st_size >= 5 * 1024 * 1024,
                path.stat().st_size,
                path.name.lower(),
            ),
        )

        excl = set(sp.get("exclude_exe") or [])
        bucket = candidates_by_vendor.setdefault(v, [])
        seen_vendor_shas = {c["sha256"] for c in bucket}

        for ep in exe_list:
            if len(bucket) >= MAX_PES_PER_VENDOR:
                break
            if ep.name.lower() in excl:
                continue
            sha = _sha256_file(ep)
            if sha in known_shas or sha in seen_vendor_shas:
                continue
            pe_info = StaticPEInspector.inspect_pe(str(ep))
            if not pe_info.get("is_pe"):
                continue
            arch_key = pe_info.get("arch_key")
            raw_mb = float(pe_info.get("raw_size_mb") or 0.0)
            if arch_key not in ("x86", "x64"):
                continue
            if pe_info.get("is_dll") or pe_info.get("is_dotnet") or pe_info.get("is_packed") or pe_info.get("is_installer") or pe_info.get("is_frozen_script"):
                continue
            if raw_mb <= 0.0 or raw_mb > MAX_SIZE_MB:
                continue

            tc = pe_info.get("toolchain") or {}
            actual_tc = detect_actual_compiler(ep, pe_info, sp["asset_name"])
            seen_vendor_shas.add(sha)
            bucket.append({
                "sha256": sha,
                "label": 0,
                "family": "Benign",
                "source": f"{sp['vendor']} ({sp['release']})",
                "architecture": arch_key,
                "file_size": int(pe_info.get("file_size") or ep.stat().st_size),
                "is_dll": False,
                "is_packed_guess": False,
                "label_confidence": 1.0,
                "is_legacy": False,
                "group_id": v,
                "vendor_group": v,
                "toolchain_tag": actual_tc,
                "static_inspector_tag": tc.get("toolchain_tag"),
                "has_rich_header": bool(tc.get("has_rich_header", False)),
                "linker_ver": str(tc.get("linker_ver") or ""),
                "cell_weight": 1.0,
                "v3_cohort": "v3_expansion_2026",
                "filename": ep.name,
                "staged_path": str(ep),
                "download_url": sp["url"],
                "archive_sha256": sp["expected_sha256"],
                "sha256_source": sp["sha_source"],
            })
            known_shas.add(sha)

    rows = [item for v in sorted(candidates_by_vendor) for item in candidates_by_vendor[v]]
    if not rows:
        raise RuntimeError("No new valid official-release PEs found; frozen manifests were not updated.")
    df = pd.DataFrame(rows)
    potential_vendor_count = len(existing_vendors | set(df["vendor_group"].astype(str)))
    if potential_vendor_count < MIN_VENDOR_TARGET_COUNT:
        raise RuntimeError(
            f"Only {potential_vendor_count}/{MIN_VENDOR_TARGET_COUNT} verified PE vendors available; "
            "refusing to start extraction or update frozen manifests."
        )
    df = _assign_new_vendor_splits(df, existing_df) if not existing_df.empty else _assign_vendor_splits(df)

    # Reuse already-recorded extraction outcomes (SUCCESS / TIMEOUT) so re-tagging stays fast
    prior_ext = {}
    if tc_manifest.exists():
        for prec in pd.read_csv(tc_manifest).to_dict(orient="records"):
            prior_ext[str(prec["sha256"]).lower()] = prec
    attempt_ext = {}
    if attempt_manifest.exists():
        for prec in pd.read_csv(attempt_manifest).to_dict(orient="records"):
            sha = str(prec["sha256"]).lower()
            attempt_ext[sha] = prec
            prior_ext[sha] = prec

    # Extract CFGs uniformly for every collected EXE via shared bundle.run_angr_subprocess
    ext_records = []
    for idx, rec in enumerate(df.to_dict(orient="records"), 1):
        sha = rec["sha256"]
        out_cfg = OUT_CFG_DIR / f"{sha}_cfg.json"
        timeout_s = 60 if rec["architecture"] == "x86" else 120
        if out_cfg.exists():
            d = json.loads(out_cfg.read_text(encoding="utf-8"))
            st, nn, ne, es = "SUCCESS", len(d.get("nodes", [])), len(d.get("edges", [])), 0.0
        elif sha in prior_ext and prior_ext[sha].get("extraction_status") == "TIMEOUT":
            st = "TIMEOUT"
            nn, ne, es = 0, 0, float(prior_ext[sha].get("elapsed_s") or timeout_s)
        else:
            raw_cfg, es, err_code, _ = run_angr_subprocess(rec["staged_path"], timeout_s=timeout_s, memory_cap_mb=4096)
            shutil.rmtree(Path(f"{rec['staged_path']}_angr_rtdb"), ignore_errors=True)
            if err_code or raw_cfg is None:
                st, nn, ne = (err_code or "ANGR_CRASH"), 0, 0
            else:
                red = compress_cfg(raw_cfg)
                out_cfg.write_text(json.dumps(red), encoding="utf-8")
                st, nn, ne = "SUCCESS", len(red.get("nodes", [])), len(red.get("edges", []))
        rec.update({
            "batch_id": "v3_expansion_2026-12-03",
            **EXTRACTION_SETTINGS,
            "timeout_s": timeout_s,
            "extraction_status": st,
            "num_nodes": nn,
            "num_edges": ne,
            "elapsed_s": es,
        })
        ext_records.append(rec)
        attempt_ext[sha] = {
            "sha256": sha,
            "extraction_status": st,
            "num_nodes": nn,
            "num_edges": ne,
            "elapsed_s": es,
            "timeout_s": timeout_s,
        }
        pd.DataFrame(attempt_ext.values()).to_csv(attempt_manifest, index=False)
        if idx % 10 == 0 or idx == len(df):
            print(f"  [v3 Toolchain CFG] {idx}/{len(df)} extracted ({st})", flush=True)

    new_df = pd.DataFrame(ext_records)
    full_df = pd.concat([existing_df, new_df], ignore_index=True) if not existing_df.empty else new_df
    vendor_count = full_df["vendor_group"].nunique()
    if vendor_count < MIN_VENDOR_TARGET_COUNT:
        raise RuntimeError(
            f"Collection reached only {vendor_count}/{MIN_VENDOR_TARGET_COUNT} vendors; "
            "frozen manifests were not updated and v2 scoring must not run."
        )
    full_df.to_csv(tc_manifest, index=False)

    # Merge into frozen protocol_splits_v3.csv BEFORE any v2 scoring!
    schema = json.loads((m_dir / "protocol_splits_v3_schema.json").read_text(encoding="utf-8"))
    cols = schema["columns"]
    base_df = pd.read_csv(m_dir / "protocol_splits_v3.csv")
    base_df = base_df[base_df["v3_cohort"] != "v3_expansion_2026"].copy()
    combined = pd.concat([base_df, full_df[cols]], ignore_index=True)
    combined.to_csv(m_dir / "protocol_splits_v3.csv", index=False)

    print("\n=== Frozen v3_expansion_2026 Split (BEFORE ANY SCORING) ===")
    print("Total collected PEs:", len(full_df), "Vendors:", full_df["vendor_group"].nunique())
    print("Splits:", full_df["split"].value_counts().to_dict())
    print("Toolchain tags:", full_df["toolchain_tag"].value_counts().to_dict())
    print("By split x toolchain:\n", pd.crosstab(full_df["toolchain_tag"], full_df["split"]))
    print("Extraction status:", full_df["extraction_status"].value_counts().to_dict())
    return 0


def score_holdout_v2() -> int:
    m_dir = (WIN_ROOT / "data_v3/manifests") if (WIN_ROOT / "data_v3/manifests").exists() else (PROJECT_ROOT / "data_v3/manifests")
    out_dir = (WIN_ROOT / "outputs_v3") if WIN_ROOT.exists() else (PROJECT_ROOT / "outputs_v3")
    out_dir.mkdir(parents=True, exist_ok=True)

    sp3 = pd.read_csv(m_dir / "protocol_splits_v3.csv")
    man = pd.read_csv(m_dir / "v3_toolchain_collection_manifest.csv")
    ho = sp3[sp3["split"] == "holdout_v3_toolchain"].merge(
        man[["sha256", "filename", "staged_path", "static_inspector_tag"]], on="sha256", how="left"
    )
    assert len(ho) > 0, "No holdout_v3_toolchain rows found!"

    from src.web.pipeline import WebAnalysisPipeline

    pipeline = WebAnalysisPipeline()
    scored = []
    for r in ho.itertuples(index=False):
        res = pipeline.analyze_binary(str(r.staged_path), arm="reduced")
        scored.append({
            "sha256": r.sha256,
            "vendor_group": r.vendor_group,
            "filename": r.filename,
            "architecture": r.architecture,
            "toolchain_tag": r.toolchain_tag,
            "static_inspector_tag": r.static_inspector_tag,
            "decision": res.decision,
            "verdict": res.verdict,
            "abstention_code": res.abstention_code,
            "probability_malware": res.probability_malware,
            "delta_z": res.delta_z,
            "num_nodes": res.graph_metrics.get("num_nodes"),
            "num_edges": res.graph_metrics.get("num_edges"),
            "elapsed_time_s": res.elapsed_time_s,
            "warnings": ";".join(res.warnings or []),
        })

    sdf = pd.DataFrame(scored)
    pred = sdf[sdf["decision"] == "PREDICTED"].copy()
    pred["fp_p05"] = pred["probability_malware"].astype(float) >= 0.5
    pred["fp_malware_3way"] = pred["verdict"] == "MALWARE"
    pred["fp_nonbenign_3way"] = pred["verdict"].isin(["MALWARE", "REVIEW"])

    by_tc = {}
    for tc, grp in sdf.groupby("toolchain_tag"):
        pg = pred[pred["toolchain_tag"] == tc]
        by_tc[tc] = {
            "total": len(grp),
            "predicted": len(pg),
            "abstained": int(len(grp) - len(pg)),
            "fp_p05": int(pg["fp_p05"].sum()),
            "fpr_p05": round(float(pg["fp_p05"].mean()), 4) if len(pg) else None,
            "verdicts": grp["verdict"].fillna(grp["abstention_code"]).value_counts().to_dict(),
        }

    by_vendor = {}
    for vg, grp in sdf.groupby("vendor_group"):
        pg = pred[pred["vendor_group"] == vg]
        by_vendor[vg] = {
            "total": len(grp),
            "predicted": len(pg),
            "abstained": int(len(grp) - len(pg)),
            "fp_p05": int(pg["fp_p05"].sum()),
            "fpr_p05": round(float(pg["fp_p05"].mean()), 4) if len(pg) else None,
            "fp_malware_3way": int(pg["fp_malware_3way"].sum()),
            "fp_nonbenign_3way": int(pg["fp_nonbenign_3way"].sum()),
            "verdicts": grp["verdict"].fillna(grp["abstention_code"]).value_counts().to_dict(),
        }

    vendor_ids = sorted(by_vendor)
    rng = random.Random(SEED)
    bootstrap_fprs = []
    for _ in range(10_000):
        sampled_vendors = rng.choices(vendor_ids, k=len(vendor_ids))
        n_predicted = sum(by_vendor[vendor]["predicted"] for vendor in sampled_vendors)
        if n_predicted:
            n_fp = sum(by_vendor[vendor]["fp_p05"] for vendor in sampled_vendors)
            bootstrap_fprs.append(n_fp / n_predicted)
    bootstrap_fprs.sort()
    if bootstrap_fprs:
        ci_lo = bootstrap_fprs[int(0.025 * (len(bootstrap_fprs) - 1))]
        ci_hi = bootstrap_fprs[int(0.975 * (len(bootstrap_fprs) - 1))]
        vendor_clustered_ci = {
            "method": "vendor-cluster bootstrap percentile interval",
            "confidence_level": 0.95,
            "requested_replicates": 10_000,
            "valid_replicates": len(bootstrap_fprs),
            "seed": SEED,
            "lower": round(float(ci_lo), 4),
            "upper": round(float(ci_hi), 4),
        }
    else:
        vendor_clustered_ci = {
            "method": "vendor-cluster bootstrap percentile interval",
            "confidence_level": 0.95,
            "requested_replicates": 10_000,
            "valid_replicates": 0,
            "seed": SEED,
            "lower": None,
            "upper": None,
        }

    summary = {
        "model_checkpoint": "models_v2/best_production_graphshield_v3.pt",
        "split": "holdout_v3_toolchain",
        "total_files": len(sdf),
        "vendors": int(sdf["vendor_group"].nunique()),
        "predicted": len(pred),
        "abstained": int(len(sdf) - len(pred)),
        "fp_p05": int(pred["fp_p05"].sum()),
        "fpr_p05": round(float(pred["fp_p05"].mean()), 4) if len(pred) else None,
        "fp_malware_3way": int(pred["fp_malware_3way"].sum()),
        "fp_nonbenign_3way": int(pred["fp_nonbenign_3way"].sum()),
        "fpr_p05_vendor_clustered_95ci": vendor_clustered_ci,
        "verdicts_all": sdf["verdict"].fillna(sdf["abstention_code"]).value_counts().to_dict(),
        "by_toolchain_tag": by_tc,
        "by_vendor_group": by_vendor,
    }

    sdf.to_csv(out_dir / "v2_baseline_on_holdout_v3.csv", index=False)
    (out_dir / "v2_baseline_on_holdout_v3.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print("\n=== v2 Baseline FPR on Frozen holdout_v3_toolchain ===")
    print(json.dumps(summary, indent=2))
    return 0


def retry_timeouts_serial() -> int:
    m_dir = (WIN_ROOT / "data_v3/manifests") if (WIN_ROOT / "data_v3/manifests").exists() else (PROJECT_ROOT / "data_v3/manifests")
    manifest_path = m_dir / "v3_toolchain_collection_manifest.csv"
    split_path = m_dir / "protocol_splits_v3.csv"
    manifest = pd.read_csv(manifest_path)
    split = pd.read_csv(split_path)
    retry_rows = manifest.index[manifest["extraction_status"] == "TIMEOUT"].tolist()
    if not retry_rows:
        print("No TIMEOUT rows found; nothing to retry.")
        return 0

    OUT_CFG_DIR.mkdir(parents=True, exist_ok=True)
    if "serial_retry" not in manifest:
        manifest["serial_retry"] = False

    print(f"Retrying {len(retry_rows)} TIMEOUT PEs serially (no concurrent workers).")
    for attempt, idx in enumerate(retry_rows, start=1):
        rec = manifest.loc[idx]
        sha = str(rec["sha256"]).lower()
        pe_path = Path(str(rec["staged_path"]))
        if not pe_path.is_file():
            raise FileNotFoundError(f"Retry input is missing for SHA-256 {sha}: {pe_path}")
        if _sha256_file(pe_path) != sha:
            raise ValueError(f"Retry input SHA-256 mismatch for {pe_path}")

        timeout_s = int(rec["timeout_s"])
        raw_cfg, elapsed_s, err_code, _ = run_angr_subprocess(
            str(pe_path), timeout_s=timeout_s, memory_cap_mb=4096
        )
        shutil.rmtree(Path(f"{pe_path}_angr_rtdb"), ignore_errors=True)
        if err_code or raw_cfg is None:
            status, num_nodes, num_edges = err_code or "ANGR_CRASH", 0, 0
        else:
            reduced = compress_cfg(raw_cfg)
            out_cfg = OUT_CFG_DIR / f"{sha}_cfg.json"
            out_cfg.write_text(json.dumps(reduced), encoding="utf-8")
            status = "SUCCESS"
            num_nodes = len(reduced.get("nodes", []))
            num_edges = len(reduced.get("edges", []))

        manifest.loc[idx, ["extraction_status", "num_nodes", "num_edges", "elapsed_s", "serial_retry"]] = [
            status, num_nodes, num_edges, elapsed_s, True
        ]
        split_mask = split["sha256"].astype(str).str.lower() == sha
        if int(split_mask.sum()) != 1:
            raise ValueError(f"Expected exactly one frozen split row for SHA-256 {sha}")
        split.loc[split_mask, "extraction_status"] = status
        manifest.to_csv(manifest_path, index=False)
        split.to_csv(split_path, index=False)
        print(f"  [{attempt}/{len(retry_rows)}] {sha[:12]} {status} ({elapsed_s:.1f}s)", flush=True)

    print("Final retry outcomes:", manifest.loc[retry_rows, "extraction_status"].value_counts().to_dict())
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--collect-and-freeze", action="store_true")
    parser.add_argument("--score-holdout-v2", action="store_true")
    parser.add_argument("--retry-timeouts-serial", action="store_true")
    args = parser.parse_args()
    if args.collect_and_freeze:
        return collect_and_freeze()
    if args.score_holdout_v2:
        return score_holdout_v2()
    if args.retry_timeouts_serial:
        return retry_timeouts_serial()
    parser.error("Specify --collect-and-freeze, --score-holdout-v2, or --retry-timeouts-serial")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
