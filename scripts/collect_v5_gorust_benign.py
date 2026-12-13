"""
Collect & extract SHA-256 verified Go and Rust benign Windows EXEs from Scoop (v5).

Reuses verified Scoop archive/unpack/quarantine helpers from collect_v4_benign_expansion,
keeps strictly to Go/Rust non-locked third-party apps (detect_actual_compiler in
{'go_buildinfo', 'rust_msvc', 'rust_gnu'}), assigns vendor-disjoint 5-fold CV splits
only (zero holdout edits), and extracts uniform CFGs in WSL2 ext4.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import shutil
import sys
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.collect_v4_benign_expansion as cv4  # noqa: E402
from scripts.collect_v3_toolchain_benign import detect_actual_compiler  # noqa: E402
from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.abstention import StaticPEInspector  # noqa: E402
from src.web.bundle import run_angr_subprocess  # noqa: E402

DOWNLOAD_DIR = Path.home() / "v5_gorust_downloads"
SCOOP_CACHE_DIR = cv4.DOWNLOAD_DIR
OUT_CFG_DIR = PROJECT_ROOT / "data_v3" / "processed" / "cfgs_v3_uniform" / "benign_v5_gorust"
MANIFEST_NAME = "v5_gorust_benign_manifest.csv"
COHORT_NAME = "v5_gorust_benign_2026"
BATCH_ID = "v5_gorust_benign_2026-12-13"
TARGET_TOOLCHAINS = {"go_buildinfo", "rust_msvc", "rust_gnu"}
SEED = 42
MAX_EXE_MB = 5.0
MAX_ARCHIVE_MB = 15.0
MAX_PER_VENDOR = 2

RUST_PAT = re.compile(r"(x86_64|i686)-pc-windows-(msvc|gnu)", re.I)
GO_PAT = re.compile(r"windows[_-](amd64|386|x86_64|i386)", re.I)


def discover_gorust_specs(
    locked_vendors: Set[str],
    existing_vendors: Set[str],
    scoop_cache_dir: Path = SCOOP_CACHE_DIR,
    rust_only: bool = False,
) -> List[dict]:
    """Scan Scoop Main + Extras bucket archives for non-locked Go/Rust candidate archives."""
    specs: List[dict] = []
    seen_apps: Set[str] = set()
    cv4.MAX_ARCHIVE_MB = MAX_ARCHIVE_MB

    for bucket_name in ("main", "extras"):
        zip_cache = scoop_cache_dir / f"scoop_{bucket_name}_master.zip"
        if not zip_cache.exists():
            cv4._fetch_scoop_specs(bucket_name=bucket_name, max_apps=1)
        if not zip_cache.exists():
            continue
        with zipfile.ZipFile(zip_cache, "r") as zf:
            names = sorted(n for n in zf.namelist() if "/bucket/" in n and n.endswith(".json"))
            for name in names:
                app = Path(name).stem.lower()
                vendor = f"vendor:scoop_{app}"
                if (
                    app in cv4.EXCLUDED_APPS
                    or app in seen_apps
                    or vendor in locked_vendors
                    or vendor in existing_vendors
                    or app in locked_vendors
                ):
                    continue
                try:
                    man = json.loads(zf.read(name).decode("utf-8", errors="replace"))
                except Exception:
                    continue
                ver = str(man.get("version") or "latest")
                desc = str(man.get("description") or "").lower()
                ab = man.get("architecture") or {}
                entries: List[Tuple[str, Any, Any]] = []
                for ak in ("64bit", "32bit"):
                    if isinstance(ab.get(ak), dict):
                        entries.append((ak, ab[ak].get("url"), ab[ak].get("hash")))
                if not entries and man.get("url") and man.get("hash"):
                    entries.append(("top", man.get("url"), man.get("hash")))

                app_specs = []
                for ak, uval, hval in entries:
                    u = uval[0] if isinstance(uval, list) else uval
                    sha = cv4._parse_sha256(hval)
                    if not isinstance(u, str) or not sha or not cv4._is_supported_url(u):
                        continue
                    clean_u = u.split("#", 1)[0]
                    if clean_u.lower().endswith(".exe"):
                        continue
                    if RUST_PAT.search(clean_u):
                        hint = "rust"
                    elif not rust_only and (GO_PAT.search(clean_u) or " go " in f" {desc} " or "golang" in desc):
                        hint = "go"
                    else:
                        continue
                    app_specs.append({
                        "app": app,
                        "vendor": vendor,
                        "lang_hint": hint,
                        "release": ver,
                        "arch_hint": ak,
                        "url": clean_u,
                        "asset_name": Path(clean_u.split("?", 1)[0]).name or f"{app}_{ak}.zip",
                        "expected_sha256": sha,
                    })
                if app_specs:
                    seen_apps.add(app)
                    specs.extend(app_specs)

    # Balance Rust and Go deterministically across Main + Extras
    rng = random.Random(SEED)
    rust_specs = [s for s in specs if s["lang_hint"] == "rust"]
    go_specs = [s for s in specs if s["lang_hint"] == "go"]
    rng.shuffle(rust_specs)
    rng.shuffle(go_specs)
    interleaved: List[dict] = []
    for i in range(max(len(rust_specs), len(go_specs))):
        if i < len(rust_specs):
            interleaved.append(rust_specs[i])
        if i < len(go_specs):
            interleaved.append(go_specs[i])
    return interleaved


def _collect_gorust_pes(
    specs: List[dict],
    known_shas: Set[str],
    max_per_lang: int = 55,
    max_exe_mb: float = MAX_EXE_MB,
    max_archive_mb: float = MAX_ARCHIVE_MB,
) -> List[Dict[str, Any]]:
    cv4.MAX_ARCHIVE_MB = max_archive_mb
    rows: List[Dict[str, Any]] = []
    per_vendor: Dict[str, int] = {}
    lang_counts = {"go_buildinfo": 0, "rust": 0}
    dl_ok = 0

    for idx, sp in enumerate(specs, 1):
        if lang_counts["go_buildinfo"] >= max_per_lang and lang_counts["rust"] >= max_per_lang:
            break
        v = sp["vendor"]
        if per_vendor.get(v, 0) >= MAX_PER_VENDOR:
            continue
        if sp["lang_hint"] == "rust" and lang_counts["rust"] >= max_per_lang:
            continue

        arc = DOWNLOAD_DIR / "archives" / sp["app"] / sp["asset_name"]
        if not cv4._download_verified(sp["url"], arc, sp["expected_sha256"]):
            continue
        dl_ok += 1
        unpack_dir = DOWNLOAD_DIR / "unpacked" / f"{sp['app']}_{sp['arch_hint']}_{sp['expected_sha256'][:10]}"
        exes = cv4._unpack_archive(arc, unpack_dir)
        arc.unlink(missing_ok=True)
        for ep in exes:
            if per_vendor.get(v, 0) >= MAX_PER_VENDOR:
                break
            sha = cv4._sha256_file(ep)
            if sha in known_shas:
                continue
            info = StaticPEInspector.inspect_pe(ep)
            if not info.get("is_pe") or info.get("arch_key") not in ("x86", "x64"):
                continue
            if any(info.get(k) for k in ("is_dll", "is_dotnet", "is_mixed_mode", "is_packed", "is_installer", "is_frozen_script")):
                continue
            raw_mb = float(info.get("raw_size_mb") or 0.0)
            if raw_mb <= 0.0 or raw_mb > max_exe_mb:
                continue
            actual_tc = detect_actual_compiler(ep, info, sp["asset_name"])
            if actual_tc not in TARGET_TOOLCHAINS:
                continue
            lk = "go_buildinfo" if actual_tc == "go_buildinfo" else "rust"
            if lang_counts[lk] >= max_per_lang:
                continue

            tc = info.get("toolchain") or {}
            known_shas.add(sha)
            per_vendor[v] = per_vendor.get(v, 0) + 1
            lang_counts[lk] += 1
            staged_bin = DOWNLOAD_DIR / "staged" / f"{sha}.exe"
            staged_bin.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ep, staged_bin)
            rows.append({
                "sha256": sha,
                "label": 0,
                "family": "Benign",
                "source": f"{v} ({sp['release']})",
                "architecture": info["arch_key"],
                "file_size": int(info.get("file_size") or ep.stat().st_size),
                "is_dll": False,
                "is_packed_guess": False,
                "label_confidence": 1.0,
                "is_legacy": False,
                "group_id": v,
                "vendor_group": v,
                "report_bucket": "V5_GORUST_BENIGN_CV",
                "toolchain_tag": actual_tc,
                "has_rich_header": bool(tc.get("has_rich_header", False)),
                "linker_ver": str(tc.get("linker_ver") or ""),
                "cell_weight": 1.0,
                "v3_cohort": COHORT_NAME,
                "filename": ep.name,
                "staged_path": str(staged_bin),
                "download_url": sp["url"],
                "archive_sha256": sp["expected_sha256"],
            })
        shutil.rmtree(unpack_dir, ignore_errors=True)
        if idx % 25 == 0 or idx == len(specs):
            print(f"  [GoRust Collect {idx}/{len(specs)}] dl_ok={dl_ok} go={lang_counts['go_buildinfo']} rust={lang_counts['rust']}", flush=True)

    if not rows:
        return []
    df = pd.DataFrame(rows)
    vendors = sorted(df["vendor_group"].unique())
    rng = random.Random(SEED)
    rng.shuffle(vendors)
    fold_to_split = {0: "test", 1: "val", 2: "train", 3: "train", 4: "train"}
    assign = {v: (fold_to_split[i % 5], i % 5) for i, v in enumerate(vendors)}
    df["split"] = df["vendor_group"].map(lambda v: assign[v][0])
    df["cv_fold"] = df["vendor_group"].map(lambda v: assign[v][1])
    return df.to_dict(orient="records")


def _extract_one(rec: Dict[str, Any]) -> Dict[str, Any]:
    sha = str(rec["sha256"]).lower()
    timeout_s = 60 if rec["architecture"] == "x86" else 120
    out_cfg = OUT_CFG_DIR / f"{sha}_cfg.json"
    prev_st = str(rec.get("extraction_status") or "")
    if out_cfg.exists():
        d = json.loads(out_cfg.read_text(encoding="utf-8"))
        st, nn, ne, es = "SUCCESS", len(d.get("nodes", [])), len(d.get("edges", [])), float(rec.get("elapsed_s") or 0.0)
    elif prev_st in ("TIMEOUT", "ANGR_CRASH"):
        st, nn, ne, es = prev_st, int(rec.get("num_nodes") or 0), int(rec.get("num_edges") or 0), float(rec.get("elapsed_s") or timeout_s)
    else:
        staged = Path(rec["staged_path"])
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
        **rec, "batch_id": BATCH_ID, **cv4.EXTRACTION_SETTINGS,
        "timeout_s": timeout_s, "extraction_status": st, "num_nodes": nn, "num_edges": ne, "elapsed_s": es,
    }


def rebalance_cv_folds(df: pd.DataFrame, seed: int = SEED) -> pd.DataFrame:
    """Stratified vendor-disjoint 5-fold assignment balancing SUCCESS rows across train/val/test."""
    out = df.copy()
    fold_to_split = {0: "test", 1: "val", 2: "train", 3: "train", 4: "train"}
    is_succ = out.get("extraction_status", pd.Series("", index=out.index)).astype(str) == "SUCCESS"
    # Group vendors by (has_success, primary toolchain) so train/val/test stay balanced
    v_meta: Dict[str, Tuple[int, str]] = {}
    for vg, grp in out.groupby("vendor_group"):
        has_s = int((grp.get("extraction_status", "") == "SUCCESS").any())
        tc = str(grp["toolchain_tag"].iloc[0])
        v_meta[str(vg)] = (has_s, tc)
    rng = random.Random(seed)
    assign: Dict[str, Tuple[str, int]] = {}
    for key in sorted({v_meta[v] for v in v_meta}):
        vs = sorted([v for v, m in v_meta.items() if m == key])
        rng.shuffle(vs)
        for i, v in enumerate(vs):
            f = i % 5
            assign[v] = (fold_to_split[f], f)
    out["split"] = out["vendor_group"].map(lambda v: assign[str(v)][0])
    out["cv_fold"] = out["vendor_group"].map(lambda v: assign[str(v)][1])
    return out


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--max-per-lang", type=int, default=55)
    p.add_argument("--max-exe-mb", type=float, default=MAX_EXE_MB)
    p.add_argument("--max-archive-mb", type=float, default=MAX_ARCHIVE_MB)
    p.add_argument("--rust-only", action="store_true")
    p.add_argument("--discover-only", action="store_true")
    p.add_argument("--download-only", action="store_true")
    p.add_argument("--extract", action="store_true")
    p.add_argument("--rebalance-folds", action="store_true")
    p.add_argument("--workers", type=int, default=2)
    args = p.parse_args()

    m_dir = PROJECT_ROOT / "data_v3" / "manifests"
    man_path = m_dir / MANIFEST_NAME
    sp4_path = m_dir / "protocol_splits_v4.csv"
    known_shas, locked_vendors = cv4._load_locked_and_known()
    if sp4_path.exists():
        sp4 = pd.read_csv(sp4_path)
        known_shas.update(sp4["sha256"].astype(str).str.lower())
        locked_vendors.update(sp4["vendor_group"].dropna().astype(str).str.lower())

    existing_df = pd.read_csv(man_path) if man_path.exists() else pd.DataFrame()
    existing_vendors: Set[str] = set()
    if not existing_df.empty:
        known_shas.update(existing_df["sha256"].astype(str).str.lower())
        existing_vendors.update(existing_df["vendor_group"].astype(str).str.lower())

    if args.rebalance_folds:
        df = rebalance_cv_folds(existing_df)
        df.to_csv(man_path, index=False)
        print("Rebalanced SUCCESS splits:", df[df["extraction_status"] == "SUCCESS"].groupby(["toolchain_tag", "split"]).size().to_dict())
        return

    if args.extract and not existing_df.empty and not args.download_only and not args.rust_only:
        df = existing_df.copy()
    else:
        specs = discover_gorust_specs(locked_vendors, existing_vendors, rust_only=args.rust_only)
        n_r = sum(1 for s in specs if s["lang_hint"] == "rust")
        n_g = sum(1 for s in specs if s["lang_hint"] == "go")
        print(f"[Discover Go/Rust] {len(specs)} archive specs ({len({s['app'] for s in specs})} apps; rust={n_r}, go={n_g})")
        if args.discover_only:
            return
        if str(DOWNLOAD_DIR).startswith("/mnt/"):
            raise RuntimeError(f"Downloads must stay on WSL2 ext4: {DOWNLOAD_DIR}")
        new_rows = _collect_gorust_pes(
            specs, known_shas, max_per_lang=args.max_per_lang,
            max_exe_mb=args.max_exe_mb, max_archive_mb=args.max_archive_mb,
        )
        df_new = pd.DataFrame(new_rows)
        df = pd.concat([existing_df, df_new], ignore_index=True) if not existing_df.empty else df_new
        df.to_csv(man_path, index=False)
        print(f"[Collected Go/Rust] total={len(df)} (new={len(df_new)}) | toolchains={df['toolchain_tag'].value_counts().to_dict()}")
        if args.download_only or not args.extract or df.empty:
            return

    OUT_CFG_DIR.mkdir(parents=True, exist_ok=True)
    records = df.to_dict(orient="records")
    results: Dict[int, Dict[str, Any]] = {}
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = {pool.submit(_extract_one, rec): idx for idx, rec in enumerate(records)}
        done_n = 0
        for fut in as_completed(futs):
            idx = futs[fut]
            results[idx] = fut.result()
            done_n += 1
            if done_n % 15 == 0 or done_n == len(records):
                ok_c = sum(1 for r in results.values() if r["extraction_status"] == "SUCCESS")
                to_c = sum(1 for r in results.values() if r["extraction_status"] == "TIMEOUT")
                print(f"  [Extract {done_n}/{len(records)}] SUCCESS={ok_c} TIMEOUT={to_c} ({time.perf_counter()-t0:.1f}s)", flush=True)
                pd.DataFrame([results[i] if i in results else records[i] for i in range(len(records))]).to_csv(man_path, index=False)

    shutil.rmtree(DOWNLOAD_DIR, ignore_errors=True)
    final_df = pd.DataFrame([results[i] for i in range(len(records))])
    final_df.to_csv(man_path, index=False)
    print("Final extraction_status:", final_df["extraction_status"].value_counts().to_dict())
    print("By toolchain x extraction_status:\n", final_df.groupby(["toolchain_tag", "extraction_status"]).size())


if __name__ == "__main__":
    main()
