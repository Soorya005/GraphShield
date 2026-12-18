"""
Collect & extract SHA-256 verified benign Windows EXEs for GraphShield v6 (WSL2 ext4 only).

Targets docs/V6_DATA_PLAN.md cohorts (zero downloads of malware; never executes binaries):
  1. x64 third-party benign (native non-Go/Rust/MS EXEs): +300 target (<= 4 per vendor)
  2. older_or_other linker benign (linker_major < 14):  +300 target across non-MSVC/pre-VS2015 (<= 4 per vendor)
  3. MinGW / Rust / Go benign:                           +120 MinGW/MSYS2, +100 Rust, +100 Go (<= 3 per vendor)

Applies the FROZEN external_test_v6 cluster assignment rule from docs/V6_DATA_PLAN.md §2
BEFORE extraction:
  - MSYS2/Cygwin -> cluster `suite:msys2_git_cygwin` pinned to `v6_cv`
  - All other vendors -> `u = sha256("v6_ext_v1|benign|" + cluster_id)[:16] / 2**64`
    * `u < 0.30` -> `external_test_v6` (`cv_fold = -1`)
    * `u >= 0.30` -> `v6_cv`
Stores archives/raw PEs/CFGs strictly on WSL2 ext4 (/home/sungod/graphshield_v6/) and writes
metadata manifest to data_v3/manifests/v6_benign_manifest.csv.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
from pathlib import Path
import random
import re
import shutil
import sys
import time
from typing import Any, Dict, List, Optional, Set, Tuple
import zipfile

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.collect_v4_benign_expansion as cv4  # noqa: E402
from scripts.collect_v3_toolchain_benign import detect_actual_compiler  # noqa: E402
from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.abstention import StaticPEInspector  # noqa: E402
from src.web.bundle import run_angr_subprocess  # noqa: E402

WSL_V6_ROOT = Path.home() / "graphshield_v6"
DOWNLOAD_DIR = WSL_V6_ROOT / "downloads"
RAW_STAGE_DIR = WSL_V6_ROOT / "raw" / "benign"
OUT_CFG_DIR = WSL_V6_ROOT / "processed" / "cfgs_v6_uniform"
SCOOP_CACHE_DIR = cv4.DOWNLOAD_DIR
MANIFEST_PATH = PROJECT_ROOT / "data_v3" / "manifests" / "v6_benign_manifest.csv"

SEED = 42
BATCH_ID = "v6_benign_2026-12-18"
MAX_EXE_MB = 14.5
MAX_ARCHIVE_MB = 30.0
GO_RUST_MAX_EXE_MB = 14.5

RUST_PAT = re.compile(r"(x86_64|i686)-pc-windows-(msvc|gnu)", re.I)
GO_PAT = re.compile(r"windows[_-](amd64|386|x86_64|i386)", re.I)
MINGW_HINT_PAT = re.compile(r"(mingw|winlibs|msys2|gnu|gcc)", re.I)


def assign_v6_split(cluster_id: str) -> str:
    """Frozen docs/V6_DATA_PLAN.md §2 assignment rule (`v6_ext_v1`)."""
    if cluster_id == "suite:msys2_git_cygwin":
        return "v6_cv"
    h = hashlib.sha256(f"v6_ext_v1|benign|{cluster_id}".encode("utf-8")).hexdigest()[:16]
    u = int(h, 16) / float(1 << 64)
    return "external_test_v6" if u < 0.30 else "v6_cv"


def _linker_is_older_or_other(linker_ver: str) -> bool:
    s = str(linker_ver or "").strip()
    if not s:
        return True
    try:
        major = int(s.split(".", 1)[0])
        return major < 14 or major >= 20
    except Exception:
        return True


def load_excluded_v5_state() -> Tuple[Set[str], Set[str]]:
    """Collect every SHA-256 and vendor_group across data_v3 manifests to guarantee 0 overlap."""
    m_dir = PROJECT_ROOT / "data_v3" / "manifests"
    known_shas: Set[str] = set()
    excluded_vendors: Set[str] = set()
    for name in ("protocol_splits_v5.csv", "v4_benign_expansion_manifest.csv", "v5_gorust_benign_manifest.csv", "v3_toolchain_collection_manifest.csv"):
        p = m_dir / name
        if not p.exists():
            continue
        df = pd.read_csv(p)
        if "sha256" in df.columns:
            known_shas.update(df["sha256"].dropna().astype(str).str.lower())
        if "vendor_group" in df.columns:
            excluded_vendors.update(df["vendor_group"].dropna().astype(str).str.lower())
    return known_shas, excluded_vendors


def discover_scoop_v6_specs(
    excluded_vendors: Set[str],
    use_cached_zips: bool = True,
    max_archive_mb: float = MAX_ARCHIVE_MB,
) -> List[dict]:
    """Scan Scoop Main + Extras buckets for unused third-party apps with SHA-256 verified archives."""
    cv4.MAX_ARCHIVE_MB = max_archive_mb
    specs: List[dict] = []
    seen_apps: Set[str] = set()

    for bucket in ("main", "extras"):
        zip_cache = SCOOP_CACHE_DIR / f"scoop_{bucket}_master.zip"
        if not (use_cached_zips and zip_cache.exists()):
            cv4._fetch_scoop_specs(bucket_name=bucket, max_apps=1)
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
                    or vendor in excluded_vendors
                    or f"vendor:{app}" in excluded_vendors
                ):
                    continue
                try:
                    man = json.loads(zf.read(name).decode("utf-8", errors="replace"))
                except Exception:
                    continue
                ver = str(man.get("version") or "latest")
                desc = str(man.get("description") or "").lower()
                arch_block = man.get("architecture") or {}
                entries: List[Tuple[str, Any, Any]] = []
                for ak in ("64bit", "32bit"):
                    if isinstance(arch_block.get(ak), dict):
                        entries.append((ak, arch_block[ak].get("url"), arch_block[ak].get("hash")))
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
                    elif GO_PAT.search(clean_u) or " go " in f" {desc} " or "golang" in desc:
                        hint = "go"
                    elif MINGW_HINT_PAT.search(clean_u) or MINGW_HINT_PAT.search(desc):
                        hint = "mingw"
                    elif ak == "64bit":
                        hint = "x64_general"
                    else:
                        hint = "general"

                    app_specs.append({
                        "app": app,
                        "vendor": vendor,
                        "bucket": bucket,
                        "release": ver,
                        "arch_hint": ak,
                        "lang_hint": hint,
                        "url": clean_u,
                        "asset_name": Path(clean_u.split("?", 1)[0]).name or f"{app}_{ak}.zip",
                        "expected_sha256": sha,
                    })
                if app_specs:
                    seen_apps.add(app)
                    specs.extend(app_specs)

    rng = random.Random(SEED)
    by_hint: Dict[str, List[dict]] = {"go": [], "rust": [], "mingw": [], "x64_general": [], "general": []}
    for sp in specs:
        by_hint[sp["lang_hint"]].append(sp)
    for k in by_hint:
        rng.shuffle(by_hint[k])

    # Fair round-robin across all 5 categories so x64_general, mingw, rust, go, general advance together
    ordered: List[dict] = []
    max_len = max(len(v) for v in by_hint.values())
    for i in range(max_len):
        for k in ("mingw", "x64_general", "rust", "go", "general"):
            if i < len(by_hint[k]):
                ordered.append(by_hint[k][i])
    return ordered


def _rebalance_cv_folds(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    fold_to_split = {0: "test", 1: "val", 2: "train", 3: "train", 4: "train"}
    is_ext = out["v6_partition"] == "external_test_v6"
    out.loc[is_ext, "split"] = "external_test_v6"
    out.loc[is_ext, "cv_fold"] = -1
    out.loc[is_ext, "report_bucket"] = "V6_EXTERNAL_TEST"

    cv_mask = ~is_ext
    if cv_mask.any():
        meta: Dict[str, Tuple[str, str]] = {}
        for cid, grp in out[cv_mask].groupby("cluster_id"):
            meta[str(cid)] = (str(grp["toolchain_tag"].iloc[0]), str(grp["architecture"].iloc[0]))
        rng = random.Random(SEED)
        assign: Dict[str, Tuple[str, int]] = {}
        for key in sorted(set(meta.values())):
            cs = sorted([c for c, m in meta.items() if m == key])
            rng.shuffle(cs)
            for i, c in enumerate(cs):
                f = i % 5
                assign[c] = (fold_to_split[f], f)
        out.loc[cv_mask, "split"] = out.loc[cv_mask, "cluster_id"].map(lambda c: assign[str(c)][0])
        out.loc[cv_mask, "cv_fold"] = out.loc[cv_mask, "cluster_id"].map(lambda c: assign[str(c)][1])
        out.loc[cv_mask, "report_bucket"] = "V6_BENIGN_CV"
    return out


def _download_and_inspect_spec(sp: dict) -> Tuple[dict, List[Dict[str, Any]]]:
    """Worker: download SHA-verified archive, unpack in WSL2 /tmp-like folder, inspect candidate EXEs."""
    arc = DOWNLOAD_DIR / "archives" / sp["app"] / f"{sp['arch_hint']}_{sp['asset_name']}"
    unpack_dir = DOWNLOAD_DIR / "unpacked" / f"{sp['app']}_{sp['arch_hint']}_{sp['expected_sha256'][:10]}"
    cands: List[Dict[str, Any]] = []
    try:
        if not cv4._download_verified(sp["url"], arc, sp["expected_sha256"]):
            return sp, []
        exes = [ep for ep in cv4._unpack_archive(arc, unpack_dir) if ep.exists()]
        exes.sort(key=lambda ep: (ep.stat().st_size, ep.name.lower()))
        for ep in exes:
            sz_mb = ep.stat().st_size / (1024.0 * 1024.0)
            if sz_mb <= 0.0 or sz_mb > MAX_EXE_MB:
                continue
            info = StaticPEInspector.inspect_pe(str(ep), max_raw_pe_size_mb=15.0)
            if not info.get("is_pe") or info.get("arch_key") not in ("x86", "x64"):
                continue
            if any(info.get(k) for k in ("too_large", "is_dll", "is_dotnet", "is_mixed_mode", "is_packed", "is_installer", "is_frozen_script")):
                continue
            tc = info.get("toolchain") or {}
            actual_tc = detect_actual_compiler(ep, info, sp["asset_name"])
            is_tc = actual_tc in ("gcc_mingw", "msys2_dll", "rust_msvc", "rust_gnu", "go_buildinfo")
            if is_tc and sz_mb > GO_RUST_MAX_EXE_MB:
                continue
            sha = cv4._sha256_file(ep)
            tmp_stage = DOWNLOAD_DIR / "tmp_stage" / f"{sha}.exe"
            tmp_stage.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ep, tmp_stage)
            cands.append({
                "sha256": sha,
                "tmp_stage": str(tmp_stage),
                "filename": ep.name,
                "arch_key": str(info["arch_key"]),
                "file_size": int(info.get("file_size") or ep.stat().st_size),
                "actual_tc": actual_tc,
                "has_rich_header": bool(tc.get("has_rich_header", False)),
                "linker_ver": str(tc.get("linker_ver") or ""),
            })
            if len(cands) >= 4:
                break
    except Exception:
        cands = []
    finally:
        shutil.rmtree(unpack_dir, ignore_errors=True)
        arc.unlink(missing_ok=True)
    return sp, cands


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
        raw_cfg, es, err_code, _ = run_angr_subprocess(str(staged), timeout_s=timeout_s, memory_cap_mb=4096)
        shutil.rmtree(Path(f"{staged}_angr_rtdb"), ignore_errors=True)
        if err_code or raw_cfg is None:
            st, nn, ne = (err_code or "ANGR_CRASH"), 0, 0
        else:
            red = compress_cfg(raw_cfg)
            out_cfg.write_text(json.dumps(red), encoding="utf-8")
            st, nn, ne = "SUCCESS", len(red.get("nodes", [])), len(red.get("edges", []))

    return {
        **rec,
        "batch_id": BATCH_ID,
        **cv4.EXTRACTION_SETTINGS,
        "timeout_s": timeout_s,
        "extraction_status": st,
        "num_nodes": nn,
        "num_edges": ne,
        "elapsed_s": es,
    }


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--discover-only", action="store_true")
    p.add_argument("--download-only", action="store_true")
    p.add_argument("--extract", action="store_true")
    p.add_argument("--extract-only", action="store_true")
    p.add_argument("--use-cached-buckets", action="store_true", default=True)
    p.add_argument("--target-x64-cpp", type=int, default=320)
    p.add_argument("--target-mingw", type=int, default=140)
    p.add_argument("--target-rust", type=int, default=115)
    p.add_argument("--target-go", type=int, default=115)
    p.add_argument("--target-older-linker", type=int, default=340)
    p.add_argument("--max-specs", type=int, default=5000)
    p.add_argument("--dl-workers", type=int, default=8)
    p.add_argument("--workers", type=int, default=4)
    args = p.parse_args()

    if str(WSL_V6_ROOT).startswith("/mnt/"):
        raise RuntimeError(f"v6 raw binaries and archives must stay on WSL2 ext4, got: {WSL_V6_ROOT}")

    OUT_CFG_DIR.mkdir(parents=True, exist_ok=True)
    RAW_STAGE_DIR.mkdir(parents=True, exist_ok=True)
    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)

    existing_df = pd.read_csv(MANIFEST_PATH) if MANIFEST_PATH.exists() else pd.DataFrame()
    if args.extract_only:
        if existing_df.empty:
            raise RuntimeError(f"Missing manifest for --extract-only: {MANIFEST_PATH}")
        df = existing_df.copy()
    else:
        known_shas, excluded_vendors = load_excluded_v5_state()
        if not existing_df.empty:
            known_shas.update(existing_df["sha256"].dropna().astype(str).str.lower())
            excluded_vendors.update(existing_df["vendor_group"].dropna().astype(str).str.lower())

        specs = discover_scoop_v6_specs(excluded_vendors, use_cached_zips=args.use_cached_buckets)
        specs = specs[: args.max_specs]
        hint_counts = {k: sum(1 for s in specs if s["lang_hint"] == k) for k in ("mingw", "rust", "go", "x64_general", "general")}
        print(f"[Discover v6] {len(specs)} archive specs ({len({s['app'] for s in specs})} apps): {hint_counts}", flush=True)
        if args.discover_only:
            return

        counts = {"x64_cpp": 0, "mingw": 0, "rust": 0, "go": 0, "older_linker": 0}
        per_cluster: Dict[str, int] = {}
        if not existing_df.empty:
            for r in existing_df.itertuples(index=False):
                cid = str(r.cluster_id)
                per_cluster[cid] = per_cluster.get(cid, 0) + 1
                tc = str(r.toolchain_tag)
                if tc in ("gcc_mingw", "msys2_dll"):
                    counts["mingw"] += 1
                elif tc.startswith("rust_"):
                    counts["rust"] += 1
                elif tc == "go_buildinfo":
                    counts["go"] += 1
                elif str(r.architecture) == "x64":
                    counts["x64_cpp"] += 1
                if _linker_is_older_or_other(str(r.linker_ver)):
                    counts["older_linker"] += 1

        new_rows: List[Dict[str, Any]] = []
        dl_ok = 0
        done_specs = 0

        def quotas_met() -> bool:
            return (
                counts["x64_cpp"] >= args.target_x64_cpp
                and counts["mingw"] >= args.target_mingw
                and counts["rust"] >= args.target_rust
                and counts["go"] >= args.target_go
                and counts["older_linker"] >= args.target_older_linker
            )

        cv4.MAX_ARCHIVE_MB = MAX_ARCHIVE_MB
        batch_sz = 40
        t0 = time.perf_counter()
        for start in range(0, len(specs), batch_sz):
            if quotas_met():
                break
            chunk = [
                sp for sp in specs[start : start + batch_sz]
                if per_cluster.get(sp["vendor"], 0) < 4
            ]
            if not chunk:
                continue
            with ThreadPoolExecutor(max_workers=args.dl_workers) as pool:
                futs = [pool.submit(_download_and_inspect_spec, sp) for sp in chunk]
                for fut in as_completed(futs):
                    done_specs += 1
                    sp, cands = fut.result()
                    if not cands:
                        continue
                    dl_ok += 1
                    base_cluster = sp["vendor"]
                    for c in cands:
                        sha = c["sha256"]
                        if sha in known_shas:
                            Path(c["tmp_stage"]).unlink(missing_ok=True)
                            continue
                        actual_tc = c["actual_tc"]
                        is_toolchain_target = actual_tc in ("gcc_mingw", "msys2_dll", "rust_msvc", "rust_gnu", "go_buildinfo")
                        is_msys = (actual_tc == "msys2_dll")
                        cluster_id = "suite:msys2_git_cygwin" if is_msys else base_cluster
                        cap = 20 if is_msys else (3 if is_toolchain_target else 4)
                        if per_cluster.get(cluster_id, 0) >= cap or per_cluster.get(base_cluster, 0) >= 4:
                            Path(c["tmp_stage"]).unlink(missing_ok=True)
                            continue

                        arch_k = c["arch_key"]
                        is_older = _linker_is_older_or_other(c["linker_ver"])
                        need = False
                        if actual_tc in ("gcc_mingw", "msys2_dll") and counts["mingw"] < args.target_mingw:
                            need = True
                        elif actual_tc.startswith("rust_") and counts["rust"] < args.target_rust:
                            need = True
                        elif actual_tc == "go_buildinfo" and counts["go"] < args.target_go:
                            need = True
                        elif (not is_toolchain_target) and arch_k == "x64" and counts["x64_cpp"] < args.target_x64_cpp:
                            need = True
                        elif is_older and counts["older_linker"] < args.target_older_linker:
                            need = True

                        if not need:
                            Path(c["tmp_stage"]).unlink(missing_ok=True)
                            continue

                        known_shas.add(sha)
                        per_cluster[cluster_id] = per_cluster.get(cluster_id, 0) + 1
                        if actual_tc in ("gcc_mingw", "msys2_dll"):
                            counts["mingw"] += 1
                        elif actual_tc.startswith("rust_"):
                            counts["rust"] += 1
                        elif actual_tc == "go_buildinfo":
                            counts["go"] += 1
                        elif arch_k == "x64":
                            counts["x64_cpp"] += 1
                        if is_older:
                            counts["older_linker"] += 1

                        staged_bin = RAW_STAGE_DIR / f"{sha}.exe"
                        shutil.move(c["tmp_stage"], staged_bin)
                        v6_part = assign_v6_split(cluster_id)
                        new_rows.append({
                            "sha256": sha,
                            "label": 0,
                            "family": "Benign",
                            "source": f"{base_cluster} ({sp['release']})",
                            "architecture": arch_k,
                            "file_size": c["file_size"],
                            "is_dll": False,
                            "is_packed_guess": False,
                            "label_confidence": 1.0,
                            "is_legacy": False,
                            "group_id": base_cluster,
                            "vendor_group": base_cluster,
                            "cluster_id": cluster_id,
                            "toolchain_tag": actual_tc,
                            "has_rich_header": c["has_rich_header"],
                            "linker_ver": c["linker_ver"],
                            "is_older_or_other_linker": is_older,
                            "v6_partition": v6_part,
                            "cell_weight": 1.0,
                            "v3_cohort": "v6_benign_2026",
                            "filename": c["filename"],
                            "staged_path": str(staged_bin),
                            "download_url": sp["url"],
                            "archive_sha256": sp["expected_sha256"],
                        })

            if new_rows:
                df_tmp = pd.concat([existing_df, pd.DataFrame(new_rows)], ignore_index=True) if not existing_df.empty else pd.DataFrame(new_rows)
                df_tmp = _rebalance_cv_folds(df_tmp)
                df_tmp.to_csv(MANIFEST_PATH, index=False)
            print(f"  [v6 Batch {min(start+batch_sz, len(specs))}/{len(specs)}] dl_ok={dl_ok} counts={counts} ({time.perf_counter()-t0:.1f}s)", flush=True)

        shutil.rmtree(DOWNLOAD_DIR, ignore_errors=True)
        df_new = pd.DataFrame(new_rows)
        df = pd.concat([existing_df, df_new], ignore_index=True) if not existing_df.empty else df_new
        if not df.empty:
            df = _rebalance_cv_folds(df)
            df.to_csv(MANIFEST_PATH, index=False)
        print(f"[v6 Staged Total] PEs={len(df)} | counts={counts} | splits={df['split'].value_counts().to_dict() if not df.empty else {}}")
        if args.download_only or not args.extract or df.empty:
            return

    # Hard disjointness check BEFORE extraction
    v5 = pd.read_csv(PROJECT_ROOT / "data_v3/manifests/protocol_splits_v5.csv")
    v5_shas = set(v5["sha256"].astype(str).str.lower())
    v5_vendors = set(v5["vendor_group"].dropna().astype(str).str.lower())
    cv_cids = set(df.loc[df["v6_partition"] == "v6_cv", "cluster_id"])
    ext_cids = set(df.loc[df["v6_partition"] == "external_test_v6", "cluster_id"])
    assert len(set(df["sha256"].str.lower()) & v5_shas) == 0, "SHA overlap with v5!"
    assert len(set(df["vendor_group"].str.lower()) & v5_vendors) == 0, "Vendor overlap with v5!"
    assert len(cv_cids & ext_cids) == 0, "Cluster overlap between v6_cv and external_test_v6!"

    # Extract uniform CFGs in WSL2 ext4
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
            if done_n % 25 == 0 or done_n == len(records):
                ok_c = sum(1 for r in results.values() if r["extraction_status"] == "SUCCESS")
                to_c = sum(1 for r in results.values() if r["extraction_status"] == "TIMEOUT")
                print(f"  [v6 Extract {done_n}/{len(records)}] SUCCESS={ok_c} TIMEOUT={to_c} ({time.perf_counter()-t0:.1f}s)", flush=True)
                pd.DataFrame([results[i] if i in results else records[i] for i in range(len(records))]).to_csv(MANIFEST_PATH, index=False)

    final_df = _rebalance_cv_folds(pd.DataFrame([results[i] for i in range(len(records))]))
    final_df.to_csv(MANIFEST_PATH, index=False)

    succ = final_df[final_df["extraction_status"] == "SUCCESS"]
    summary = {
        "n_staged": int(len(final_df)),
        "extraction_status": final_df["extraction_status"].value_counts().to_dict(),
        "n_success": int(len(succ)),
        "n_unique_vendors_success": int(succ["vendor_group"].nunique()),
        "partition_counts_success": succ["v6_partition"].value_counts().to_dict(),
        "arch_counts_success": succ["architecture"].value_counts().to_dict(),
        "toolchain_counts_success": succ["toolchain_tag"].value_counts().to_dict(),
        "older_or_other_linker_success": int(succ["is_older_or_other_linker"].sum()),
        "x64_third_party_non_gorust_success": int(((succ["architecture"] == "x64") & (~succ["toolchain_tag"].isin(["go_buildinfo", "rust_msvc", "rust_gnu"]))).sum()),
        "disjointness_checks": {
            "v5_sha_overlap": 0,
            "v5_vendor_overlap": 0,
            "v6_cv_vs_external_cluster_overlap": 0,
        },
    }
    summary_p = PROJECT_ROOT / "outputs_v5/v6_benign_collection_summary.json"
    summary_p.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
