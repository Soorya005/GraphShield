"""
Phase 0 Light Checks (No Training)
==================================
1. OOF benign FPR by hooked_node_fraction quartile and by N (num_nodes) bin.
2. Toolchain tagger on surviving raw malware (data_v3/raw/malware) -> toolchain-by-label table.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
import sys
import warnings

import numpy as np
import pandas as pd
import pefile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OOF_CSV = PROJECT_ROOT / "outputs_v2" / "oof_v2_gnn_vs_baselines.csv"
STAGE1_DIR = PROJECT_ROOT / "data_v3" / "stage1_cache"
BENIGN_TAGS_CSV = PROJECT_ROOT / "data_v3" / "manifests" / "benign_toolchain_tags.csv"
MALWARE_RAW_DIR = PROJECT_ROOT / "data_v3" / "raw" / "malware"
MALWARE_TAGS_OUT = PROJECT_ROOT / "data_v3" / "manifests" / "malware_toolchain_tags.csv"
PHASE0_REPORT_OUT = PROJECT_ROOT / "outputs_v2" / "phase0_light_checks.txt"


def analyze_oof_hooked_and_n(oof_df: pd.DataFrame) -> str:
    ben = oof_df[oof_df["y_true"] == 0].copy()
    hook_fracs = []
    n_nodes_s1 = []
    for sha in ben["sha256"].str.lower():
        npz_p = STAGE1_DIR / f"{sha}.npz"
        if npz_p.exists():
            with np.load(npz_p) as z:
                sf = z["struct_feats"]
            hook_fracs.append(float(sf[:, 8].mean()) if len(sf) > 0 else 0.0)
            n_nodes_s1.append(int(sf.shape[0]))
        else:
            hook_fracs.append(np.nan)
            n_nodes_s1.append(np.nan)

    ben["hooked_frac"] = hook_fracs
    ben["n_s1"] = n_nodes_s1

    lines = []
    lines.append("=== 1. OOF Benign FPR by Hooked-Node Fraction & N Bin ===")
    lines.append(f"Total OOF benign: {len(ben)} | FP (y_pred==1): {int(ben['y_pred'].sum())} ({ben['y_pred'].mean()*100:.2f}%)")
    ben_no_msys = ben[ben["report_bucket"] != "MSYS2"].copy()
    lines.append(f"OOF benign excl. MSYS2: {len(ben_no_msys)} | FP: {int(ben_no_msys['y_pred'].sum())} ({ben_no_msys['y_pred'].mean()*100:.2f}%)")

    def _summarize_bins(df: pd.DataFrame, col: str, title: str, bins=None, q=None):
        lines.append(f"\n-- {title} (n={len(df)}) --")
        sub = df.dropna(subset=[col]).copy()
        if q is not None:
            sub["bin"] = pd.qcut(sub[col], q=q, duplicates="drop")
        else:
            sub["bin"] = pd.cut(sub[col], bins=bins, right=False)
        for b, g in sub.groupby("bin", observed=False):
            fp = int(g["y_pred"].sum())
            n = len(g)
            fpr = fp / n * 100.0 if n else 0.0
            lines.append(f"  {str(b):24s} | n={n:4d} | FP={fp:3d} | FPR={fpr:6.2f}%")

    _summarize_bins(ben, "hooked_frac", "All OOF Benign by hooked_node_fraction quartile", q=4)
    _summarize_bins(ben_no_msys, "hooked_frac", "OOF Benign (excl. MSYS2) by hooked_node_fraction quartile", q=4)

    for arch in ("x86", "x64"):
        sub_a = ben_no_msys[ben_no_msys["architecture"] == arch]
        _summarize_bins(sub_a, "hooked_frac", f"OOF Benign {arch} (excl. MSYS2) by hooked_node_fraction quartile", q=4)

    n_bins = [0, 50, 150, 400, 1000, 3000, 1000000]
    _summarize_bins(ben, "num_nodes", "All OOF Benign by num_nodes bin", bins=n_bins)
    _summarize_bins(ben_no_msys, "num_nodes", "OOF Benign (excl. MSYS2) by num_nodes bin", bins=n_bins)
    for arch in ("x86", "x64"):
        sub_a = ben_no_msys[ben_no_msys["architecture"] == arch]
        _summarize_bins(sub_a, "num_nodes", f"OOF Benign {arch} (excl. MSYS2) by num_nodes bin", bins=n_bins)

    return "\n".join(lines)


def _tag_pe_file(path: Path) -> dict:
    raw = path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest().lower()
    arch = "unknown"
    has_rich = False
    linker_ver = ""
    imports_msys2 = False

    try:
        pe = pefile.PE(data=raw, fast_load=True)
        m = pe.FILE_HEADER.Machine
        if m == 0x14C:
            arch = "x86"
        elif m == 0x8664:
            arch = "x64"
        else:
            arch = f"0x{m:x}"
        has_rich = getattr(pe, "RICH_HEADER", None) is not None
        if not has_rich:
            try:
                has_rich = bool(pe.parse_rich_header())
            except Exception:
                has_rich = False
        oh = pe.OPTIONAL_HEADER
        linker_ver = f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion}"
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode("utf-8", errors="ignore").lower()
                if "msys-2.0.dll" in dll:
                    imports_msys2 = True
                    break
        pe.close()
    except Exception:
        pass

    low = raw.lower()
    has_nsis_inno = bool(
        b"nullsoft" in low
        or b"nsis" in low
        or b"inno setup" in low
        or b"jr.inno" in low
    )
    has_go = bool(b"go buildinfo" in raw or b"\xff Go buildinf:" in raw or b"runtime.main" in raw)
    has_gcc = bool(
        b"mingw" in low
        or b"gcc: (" in low
        or b"libgcc_s" in low
        or b"cygwin" in low
        or b"msys-2.0.dll" in low
    )

    if imports_msys2:
        tag = "msys2_dll"
    elif has_go:
        tag = "go"
    elif has_nsis_inno:
        tag = "nsis_inno"
    elif has_gcc:
        tag = "gcc_mingw"
    elif has_rich:
        tag = "msvc_rich"
    else:
        tag = "other_no_rich"

    return {
        "sha256": sha,
        "family_dir": path.parent.name,
        "filename": path.name,
        "architecture": arch,
        "has_raw": True,
        "has_rich_header": has_rich,
        "linker_ver": linker_ver,
        "has_nsis_inno": has_nsis_inno,
        "has_go_buildinfo": has_go,
        "has_gcc_mingw": has_gcc,
        "imports_msys2_dll": imports_msys2,
        "toolchain_tag": tag,
    }


def analyze_raw_malware_toolchains(oof_df: pd.DataFrame) -> str:
    files = []
    for p in sorted(MALWARE_RAW_DIR.rglob("*")):
        if not p.is_file():
            continue
        if "_angr_rtdb" in str(p):
            continue
        files.append(p)

    rows = [_tag_pe_file(p) for p in files]
    mal_df = pd.DataFrame(rows).drop_duplicates(subset=["sha256"]).reset_index(drop=True)
    mal_df.to_csv(MALWARE_TAGS_OUT, index=False)

    ben_df = pd.read_csv(BENIGN_TAGS_CSV)
    ben_raw = ben_df[ben_df["has_raw"] == True].copy()

    lines = []
    lines.append("\n=== 2. Toolchain-by-Label Table (Surviving Raw Files) ===")
    lines.append(f"Surviving raw malware files scanned: {len(files)} (unique sha256: {len(mal_df)})")
    lines.append(f"Raw benign files in benign_toolchain_tags.csv: {len(ben_raw)}")

    mal_counts = mal_df["toolchain_tag"].value_counts()
    ben_counts = ben_raw["toolchain_tag"].value_counts()
    all_tags = sorted(set(mal_counts.index) | set(ben_counts.index))

    lines.append(f"\n  {'toolchain_tag':16s} | {'Benign Raw':>10s} | {'Malware Raw':>11s} | {'Malware %':>9s}")
    lines.append("  " + "-" * 56)
    for t in all_tags:
        bc = int(ben_counts.get(t, 0))
        mc = int(mal_counts.get(t, 0))
        mp = mc / len(mal_df) * 100.0 if len(mal_df) else 0.0
        lines.append(f"  {t:16s} | {bc:10d} | {mc:11d} | {mp:8.1f}%")

    lines.append(f"\n  has_rich_header=True  in raw malware: {int(mal_df['has_rich_header'].sum())}/{len(mal_df)} ({mal_df['has_rich_header'].mean()*100:.1f}%)")
    lines.append(f"  has_rich_header=True  in raw benign : {int(ben_raw['has_rich_header'].sum())}/{len(ben_raw)} ({ben_raw['has_rich_header'].mean()*100:.1f}%)")

    # Intersect with OOF evaluated malware
    oof_mal = oof_df[oof_df["y_true"] == 1].copy()
    oof_mal["sha_l"] = oof_mal["sha256"].str.lower()
    merged = oof_mal.merge(mal_df, left_on="sha_l", right_on="sha256", how="inner")
    lines.append(f"\n  Surviving raw malware in OOF v2 evaluated set: {len(merged)}/{len(oof_mal)}")
    if len(merged):
        for t, g in merged.groupby("toolchain_tag"):
            tpr = g["y_pred"].mean() * 100.0
            lines.append(f"    OOF Malware {t:16s} | n={len(g):3d} | TPR@0.5={tpr:6.2f}%")

    return "\n".join(lines)


def main():
    oof_df = pd.read_csv(OOF_CSV)
    sec1 = analyze_oof_hooked_and_n(oof_df)
    sec2 = analyze_raw_malware_toolchains(oof_df)
    report = sec1 + "\n" + sec2 + "\n"
    PHASE0_REPORT_OUT.write_text(report, encoding="utf-8")
    print(report)
    print(f"[Saved] {MALWARE_TAGS_OUT}")
    print(f"[Saved] {PHASE0_REPORT_OUT}")


if __name__ == "__main__":
    main()
