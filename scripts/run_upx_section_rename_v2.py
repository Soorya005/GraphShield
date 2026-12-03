"""
scripts/run_upx_section_rename_v2.py
====================================
Item 2 Gate Robustness:
Packs ~10 held-out benign PEs with `upx -9` into /tmp/upx_rename_test/,
renames UPX0/UPX1/UPX2 section headers in the PE section table to benign-looking
names (.text/.data/.rdata or .sec0/.sec1/.sec2), and checks whether
StaticPEInspector's entropy-based fallback still triggers PACKED.
"""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Dict

import pandas as pd
import pefile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.models.abstention import StaticPEInspector

WIN_RAW_BENIGN = Path("/mnt/c/Users/SOORYA/projects/major project/malware/data_v3/raw/benign")
WIN_OUT_V2 = Path("/mnt/c/Users/SOORYA/projects/major project/malware/outputs_v2")


def _rename_upx_sections(src_pe: Path, dst_pe: Path) -> list[str]:
    pe = pefile.PE(str(src_pe), fast_load=True)
    raw = bytearray(src_pe.read_bytes())
    renamed = []
    replacements = [b".text\x00\x00\x00", b".rdata\x00\x00", b".data\x00\x00\x00", b".pdata\x00\x00"]
    idx = 0
    for sec in pe.sections:
        name = sec.Name.decode(errors="ignore").rstrip("\x00")
        if "upx" in name.lower():
            off = sec.__file_offset__
            new_b = replacements[idx % len(replacements)]
            raw[off : off + 8] = new_b
            renamed.append(f"{name}->{new_b.decode().rstrip(chr(0))}")
            idx += 1
    pe.close()
    dst_pe.write_bytes(bytes(raw))
    return renamed


def main():
    t0 = time.perf_counter()
    out_dir = WIN_OUT_V2 if WIN_OUT_V2.exists() else (PROJECT_ROOT / "outputs_v2")
    raw_dir = WIN_RAW_BENIGN if WIN_RAW_BENIGN.exists() else (PROJECT_ROOT / "data_v3" / "raw" / "benign")

    upx_df = pd.read_csv(out_dir / "upx_benign_test_v2.csv")
    packed_ok = upx_df[upx_df["pack_ok"] == True].copy()
    # Pick both upx2 cases + 8 upx1 cases (= 10 total)
    upx2_rows = packed_ok[packed_ok["packed_reason"].astype(str).str.contains("upx2")].head(2)
    upx1_rows = packed_ok[~packed_ok["sha256"].isin(upx2_rows["sha256"])].head(10 - len(upx2_rows))
    sample_df = pd.concat([upx2_rows, upx1_rows], ignore_index=True)

    target_shas = set(sample_df["sha256"].str.lower())
    sha_to_path: Dict[str, Path] = {}
    for p in sorted(raw_dir.rglob("*")):
        if p.is_file() and p.stem.lower() in target_shas:
            sha_to_path[p.stem.lower()] = p

    work = Path("/tmp/upx_rename_test")
    if work.exists():
        shutil.rmtree(work)
    (work / "orig").mkdir(parents=True)
    (work / "packed").mkdir(parents=True)
    (work / "renamed").mkdir(parents=True)

    rows = []
    for rec in sample_df.itertuples(index=False):
        sha = str(rec.sha256).lower()
        orig_p = work / "orig" / f"{sha}.exe"
        pack_p = work / "packed" / f"{sha}.exe"
        ren_p = work / "renamed" / f"{sha}.exe"
        shutil.copy2(sha_to_path[sha], orig_p)

        pr = subprocess.run(["upx", "-9", "-o", str(pack_p), str(orig_p)], capture_output=True, text=True)
        assert pr.returncode == 0 and pack_p.exists(), f"UPX pack failed on {sha}"

        before = StaticPEInspector.inspect_pe(str(pack_p))
        renamed_map = _rename_upx_sections(pack_p, ren_p)
        after = StaticPEInspector.inspect_pe(str(ren_p))

        rows.append({
            "sha256": sha,
            "before_is_packed": bool(before.get("is_packed")),
            "before_reason": before.get("packed_reason"),
            "before_max_sec_ent": before.get("max_section_entropy"),
            "renamed_sections": ";".join(renamed_map),
            "after_is_packed": bool(after.get("is_packed")),
            "after_reason": after.get("packed_reason"),
            "after_max_sec_ent": after.get("max_section_entropy"),
        })

    shutil.rmtree(work, ignore_errors=True)
    df = pd.DataFrame(rows)
    df.to_csv(out_dir / "upx_section_rename_v2.csv", index=False)

    summary = {
        "n_tested": len(df),
        "before_packed_count": int(df["before_is_packed"].sum()),
        "after_packed_count": int(df["after_is_packed"].sum()),
        "after_reasons": df["after_reason"].fillna("entropy_fallback_only").value_counts().to_dict(),
        "elapsed_s": round(time.perf_counter() - t0, 2),
    }
    (out_dir / "upx_section_rename_v2_report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
