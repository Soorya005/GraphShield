"""
scripts/run_upx_benign_test_v2.py
=================================
UPX-Packed Benign Test on ~100 held-out benign PEs:
- Copies held-out benign PEs into /tmp/upx_test/ only (NEVER touches originals).
- Runs `upx -9` -> checks StaticPEInspector / WebAnalysisPipeline PACKED abstain rate.
- Runs `upx -d` -> reports how many unpack cleanly + byte parity + GraphShield score parity vs originals.
- Copies 2 truly UPX-packed benign binaries to outputs_v2/demo_upx_samples/ as PACKED demo picks.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import random
import shutil
import subprocess
import sys
import time
from typing import Dict, List

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.models.abstention import StaticPEInspector
from src.web.config import WebAppConfig
from src.web.pipeline import WebAnalysisPipeline

SEED = 42
WIN_RAW_BENIGN = Path("/mnt/c/Users/SOORYA/projects/major project/malware/data_v3/raw/benign")
WIN_OUT_V2 = Path("/mnt/c/Users/SOORYA/projects/major project/malware/outputs_v2")


def _find_holdout_raw_files(n_target: int = 100) -> List[tuple[str, Path]]:
    splits = pd.read_csv(PROJECT_ROOT / "data_v3" / "manifests" / "protocol_splits_v2.csv")
    splits["sha"] = splits["sha256"].str.lower()
    ho_shas = set(splits.loc[splits["split"].isin(["holdout_x64_benign_fpr", "holdout_v2_third_party"]), "sha"])

    raw_dir = WIN_RAW_BENIGN if WIN_RAW_BENIGN.exists() else (PROJECT_ROOT / "data_v3" / "raw" / "benign")
    sha_to_path: Dict[str, Path] = {}
    for p in sorted(raw_dir.rglob("*")):
        if not p.is_file():
            continue
        stem = p.stem.lower()
        if len(stem) == 64 and stem in ho_shas:
            sha_to_path[stem] = p

    # Sample up to n_target deterministic
    keys = sorted(sha_to_path)
    random.Random(SEED).shuffle(keys)
    # Pre-filter small/medium (< 5 MB) unlocked non-packed PEs so UPX + angr run smoothly
    picked: List[tuple[str, Path]] = []
    for k in keys:
        p = sha_to_path[k]
        try:
            if p.stat().st_size > 5 * 1024 * 1024:
                continue
            pe = StaticPEInspector.inspect_pe(str(p))
            if pe.get("is_pe") and not pe.get("is_packed") and not pe.get("is_dotnet") and not pe.get("is_dll") and pe.get("arch_key") in ("x86", "x64"):
                picked.append((k, p))
                if len(picked) >= n_target:
                    break
        except Exception:
            continue
    return picked


def main():
    t0 = time.perf_counter()
    cfg = WebAppConfig.load()
    pipe = WebAnalysisPipeline(cfg)

    out_dir = WIN_OUT_V2 if WIN_OUT_V2.exists() else (PROJECT_ROOT / "outputs_v2")
    demo_upx_dir = out_dir / "demo_upx_samples"
    demo_upx_dir.mkdir(parents=True, exist_ok=True)

    # Load frozen v2 holdout predictions for original score comparison
    ho_preds = pd.concat([
        pd.read_csv(out_dir / "canonical_holdout_x64_predictions_v3.csv"),
        pd.read_csv(out_dir / "canonical_holdout_v2_third_party_predictions_v3.csv"),
    ], ignore_index=True)
    ho_preds["sha"] = ho_preds["sha256"].str.lower()
    orig_map = ho_preds.set_index("sha").to_dict(orient="index")

    work = Path("/tmp/upx_test")
    if work.exists():
        shutil.rmtree(work)
    (work / "orig").mkdir(parents=True)
    (work / "packed").mkdir(parents=True)
    (work / "unpacked").mkdir(parents=True)

    cands = _find_holdout_raw_files(100)
    print(f"Selected {len(cands)} clean holdout benign PEs for UPX test", flush=True)

    rows = []
    saved_demos = 0
    for i, (sha, src_p) in enumerate(cands, 1):
        orig_copy = work / "orig" / f"{sha}.exe"
        pack_copy = work / "packed" / f"{sha}.exe"
        unpack_copy = work / "unpacked" / f"{sha}.exe"
        shutil.copy2(src_p, orig_copy)
        orig_sha = hashlib.sha256(orig_copy.read_bytes()).hexdigest().lower()

        # Pack with upx -9 into /tmp/upx_test/packed/ only
        pr = subprocess.run(["upx", "-9", "-o", str(pack_copy), str(orig_copy)], capture_output=True, text=True)
        pack_ok = pr.returncode == 0 and pack_copy.exists()

        pack_code = None
        pack_reason = None
        unpack_ok = False
        byte_exact = False
        unp_decision = None
        unp_verdict = None
        unp_prob = None
        unp_logit = None
        orig_rec = orig_map.get(sha, {})
        orig_prob = orig_rec.get("y_prob")
        orig_logit = orig_rec.get("raw_logit_diff")
        orig_pred = orig_rec.get("y_pred")

        if pack_ok:
            res_p = pipe.analyze_binary(str(pack_copy), arm="reduced")
            pack_code = res_p.abstention_code if res_p.is_abstention else f"PRED_{res_p.verdict}"
            pack_reason = (res_p.pe_info or {}).get("packed_reason")

            # Save 2 truly UPX-packed binaries for demo use
            if res_p.abstention_code == "PACKED" and saved_demos < 2 and pack_copy.stat().st_size < 1_000_000:
                saved_demos += 1
                shutil.copy2(pack_copy, demo_upx_dir / f"upx_packed_demo_{saved_demos}.exe")

            # Unpack with upx -d
            ur = subprocess.run(["upx", "-d", "-o", str(unpack_copy), str(pack_copy)], capture_output=True, text=True)
            unpack_ok = ur.returncode == 0 and unpack_copy.exists()
            if unpack_ok:
                unp_sha = hashlib.sha256(unpack_copy.read_bytes()).hexdigest().lower()
                byte_exact = (unp_sha == orig_sha)
                res_u = pipe.analyze_binary(str(unpack_copy), arm="reduced")
                unp_decision = res_u.decision
                unp_verdict = res_u.verdict if not res_u.is_abstention else res_u.abstention_code
                unp_prob = res_u.probability_malware
                unp_logit = res_u.delta_z

        rows.append({
            "sha256": sha,
            "pack_ok": pack_ok,
            "pack_upx_stderr": "" if pack_ok else (pr.stderr or pr.stdout).strip()[:120],
            "pack_outcome": pack_code,
            "packed_reason": pack_reason,
            "unpack_ok": unpack_ok,
            "byte_exact_after_upx_d": byte_exact,
            "unp_decision": unp_decision,
            "unp_verdict": unp_verdict,
            "unp_prob": unp_prob,
            "unp_logit": unp_logit,
            "orig_prob": orig_prob,
            "orig_logit": orig_logit,
            "orig_pred": orig_pred,
        })
        if i % 20 == 0 or i == len(cands):
            print(f"  [UPX Test] {i}/{len(cands)} done ({time.perf_counter()-t0:.1f}s)", flush=True)

    df = pd.DataFrame(rows)
    df.to_csv(out_dir / "upx_benign_test_v2.csv", index=False)

    packed_df = df[df["pack_ok"]]
    unpacked_df = df[df["unpack_ok"]]
    pred_unp = unpacked_df[unpacked_df["unp_decision"] == "PREDICTED"].copy()
    valid_cmp = pred_unp.dropna(subset=["orig_logit", "unp_logit"])

    summary = {
        "n_candidates": len(df),
        "n_upx_packed_ok": int(packed_df.shape[0]),
        "packed_outcomes": packed_df["pack_outcome"].value_counts().to_dict(),
        "packed_static_abstain_rate": round(float((packed_df["pack_outcome"] == "PACKED").mean()), 4) if len(packed_df) else 0.0,
        "n_unpacked_cleanly": int(unpacked_df.shape[0]),
        "n_byte_exact_after_upx_d": int(unpacked_df["byte_exact_after_upx_d"].sum()),
        "unpacked_outcomes": unpacked_df["unp_verdict"].value_counts().to_dict(),
        "n_parity_compared": len(valid_cmp),
        "mean_abs_prob_diff_vs_orig": round(float((valid_cmp["orig_prob"] - valid_cmp["unp_prob"]).abs().mean()), 4) if len(valid_cmp) else None,
        "mean_abs_logit_diff_vs_orig": round(float((valid_cmp["orig_logit"] - valid_cmp["unp_logit"]).abs().mean()), 4) if len(valid_cmp) else None,
        "max_abs_logit_diff_vs_orig": round(float((valid_cmp["orig_logit"] - valid_cmp["unp_logit"]).abs().max()), 4) if len(valid_cmp) else None,
        "saved_demo_upx_files": sorted(p.name for p in demo_upx_dir.glob("*.exe")),
        "elapsed_s": round(time.perf_counter() - t0, 1),
    }
    (out_dir / "upx_benign_test_v2_report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    shutil.rmtree(work, ignore_errors=True)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
