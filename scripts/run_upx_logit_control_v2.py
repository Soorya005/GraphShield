"""
scripts/run_upx_logit_control_v2.py
===================================
Item 1 Logit-Shift Control:
Scores the 96 ORIGINAL (pre-UPX) holdout benign files (pack_ok == True in
outputs_v2/upx_benign_test_v2.csv) through WebAnalysisPipeline(arm="reduced")
and compares with:
  (a) frozen holdout CSV predictions (canonical_holdout_*.csv) -> pipeline-path delta
  (b) upx -d unpacked predictions (upx_benign_test_v2.csv)    -> upx -d rebuild delta
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import sys
import time
from typing import Dict

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.web.config import WebAppConfig
from src.web.pipeline import WebAnalysisPipeline

WIN_RAW_BENIGN = Path("/mnt/c/Users/SOORYA/projects/major project/malware/data_v3/raw/benign")
WIN_OUT_V2 = Path("/mnt/c/Users/SOORYA/projects/major project/malware/outputs_v2")


def _stats(df: pd.DataFrame, col_a_logit: str, col_b_logit: str, col_a_prob: str, col_b_prob: str) -> Dict[str, object]:
    sub = df.dropna(subset=[col_a_logit, col_b_logit, col_a_prob, col_b_prob]).copy()
    if len(sub) == 0:
        return {"n": 0}
    dl = sub[col_b_logit] - sub[col_a_logit]
    dp = sub[col_b_prob] - sub[col_a_prob]
    return {
        "n": int(len(sub)),
        "corr_logit": round(float(sub[col_a_logit].corr(sub[col_b_logit])), 4),
        "corr_prob": round(float(sub[col_a_prob].corr(sub[col_b_prob])), 4),
        "mean_abs_logit_diff": round(float(dl.abs().mean()), 4),
        "median_abs_logit_diff": round(float(dl.abs().median()), 4),
        "max_abs_logit_diff": round(float(dl.abs().max()), 4),
        "signed_mean_logit_diff": round(float(dl.mean()), 4),
        "mean_abs_prob_diff": round(float(dp.abs().mean()), 4),
        "median_abs_prob_diff": round(float(dp.abs().median()), 4),
        "binary_match_p05": int(((sub[col_a_prob] >= 0.5) == (sub[col_b_prob] >= 0.5)).sum()),
    }


def main():
    t0 = time.perf_counter()
    out_dir = WIN_OUT_V2 if WIN_OUT_V2.exists() else (PROJECT_ROOT / "outputs_v2")
    raw_dir = WIN_RAW_BENIGN if WIN_RAW_BENIGN.exists() else (PROJECT_ROOT / "data_v3" / "raw" / "benign")

    upx_df = pd.read_csv(out_dir / "upx_benign_test_v2.csv")
    upx_96 = upx_df[upx_df["pack_ok"] == True].copy()
    target_shas = set(upx_96["sha256"].str.lower())

    sha_to_path: Dict[str, Path] = {}
    for p in sorted(raw_dir.rglob("*")):
        if not p.is_file():
            continue
        stem = p.stem.lower()
        if len(stem) == 64 and stem in target_shas:
            sha_to_path[stem] = p

    assert len(sha_to_path) == len(upx_96), f"Expected {len(upx_96)} raw files, found {len(sha_to_path)}"

    cfg = WebAppConfig.load()
    pipe = WebAnalysisPipeline(cfg)

    work = Path("/tmp/upx_control_orig")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)

    rows = []
    for i, rec in enumerate(upx_96.itertuples(index=False), 1):
        sha = str(rec.sha256).lower()
        src_p = sha_to_path[sha]
        tmp_p = work / f"{sha}.exe"
        shutil.copy2(src_p, tmp_p)
        actual_sha = hashlib.sha256(tmp_p.read_bytes()).hexdigest().lower()
        assert actual_sha == sha, f"SHA mismatch for {src_p}: {actual_sha} != {sha}"

        res = pipe.analyze_binary(str(tmp_p), arm="reduced")
        pipe_verdict = res.verdict if not res.is_abstention else res.abstention_code
        rows.append({
            "sha256": sha,
            "orig_pipe_decision": res.decision,
            "orig_pipe_verdict": pipe_verdict,
            "orig_pipe_prob": res.probability_malware,
            "orig_pipe_logit": res.delta_z,
            "orig_pipe_nodes": (res.graph_metrics or {}).get("num_nodes", 0),
            "orig_pipe_edges": (res.graph_metrics or {}).get("num_edges", 0),
            "orig_pipe_angr_s": res.angr_time_s,
            "orig_csv_prob": rec.orig_prob,
            "orig_csv_logit": rec.orig_logit,
            "orig_csv_pred": rec.orig_pred,
            "unp_pipe_decision": rec.unp_decision,
            "unp_pipe_verdict": rec.unp_verdict,
            "unp_pipe_prob": rec.unp_prob,
            "unp_pipe_logit": rec.unp_logit,
        })
        if i % 20 == 0 or i == len(upx_96):
            print(f"  [Logit Control] {i}/{len(upx_96)} done ({time.perf_counter()-t0:.1f}s)", flush=True)

    shutil.rmtree(work, ignore_errors=True)
    df = pd.DataFrame(rows)
    df.to_csv(out_dir / "upx_logit_control_v2.csv", index=False)

    summary = {
        "n_targets": len(df),
        "orig_pipe_outcomes": df["orig_pipe_verdict"].value_counts().to_dict(),
        "pipeline_path_delta_orig_pipe_vs_orig_csv": _stats(
            df, "orig_csv_logit", "orig_pipe_logit", "orig_csv_prob", "orig_pipe_prob"
        ),
        "upx_rebuild_delta_unp_pipe_vs_orig_pipe": _stats(
            df, "orig_pipe_logit", "unp_pipe_logit", "orig_pipe_prob", "unp_pipe_prob"
        ),
        "total_delta_unp_pipe_vs_orig_csv": _stats(
            df, "orig_csv_logit", "unp_pipe_logit", "orig_csv_prob", "unp_pipe_prob"
        ),
        "elapsed_s": round(time.perf_counter() - t0, 1),
    }
    (out_dir / "upx_logit_control_v2_report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
