"""Sanity tests for scripts/eval_v3_protocol.py and frozen v3 evaluation outputs."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from scripts.eval_v3_protocol import clopper_pearson, linker_bucket, select_tau_val, size_bin

ROOT = Path(__file__).resolve().parent.parent


def test_select_tau_val_and_helpers():
    val_df = pd.DataFrame({
        "y_true": [0, 0, 0, 0, 1, 1, 1, 1],
        "y_prob": [0.1, 0.2, 0.3, 0.4, 0.7, 0.8, 0.85, 0.9],
    })
    taus = select_tau_val(val_df)
    assert 0.4 < taus["tau_val_bacc"] <= 0.7
    assert taus["tau_val_fpr1"] <= 0.7

    lo, hi = clopper_pearson(0, 10)
    assert lo == 0.0 and 0.25 < hi < 0.35
    assert linker_bucket("14.38") == "14.x"
    assert linker_bucket("6.0") == "older_or_other"
    assert linker_bucket("unknown") == "unknown"
    assert size_bin(1000) == "<=1000" and size_bin(1001) == "1001-5000" and size_bin(25000) == ">20000"


def test_v3_eval_summary_consistency():
    summary_p = ROOT / "outputs_v3" / "v3_protocol_evaluation_summary.json"
    if not summary_p.exists():
        return
    data = json.loads(summary_p.read_text(encoding="utf-8"))
    assert data["seeds"] == [43, 44, 45]
    assert data["standard_oof_metrics"]["oof_overall@p05"]["n"] == 2079
    assert data["criterion_2"]["oof_non_cs_go_mingw"]["status"].startswith("Inconclusive")
    assert data["linker_stratified_oof"]["unknown_count_per_seed"] == 1
