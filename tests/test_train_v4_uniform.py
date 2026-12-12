"""Unit tests for v4 uniform training quarantine and MS OS capping."""

from __future__ import annotations

import pandas as pd

from scripts.train_v4_uniform import _assert_v4_protocol_and_quarantine, cap_ms_os_recs


def test_cap_ms_os_recs_balances_arch_and_keeps_3p_and_malware():
    recs = (
        [{"sha256": f"os_x86_{i}", "label": 0, "architecture": "x86", "report_bucket": "OS"} for i in range(20)]
        + [{"sha256": f"os_x64_{i}", "label": 0, "architecture": "x64", "report_bucket": "OS"} for i in range(20)]
        + [{"sha256": f"ms3p_{i}", "label": 0, "architecture": "x64", "report_bucket": "MS_3P"} for i in range(10)]
        + [{"sha256": f"ds_{i}", "label": 0, "architecture": "x86", "report_bucket": "V4_DATASET_BENIGN_CV"} for i in range(15)]
        + [{"sha256": f"mal_{i}", "label": 1, "architecture": "x64", "report_bucket": "OTHER"} for i in range(12)]
    )
    out = cap_ms_os_recs(recs, cap=10, seed=42)
    os_kept = [r for r in out if r["report_bucket"] == "OS"]
    assert len(os_kept) == 10
    assert sum(1 for r in os_kept if r["architecture"] == "x86") == 5
    assert sum(1 for r in os_kept if r["architecture"] == "x64") == 5
    assert sum(1 for r in out if r["report_bucket"] == "MS_3P") == 10
    assert sum(1 for r in out if r["report_bucket"] == "V4_DATASET_BENIGN_CV") == 15
    assert sum(1 for r in out if r["label"] == 1) == 12


def test_assert_v4_protocol_and_quarantine_passes_on_manifest():
    from pathlib import Path

    sp4_p = Path(__file__).resolve().parent.parent / "data_v3" / "manifests" / "protocol_splits_v4.csv"
    if not sp4_p.exists():
        return
    df = pd.read_csv(sp4_p)
    df["sha256"] = df["sha256"].str.lower()
    valid = _assert_v4_protocol_and_quarantine(df)
    assert len(valid) >= 3166
