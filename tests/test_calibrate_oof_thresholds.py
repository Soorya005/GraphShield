"""Unit tests for OOF-only threshold calibration and 3-zone triage parity."""

from __future__ import annotations

import pandas as pd
import pytest

from scripts.calibrate_oof_thresholds import (
    _load_oof_pooled,
    eval_triage_df,
    fit_thresholds_from_oof,
    triage_zone,
)
from src.web.bundle import VersionedBundle


def test_fit_thresholds_from_oof_bounds_and_order():
    rows = []
    for arch, offset in (("x86", 0.0), ("x64", 0.5)):
        for i in range(100):
            rows.append({"architecture": arch, "y_true": 0, "raw_logit_diff": -3.0 + i * 0.06 + offset})
            rows.append({"architecture": arch, "y_true": 1, "raw_logit_diff": -2.0 + i * 0.08 - offset})
    df = pd.DataFrame(rows)
    thr = fit_thresholds_from_oof(df, mal_fnr=0.05, ben_fpr=0.02)
    for arch in ("x86", "x64"):
        assert thr[arch]["low"] <= 0.0
        assert thr[arch]["high"] >= 0.0
        assert thr[arch]["low"] < thr[arch]["high"]


def test_triage_zone_matches_bundle_and_eval_counts():
    thr = {"x86": {"low": -1.3534, "high": 2.7996}, "x64": {"low": -3.0552, "high": 2.9423}}
    bundle = VersionedBundle(version="test", model=None, scaler=None, svd=None, hasher=None, thresholds_by_arch=thr)  # type: ignore[arg-type]

    for dz, arch, tag in [
        (-2.0, "x86", None),
        (-2.0, "x86", "go_buildinfo"),
        (0.5, "x86", None),
        (3.2, "x86", "gcc_mingw"),
        (-3.5, "x64", "msvc_rich"),
        (3.0, "x64", None),
    ]:
        expected, _ = bundle.triage_from_logits(dz, arch, toolchain_tag=tag)
        assert triage_zone(dz, arch, thr, toolchain_tag=tag) == expected

    df = pd.DataFrame([
        {"y_true": 0, "architecture": "x86", "mean_dz": -2.0, "toolchain_tag": None},
        {"y_true": 0, "architecture": "x86", "mean_dz": 0.1, "toolchain_tag": None},
        {"y_true": 0, "architecture": "x86", "mean_dz": 3.0, "toolchain_tag": None},
        {"y_true": 1, "architecture": "x64", "mean_dz": -4.0, "toolchain_tag": None},
        {"y_true": 1, "architecture": "x64", "mean_dz": 3.5, "toolchain_tag": None},
    ])
    m = eval_triage_df(df, thr)
    assert (m["benign_count"], m["review_count"], m["malware_count"]) == (2, 1, 2)
    assert m["review_rate"] == 0.2
    assert m["accepted_fpr"] == 0.5
    assert m["accepted_tpr"] == 0.5


def test_load_oof_pooled_rejects_quarantined_leak(tmp_path):
    splits = pd.DataFrame([
        {"sha256": "deadbeef", "split": "sealed_benign"},
        {"sha256": "cafebabe", "split": "train"},
    ])
    for s in (43, 44, 45):
        pd.DataFrame([{"sha256": "deadbeef", "y_true": 0, "architecture": "x86", "raw_logit_diff": -1.0}]).to_csv(
            tmp_path / f"oof_predictions_v3_seed{s}.csv", index=False
        )
    with pytest.raises(AssertionError, match="Quarantined SHA"):
        _load_oof_pooled(tmp_path, splits)
