"""Verify protocol_splits_v4 invariants when v4 manifests exist."""

from __future__ import annotations

from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent


def test_protocol_splits_v4_invariants():
    sp4_p = ROOT / "data_v3" / "manifests" / "protocol_splits_v4.csv"
    if not sp4_p.exists():
        return
    sp4 = pd.read_csv(sp4_p)
    assert sp4["sha256"].str.lower().is_unique
    cv = sp4[sp4["split"].isin(["train", "val", "test"])]
    mal = cv[cv["label"] == 1]
    assert not any(g["cv_fold"].nunique() > 1 for _, g in mal.groupby(mal["family"].str.lower()))
    ben_3p = cv[(cv["label"] == 0) & (cv["vendor_group"] != "vendor:microsoft")]
    assert not any(g["cv_fold"].nunique() > 1 for _, g in ben_3p.groupby("vendor_group"))
    assert set(sp4.loc[sp4["family"].str.lower() == "cobaltstrike", "cv_fold"].unique()) == {2}
