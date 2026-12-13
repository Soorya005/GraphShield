"""Verify protocol_splits_v5 invariants (zero multi-fold normalized families, pure Fold-2 CS)."""

from __future__ import annotations

from pathlib import Path

import pandas as pd

from scripts.build_protocol_splits_v5 import VALID_STATUSES, _norm_fam

ROOT = Path(__file__).resolve().parent.parent


def test_protocol_splits_v5_invariants():
    sp5_p = ROOT / "data_v3" / "manifests" / "protocol_splits_v5.csv"
    if not sp5_p.exists():
        return
    sp5 = pd.read_csv(sp5_p)
    assert sp5["sha256"].str.lower().is_unique

    ok = sp5[sp5["extraction_status"].isin(VALID_STATUSES)]
    cv = ok[ok["split"].isin(["train", "val", "test"])]
    mal = cv[cv["label"] == 1]
    assert not any(g["cv_fold"].nunique() > 1 for _, g in mal.groupby(mal["family"].map(_norm_fam)))

    ben_3p = cv[(cv["label"] == 0) & (cv["vendor_group"] != "vendor:microsoft")]
    assert not any(g["cv_fold"].nunique() > 1 for _, g in ben_3p.groupby("vendor_group"))

    cs_ok = ok[ok["family"].map(_norm_fam) == "cobaltstrike"]
    assert set(cs_ok["cv_fold"].unique()) == {2}
    assert len(cs_ok) == 119
