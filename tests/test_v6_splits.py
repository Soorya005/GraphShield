"""Disjointness and schema tests for protocol_splits_v6.csv."""
from pathlib import Path

from scripts.build_protocol_splits_v6 import VALID_STATUSES, _norm_fam, build_v6_splits


def test_build_v6_splits_disjointness_and_external_isolation():
    df = build_v6_splits(Path("data_v3/manifests"))
    ok = df[df["extraction_status"].isin(VALID_STATUSES)]

    cv_ok = ok[ok["split"].isin(["train", "val", "test"])]
    ext_ok = ok[ok["split"] == "external_test_v6"]
    assert len(cv_ok) == 2841 + 172 + 93
    assert len(ext_ok) == 62 + 77  # 1 zero-node v6_benign EXE reclassified EMPTY_CFG
    assert (ext_ok["cv_fold"] == -1).all()

    assert set(cv_ok["sha256"]).isdisjoint(set(ext_ok["sha256"]))
    cv_mal_fams = set(cv_ok.loc[cv_ok["label"] == 1, "family"].map(_norm_fam))
    ext_mal_fams = set(ext_ok.loc[ext_ok["label"] == 1, "family"].map(_norm_fam))
    assert cv_mal_fams.isdisjoint(ext_mal_fams)

    cv_ben_v = set(cv_ok.loc[(cv_ok["label"] == 0) & (cv_ok["vendor_group"] != "vendor:microsoft"), "vendor_group"].astype(str).str.lower())
    ext_ben_v = set(ext_ok.loc[ext_ok["label"] == 0, "vendor_group"].astype(str).str.lower())
    assert cv_ben_v.isdisjoint(ext_ben_v)
