"""Unit tests for collect_dataset_benign_v4 vendor filtering and fold grouping."""

from __future__ import annotations

from scripts.collect_dataset_benign_v4 import infer_dataset_vendor


def test_infer_dataset_vendor_exclusions_and_suites():
    ho_exes = {"atbroker.exe", "csgo.exe", "cat.exe", "7z.exe"}
    ho_kw = {"gnu", "oracle", "curl"}

    assert infer_dataset_vendor("atbroker.exe", "microsoft corporation", "", ho_exes, ho_kw) is None
    assert infer_dataset_vendor("csgo.exe", "", "", ho_exes, ho_kw) is None
    assert infer_dataset_vendor("cat.exe", "", "", ho_exes, ho_kw) is None
    assert infer_dataset_vendor("blur.exe", "gimp development team gnu", "", ho_exes, ho_kw) is None
    assert infer_dataset_vendor("oldms.exe", "microsoft corporation", "", ho_exes, ho_kw) is None
    assert infer_dataset_vendor("vbox.exe", "oracle corporation", "", ho_exes, ho_kw) is None

    assert infer_dataset_vendor("h5diff.exe", "", "", ho_exes, ho_kw) == "vendor:ds_hdf5"
    assert infer_dataset_vendor("tsql.exe", "", "", ho_exes, ho_kw) == "vendor:ds_freetds"
    assert infer_dataset_vendor("httpd.exe", "apache software foundation", "", ho_exes, ho_kw) == "vendor:ds_apache"
    assert infer_dataset_vendor("customtool.exe", "", "", ho_exes, ho_kw) == "vendor:ds_app_customtool"
