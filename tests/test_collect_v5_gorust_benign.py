"""Unit tests for v5 Go/Rust Scoop spec discovery and quarantine checks."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pandas as pd

from scripts.collect_v5_gorust_benign import discover_gorust_specs, rebalance_cv_folds


def test_discover_gorust_specs_filters_locked_and_installers(tmp_path: Path):
    zpath = tmp_path / "scoop_main_master.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("Main-master/bucket/ripgrep.json", json.dumps({
            "version": "14.0",
            "url": "https://example.com/ripgrep-14.0-x86_64-pc-windows-msvc.zip",
            "hash": "a" * 64,
        }))
        zf.writestr("Main-master/bucket/diskus.json", json.dumps({
            "version": "0.9",
            "architecture": {
                "64bit": {"url": "https://example.com/diskus-x86_64-pc-windows-msvc.zip", "hash": "b" * 64}
            },
        }))
        zf.writestr("Main-master/bucket/gotool.json", json.dumps({
            "version": "1.2",
            "description": "Fast CLI written in Go",
            "url": "https://example.com/gotool_1.2_windows_amd64.zip",
            "hash": "c" * 64,
        }))
        zf.writestr("Main-master/bucket/installer.json", json.dumps({
            "version": "1.0",
            "url": "https://example.com/setup_windows_amd64.exe",
            "hash": "d" * 64,
        }))
    specs = discover_gorust_specs(
        locked_vendors={"vendor:scoop_other"},
        existing_vendors=set(),
        scoop_cache_dir=tmp_path,
    )
    apps = {s["app"]: s["lang_hint"] for s in specs}
    assert "ripgrep" not in apps  # locked in cv4.EXCLUDED_APPS
    assert "installer" not in apps  # raw .exe installer skipped
    assert apps["diskus"] == "rust"
    assert apps["gotool"] == "go"

    rust_specs = discover_gorust_specs(set(), set(), scoop_cache_dir=tmp_path, rust_only=True)
    assert {s["app"] for s in rust_specs} == {"diskus"}


def test_rebalance_cv_folds_keeps_vendors_disjoint_and_spreads_success():
    rows = [
        {"vendor_group": f"v_go_{i}", "toolchain_tag": "go_buildinfo", "extraction_status": "SUCCESS"} for i in range(10)
    ] + [
        {"vendor_group": f"v_rust_{i}", "toolchain_tag": "rust_msvc", "extraction_status": "SUCCESS"} for i in range(10)
    ]
    out = rebalance_cv_folds(pd.DataFrame(rows))
    assert not any(g["cv_fold"].nunique() > 1 for _, g in out.groupby("vendor_group"))
    assert set(out["split"].unique()) == {"train", "val", "test"}
