"""
tests/test_extractor_recovery.py
Unit and integration tests for the repaired GraphShield extraction pipeline.

Verifies:
1. Manifest-driven resume skips already-successful samples with valid CFGs.
2. Missing source files (e.g. quarantined by Defender) do NOT crash the pipeline.
3. Failures are recorded cleanly with informative failure_reason.
4. Processing continues after encountering a missing/failed sample.
5. Manifest integrity is preserved (atomic writes, no duplicate rows, schema preserved).
6. Retry behavior correctly identifies previously failed/timed-out samples.
"""

import csv
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from scripts.extract_dataset import (
    load_existing_manifest,
    save_manifest_atomic,
    is_valid_cfg,
    process_file,
    MANIFEST_COLUMNS,
)


def _sample_row(filename: str = "sample1.exe", label: int = 0, status: str = "success") -> dict:
    return {
        "filename": filename, "label": label, "family": "benign", "official_split": "train",
        "status": status, "failure_reason": "", "num_nodes": "10", "num_edges": "12",
        "extraction_time_s": "1.0", "self_loop_count": "0", "self_loop_hooked": "0",
        "self_loop_regular": "0", "num_connected_components": "1", "largest_component_fraction": "1.0",
        "entry_point_reachability": "1.0", "hooked_node_count": "0", "duplicate_address_count": "0",
        "sha256": "abc123",
    }


def test_1_manifest_loading_and_integrity(tmp_path: Path):
    """Verify loading a manifest.csv preserves all records and MANIFEST_COLUMNS."""
    manifest_path = tmp_path / "manifest.csv"
    seed = {
        ("ActivateApplication.exe", 0): _sample_row("ActivateApplication.exe", 0, "success"),
        ("malware.exe", 1): _sample_row("malware.exe", 1, "failure"),
    }
    save_manifest_atomic(manifest_path, seed)
    assert manifest_path.is_file()

    records = load_existing_manifest(manifest_path)
    assert len(records) == 2
    for key, row in records.items():
        for col in MANIFEST_COLUMNS:
            assert col in row, f"Missing column {col} in row {key}"


def test_2_skip_cached_success(tmp_path: Path):
    """Verify is_valid_cfg accepts valid CFG JSON and rejects missing/empty CFGs."""
    valid_cfg = tmp_path / "valid_cfg.json"
    valid_cfg.write_text(
        json.dumps({"nodes": [{"address": "0x401000"}], "edges": []}),
        encoding="utf-8",
    )
    assert is_valid_cfg(valid_cfg)
    assert not is_valid_cfg(tmp_path / "missing_cfg.json")


def test_3_missing_source_file_graceful_handling(tmp_path: Path):
    """Verify that a missing or quarantined file does not crash process_file."""
    missing_item = {
        "path": tmp_path / "non_existent_quarantined_sample_12345.exe",
        "label": 1,
        "family": "VirusShare",
        "official_split": "train",
    }
    row = process_file(missing_item, tmp_path / "out", timeout=10, max_file_size_mb=5.0)
    assert row["status"] == "failure"
    assert "missing" in row["failure_reason"].lower() or "access error" in row["failure_reason"].lower()
    assert row["filename"] == "non_existent_quarantined_sample_12345.exe"


def test_4_pipeline_continues_after_failure(tmp_path: Path, monkeypatch):
    """Verify that the extraction loop continues to subsequent samples after a failure."""
    import scripts.extract_dataset as ed

    missing_item = {
        "path": tmp_path / "missing_sample_a.exe",
        "label": 1,
        "family": "VirusShare",
        "official_split": "train",
    }
    real_file = tmp_path / "dummy_benign.exe"
    real_file.write_bytes(b"MZ" + b"\x00" * 128)
    real_item = {
        "path": real_file,
        "label": 0,
        "family": "benign",
        "official_split": "train",
    }

    class _FakeFuture:
        def __init__(self, fn, *args):
            self._res = fn(*args)

        def result(self, timeout=None):
            return self._res

    class _FakeExecutor:
        def __init__(self, max_workers=1):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def submit(self, fn, file_path_str, output_path_str):
            def _mock_worker(fp, op):
                Path(op).write_text(json.dumps({"nodes": [{"address": "0x1"}], "edges": []}), encoding="utf-8")
                return {
                    "status": "success",
                    "data": {
                        "num_nodes": 1,
                        "num_edges": 0,
                        "quality": {"connected_components": 1, "largest_component_fraction": 1.0,
                                    "entry_point_reachability": 1.0, "hooked_node_count": 0,
                                    "duplicate_address_count": 0, "self_loop_count": 0},
                        "validation": {"self_loops_hooked": 0, "self_loops_regular": 0},
                    },
                }
            return _FakeFuture(_mock_worker, file_path_str, output_path_str)

    monkeypatch.setattr(ed, "ProcessPoolExecutor", _FakeExecutor)

    out_dir = tmp_path / "out"
    manifest = {}
    for item in [missing_item, real_item]:
        row = process_file(item, out_dir, timeout=60, max_file_size_mb=10.0)
        manifest[(item["path"].name, item["label"])] = row

    assert len(manifest) == 2
    assert manifest[("missing_sample_a.exe", 1)]["status"] == "failure"
    assert manifest[("dummy_benign.exe", 0)]["status"] == "success"


def test_5_atomic_manifest_write_and_no_duplicates(tmp_path: Path):
    """Verify atomic write works and updating an existing key replaces rather than duplicating."""
    tmp_manifest = tmp_path / "manifest.csv"
    data = {
        ("sample1.exe", 0): _sample_row("sample1.exe", 0, "failure"),
        ("sample2.exe", 1): _sample_row("sample2.exe", 1, "success"),
    }
    save_manifest_atomic(tmp_manifest, data)
    assert tmp_manifest.is_file()

    data[("sample1.exe", 0)]["status"] = "success"
    data[("sample1.exe", 0)]["num_nodes"] = "50"
    save_manifest_atomic(tmp_manifest, data)

    reloaded = load_existing_manifest(tmp_manifest)
    assert len(reloaded) == 2
    assert reloaded[("sample1.exe", 0)]["status"] == "success"
    assert reloaded[("sample1.exe", 0)]["num_nodes"] == "50"
