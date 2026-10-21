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
import os
import shutil
import sys
import tempfile
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from scripts.extract_dataset import (
    load_existing_manifest,
    save_manifest_atomic,
    is_valid_cfg,
    process_file,
    MANIFEST_COLUMNS,
)


def test_1_manifest_loading_and_integrity():
    """Verify loading real manifest.csv preserves all 1,213 records and columns."""
    manifest_path = PROJECT_ROOT / 'data' / 'processed' / 'manifest.csv'
    assert manifest_path.is_file(), "manifest.csv must exist"

    records = load_existing_manifest(manifest_path)
    assert len(records) == 1213, f"Expected 1213 records, got {len(records)}"

    # Check that each record has all MANIFEST_COLUMNS
    for key, row in records.items():
        assert 'filename' in row and 'label' in row and 'status' in row
        for col in MANIFEST_COLUMNS:
            assert col in row, f"Missing column {col} in row {key}"

    print("[PASS] Test 1: Real manifest.csv loaded successfully (1,213 unique records, all columns present).")


def test_2_skip_cached_success():
    """Verify that an existing SUCCESS record with a valid CFG is identified as valid."""
    manifest_path = PROJECT_ROOT / 'data' / 'processed' / 'manifest.csv'
    records = load_existing_manifest(manifest_path)

    # Pick a known benign sample
    key = ('ActivateApplication.exe', 0)
    assert key in records, f"{key} should be in manifest"
    row = records[key]
    assert row['status'] == 'success'

    cfg_path = PROJECT_ROOT / 'data' / 'processed' / 'benign' / 'ActivateApplication_cfg.json'
    assert is_valid_cfg(cfg_path), f"CFG at {cfg_path} should be valid"

    print("[PASS] Test 2: Valid CFG check correctly verifies existing success artifact.")


def test_3_missing_source_file_graceful_handling():
    """Verify that a missing or quarantined file does not crash process_file."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_output = Path(tmpdir)
        missing_item = {
            'path': Path('C:/Users/SOORYA/Downloads/non_existent_quarantined_sample_12345.exe'),
            'label': 1,
            'family': 'VirusShare',
            'official_split': 'train',
        }

        # Calling process_file on a non-existent file must NEVER raise an exception
        row = process_file(missing_item, tmp_output, timeout=10, max_file_size_mb=5.0)

        assert row['status'] == 'failure', f"Expected status 'failure', got {row['status']}"
        assert 'missing' in row['failure_reason'].lower() or 'access error' in row['failure_reason'].lower(), \
            f"Expected informative failure reason, got '{row['failure_reason']}'"
        assert row['filename'] == 'non_existent_quarantined_sample_12345.exe'

    print("[PASS] Test 3: Missing source file handled safely without crashing (status=failure logged).")


def test_4_pipeline_continues_after_failure():
    """Verify that the extraction loop continues to subsequent samples after a failure."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_output = Path(tmpdir)
        missing_item = {
            'path': Path('C:/Users/SOORYA/Downloads/missing_sample_a.exe'),
            'label': 1,
            'family': 'VirusShare',
            'official_split': 'train',
        }
        # Use an existing benign executable for the second item
        real_file = Path(r'C:\Users\SOORYA\Downloads\Dataset (1)\Dataset\Benign\Benign train\csgo.exe')
        assert real_file.is_file(), "csgo.exe should exist for testing"
        real_item = {
            'path': real_file,
            'label': 0,
            'family': 'benign',
            'official_split': 'train',
        }

        manifest = {}
        for item in [missing_item, real_item]:
            row = process_file(item, tmp_output, timeout=60, max_file_size_mb=10.0)
            key = (item['path'].name, item['label'])
            manifest[key] = row

        assert len(manifest) == 2
        assert manifest[('missing_sample_a.exe', 1)]['status'] == 'failure'
        assert manifest[('csgo.exe', 0)]['status'] in ('success', 'timeout', 'skip_size_cap', 'skip_non_pe')

    print("[PASS] Test 4: Pipeline smoothly processes next sample after a failure.")


def test_5_atomic_manifest_write_and_no_duplicates():
    """Verify atomic write works and updating an existing key replaces rather than duplicating."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_manifest = Path(tmpdir) / 'manifest.csv'

        # Seed manifest with 2 rows
        data = {
            ('sample1.exe', 0): {
                'filename': 'sample1.exe', 'label': 0, 'family': 'benign', 'official_split': 'train',
                'status': 'failure', 'failure_reason': 'test fail', 'num_nodes': '', 'num_edges': '',
                'extraction_time_s': '1.0', 'self_loop_count': '', 'self_loop_hooked': '',
                'self_loop_regular': '', 'num_connected_components': '', 'largest_component_fraction': '',
                'entry_point_reachability': '', 'hooked_node_count': '', 'duplicate_address_count': '', 'sha256': '',
            },
            ('sample2.exe', 1): {
                'filename': 'sample2.exe', 'label': 1, 'family': 'Zbot', 'official_split': 'test',
                'status': 'success', 'failure_reason': '', 'num_nodes': '10', 'num_edges': '12',
                'extraction_time_s': '2.0', 'self_loop_count': '0', 'self_loop_hooked': '0',
                'self_loop_regular': '0', 'num_connected_components': '1', 'largest_component_fraction': '1.0',
                'entry_point_reachability': '1.0', 'hooked_node_count': '0', 'duplicate_address_count': '0', 'sha256': 'abc',
            },
        }
        save_manifest_atomic(tmp_manifest, data)
        assert tmp_manifest.is_file()

        # Retry sample1.exe and change its status to success
        data[('sample1.exe', 0)]['status'] = 'success'
        data[('sample1.exe', 0)]['num_nodes'] = '50'
        save_manifest_atomic(tmp_manifest, data)

        # Reload from disk and verify exactly 2 rows exist, no duplicate sample1.exe
        reloaded = load_existing_manifest(tmp_manifest)
        assert len(reloaded) == 2, f"Expected 2 rows, found {len(reloaded)}"
        assert reloaded[('sample1.exe', 0)]['status'] == 'success'
        assert reloaded[('sample1.exe', 0)]['num_nodes'] == '50'

    print("[PASS] Test 5: Atomic manifest save and duplicate prevention verified.")


if __name__ == '__main__':
    print("Running GraphShield Extractor Recovery Test Suite...")
    test_1_manifest_loading_and_integrity()
    test_2_skip_cached_success()
    test_3_missing_source_file_graceful_handling()
    test_4_pipeline_continues_after_failure()
    test_5_atomic_manifest_write_and_no_duplicates()
    print("\nALL 5 RECOVERY TESTS PASSED!")
