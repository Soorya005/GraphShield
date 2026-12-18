"""Unit checks for frozen v6 external_test_v6 deterministic assignment rules."""
from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from scripts.collect_v6_benign import _linker_is_older_or_other, assign_v6_split


def test_frozen_v6_split_assignment_is_deterministic_and_pins_msys2():
    assert assign_v6_split("suite:msys2_git_cygwin") == "v6_cv"

    sample_vendors = [f"vendor:scoop_app_{i}" for i in range(200)]
    first = [assign_v6_split(v) for v in sample_vendors]
    second = [assign_v6_split(v) for v in sample_vendors]
    assert first == second
    assert set(first) == {"v6_cv", "external_test_v6"}
    ext_share = sum(1 for s in first if s == "external_test_v6") / len(first)
    assert 0.20 <= ext_share <= 0.40

    assert _linker_is_older_or_other("12.0") is True
    assert _linker_is_older_or_other("2.40") is True
    assert _linker_is_older_or_other("") is True
    assert _linker_is_older_or_other("14.39") is False
