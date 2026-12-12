"""Unit tests for v4 benign expansion discovery/safety helpers."""

from __future__ import annotations

from scripts.collect_v4_benign_expansion import EXCLUDED_APPS, _is_supported_url, _parse_sha256


def test_parse_sha256_and_exclusions():
    h = "a" * 64
    assert _parse_sha256(f"sha256:{h.upper()}") == h
    assert _parse_sha256(["bad"]) is None
    assert _is_supported_url("https://example.com/tool-win64.zip#/dl.zip")
    assert not _is_supported_url("https://example.com/tool.msi")
    for locked in ("putty", "ffmpeg", "upx", "nmap", "sysinternals", "diffutils"):
        assert locked in EXCLUDED_APPS
