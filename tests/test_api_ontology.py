"""Unit tests for the normalized 18-bucket Win32 API capability ontology."""

from __future__ import annotations

import numpy as np

from src.features.api_ontology import (
    BUCKET_TO_IDX,
    GRAPH_API_DIM,
    NUM_API_BUCKETS,
    extract_cfg_api_features,
    map_api_to_bucket,
    normalize_api_name,
)


def test_normalize_strips_era_suffixes_and_drops_crt():
    assert NUM_API_BUCKETS == 18
    assert GRAPH_API_DIM == 19
    assert normalize_api_name("CreateFileA") == normalize_api_name("CreateFileW")
    assert normalize_api_name("RegOpenKeyExA") == normalize_api_name("RegOpenKeyExW")
    assert normalize_api_name("WriteFile") == "writefile"
    assert normalize_api_name("ZwWriteVirtualMemory") == normalize_api_name("NtWriteVirtualMemory")

    for crt_sym in (
        "_initterm", "__fastfail", "memset", "SetUnhandledExceptionFilter",
        "QueryPerformanceCounter", "GetSystemTimeAsFileTime", "EnterCriticalSection",
        "??0exception@@QAE@XZ", "UnresolvableCallTarget", "Ordinal_12",
        "IsDebuggerPresent", "TerminateProcess", "GetModuleHandleW", "_Sleep@4",
    ):
        assert map_api_to_bucket(crt_sym) is None


def test_functional_bucket_mapping_and_feature_extraction():
    assert map_api_to_bucket("WriteProcessMemory") == BUCKET_TO_IDX["proc_inject"]
    assert map_api_to_bucket("VirtualAlloc") == BUCKET_TO_IDX["mem_virtual"]
    assert map_api_to_bucket("InternetOpenW") == BUCKET_TO_IDX["net_http"]
    assert map_api_to_bucket("CheckRemoteDebuggerPresent") == BUCKET_TO_IDX["evasion_debug"]
    assert map_api_to_bucket("GetStdHandle") == BUCKET_TO_IDX["cli_console"]

    nodes = [
        {"is_hooked": False, "function_name": "main"},
        {"is_hooked": True, "function_name": "WriteProcessMemory"},
        {"is_hooked": True, "function_name": "__fastfail"},
        {"is_hooked": True, "function_name": "SetWaitableTimer"},
        {"is_hooked": True, "function_name": "GetStdHandle"},
    ]
    h_idx, b_ids, gvec = extract_cfg_api_features(nodes)
    assert h_idx.tolist() == [1, 4]
    assert b_ids.tolist() == [BUCKET_TO_IDX["proc_inject"], BUCKET_TO_IDX["cli_console"]]
    assert gvec.shape == (GRAPH_API_DIM,)
    assert np.isclose(gvec[BUCKET_TO_IDX["proc_inject"]], 1.0)
    assert np.isclose(gvec[BUCKET_TO_IDX["cli_console"]], 1.0)
    assert gvec[GRAPH_API_DIM - 1] > 0.0
