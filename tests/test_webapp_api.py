"""
Automated verification for GraphShield Web Application API.
Tests all endpoints, demo sample classifications, .NET abstention, and OOD warnings.
"""

import json
import os
import socket
import urllib.parse
import urllib.request
import pytest

BASE_URL = "http://127.0.0.1:8000"


def is_server_running(host: str = "127.0.0.1", port: int = 8000) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


pytestmark = [
    pytest.mark.webapp,
    pytest.mark.skipif(not is_server_running(), reason="Webapp server not running on port 8000"),
]


def test_health():
    url = f"{BASE_URL}/api/health"
    with urllib.request.urlopen(url) as res:
        data = json.loads(res.read())
        assert data["status"] == "healthy"
        assert "reduced_arm" in data["loaded_models"]
        assert data.get("ensemble_sizes", {}).get("reduced_arm") == 3
        print("PASS: /api/health")


def test_samples_and_analysis():
    url = f"{BASE_URL}/api/samples"
    with urllib.request.urlopen(url) as res:
        samples = json.loads(res.read())
        assert len(samples) > 0
        print(f"PASS: /api/samples ({len(samples)} demo binaries loaded)")

    for s in samples:
        s_id = s["id"]
        post_data = urllib.parse.urlencode({"sample_id": s_id, "arm": "reduced"}).encode()
        req = urllib.request.Request(f"{BASE_URL}/api/analyze", data=post_data)
        with urllib.request.urlopen(req) as res:
            res_data = json.loads(res.read())
            dec = res_data["decision"]
            ver = res_data["verdict"]
            abst = res_data["abstention_code"]
            warns = len(res_data["warnings"])
            nodes = res_data["graph_metrics"]["num_nodes"]
            print(f"  -> Sample [{s_id:12s}] Decision: {dec:10s} | Verdict: {str(ver):8s} | Abstention: {str(abst):15s} | Nodes: {nodes:6d} | Warns: {warns}")

            if s_id == "addinprocess":
                assert dec == "ABSTAINED"
                assert abst in ("DOTNET", "MANAGED_DOTNET")
                print("     [OK] Verified: Managed .NET cleanly abstained via PE header check.")
            elif s_id == "upx_packed_demo":
                assert dec == "ABSTAINED"
                assert abst == "PACKED"
                print("     [OK] Verified: Truly UPX-packed sample cleanly abstained as PACKED.")
            elif dec == "PREDICTED":
                assert res_data.get("scan_id")
                assert len(res_data.get("top_attended_blocks", [])) > 0
                assert "hotspot" in res_data.get("cfg_graph", {})
                nid = res_data["top_attended_blocks"][0]["node_id"]
                with urllib.request.urlopen(f"{BASE_URL}/api/block/{res_data['scan_id']}/{nid}") as bres:
                    bdata = json.loads(bres.read())
                    assert bdata["node_id"] == nid
                    assert "mnemonics" in bdata


def test_non_pe_source_upload():
    """Verify that uploading a C source code file cleanly abstains as UNSUPPORTED_FORMAT."""
    boundary = "----WebKitFormBoundary7MA4YWxkTrZu0gW"
    lines = [
        f"--{boundary}",
        'Content-Disposition: form-data; name="file"; filename="pass 2.c"',
        "Content-Type: text/x-csrc",
        "",
        '#include <stdio.h>\nint main() { printf("Pass 2 Assembler Lab\\n"); return 0; }',
        f"--{boundary}",
        'Content-Disposition: form-data; name="arm"',
        "",
        "original",
        f"--{boundary}--",
        "",
    ]
    body = "\r\n".join(lines).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE_URL}/api/analyze",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    with urllib.request.urlopen(req) as res:
        data = json.loads(res.read())
        print(f"  -> Upload [pass 2.c] Decision: {data['decision']} | Abstention: {data['abstention_code']}")
        print(f"     Reason: {data['abstention_reason']}")
        assert data["decision"] == "ABSTAINED"
        assert data["abstention_code"] == "UNSUPPORTED_FORMAT"
        assert data["is_abstention"] is True
        assert data["pe_info"]["is_pe"] is False
        print("     [OK] Verified: C source code cleanly rejected with UNSUPPORTED_FORMAT abstention.")


def test_live_exe_upload():
    """Verify that uploading a compiled PE executable extracts real CFG on the fly via angr."""
    exe_path = "tests/fixtures/pass_2.exe"
    if not os.path.exists(exe_path):
        print("     [SKIP] pass_2.exe not compiled, skipping live CFG test.")
        return

    with open(exe_path, "rb") as fh:
        exe_bytes = fh.read()

    boundary = "----WebKitFormBoundary7MA4YWxkTrZu0gW"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="pass_2.exe"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8") + exe_bytes + (
        f"\r\n--{boundary}\r\n"
        f'Content-Disposition: form-data; name="arm"\r\n\r\n'
        f"reduced\r\n--{boundary}--\r\n"
    ).encode("utf-8")

    req = urllib.request.Request(
        f"{BASE_URL}/api/analyze",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    with urllib.request.urlopen(req) as res:
        data = json.loads(res.read())
        nodes = data["graph_metrics"]["num_nodes"]
        edges = data["graph_metrics"]["num_edges"]
        print(f"  -> Upload [pass_2.exe] Decision: {data['decision']} | Verdict: {data['verdict']} | Nodes: {nodes} | Edges: {edges}")
        print(f"     Warnings: {data['warnings']}")
        assert data["decision"] == "PREDICTED"
        assert nodes > 500  # Real extracted CFG!
        assert edges > 500
        print(f"     [OK] Verified: pass_2.exe disassembled live on-the-fly with angr ({nodes} nodes, {edges} edges)!")


def test_gnn_explainer_api():
    """Verify that /api/explain computes and validates GNNExplainer feature attribution & CFG subgraphs."""
    post_data = urllib.parse.urlencode({"sample_id": "tcpview", "arm": "reduced"}).encode()
    req = urllib.request.Request(f"{BASE_URL}/api/explain", data=post_data)
    with urllib.request.urlopen(req) as res:
        data = json.loads(res.read())
        print(f"PASS: /api/explain for tcpview")
        print(f"  -> Prediction: {data['prediction_label']} (confidence: {data['target_confidence']*100:.1f}%)")
        print(f"  -> Structural Attribution: {data['feature_breakdown']['structural_pct']}% | Token Attribution: {data['feature_breakdown']['token_pct']}%")
        print(f"  -> Subgraph Nodes: {len(data['subgraph_nodes'])} | Subgraph Edges: {len(data['subgraph_edges'])}")
        print(f"  -> Fidelity+ Score: {data['fidelity_score']} | Runtime: {data['elapsed_time_s']}s")

        assert len(data["subgraph_nodes"]) > 0
        assert len(data["subgraph_edges"]) > 0
        assert abs(data["feature_breakdown"]["structural_pct"] + data["feature_breakdown"]["token_pct"] - 100.0) < 0.2
        assert len(data["feature_breakdown"]["top_features"]) >= 3

        # Requirement C check
        first_node = data["subgraph_nodes"][0]
        assert "address_hex" in first_node
        assert "mnemonics" in first_node
        assert first_node["pcc_status"] in ("Preserved", "Compressed")
        assert "pcc_protection_rule" in first_node
        print(f"  -> Sample Node [{first_node['address_hex']}]: PCC={first_node['pcc_status']} ({first_node['pcc_protection_rule']}), Degree(in={first_node['in_degree']}, out={first_node['out_degree']})")
        if first_node["mnemonics"]:
            print(f"     Disassembly: {first_node['mnemonics'][:2]}")


if __name__ == "__main__":
    print("Testing GraphShield Web Service...")
    test_health()
    test_samples_and_analysis()
    test_non_pe_source_upload()
    test_live_exe_upload()
    test_gnn_explainer_api()
    print("ALL WEB APP API TESTS PASSED!")

