"""
GraphShield — Expanded External Cohort Evaluation (Frozen Models & Threshold)
=============================================================================

Expands the out-of-distribution evaluation using:
  1. Fresh, independently sourced native Windows system binaries (Benign)
  2. Diverse native PE malware families from security research archives (Malware)

Evaluation Protocol:
  - Checkpoints: FROZEN (original_best.pt, reduced_best.pt)
  - Threshold: FROZEN at 0.500 (strictly zero threshold tuning or training)
  - Execution mode: PURE STATIC ANALYSIS (angr CFGFast, auto_load_libs=False)
  - PCC reduction: Cycle-safe, jumpkind-safe chain contraction
  - All extracted CFGs exported to outputs/expanded_external_eval/cfgs/
"""

import csv
import io
import json
import os
import shutil
import sys
import tempfile
import time
import zipfile
from datetime import datetime
from pathlib import Path

# Add project root
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
try:
    sys.stdout.reconfigure(line_buffering=True)
    sys.stderr.reconfigure(line_buffering=True)
except Exception:
    pass

import joblib
import numpy as np
import requests
import torch
import torch.nn.functional as F

from src.cfg.extractor import extract_cfg
from src.cfg.reducer import compress_cfg
from src.features.cfg_parser import load_cfg
from src.features.extractor import extract_features
from src.features.fit_svd import _make_vectorizer
from src.models.graphsage import MalwareGraphSAGE

# ── Paths ────────────────────────────────────────────────────────
CKPT_DIR = PROJECT_ROOT / "outputs" / "local_run_phase5"
SVD_PATH = PROJECT_ROOT / "data" / "processed" / "svd_transform.joblib"
OUTPUT_DIR = PROJECT_ROOT / "outputs" / "expanded_external_eval"
QUARANTINE_DIR = OUTPUT_DIR / "quarantine"
CFG_DIR = OUTPUT_DIR / "cfgs"
RESULTS_DIR = OUTPUT_DIR / "results"

FROZEN_THRESHOLD = 0.500

# ═══════════════════════════════════════════════════════════════════
# INDEPENDENT SAMPLE SUITE
# ═══════════════════════════════════════════════════════════════════

INDEPENDENT_BENIGN_BINARIES = [
    (r"C:\Windows\System32\ping.exe", "ping.exe", "ICMP Network utility"),
    (r"C:\Windows\System32\ipconfig.exe", "ipconfig.exe", "TCP/IP Network configuration"),
    (r"C:\Windows\System32\tracert.exe", "tracert.exe", "Network route tracer"),
    (r"C:\Windows\System32\chkdsk.exe", "chkdsk.exe", "NTFS disk checking utility"),
    (r"C:\Windows\System32\robocopy.exe", "robocopy.exe", "Robust file copy utility"),
    (r"C:\Windows\System32\whoami.exe", "whoami.exe", "Security identity tool"),
    (r"C:\Windows\System32\systeminfo.exe", "systeminfo.exe", "System hardware/OS query"),
    (r"C:\Windows\System32\nslookup.exe", "nslookup.exe", "DNS query diagnostic tool"),
    (r"C:\Windows\System32\attrib.exe", "attrib.exe", "File attribute manager"),
    (r"C:\Windows\System32\hostname.exe", "hostname.exe", "Hostname display tool"),
]

INDEPENDENT_MALWARE_SAMPLES = [
    {
        "name": "Stuxnet_Duqu",
        "family": "Trojan.Duqu_Stuxnet",
        "url": "https://raw.githubusercontent.com/ytisf/theZoo/master/malware/Binaries/TrojanWin32.Duqu.Stuxnet/TrojanWin32.Duqu.Stuxnet.zip",
        "member_filter": "win32.exe",
        "description": "Duqu / Stuxnet related ICS payload",
    },
    {
        "name": "Destover_SonySigned",
        "family": "Trojan.Destover",
        "url": "https://raw.githubusercontent.com/ytisf/theZoo/master/malware/Binaries/Trojan.Destover-SonySigned/Trojan.Destover-SonySigned.zip",
        "member_filter": "signed.exe",
        "description": "Sony Pictures wiper/backdoor trojan",
    },
    {
        "name": "Petrwrap",
        "family": "Ransomware.Petrwrap",
        "url": "https://raw.githubusercontent.com/ytisf/theZoo/master/malware/Binaries/Ransomware.Petrwrap/Ransomware.Petrwrap.zip",
        "member_filter": "027cc450ef5f8c5f653329641ec1fed9.exe",
        "description": "Petrwrap / GoldenEye ransomware payload",
    },
    {
        "name": "Locky",
        "family": "Ransomware.Locky",
        "url": "https://raw.githubusercontent.com/ytisf/theZoo/master/malware/Binaries/Ransomware.Locky/Ransomware.Locky.zip",
        "member_filter": "Locky",
        "description": "Locky ransomware banking affiliate payload",
    },
    {
        "name": "Stabuniq",
        "family": "Trojan.Stabuniq",
        "url": "https://raw.githubusercontent.com/ytisf/theZoo/master/malware/Binaries/Trojan.Stabuniq/Trojan.Stabuniq.zip",
        "member_filter": "stabuniq",
        "description": "Stabuniq / KINS banking trojan dropper",
    },
]


def log(msg: str) -> None:
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def load_models():
    """Load both trained GraphSAGE checkpoints (CPU only)."""
    orig_path = CKPT_DIR / "original" / "original_best.pt"
    red_path = CKPT_DIR / "reduced" / "reduced_best.pt"

    orig_model = MalwareGraphSAGE(in_channels=44, hidden_channels=64, num_classes=2)
    orig_ckpt = torch.load(str(orig_path), map_location="cpu", weights_only=False)
    orig_model.load_state_dict(orig_ckpt["model_state"])
    orig_model.eval()

    red_model = MalwareGraphSAGE(in_channels=44, hidden_channels=64, num_classes=2)
    red_ckpt = torch.load(str(red_path), map_location="cpu", weights_only=False)
    red_model.load_state_dict(red_ckpt["model_state"])
    red_model.eval()

    svd = joblib.load(str(SVD_PATH))
    vectorizer = _make_vectorizer()

    return orig_model, red_model, vectorizer, svd


def run_inference(model, x, edge_index_tuples):
    t0 = time.perf_counter()
    x_t = torch.from_numpy(x).float()
    if len(edge_index_tuples) > 0:
        ei = torch.tensor(edge_index_tuples, dtype=torch.long).t().contiguous()
    else:
        ei = torch.zeros((2, 0), dtype=torch.long)
    batch = torch.zeros(x_t.size(0), dtype=torch.long)

    with torch.no_grad():
        logits = model(x_t, ei, batch)
        probs = F.softmax(logits, dim=1)[0]

    latency = (time.perf_counter() - t0) * 1000
    p_mal = float(probs[1])
    pred = 1 if p_mal >= FROZEN_THRESHOLD else 0
    return pred, p_mal, float(probs[0]), latency


def download_sample(info: dict):
    dest = QUARANTINE_DIR / f"{info['name']}.exe"
    if dest.exists() and dest.stat().st_size > 0:
        log(f"  [cached] {info['name']}")
        return str(dest)

    try:
        log(f"  Downloading {info['name']} from {info['url']}...")
        resp = requests.get(info["url"], timeout=60)
        if resp.status_code != 200:
            log(f"  FAIL HTTP status {resp.status_code}")
            return None

        zdata = io.BytesIO(resp.content)
        with zipfile.ZipFile(zdata) as zf:
            pattern = info.get("member_filter", "").lower()
            target = None
            for name in zf.namelist():
                if pattern in name.lower():
                    target = name
                    break
            if not target:
                for name in zf.namelist():
                    if name.endswith(".exe") or name.endswith(".bin"):
                        target = name
                        break
            if not target:
                names = [n for n in zf.namelist() if not n.endswith("/")]
                if names:
                    target = names[0]

            if target:
                data = zf.read(target, pwd=b"infected")
                dest.write_bytes(data)
                log(f"  OK Extracted {target} -> {dest.name} ({len(data):,} bytes)")
                return str(dest)
        return None
    except Exception as e:
        log(f"  FAIL Download error: {e}")
        return None


def safe_extract_cfg(pe_path: str, save_path: Path):
    try:
        save_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_data = extract_cfg(str(pe_path), str(save_path))
        if cfg_data and len(cfg_data.get("nodes", [])) > 0:
            return cfg_data
        return None
    except Exception as e:
        log(f"    CFG extraction failed: {e}")
        return None


def build_features(cfg_data, vectorizer, svd):
    try:
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as f:
            json.dump(cfg_data, f)
            tmp_path = f.name

        try:
            graph = load_cfg(tmp_path)
            if graph.is_empty:
                return None, None, 0, 0
            x = extract_features(graph, vectorizer, svd)
            edge_tuples = graph.edge_index
            return x, edge_tuples, x.shape[0], len(edge_tuples)
        finally:
            os.unlink(tmp_path)
    except Exception as e:
        log(f"    Feature extraction failed: {e}")
        return None, None, 0, 0


def main():
    log("=" * 70)
    log("GraphShield — Expanded External Cohort Evaluation")
    log("  Checkpoints: FROZEN (original_best.pt, reduced_best.pt)")
    log(f"  Threshold:   FROZEN at {FROZEN_THRESHOLD:.3f}")
    log("  Mode:        PURE STATIC DISASSEMBLY (Zero binary execution)")
    log("=" * 70)

    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    CFG_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    log("\n[1/3] Loading frozen checkpoints & fitted SVD...")
    orig_model, red_model, vectorizer, svd = load_models()
    log("  OK Models & SVD loaded")

    # Collect samples
    all_samples = []
    log("\n[2/3] Collecting independent evaluation samples...")
    for path, name, desc in INDEPENDENT_BENIGN_BINARIES:
        if os.path.exists(path):
            all_samples.append({
                "path": path,
                "name": name,
                "true_label": 0,
                "family": "benign",
                "source": "Windows System32 (Clean)",
                "description": desc,
            })
            log(f"  [benign] {name}")

    for info in INDEPENDENT_MALWARE_SAMPLES:
        p = download_sample(info)
        if p:
            all_samples.append({
                "path": p,
                "name": f"{info['name']}.exe",
                "true_label": 1,
                "family": info["family"],
                "source": "Security Research Archive",
                "description": info["description"],
            })

    n_benign = sum(1 for s in all_samples if s["true_label"] == 0)
    n_malware = sum(1 for s in all_samples if s["true_label"] == 1)
    log(f"  Total samples: {len(all_samples)} ({n_benign} benign, {n_malware} malware)")

    # Run inference
    log("\n[3/3] Running CFG extraction + dual-arm inference...")
    results = []
    success = 0
    failures = 0

    for i, sample in enumerate(all_samples, 1):
        name = sample["name"]
        stem = Path(name).stem
        log(f"\n  [{i}/{len(all_samples)}] {name} ({sample['family']})")

        orig_cfg_path = CFG_DIR / f"{stem}_orig_cfg.json"
        t_cfg = time.perf_counter()
        cfg_data = safe_extract_cfg(sample["path"], orig_cfg_path)
        cfg_time = (time.perf_counter() - t_cfg) * 1000

        if cfg_data is None:
            log(f"    FAIL CFG extraction failed — skipping")
            failures += 1
            results.append({
                "name": name, "family": sample["family"],
                "true_label": sample["true_label"],
                "status": "FAILED",
                "reason": "CFG extraction failed",
            })
            continue

        orig_nodes = len(cfg_data.get("nodes", []))
        orig_edges = len(cfg_data.get("edges", []))

        # PCC reduction
        t_pcc = time.perf_counter()
        try:
            reduced_cfg = compress_cfg(cfg_data)
        except Exception as e:
            log(f"    WARN PCC compression failed: {e}")
            reduced_cfg = cfg_data
        pcc_time = (time.perf_counter() - t_pcc) * 1000

        red_nodes = len(reduced_cfg.get("nodes", []))
        red_edges = len(reduced_cfg.get("edges", []))
        node_red_pct = ((orig_nodes - red_nodes) / orig_nodes * 100) if orig_nodes > 0 else 0
        edge_red_pct = ((orig_edges - red_edges) / orig_edges * 100) if orig_edges > 0 else 0

        red_cfg_path = CFG_DIR / f"{stem}_reduced_cfg.json"
        with open(red_cfg_path, "w", encoding="utf-8") as f:
            json.dump(reduced_cfg, f, indent=2)

        # Feature extraction
        x_orig, ei_orig, _, _ = build_features(cfg_data, vectorizer, svd)
        x_red, ei_red, _, _ = build_features(reduced_cfg, vectorizer, svd)

        if x_orig is None or x_red is None:
            log("    FAIL Feature extraction failed")
            failures += 1
            continue

        orig_pred, orig_p_mal, _, orig_lat = run_inference(orig_model, x_orig, ei_orig)
        red_pred, red_p_mal, _, red_lat = run_inference(red_model, x_red, ei_red)

        label_str = lambda p: "MALWARE" if p == 1 else "BENIGN"
        log(f"    Orig CFG: {orig_nodes} nodes | Red CFG: {red_nodes} nodes (-{node_red_pct:.1f}%)")
        log(f"    Orig: {label_str(orig_pred)} (p={orig_p_mal:.4f}) {'OK' if orig_pred == sample['true_label'] else 'WRONG'}")
        log(f"    Red:  {label_str(red_pred)} (p={red_p_mal:.4f}) {'OK' if red_pred == sample['true_label'] else 'WRONG'}")
        log(f"    Agree: {'YES' if orig_pred == red_pred else 'NO'}")

        res = {
            "name": name,
            "family": sample["family"],
            "true_label": sample["true_label"],
            "true_class": "MALWARE" if sample["true_label"] == 1 else "BENIGN",
            "source": sample["source"],
            "status": "OK",
            "orig_nodes": orig_nodes,
            "orig_edges": orig_edges,
            "red_nodes": red_nodes,
            "red_edges": red_edges,
            "node_reduction_pct": round(node_red_pct, 2),
            "edge_reduction_pct": round(edge_red_pct, 2),
            "orig_pred": orig_pred,
            "orig_pred_class": label_str(orig_pred),
            "orig_prob_malware": round(orig_p_mal, 6),
            "orig_correct": orig_pred == sample["true_label"],
            "red_pred": red_pred,
            "red_pred_class": label_str(red_pred),
            "red_prob_malware": round(red_p_mal, 6),
            "red_correct": red_pred == sample["true_label"],
            "agreement": orig_pred == red_pred,
            "cfg_extract_ms": round(cfg_time, 1),
            "pcc_compress_ms": round(pcc_time, 1),
            "orig_infer_ms": round(orig_lat, 1),
            "red_infer_ms": round(red_lat, 1),
            "orig_cfg_file": str(orig_cfg_path),
            "red_cfg_file": str(red_cfg_path),
        }
        results.append(res)
        success += 1

        with open(RESULTS_DIR / f"{stem}_result.json", "w") as f:
            json.dump(res, f, indent=2, default=str)

    # Summary
    ok_res = [r for r in results if r["status"] == "OK"]
    orig_acc = sum(1 for r in ok_res if r["orig_correct"]) / len(ok_res) * 100 if ok_res else 0
    red_acc = sum(1 for r in ok_res if r["red_correct"]) / len(ok_res) * 100 if ok_res else 0
    agree = sum(1 for r in ok_res if r["agreement"]) / len(ok_res) * 100 if ok_res else 0

    avg_node_red = np.mean([r["node_reduction_pct"] for r in ok_res]) if ok_res else 0
    avg_edge_red = np.mean([r["edge_reduction_pct"] for r in ok_res]) if ok_res else 0

    log("\n" + "=" * 70)
    log("EXPANDED EXTERNAL EVALUATION COMPLETE")
    log(f"Samples evaluated: {len(ok_res)}/{len(all_samples)}")
    log(f"Original Model Accuracy: {orig_acc:.1f}%")
    log(f"Reduced Model Accuracy:  {red_acc:.1f}%")
    log(f"Model Agreement:         {agree:.1f}%")
    log(f"Average PCC Node Reduction: {avg_node_red:.1f}%")
    log(f"Average PCC Edge Reduction: {avg_edge_red:.1f}%")
    log("=" * 70)

    # Save CSV
    csv_p = OUTPUT_DIR / "expanded_external_predictions.csv"
    if ok_res:
        with open(csv_p, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=ok_res[0].keys())
            writer.writeheader()
            writer.writerows(ok_res)
        log(f"Saved CSV to {csv_p}")


if __name__ == "__main__":
    main()
