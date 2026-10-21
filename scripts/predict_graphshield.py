"""
GraphShield Dual-Arm Inference Tool
===================================
Runs end-to-end classification on a new input binary (.exe/.dll), CFG (.json),
or precomputed graph (.npz) using the locally trained Original and Reduced
GraphSAGE checkpoints and the fitted SVD transform.
"""

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import joblib
import numpy as np
import torch
import torch.nn.functional as F

from src.cfg.extractor import extract_cfg
from src.cfg.reducer import compress_cfg
from src.features.cfg_parser import load_cfg
from src.features.extractor import extract_features
from src.features.fit_svd import _make_vectorizer
from src.models.graphsage import MalwareGraphSAGE


def load_models(ckpt_dir: str):
    """Load both trained GraphSAGE checkpoints."""
    orig_path = os.path.join(ckpt_dir, "original", "original_best.pt")
    red_path = os.path.join(ckpt_dir, "reduced", "reduced_best.pt")

    if not os.path.exists(orig_path):
        raise FileNotFoundError(f"Missing Original checkpoint: {orig_path}")
    if not os.path.exists(red_path):
        raise FileNotFoundError(f"Missing Reduced checkpoint: {red_path}")

    orig_model = MalwareGraphSAGE(in_channels=44, hidden_channels=64, num_classes=2)
    orig_ckpt = torch.load(orig_path, map_location="cpu")
    orig_model.load_state_dict(orig_ckpt["model_state"])
    orig_model.eval()

    red_model = MalwareGraphSAGE(in_channels=44, hidden_channels=64, num_classes=2)
    red_ckpt = torch.load(red_path, map_location="cpu")
    red_model.load_state_dict(red_ckpt["model_state"])
    red_model.eval()

    return orig_model, red_model


def run_model_inference(model: MalwareGraphSAGE, x: np.ndarray, edge_index_tuples: list):
    """Run forward pass for a single graph and return probabilities + latency."""
    t0 = time.perf_counter()
    x_t = torch.from_numpy(x)
    if len(edge_index_tuples) > 0:
        ei_t = torch.tensor(edge_index_tuples, dtype=torch.long).t().contiguous()
    else:
        ei_t = torch.empty((2, 0), dtype=torch.long)
    batch_t = torch.zeros(x_t.size(0), dtype=torch.long)

    with torch.no_grad():
        out = model(x_t, ei_t, batch_t)
        probs = F.softmax(out, dim=1)[0].cpu().numpy()
    latency_ms = (time.perf_counter() - t0) * 1000.0

    p_benign = float(probs[0])
    p_malware = float(probs[1])
    pred_label = 1 if p_malware > 0.5 else 0
    pred_class = "MALWARE" if pred_label == 1 else "BENIGN"
    confidence = max(p_benign, p_malware)

    return {
        "pred_class": pred_class,
        "pred_label": pred_label,
        "p_benign": p_benign,
        "p_malware": p_malware,
        "confidence": confidence,
        "latency_ms": latency_ms,
    }


def analyze_input(
    input_path: str,
    orig_model: MalwareGraphSAGE,
    red_model: MalwareGraphSAGE,
    vectorizer,
    svd,
    ground_truth: str = "Unknown",
):
    """Extract features, compress, and run dual-arm inference on an input file."""
    path = Path(input_path)
    if not path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")

    temp_cfg_created = False
    temp_red_created = False

    try:
        # Step 1: Obtain Original CFG
        if path.suffix.lower() in [".exe", ".dll", ".bin"]:
            print(f"[*] Raw binary detected: {path.name}")
            print(f"[*] Extracting CFG using angr (CFGFast)...")
            t_ext0 = time.time()
            tf = tempfile.NamedTemporaryFile("w", suffix="_cfg.json", delete=False)
            cfg_path = tf.name
            tf.close()
            temp_cfg_created = True
            extract_cfg(str(path), cfg_path)
            ext_time_s = time.time() - t_ext0
            print(f"[+] CFG extracted in {ext_time_s:.2f}s -> {cfg_path}")
        elif path.suffix.lower() == ".json":
            cfg_path = str(path)
        elif path.suffix.lower() == ".npz":
            # Direct feature graph input
            with np.load(str(path), allow_pickle=True) as z:
                x = z["x"].astype(np.float32)
                ei = z["edge_index"].astype(np.int64).T.tolist()
                label = int(z["label"][0]) if "label" in z else None
            res_orig = run_model_inference(orig_model, x, ei)
            res_red = run_model_inference(red_model, x, ei)
            return {
                "file": path.name,
                "type": "npz",
                "ground_truth": ground_truth,
                "orig_nodes": x.shape[0],
                "orig_edges": len(ei),
                "orig": res_orig,
                "red": res_red,
            }
        else:
            raise ValueError(f"Unsupported file format: {path.suffix}")

        # Step 2: Original Arm Processing
        t_feat0 = time.perf_counter()
        pg_orig = load_cfg(cfg_path)
        x_orig = extract_features(pg_orig, vectorizer, svd)
        orig_feat_ms = (time.perf_counter() - t_feat0) * 1000.0
        res_orig = run_model_inference(orig_model, x_orig, pg_orig.edge_index)
        res_orig["feat_ms"] = orig_feat_ms

        # Step 3: Reduced Arm Processing (Protected Chain Compression)
        t_red0 = time.perf_counter()
        with open(cfg_path, "r", encoding="utf-8") as fh:
            raw_cfg = json.load(fh)
        compressed_cfg = compress_cfg(raw_cfg)
        red_compress_ms = (time.perf_counter() - t_red0) * 1000.0

        tf_red = tempfile.NamedTemporaryFile("w", suffix="_red_cfg.json", delete=False, encoding="utf-8")
        red_cfg_path = tf_red.name
        json.dump(compressed_cfg, tf_red)
        tf_red.close()
        temp_red_created = True

        t_feat_red0 = time.perf_counter()
        pg_red = load_cfg(red_cfg_path)
        x_red = extract_features(pg_red, vectorizer, svd)
        red_feat_ms = (time.perf_counter() - t_feat_red0) * 1000.0
        res_red = run_model_inference(red_model, x_red, pg_red.edge_index)
        res_red["feat_ms"] = red_feat_ms
        res_red["compress_ms"] = red_compress_ms

        node_reduction_pct = (1.0 - pg_red.N / max(1, pg_orig.N)) * 100.0
        edge_reduction_pct = (1.0 - pg_red.E / max(1, pg_orig.E)) * 100.0

        return {
            "file": path.name,
            "type": "pe/cfg",
            "ground_truth": ground_truth,
            "orig_nodes": pg_orig.N,
            "orig_edges": pg_orig.E,
            "red_nodes": pg_red.N,
            "red_edges": pg_red.E,
            "node_reduction_pct": node_reduction_pct,
            "edge_reduction_pct": edge_reduction_pct,
            "orig": res_orig,
            "red": res_red,
        }

    finally:
        if temp_cfg_created and os.path.exists(cfg_path):
            try: os.remove(cfg_path)
            except OSError: pass
        if temp_red_created and os.path.exists(red_cfg_path):
            try: os.remove(red_cfg_path)
            except OSError: pass


def print_report(res: dict):
    """Format and print an elegant terminal report."""
    print("\n" + "=" * 76)
    print(f"GraphShield Dual-Arm Classification Report: {res['file']}")
    print(f"Ground Truth: {res.get('ground_truth', 'Unknown')}")
    print("=" * 76)

    orig = res["orig"]
    red = res["red"]

    print("\n1. Model Predictions & Confidence")
    print(f"   {'Metric':<24} {'Original CFG Arm':<22} {'Reduced CFG Arm':<22}")
    print("   " + "-" * 70)
    print(f"   {'Verdict':<24} {orig['pred_class']:<22} {red['pred_class']:<22}")
    print(f"   {'Confidence':<24} {orig['confidence']*100:.2f}%{'':<16} {red['confidence']*100:.2f}%")
    print(f"   {'P(Malware)':<24} {orig['p_malware']*100:.2f}%{'':<16} {red['p_malware']*100:.2f}%")
    print(f"   {'P(Benign)':<24} {orig['p_benign']*100:.2f}%{'':<16} {red['p_benign']*100:.2f}%")

    agreement = "YES (Identical Class)" if orig["pred_class"] == red["pred_class"] else "NO (Disagreement)"
    print(f"   {'Arm Agreement':<24} {agreement}")

    if "orig_nodes" in res and "red_nodes" in res:
        print("\n2. Graph Complexity & Compression")
        print(f"   Original Graph: {res['orig_nodes']:,} nodes | {res['orig_edges']:,} edges")
        print(f"   Reduced Graph:  {res['red_nodes']:,} nodes | {res['red_edges']:,} edges")
        print(f"   Compression:    {res['node_reduction_pct']:.2f}% nodes removed | {res['edge_reduction_pct']:.2f}% edges removed")

    print("\n3. Latency Benchmark (Intel Core Ultra CPU)")
    print(f"   Original Inference: {orig['latency_ms']:.2f} ms")
    print(f"   Reduced Inference:  {red['latency_ms']:.2f} ms")
    if "feat_ms" in orig:
        print(f"   Original Feat Extr: {orig['feat_ms']:.2f} ms")
        print(f"   Reduced Feat Extr:  {red['feat_ms']:.2f} ms (Compression: {red.get('compress_ms', 0):.2f} ms)")
    print("=" * 76)


def main():
    parser = argparse.ArgumentParser(description="GraphShield Dual-Arm Inference Tool")
    parser.add_argument("--input", "-i", type=str, help="Path to input PE (.exe/.dll), CFG (.json), or feature (.npz)")
    parser.add_argument("--checkpoint-dir", default=os.path.join(PROJECT_ROOT, "outputs", "local_run_phase5"), help="Path to checkpoints")
    parser.add_argument("--svd-path", default=os.path.join(PROJECT_ROOT, "data", "processed", "svd_transform.joblib"), help="Path to fitted SVD")
    parser.add_argument("--demo-pair", action="store_true", help="Run side-by-side inference on 1 benign and 1 malware test file")
    args = parser.parse_args()

    print("[*] Loading trained GraphShield models and preprocessing transforms...")
    orig_model, red_model = load_models(args.checkpoint_dir)
    svd = joblib.load(args.svd_path)
    vectorizer = _make_vectorizer()
    print("[+] Models and SVD loaded successfully.")

    if args.demo_pair:
        benign_sample = os.path.join(PROJECT_ROOT, "data", "processed", "csgo_cfg.json")
        malware_sample = os.path.join(PROJECT_ROOT, "data", "processed", "malware", "VirusShare_00cb45c4efd4053cef8bb8567dc0638e_cfg.json")

        print(f"\n>>> Running Inference on Benign Sample: csgo.exe")
        res_b = analyze_input(benign_sample, orig_model, red_model, vectorizer, svd, ground_truth="BENIGN")
        print_report(res_b)

        print(f"\n>>> Running Inference on Malware Sample: VirusShare_00cb45c4efd4053cef8bb8567dc0638e (Locker)")
        res_m = analyze_input(malware_sample, orig_model, red_model, vectorizer, svd, ground_truth="MALWARE (Locker)")
        print_report(res_m)

    elif args.input:
        res = analyze_input(args.input, orig_model, red_model, vectorizer, svd)
        print_report(res)
    else:
        print("Please provide --input <file> or use --demo-pair to evaluate sample files.")


if __name__ == "__main__":
    main()
