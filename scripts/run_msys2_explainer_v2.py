"""
scripts/run_msys2_explainer_v2.py
=================================
Item 4: Run GNNExplainer on all 36 MSYS2 benign files (Fold 3) plus any other
MinGW-built graphs (__mingw_* / ___w64_* CRT symbols) in the 2,516 CV corpus.
Quantifies fraction of top-10 important blocks that are CRT/runtime functions
vs hooked APIs.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
import time
from typing import Any, Dict, List

import numpy as np
import pandas as pd
import torch
import torch.nn.functional as F

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.models.explainer import GraphShieldExplainer
from src.models.improved_graphsage import ImprovedGraphShield

CRT_PREFIXES = (
    "__mingw",
    "___w64",
    "_pei386",
    "__do_global",
    "maincrtstartup",
    "winmaincrtstartup",
    "__tmaincrtstartup",
    "_matherr",
    "__security_init_cookie",
    "__main",
    "__gcc_",
    "_gnu_",
    "__crt",
    "_scrt_",
    "atexit",
    "__dyn_tls",
)


def _is_crt_func(fname: str) -> bool:
    low = (fname or "").lower()
    if not low:
        return False
    return any(low.startswith(p) or p in low for p in CRT_PREFIXES)


def main():
    t0 = time.perf_counter()
    splits = pd.read_csv(PROJECT_ROOT / "data_v3" / "manifests" / "protocol_splits_v2.csv")
    splits["sha"] = splits["sha256"].str.lower()
    hl = splits[splits["split"].isin(["train", "val", "test"])].copy()

    btags = pd.read_csv(PROJECT_ROOT / "data_v3" / "manifests" / "benign_toolchain_tags.csv")
    btags["sha"] = btags["sha256"].str.lower()
    tag_map = dict(zip(btags["sha"], btags["toolchain_tag"]))

    pcc_dir = PROJECT_ROOT / "data_v3" / "processed" / "cfgs_pcc"
    stage2_dir = PROJECT_ROOT / "data_v3" / "stage2_cache_v2"

    # Identify all 36 MSYS2 benign + any other MinGW-built graphs in hl
    targets: Dict[str, Dict[str, Any]] = {}
    for _, r in hl.iterrows():
        sha = r["sha"]
        bkt = str(r["report_bucket"])
        tag = tag_map.get(sha, "unknown")
        is_msys = bkt == "MSYS2"
        is_mingw_tag = tag in ("gcc_mingw", "msys2_dll")
        if is_msys or is_mingw_tag:
            targets[sha] = {
                "sha256": sha,
                "label": int(r["label"]),
                "family": str(r["family"]),
                "report_bucket": bkt,
                "toolchain_tag": tag,
                "cv_fold": int(r["cv_fold"]),
                "source": str(r.get("source", "")),
            }

    # Scan cfgs_pcc for any malware / non-MSYS2 graphs containing __mingw / ___w64 symbols
    for _, r in hl.iterrows():
        sha = r["sha"]
        if sha in targets:
            continue
        cp = pcc_dir / f"{sha}_cfg.json"
        if not cp.exists():
            continue
        with open(cp, "r", encoding="utf-8") as fh:
            nodes = json.load(fh).get("nodes", [])
        if any("__mingw" in str(n.get("function_name") or "").lower() or "___w64" in str(n.get("function_name") or "").lower() for n in nodes):
            targets[sha] = {
                "sha256": sha,
                "label": int(r["label"]),
                "family": str(r["family"]),
                "report_bucket": str(r["report_bucket"]),
                "toolchain_tag": tag_map.get(sha, "mingw_detected_sym"),
                "cv_fold": int(r["cv_fold"]),
                "source": str(r.get("source", "")),
            }

    print(f"Found {len(targets)} MSYS2/MinGW targets to explain", flush=True)

    # Load Fold 3 model (for MSYS2 OOF) and canonical v2 model
    f3_model = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
    f3_model.load_state_dict(torch.load(PROJECT_ROOT / "models_v2" / "fold_3_model.pt", map_location="cpu", weights_only=False))
    f3_model.eval()
    expl_f3 = GraphShieldExplainer(f3_model, epochs=40)

    can_model = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
    can_model.load_state_dict(torch.load(PROJECT_ROOT / "models_v2" / "best_production_graphshield_v3.pt", map_location="cpu", weights_only=False))
    can_model.eval()
    expl_can = GraphShieldExplainer(can_model, epochs=40)

    rows = []
    for i, (sha, meta) in enumerate(sorted(targets.items()), 1):
        pt_p = stage2_dir / f"{sha}.pt"
        cfg_p = pcc_dir / f"{sha}_cfg.json"
        if not pt_p.exists() or not cfg_p.exists():
            continue
        data = torch.load(pt_p, map_location="cpu", weights_only=False)
        x, ei = data.x.float(), data.edge_index.long()
        nodes_meta = json.load(open(cfg_p, "r", encoding="utf-8")).get("nodes", [])
        n_nodes = min(x.size(0), len(nodes_meta))

        model = f3_model if meta["cv_fold"] == 3 else can_model
        explainer = expl_f3 if meta["cv_fold"] == 3 else expl_can
        batch = torch.zeros(x.size(0), dtype=torch.long)
        with torch.no_grad():
            rl = model(x, ei, batch)
            dz = float((rl[0, 1] - rl[0, 0]).item())
            pm = float(F.softmax(rl, dim=1)[0, 1].item())

        expl = explainer.explainer(x, ei, batch=batch)
        nm = expl.node_mask
        if nm is not None:
            node_imp = nm.squeeze(-1).abs().sum(dim=1).detach().cpu().numpy() if nm.dim() == 2 else nm.abs().detach().cpu().numpy()
        else:
            node_imp = np.zeros(x.size(0), dtype=np.float32)
            em = expl.edge_mask.detach().cpu().numpy()
            e_np = ei.numpy()
            for e_i, w in enumerate(em):
                node_imp[e_np[0, e_i]] += float(w)
                node_imp[e_np[1, e_i]] += float(w)

        order = [int(idx) for idx in np.argsort(-node_imp) if int(idx) < len(nodes_meta)]
        top10 = order[:10]

        n_crt_top10 = sum(1 for j in top10 if _is_crt_func(str(nodes_meta[j].get("function_name") or "")))
        n_hook_top10 = sum(1 for j in top10 if bool(nodes_meta[j].get("is_hooked")))
        base_crt = sum(1 for m in nodes_meta[:n_nodes] if _is_crt_func(str(m.get("function_name") or "")))
        base_hook = sum(1 for m in nodes_meta[:n_nodes] if bool(m.get("is_hooked")))

        rows.append({
            **meta,
            "num_nodes": int(x.size(0)),
            "logit_diff": round(dz, 3),
            "prob_malware_unscaled": round(pm, 4),
            "top10_crt_count": n_crt_top10,
            "top10_crt_frac": round(n_crt_top10 / max(1, len(top10)), 3),
            "top10_hooked_count": n_hook_top10,
            "top10_hooked_frac": round(n_hook_top10 / max(1, len(top10)), 3),
            "baseline_crt_frac": round(base_crt / max(1, n_nodes), 4),
            "baseline_hooked_frac": round(base_hook / max(1, n_nodes), 4),
            "top3_funcs": [nodes_meta[j].get("function_name") for j in top10[:3]],
        })
        if i % 10 == 0 or i == len(targets):
            print(f"  Explained {i}/{len(targets)} ({time.perf_counter()-t0:.1f}s)", flush=True)

    df = pd.DataFrame(rows)
    out_dir = Path("/mnt/c/Users/SOORYA/projects/major project/malware/outputs_v2")
    if not out_dir.exists():
        out_dir = PROJECT_ROOT / "outputs_v2"
    df.to_csv(out_dir / "msys2_mingw_explainer_v2.csv", index=False)

    msys_df = df[df["report_bucket"] == "MSYS2"]
    other_mingw = df[df["report_bucket"] != "MSYS2"]
    summary = {
        "n_total": len(df),
        "msys2_benign": {
            "n": len(msys_df),
            "mean_top10_crt_frac": round(float(msys_df["top10_crt_frac"].mean()), 4) if len(msys_df) else 0.0,
            "mean_baseline_crt_frac": round(float(msys_df["baseline_crt_frac"].mean()), 4) if len(msys_df) else 0.0,
            "mean_top10_hooked_frac": round(float(msys_df["top10_hooked_frac"].mean()), 4) if len(msys_df) else 0.0,
            "mean_baseline_hooked_frac": round(float(msys_df["baseline_hooked_frac"].mean()), 4) if len(msys_df) else 0.0,
        },
        "other_mingw": {
            "n": len(other_mingw),
            "mean_top10_crt_frac": round(float(other_mingw["top10_crt_frac"].mean()), 4) if len(other_mingw) else 0.0,
            "mean_baseline_crt_frac": round(float(other_mingw["baseline_crt_frac"].mean()), 4) if len(other_mingw) else 0.0,
            "mean_top10_hooked_frac": round(float(other_mingw["top10_hooked_frac"].mean()), 4) if len(other_mingw) else 0.0,
        },
        "elapsed_s": round(time.perf_counter() - t0, 1),
    }
    (out_dir / "msys2_mingw_explainer_v2_report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
