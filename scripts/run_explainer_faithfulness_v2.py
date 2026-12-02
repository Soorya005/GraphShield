"""
scripts/run_explainer_faithfulness_v2.py
=========================================
Weeks 2-3 Explainer Faithfulness Experiment:
- Evaluates GraphShieldExplainer across 60 OOF/test graphs (30 benign + 30 malware)
  using the frozen v2 bundle (ImprovedGraphShield + fitted_svd_32_v2).
- Compares removing top-k (k=5, 10, 20) important nodes vs 15 random-k draws per graph,
  recording mean +/- SD probability drop and logit drop.
- Generates 3 malware case studies mapped to top hooked API names & mnemonics.
"""
from __future__ import annotations

import json
from pathlib import Path
import random
import sys
from typing import Any, Dict, List

import numpy as np
import pandas as pd
import torch
import torch.nn.functional as F

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.models.explainer import GraphShieldExplainer
from src.web.bundle import VersionedBundle

SEED = 42
K_LIST = [5, 10, 20]
N_RANDOM_DRAWS = 15


def _score_graph(bundle: VersionedBundle, x: torch.Tensor, ei: torch.Tensor) -> tuple[float, float]:
    with torch.no_grad():
        batch = torch.zeros(x.size(0), dtype=torch.long)
        rl = bundle.model(x, ei, batch)
        sl = bundle.scaler(rl) if bundle.scaler is not None else rl
        p = float(F.softmax(sl, dim=1)[0, 1].item())
        dz = float((rl[0, 1] - rl[0, 0]).item())
    return p, dz


def _drop_nodes(x: torch.Tensor, ei: torch.Tensor, drop_indices: np.ndarray) -> tuple[torch.Tensor, torch.Tensor]:
    n = x.size(0)
    keep_mask = np.ones(n, dtype=bool)
    keep_mask[drop_indices] = False
    keep_idx = np.where(keep_mask)[0]
    if len(keep_idx) == 0:
        return x[:1], torch.zeros((2, 0), dtype=torch.long)
    remap = -np.ones(n, dtype=np.int64)
    remap[keep_idx] = np.arange(len(keep_idx), dtype=np.int64)
    src = remap[ei[0].numpy()]
    dst = remap[ei[1].numpy()]
    valid = (src >= 0) & (dst >= 0)
    new_x = x[torch.from_numpy(keep_idx)]
    new_ei = torch.from_numpy(np.vstack([src[valid], dst[valid]])).long() if valid.any() else torch.zeros((2, 0), dtype=torch.long)
    return new_x, new_ei


def main():
    rng = np.random.default_rng(SEED)
    bundle = VersionedBundle.load_v2(
        model_path=PROJECT_ROOT / "models_v2" / "best_production_graphshield_v3.pt",
        scaler_path=PROJECT_ROOT / "models_v2" / "temperature_scaler_v3.pt",
        svd_path=PROJECT_ROOT / "data_v3" / "models" / "fitted_svd_32_v2.joblib",
        version="v2.0.0",
    )
    explainer = GraphShieldExplainer(bundle.model, epochs=40)

    oof = pd.read_csv(PROJECT_ROOT / "outputs_v2" / "canonical_test_predictions_v3.csv")
    oof["sha"] = oof["sha256"].str.lower()
    sub = oof[(oof["num_nodes"] >= 30) & (oof["num_nodes"] <= 1500)].copy()

    mal = sub[sub["y_true"] == 1].sort_values("y_prob", ascending=False).head(30)
    ben = sub[sub["y_true"] == 0].sort_values("y_prob", ascending=True).head(30)
    sample_df = pd.concat([mal, ben], ignore_index=True)

    stage2_dir = PROJECT_ROOT / "data_v3" / "stage2_cache_v2"
    pcc_dir = PROJECT_ROOT / "data_v3" / "processed" / "cfgs_pcc"

    rows = []
    case_studies = []
    for idx, r in sample_df.iterrows():
        sha = r["sha"]
        pt_p = stage2_dir / f"{sha}.pt"
        if not pt_p.exists():
            continue
        data = torch.load(pt_p, map_location="cpu", weights_only=False)
        x, ei = data.x.float(), data.edge_index.long()
        if x.size(0) < 25:
            continue

        p_orig, dz_orig = _score_graph(bundle, x, ei)

        # Compute node mask importance directly via GNNExplainer wrapper
        batch = torch.zeros(x.size(0), dtype=torch.long)
        expl = explainer.explainer(x, ei, batch=batch)
        node_mask = expl.node_mask
        if node_mask is not None:
            node_imp = node_mask.squeeze(-1).abs().sum(dim=1).detach().cpu().numpy() if node_mask.dim() == 2 else node_mask.abs().detach().cpu().numpy()
        else:
            # Edge-incident sum fallback
            node_imp = np.zeros(x.size(0), dtype=np.float32)
            em = expl.edge_mask.detach().cpu().numpy()
            e_np = ei.numpy()
            for e_i, w in enumerate(em):
                node_imp[e_np[0, e_i]] += float(w)
                node_imp[e_np[1, e_i]] += float(w)

        order = np.argsort(-node_imp)
        rec: Dict[str, Any] = {"sha256": sha, "y_true": int(r["y_true"]), "family": str(r["family"]), "num_nodes": int(x.size(0)), "p_orig": p_orig, "dz_orig": dz_orig}

        for k in K_LIST:
            xk, eik = _drop_nodes(x, ei, order[:k])
            pk, dzk = _score_graph(bundle, xk, eik)
            rec[f"topk_{k}_prob_drop"] = abs(p_orig - pk)
            rec[f"topk_{k}_logit_drop"] = abs(dz_orig - dzk)

            rand_pd, rand_zd = [], []
            for _ in range(N_RANDOM_DRAWS):
                rk = rng.choice(x.size(0), size=min(k, x.size(0) - 1), replace=False)
                xr, eir = _drop_nodes(x, ei, rk)
                pr, dzr = _score_graph(bundle, xr, eir)
                rand_pd.append(abs(p_orig - pr))
                rand_zd.append(abs(dz_orig - dzr))
            rec[f"randk_{k}_prob_drop_mean"] = float(np.mean(rand_pd))
            rec[f"randk_{k}_logit_drop_mean"] = float(np.mean(rand_zd))
        rows.append(rec)

        # Case study extraction for first 3 malware samples
        if int(r["y_true"]) == 1 and len(case_studies) < 3:
            cfg_p = pcc_dir / f"{sha}_cfg.json"
            top_blocks = []
            if cfg_p.exists():
                nodes_meta = json.load(open(cfg_p, "r", encoding="utf-8")).get("nodes", [])
                for nid in order[:10]:
                    if nid < len(nodes_meta):
                        nm = nodes_meta[nid]
                        top_blocks.append({
                            "node_idx": int(nid),
                            "importance": round(float(node_imp[nid]), 4),
                            "address": nm.get("address"),
                            "is_hooked": bool(nm.get("is_hooked")),
                            "function_name": nm.get("function_name"),
                            "mnemonics_head": (nm.get("mnemonics") or [])[:6],
                        })
            case_studies.append({
                "sha256": sha,
                "family": str(r["family"]),
                "p_orig": round(p_orig, 4),
                "topk_10_prob_drop": round(rec["topk_10_prob_drop"], 4),
                "randk_10_prob_drop": round(rec["randk_10_prob_drop_mean"], 4),
                "top_blocks": top_blocks,
            })

    res_df = pd.DataFrame(rows)
    out_dir = Path("/mnt/c/Users/SOORYA/projects/major project/malware/outputs_v2")
    if not out_dir.exists():
        out_dir = PROJECT_ROOT / "outputs_v2"
    res_df.to_csv(out_dir / "explainer_faithfulness_v2.csv", index=False)

    agg = {}
    for k in K_LIST:
        agg[f"k={k}"] = {
            "n_graphs": len(res_df),
            "topk_prob_drop_mean": round(float(res_df[f"topk_{k}_prob_drop"].mean()), 4),
            "topk_prob_drop_sd": round(float(res_df[f"topk_{k}_prob_drop"].std(ddof=1)), 4),
            "randk_prob_drop_mean": round(float(res_df[f"randk_{k}_prob_drop_mean"].mean()), 4),
            "randk_prob_drop_sd": round(float(res_df[f"randk_{k}_prob_drop_mean"].std(ddof=1)), 4),
            "topk_logit_drop_mean": round(float(res_df[f"topk_{k}_logit_drop"].mean()), 4),
            "randk_logit_drop_mean": round(float(res_df[f"randk_{k}_logit_drop_mean"].mean()), 4),
        }

    report = {"summary": agg, "case_studies": case_studies}
    (out_dir / "explainer_faithfulness_v2_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
