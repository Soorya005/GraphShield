"""
Mirror Counterfactual repeat for GraphShield v3 on the 100 Fold-0 OOF x86 benign test files.

Compares paired CFGs under:
  (a) norm=True, data_references=True, resolve_indirect_jumps=True (uniform v3 CFGs)
  (b) norm=False, resolve_indirect_jumps=False (extracted via subprocess)
Scores both arms across all 3 Fold-0 v3 models (seeds 43, 44, 45).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Dict, List

import numpy as np
import pandas as pd
from scipy import stats
from sklearn.metrics import balanced_accuracy_score
import torch
import torch.nn.functional as F

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.run_mirror_counterfactual_v2 import RAW_MAP_JSON, WIN_ROOT, _run_normf_subprocess  # noqa: E402
from src.web.bundle import VersionedBundle, extract_and_featurize  # noqa: E402

SEEDS = [43, 44, 45]
MANIFESTS = PROJECT_ROOT / "data_v3" / "manifests"
OUTPUTS_V3 = PROJECT_ROOT / "outputs_v3"
MODELS_V3 = PROJECT_ROOT / "models_v3"
CFGS_V3_BENIGN = PROJECT_ROOT / "data_v3" / "processed" / "cfgs_v3_uniform" / "benign"


def _score_bundle(bundle: VersionedBundle, x: np.ndarray, ei: np.ndarray) -> tuple[float, float]:
    with torch.no_grad():
        x_t = torch.from_numpy(x.astype(np.float32))
        ei_t = torch.from_numpy(ei.astype(np.int64))
        batch_t = torch.zeros(x_t.shape[0], dtype=torch.long)
        raw = bundle.model(x_t, ei_t, batch_t)
        scaled = bundle.scaler(raw) if bundle.scaler is not None else raw
        p_mal = float(F.softmax(scaled, dim=1)[0, 1].item())
        dz = float((raw[0, 1] - raw[0, 0]).item())
    return dz, p_mal


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", choices=("v3", "v4"), default="v3")
    args = ap.parse_args()

    t0 = time.perf_counter()
    ver = args.version
    splits_path = MANIFESTS / ("protocol_splits_v4.csv" if ver == "v4" else "protocol_splits_v3.csv")
    models_dir = PROJECT_ROOT / ("models_v4" if ver == "v4" else "models_v3")
    outputs_dir = PROJECT_ROOT / ("outputs_v4" if ver == "v4" else "outputs_v3")
    svd_p = models_dir / f"fitted_svd_32_{ver}.joblib"

    mc_v2_path = WIN_ROOT / "outputs_v2" / "mirror_counterfactual_x86_100_v2.csv"
    mc_v2 = pd.read_csv(mc_v2_path)
    shas = [str(s).lower() for s in mc_v2["sha256"]]

    sp = pd.read_csv(splits_path)
    sp["sha_l"] = sp["sha256"].str.lower()
    sp_map = sp.set_index("sha_l").to_dict(orient="index")
    for s in shas:
        assert sp_map[s]["split"] == "test" and int(sp_map[s]["label"]) == 0, f"Leak/non-test row: {s}"

    raw_rel = json.loads(RAW_MAP_JSON.read_text(encoding="utf-8"))
    raw_base = WIN_ROOT if WIN_ROOT.exists() else PROJECT_ROOT
    raw_map = {k.lower(): str(raw_base / v) for k, v in raw_rel.items()}

    bundles: Dict[int, VersionedBundle] = {
        seed: VersionedBundle.load_v2(
            models_dir / f"best_production_graphshield_v3_seed{seed}.pt",
            models_dir / f"temperature_scaler_v3_seed{seed}.pt",
            svd_p,
        )
        for seed in SEEDS
    }
    eval_sum_p = outputs_dir / "v3_protocol_evaluation_summary.json"
    if eval_sum_p.exists():
        eval_sum = json.loads(eval_sum_p.read_text(encoding="utf-8"))
        tau_bacc = {seed: float(eval_sum["per_seed_fold0_thresholds"][str(seed)]["tau_val_bacc"]) for seed in SEEDS}
    else:
        tau_bacc = {}
        for seed in SEEDS:
            vdf = pd.read_csv(outputs_dir / f"oof_val_fold_0_seed{seed}.csv")
            best_t, best_b = 0.5, -1.0
            for t in np.linspace(0.2, 0.85, 66):
                b = float(balanced_accuracy_score(vdf["y_true"], (vdf["y_prob"] >= t).astype(int)))
                if b > best_b:
                    best_b, best_t = b, float(t)
            tau_bacc[seed] = round(best_t, 4)

    ref_bundle = bundles[SEEDS[0]]
    rows: List[dict] = []
    for idx, sha in enumerate(shas, 1):
        meta = sp_map[sha]
        cfg_t_p = CFGS_V3_BENIGN / f"{sha}_cfg.json"
        if meta["extraction_status"] not in ("SUCCESS", "REUSED_NORM_T_DR_T") or not cfg_t_p.exists():
            st_t, n_t, e_t, scores_t = str(meta["extraction_status"]), 0, 0, {}
        else:
            cfg_t = json.loads(cfg_t_p.read_text(encoding="utf-8"))
            fr_t = extract_and_featurize(ref_bundle, cfg_dict=cfg_t, reduce_pcc=False, is_already_reduced=True)
            if fr_t.get("error_code"):
                st_t, n_t, e_t, scores_t = str(fr_t["error_code"]), 0, 0, {}
            else:
                st_t = "OK"
                n_t, e_t = int(fr_t["x"].shape[0]), int(fr_t["edge_index"].shape[1])
                scores_t = {s: _score_bundle(bundles[s], fr_t["x"], fr_t["edge_index"]) for s in SEEDS}

        cfg_f, err_f = _run_normf_subprocess(raw_map[sha], timeout_s=60, memory_cap_mb=4096)
        if err_f or cfg_f is None:
            st_f, n_f, e_f, scores_f = str(err_f or "ANGR_CRASH"), 0, 0, {}
        else:
            fr_f = extract_and_featurize(ref_bundle, cfg_dict=cfg_f, reduce_pcc=True, is_already_reduced=False)
            if fr_f.get("error_code"):
                st_f, n_f, e_f, scores_f = str(fr_f["error_code"]), 0, 0, {}
            else:
                st_f = "OK"
                n_f, e_f = int(fr_f["x"].shape[0]), int(fr_f["edge_index"].shape[1])
                scores_f = {s: _score_bundle(bundles[s], fr_f["x"], fr_f["edge_index"]) for s in SEEDS}

        both_ok = (st_t == "OK") and (st_f == "OK")
        row = {
            "sha256": sha,
            "source": meta["source"],
            "status_normT": st_t,
            "nodes_normT": n_t,
            "edges_normT": e_t,
            "status_normF": st_f,
            "nodes_normF": n_f,
            "edges_normF": e_f,
            "delta_nodes": (n_f - n_t) if both_ok else None,
            "delta_edges": (e_f - e_t) if both_ok else None,
            "rel_delta_nodes": round((n_f - n_t) / max(1, n_t), 5) if both_ok else None,
            "rel_delta_edges": round((e_f - e_t) / max(1, e_t), 5) if both_ok else None,
        }
        for s in SEEDS:
            if both_ok:
                dzt, pt = scores_t[s]
                dzf, pf = scores_f[s]
                sh = dzf - dzt
                row[f"dz_normT_s{s}"] = round(dzt, 5)
                row[f"p_normT_s{s}"] = round(pt, 5)
                row[f"dz_normF_s{s}"] = round(dzf, 5)
                row[f"p_normF_s{s}"] = round(pf, 5)
                row[f"shift_s{s}"] = round(sh, 5)
                row[f"flip_p05_s{s}"] = int(pf >= 0.5) - int(pt >= 0.5)
                row[f"flip_tau_s{s}"] = int(pf >= tau_bacc[s]) - int(pt >= tau_bacc[s])
            else:
                for k in (f"dz_normT_s{s}", f"p_normT_s{s}", f"dz_normF_s{s}", f"p_normF_s{s}",
                          f"shift_s{s}", f"flip_p05_s{s}", f"flip_tau_s{s}"):
                    row[k] = None
        rows.append(row)
        if idx % 20 == 0 or idx == len(shas):
            print(f"  [MirrorCF-{ver}] {idx}/{len(shas)} ({time.perf_counter()-t0:.1f}s)", flush=True)

    df = pd.DataFrame(rows)
    df.to_csv(outputs_dir / f"mirror_counterfactual_x86_100_{ver}.csv", index=False)

    ok = df[(df["status_normT"] == "OK") & (df["status_normF"] == "OK")].copy()
    seed_stats = {}
    for s in SEEDS:
        sh = ok[f"shift_s{s}"].to_numpy(dtype=np.float64)
        pt = ok[f"p_normT_s{s}"].to_numpy(dtype=np.float64)
        pf = ok[f"p_normF_s{s}"].to_numpy(dtype=np.float64)
        corrs = {}
        for col in ("delta_nodes", "delta_edges", "rel_delta_nodes", "rel_delta_edges"):
            v = ok[col].to_numpy(dtype=np.float64)
            corrs[col] = {
                "pearson_r": round(float(stats.pearsonr(sh, v)[0]), 4),
                "spearman_rho": round(float(stats.spearmanr(sh, v)[0]), 4),
            }
        seed_stats[f"seed{s}"] = {
            "n_paired_ok": int(len(ok)),
            "mean_shift_logits": round(float(np.mean(sh)), 4),
            "median_shift_logits": round(float(np.median(sh)), 4),
            "min_shift_logits": round(float(np.min(sh)), 4),
            "max_shift_logits": round(float(np.max(sh)), 4),
            "n_up": int((sh > 1e-4).sum()),
            "n_down": int((sh < -1e-4).sum()),
            "n_unchanged": int((np.abs(sh) <= 1e-4).sum()),
            "fpr_normT_p05": round(float((pt >= 0.5).mean()), 4),
            "fpr_normF_p05": round(float((pf >= 0.5).mean()), 4),
            "flips_benign_to_malware_p05": int(((pt < 0.5) & (pf >= 0.5)).sum()),
            "flips_malware_to_benign_p05": int(((pt >= 0.5) & (pf < 0.5)).sum()),
            "flips_benign_to_malware_tau_bacc": int(((pt < tau_bacc[s]) & (pf >= tau_bacc[s])).sum()),
            "correlations": corrs,
        }

    summary = {
        "n_selected": len(df),
        "n_paired_ok": int(len(ok)),
        "status_normT_counts": df["status_normT"].value_counts().to_dict(),
        "status_normF_counts": df["status_normF"].value_counts().to_dict(),
        "median_rel_delta_nodes": round(float(ok["rel_delta_nodes"].median()), 4),
        "median_rel_delta_edges": round(float(ok["rel_delta_edges"].median()), 4),
        "elapsed_s": round(time.perf_counter() - t0, 1),
        "per_seed": seed_stats,
        "mean_across_seeds": {
            "mean_shift_logits": round(float(np.mean([seed_stats[f"seed{s}"]["mean_shift_logits"] for s in SEEDS])), 4),
            "median_shift_logits": round(float(np.mean([seed_stats[f"seed{s}"]["median_shift_logits"] for s in SEEDS])), 4),
            "mean_fpr_normT_p05": round(float(np.mean([seed_stats[f"seed{s}"]["fpr_normT_p05"] for s in SEEDS])), 4),
            "mean_fpr_normF_p05": round(float(np.mean([seed_stats[f"seed{s}"]["fpr_normF_p05"] for s in SEEDS])), 4),
        },
    }
    out_json = outputs_dir / f"mirror_counterfactual_x86_100_{ver}.json"
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\n[Done] Mirror Counterfactual {ver} -> {out_json}\n" + json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
