"""
Evaluate GraphShield v6 (3-seed 5-fold OOF + holdouts + single-shot external_test_v6).

1. Loads 3-seed OOF predictions (seeds 43, 44, 45) strictly over CV splits (0 leakage check).
2. Runs 5-fold cross-fitted operating-point selection per arch (x86, x64) maximizing coverage
   subject to accepted FPR <= 2.0% and accepted TPR >= 95.0%, sweeping (low, high, spread_cutoff).
3. Computes 1,000-resample cluster-bootstrap 95% CIs (benign by vendor_group, malware by family).
4. With --run-external (run strictly ONCE after training finishes), scores the locked 3-seed
   Fold-0 v6 ensemble on holdouts/sealed and quarantined external_test_v6.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
import torch
from sklearn.metrics import roc_auc_score
from torch_geometric.loader import DataLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.train_production_v3 as tp3  # noqa: E402
from scripts.train_v6_uniform import (  # noqa: E402
    MODELS_V6_DIR,
    OUTPUTS_V6_DIR,
    SPLITS_V6,
    STAGE2_V6_DIR,
    SVD_V6_PATH,
    VALID_STATUSES,
    _assert_v6_protocol_and_quarantine,
    _bind_v6_stage1_dir,
)
from src.web.bundle import REVIEW_TOOLCHAIN_TAGS  # noqa: E402

SEEDS = [43, 44, 45]
SPREAD_CANDIDATES: List[Optional[float]] = [1.5, 2.0, 2.5, 3.0, 4.0, None]


def load_v6_oof_ensemble(splits_df: pd.DataFrame) -> pd.DataFrame:
    quar = set(
        splits_df.loc[
            ~splits_df["split"].isin(["train", "val", "test"]),
            "sha256",
        ].str.lower()
    )
    seed_dfs = []
    for seed in SEEDS:
        p = OUTPUTS_V6_DIR / f"oof_predictions_v3_seed{seed}.csv"
        df = pd.read_csv(p)
        df["sha_l"] = df["sha256"].astype(str).str.lower()
        assert not (set(df["sha_l"]) & quar), f"Leakage in OOF seed {seed}"
        seed_dfs.append(df[["sha_l", "y_true", "raw_logit_diff", "y_prob", "architecture", "family", "group_id", "num_nodes", "fold"]].rename(
            columns={"raw_logit_diff": f"dz_{seed}", "y_prob": f"prob_{seed}"}
        ))

    ens = seed_dfs[0]
    for nxt in seed_dfs[1:]:
        ens = ens.merge(nxt[["sha_l", *[c for c in nxt.columns if c.startswith(("dz_", "prob_"))]]], on="sha_l", how="inner")

    dz_cols = [f"dz_{s}" for s in SEEDS]
    dz_mat = ens[dz_cols].to_numpy(dtype=np.float64)
    ens["mean_dz"] = dz_mat.mean(axis=1)
    ens["seed_spread"] = dz_mat.max(axis=1) - dz_mat.min(axis=1)
    ens["mean_prob"] = ens[[f"prob_{s}" for s in SEEDS]].mean(axis=1)

    meta = splits_df[["sha256", "vendor_group", "toolchain_tag", "linker_ver", "v3_cohort"]].copy()
    meta["sha_l"] = meta["sha256"].astype(str).str.lower()
    meta["is_older_or_other_linker"] = ~meta["linker_ver"].astype(str).str.startswith("14.")
    ens = ens.merge(meta.drop(columns=["sha256"]), on="sha_l", how="left")
    return ens


def apply_triage_vec(
    df: pd.DataFrame, low: float, high: float, spread_cutoff: Optional[float] = None
) -> np.ndarray:
    dz = df["mean_dz"].to_numpy(dtype=np.float64)
    verdict = np.where(dz >= high, "MALWARE", np.where(dz >= low, "REVIEW", "BENIGN"))
    if spread_cutoff is not None and "seed_spread" in df.columns:
        spread = df["seed_spread"].to_numpy(dtype=np.float64)
        verdict = np.where(spread >= spread_cutoff, "REVIEW", verdict)
    tc = df["toolchain_tag"].fillna("").astype(str).to_numpy()
    route_mask = np.isin(tc, list(REVIEW_TOOLCHAIN_TAGS)) & (verdict == "BENIGN")
    verdict = np.where(route_mask, "REVIEW", verdict)
    return verdict


def compute_metrics(df: pd.DataFrame, verdicts: np.ndarray) -> Dict[str, Any]:
    y = df["y_true"].to_numpy(dtype=int)
    ben = y == 0
    mal = y == 1
    n_ben = int(ben.sum())
    n_mal = int(mal.sum())
    acc_ben = ben & (verdicts != "REVIEW")
    acc_mal = mal & (verdicts != "REVIEW")
    tot_acc = int((verdicts != "REVIEW").sum())
    acc_fpr = float(((verdicts == "MALWARE") & acc_ben).sum() / max(1, int(acc_ben.sum())))
    acc_tpr = float(((verdicts == "MALWARE") & acc_mal).sum() / max(1, int(acc_mal.sum())))
    ben_cov = float(acc_ben.sum() / max(1, n_ben))
    mal_cov = float(acc_mal.sum() / max(1, n_mal))
    cov = float(tot_acc / max(1, len(df)))
    auc = float(roc_auc_score(y, df["mean_dz"])) if (n_ben > 0 and n_mal > 0) else None
    return {
        "n": int(len(df)),
        "n_ben": n_ben,
        "n_mal": n_mal,
        "roc_auc": round(auc, 4) if auc is not None else None,
        "coverage": round(cov, 4),
        "ben_coverage": round(ben_cov, 4),
        "mal_coverage": round(mal_cov, 4),
        "accepted_fpr": round(acc_fpr, 4),
        "accepted_tpr": round(acc_tpr, 4),
        "ben_verdicts": {
            v: int(((verdicts == v) & ben).sum()) for v in ("BENIGN", "REVIEW", "MALWARE")
        },
        "mal_verdicts": {
            v: int(((verdicts == v) & mal).sum()) for v in ("BENIGN", "REVIEW", "MALWARE")
        },
    }


def cluster_bootstrap_ci(
    df: pd.DataFrame, low: float, high: float, spread_cutoff: Optional[float], n_boot: int = 1000, seed: int = 43
) -> Dict[str, Any]:
    rng = np.random.default_rng(seed)
    base_v = apply_triage_vec(df, low, high, spread_cutoff)
    point = compute_metrics(df, base_v)

    ben_df = df[df["y_true"] == 0].copy()
    mal_df = df[df["y_true"] == 1].copy()
    ben_df["_cl"] = ben_df["vendor_group"].fillna(ben_df["group_id"]).astype(str).str.lower()
    mal_df["_cl"] = mal_df["family"].fillna(mal_df["group_id"]).astype(str).str.lower()

    ben_groups = [g for _, g in ben_df.groupby("_cl")]
    mal_groups = [g for _, g in mal_df.groupby("_cl")]

    stats: Dict[str, List[float]] = {"roc_auc": [], "accepted_fpr": [], "accepted_tpr": [], "coverage": []}
    for _ in range(n_boot):
        b_pick = [ben_groups[i] for i in rng.integers(0, len(ben_groups), size=len(ben_groups))] if ben_groups else []
        m_pick = [mal_groups[i] for i in rng.integers(0, len(mal_groups), size=len(mal_groups))] if mal_groups else []
        boot_df = pd.concat([*b_pick, *m_pick], ignore_index=True)
        bv = apply_triage_vec(boot_df, low, high, spread_cutoff)
        bm = compute_metrics(boot_df, bv)
        for k in stats:
            if bm[k] is not None:
                stats[k].append(float(bm[k]))

    cis = {}
    for k, vals in stats.items():
        if vals:
            cis[k] = [round(float(np.quantile(vals, 0.025)), 4), round(float(np.quantile(vals, 0.975)), 4)]
    point["ci_95"] = cis
    return point


def _fit_candidate_grid(sub: pd.DataFrame) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    mal_dz = sub.loc[sub["y_true"] == 1, "mean_dz"].to_numpy(dtype=np.float64)
    ben_dz = sub.loc[sub["y_true"] == 0, "mean_dz"].to_numpy(dtype=np.float64)
    lows = sorted({round(min(0.0, float(np.quantile(mal_dz, q))), 4) for q in (0.005, 0.01, 0.02, 0.03, 0.04, 0.05, 0.075, 0.10)})
    highs = sorted({round(max(0.0, float(np.quantile(ben_dz, 1.0 - q))), 4) for q in (0.005, 0.01, 0.015, 0.02, 0.03)})

    best_feasible: Optional[Dict[str, Any]] = None
    best_fallback: Optional[Dict[str, Any]] = None
    for sc in SPREAD_CANDIDATES:
        for lo in lows:
            for hi in highs:
                if lo >= hi:
                    continue
                v = apply_triage_vec(sub, lo, hi, sc)
                m = compute_metrics(sub, v)
                cand = {"low": lo, "high": hi, "spread_cutoff": sc, **m}
                if m["accepted_fpr"] <= 0.02 and m["accepted_tpr"] >= 0.95:
                    if best_feasible is None or (m["coverage"], -m["accepted_fpr"], m["accepted_tpr"]) > (
                        best_feasible["coverage"], -best_fallback_val(best_feasible["accepted_fpr"]), best_feasible["accepted_tpr"]
                    ):
                        best_feasible = cand
                score_fb = (m["accepted_fpr"] <= 0.02, m["accepted_tpr"] >= 0.95, m["coverage"] if m["accepted_fpr"] <= 0.02 else -m["accepted_fpr"], m["accepted_tpr"])
                if best_fallback is None or score_fb > best_fallback["_key"]:
                    cand_fb = dict(cand)
                    cand_fb["_key"] = score_fb
                    best_fallback = cand_fb
    if best_fallback:
        best_fallback.pop("_key", None)
    return best_feasible, (best_fallback or {})


def best_fallback_val(x: float) -> float:
    return float(x)


def crossfit_operating_point(oof: pd.DataFrame) -> Dict[str, Any]:
    results: Dict[str, Any] = {}
    for arch in ("x86", "x64"):
        sub = oof[oof["architecture"] == arch].copy()
        fold_preds = []
        fold_params = []
        for f in sorted(sub["fold"].unique()):
            tr = sub[sub["fold"] != f]
            va = sub[sub["fold"] == f].copy()
            feas, fb = _fit_candidate_grid(tr)
            chosen = feas or fb
            fold_params.append({"fold": int(f), "feasible": feas is not None, "low": chosen["low"], "high": chosen["high"], "spread_cutoff": chosen["spread_cutoff"]})
            va["_verdict"] = apply_triage_vec(va, chosen["low"], chosen["high"], chosen["spread_cutoff"])
            fold_preds.append(va)
        cf_df = pd.concat(fold_preds, ignore_index=True)
        cf_metrics = compute_metrics(cf_df, cf_df["_verdict"].to_numpy())
        feas_full, fb_full = _fit_candidate_grid(sub)
        deployed = feas_full or fb_full
        results[arch] = {
            "crossfit_oof": cf_metrics,
            "crossfit_fold_params": fold_params,
            "constraints_met_on_full_oof": feas_full is not None,
            "selected_operating_point": {
                "low": deployed["low"],
                "high": deployed["high"],
                "spread_cutoff": deployed["spread_cutoff"],
            },
            "full_oof_with_ci": cluster_bootstrap_ci(
                sub, deployed["low"], deployed["high"], deployed["spread_cutoff"]
            ),
        }
    return results


def score_split_ensemble(splits_df: pd.DataFrame, split_name: str, svd: Any) -> pd.DataFrame:
    recs = [
        r for r in splits_df.to_dict(orient="records")
        if r["split"] == split_name and r["extraction_status"] in VALID_STATUSES
    ]
    ds = tp3.GraphDiskDataset(recs, STAGE2_V6_DIR, svd=svd)
    loader = DataLoader(ds, batch_size=8, shuffle=False, num_workers=0)
    device = torch.device("cpu")

    per_seed = []
    for seed in SEEDS:
        seed_tag = f"_seed{seed}" if seed != tp3.SEED else ""
        model = tp3.ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5).to(device)
        model.load_state_dict(torch.load(MODELS_V6_DIR / f"best_production_graphshield_v3{seed_tag}.pt", map_location="cpu", weights_only=True))
        scaler = tp3.TemperatureScaler().to(device)
        scaler.load_state_dict(torch.load(MODELS_V6_DIR / f"temperature_scaler_v3{seed_tag}.pt", map_location="cpu", weights_only=True))
        pdf = tp3.predict_loader(model, scaler, loader, device)
        pdf["sha_l"] = pdf["sha256"].astype(str).str.lower()
        per_seed.append(pdf)

    ens = per_seed[0][["sha_l", "sha256", "y_true", "architecture", "family", "group_id", "num_nodes"]].copy()
    for s, pdf in zip(SEEDS, per_seed):
        ens[f"dz_{s}"] = pdf["raw_logit_diff"].to_numpy(dtype=np.float64)
        ens[f"prob_{s}"] = pdf["y_prob"].to_numpy(dtype=np.float64)
    dz_mat = ens[[f"dz_{s}" for s in SEEDS]].to_numpy(dtype=np.float64)
    ens["mean_dz"] = dz_mat.mean(axis=1)
    ens["seed_spread"] = dz_mat.max(axis=1) - dz_mat.min(axis=1)
    ens["mean_prob"] = ens[[f"prob_{s}" for s in SEEDS]].mean(axis=1)

    meta = splits_df[["sha256", "vendor_group", "toolchain_tag", "linker_ver", "v3_cohort"]].copy()
    meta["sha_l"] = meta["sha256"].astype(str).str.lower()
    meta["is_older_or_other_linker"] = ~meta["linker_ver"].astype(str).str.startswith("14.")
    return ens.merge(meta.drop(columns=["sha256"]), on="sha_l", how="left")


def eval_with_op(df: pd.DataFrame, op_by_arch: Dict[str, Dict[str, Any]], *, bootstrap: bool = True) -> Dict[str, Any]:
    verdicts = np.empty(len(df), dtype=object)
    for arch in ("x86", "x64"):
        mask = (df["architecture"] == arch).to_numpy()
        if not mask.any():
            continue
        op = op_by_arch[arch]["selected_operating_point"]
        verdicts[mask] = apply_triage_vec(df.iloc[mask], op["low"], op["high"], op["spread_cutoff"])

    out: Dict[str, Any] = {
        "overall": compute_metrics(df, verdicts),
        "by_arch": {},
        "by_linker": {},
        "by_toolchain": {},
    }
    for arch in ("x86", "x64"):
        sub = df[df["architecture"] == arch]
        if not sub.empty:
            op = op_by_arch[arch]["selected_operating_point"]
            out["by_arch"][arch] = (
                cluster_bootstrap_ci(sub, op["low"], op["high"], op["spread_cutoff"])
                if bootstrap else compute_metrics(sub, verdicts[df["architecture"] == arch])
            )
    for label, col_val in (("older_or_other", True), ("msvc_14x", False)):
        sub_mask = (df["is_older_or_other_linker"].fillna(False).astype(bool) == col_val).to_numpy()
        if sub_mask.any():
            out["by_linker"][label] = compute_metrics(df.iloc[sub_mask], verdicts[sub_mask])
    for tc, grp in df.groupby(df["toolchain_tag"].fillna("unknown")):
        mask = (df["toolchain_tag"].fillna("unknown") == tc).to_numpy()
        out["by_toolchain"][str(tc)] = compute_metrics(grp, verdicts[mask])
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-external", action="store_true", help="Also run single-shot external_test_v6 & holdout eval.")
    args = parser.parse_args()

    _bind_v6_stage1_dir()
    splits_df = pd.read_csv(SPLITS_V6, low_memory=False)
    splits_df["sha256"] = splits_df["sha256"].astype(str).str.lower()
    _assert_v6_protocol_and_quarantine(splits_df)

    oof = load_v6_oof_ensemble(splits_df)
    op_by_arch = crossfit_operating_point(oof)

    report: Dict[str, Any] = {
        "oof_total_rows": int(len(oof)),
        "operating_points_by_arch": op_by_arch,
        "oof_stratified": eval_with_op(oof, op_by_arch, bootstrap=False),
    }

    if args.run_external:
        svd = joblib.load(SVD_V6_PATH)
        splits_eval: Dict[str, Any] = {}
        for sp in ("holdout_v2_third_party", "holdout_v3_toolchain", "holdout_v4_third_party", "sealed_benign", "sealed_malware", "external_test_v6"):
            df_sp = score_split_ensemble(splits_df, sp, svd)
            if sp == "external_test_v6":
                op_v = np.empty(len(df_sp), dtype=object)
                for arch in ("x86", "x64"):
                    m = (df_sp["architecture"] == arch).to_numpy()
                    if m.any():
                        op = op_by_arch[arch]["selected_operating_point"]
                        op_v[m] = apply_triage_vec(df_sp.iloc[m], op["low"], op["high"], op["spread_cutoff"])
                df_sp["verdict"] = op_v
                df_sp.to_csv(OUTPUTS_V6_DIR / "external_test_v6_predictions.csv", index=False)
            splits_eval[sp] = eval_with_op(df_sp, op_by_arch, bootstrap=(sp == "external_test_v6"))
        report["splits_eval"] = splits_eval

    out_json = OUTPUTS_V6_DIR / "v6_oof_calibration_and_external_eval.json"
    out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report["operating_points_by_arch"], indent=2), flush=True)
    if args.run_external:
        print("\n=== external_test_v6 (single-shot) ===", flush=True)
        print(json.dumps(report["splits_eval"]["external_test_v6"], indent=2), flush=True)


if __name__ == "__main__":
    main()
