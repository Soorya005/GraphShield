"""
Evaluate GraphShield v6.0.0 Pilot vs v5.1.0 on DikeDataset:
  Part A: All 4,062 already-extracted uniform PCC CFGs (overall, leak-free vs v6 splits,
          arch, linker, and toolchain strata with 1,000-resample 95% bootstrap CIs).
  Part B: Packaged / Packed PEs (4,370 Dike PACKED abstentions):
          - All UPX-section PEs via static `upx -d` (src/models/upx_unpacker.py)
          - Full-4,370 Candidate A (exec_only) partition + live angr CFG extraction on all
            newly admitted benign + deterministic n=100 stratified sample of Candidate A malware,
            scored with both v5.1.0 and v6.0.0 Pilot.
"""
from __future__ import annotations

import argparse
import ast
import concurrent.futures
import json
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.abstention import GraphStructuralScreener, StaticPEInspector  # noqa: E402
from src.models.upx_unpacker import is_upx_candidate, safe_upx_unpack  # noqa: E402
from src.web.bundle import (  # noqa: E402
    REVIEW_TOOLCHAIN_TAGS,
    VersionedBundle,
    extract_and_featurize,
    predict_ensemble_with_attention,
    run_angr_subprocess,
)

DIKE_ROOT = Path("/home/sungod/v5_public_eval")
DIKE_CFGS_PCC = DIKE_ROOT / "dikedataset" / "processed" / "cfgs_pcc"
DIKE_PACKED_CFGS_PCC = DIKE_ROOT / "dikedataset" / "processed" / "cfgs_pcc_packed"
DIKE_MANIFEST = PROJECT_ROOT / "data_v5_public_eval" / "manifests" / "dike_cohort_manifest.csv"
DIKE_V5_PREDS = PROJECT_ROOT / "outputs_v5_public_eval" / "dike_v5_full_predictions.csv"
SPLITS_V6 = PROJECT_ROOT / "data_v3" / "manifests" / "protocol_splits_v6.csv"

OUT_JSON = PROJECT_ROOT / "outputs_v6" / "dike_v6_and_packed_eval.json"
OUT_SCORED_CSV = PROJECT_ROOT / "outputs_v6" / "dike_v6_scored_predictions.csv"
OUT_PACKED_CSV = PROJECT_ROOT / "outputs_v6" / "dike_packed_eval_predictions.csv"

V51_THRESHOLDS = {"x86": {"low": -1.3534, "high": 3.3894}, "x64": {"low": -3.0552, "high": 2.9423}}
V51_SPREAD = {"x86": None, "x64": 2.5}

V6_THRESHOLDS = {"x86": {"low": -1.5940, "high": 2.8736}, "x64": {"low": -4.5818, "high": 3.8334}}
V6_SPREAD = {"x86": None, "x64": 4.0}


def load_v51_bundle() -> VersionedBundle:
    m = PROJECT_ROOT / "models_v5"
    return VersionedBundle.load_ensemble(
        model_paths=[m / f"best_production_graphshield_v3_seed{s}.pt" for s in (43, 44, 45)],
        scaler_paths=[m / f"temperature_scaler_v3_seed{s}.pt" for s in (43, 44, 45)],
        svd_path=m / "fitted_svd_32_v5_components.npz",
        thresholds_by_arch=V51_THRESHOLDS,
        spread_cutoffs_by_arch=V51_SPREAD,
        version="v5.1.0",
    )


def load_v6_bundle() -> VersionedBundle:
    m = PROJECT_ROOT / "models_v6"
    svd_p = m / "fitted_svd_32_v6_components.npz"
    if not svd_p.exists():
        svd_p = m / "fitted_svd_32_v6.joblib"
    return VersionedBundle.load_ensemble(
        model_paths=[m / f"best_production_graphshield_v3_seed{s}.pt" for s in (43, 44, 45)],
        scaler_paths=[m / f"temperature_scaler_v3_seed{s}.pt" for s in (43, 44, 45)],
        svd_path=svd_p,
        thresholds_by_arch=V6_THRESHOLDS,
        spread_cutoffs_by_arch=V6_SPREAD,
        version="v6.0.0-pilot",
    )


def _metrics_from_df(df: pd.DataFrame, verdict_col: str, dz_col: str, *, n_boot: int = 1000, seed: int = 43) -> Dict[str, Any]:
    if df.empty:
        return {"n": 0}
    y = df["label"].to_numpy(dtype=int)
    v = df[verdict_col].astype(str).to_numpy()
    dz = df[dz_col].to_numpy(dtype=np.float64)
    ben = y == 0
    mal = y == 1
    acc_ben = ben & (v != "REVIEW")
    acc_mal = mal & (v != "REVIEW")
    auc = float(roc_auc_score(y, dz)) if (ben.any() and mal.any()) else None
    direct_pred = (dz >= 0.0).astype(int)
    direct_fpr = float(((direct_pred == 1) & ben).sum() / max(1, int(ben.sum()))) if ben.any() else None
    direct_tpr = float(((direct_pred == 1) & mal).sum() / max(1, int(mal.sum()))) if mal.any() else None

    res: Dict[str, Any] = {
        "n": int(len(df)),
        "n_ben": int(ben.sum()),
        "n_mal": int(mal.sum()),
        "roc_auc": round(auc, 4) if auc is not None else None,
        "coverage": round(float((v != "REVIEW").sum() / len(df)), 4),
        "accepted_fpr": round(float(((v == "MALWARE") & acc_ben).sum() / max(1, int(acc_ben.sum()))), 4) if acc_ben.any() else None,
        "accepted_tpr": round(float(((v == "MALWARE") & acc_mal).sum() / max(1, int(acc_mal.sum()))), 4) if acc_mal.any() else None,
        "overall_ben_fpr": round(float(((v == "MALWARE") & ben).sum() / max(1, int(ben.sum()))), 4) if ben.any() else None,
        "overall_mal_fnr": round(float(((v == "BENIGN") & mal).sum() / max(1, int(mal.sum()))), 4) if mal.any() else None,
        "direct_p05_fpr": round(direct_fpr, 4) if direct_fpr is not None else None,
        "direct_p05_tpr": round(direct_tpr, 4) if direct_tpr is not None else None,
        "ben_verdicts": {k: int(((v == k) & ben).sum()) for k in ("BENIGN", "REVIEW", "MALWARE")},
        "mal_verdicts": {k: int(((v == k) & mal).sum()) for k in ("BENIGN", "REVIEW", "MALWARE")},
    }
    if n_boot > 0 and len(df) >= 10:
        rng = np.random.default_rng(seed)
        boots: Dict[str, List[float]] = {"roc_auc": [], "accepted_fpr": [], "accepted_tpr": [], "coverage": []}
        idx_ben = np.flatnonzero(ben)
        idx_mal = np.flatnonzero(mal)
        for _ in range(n_boot):
            pick = np.concatenate([
                rng.choice(idx_ben, size=len(idx_ben), replace=True) if len(idx_ben) else np.empty(0, dtype=int),
                rng.choice(idx_mal, size=len(idx_mal), replace=True) if len(idx_mal) else np.empty(0, dtype=int),
            ])
            yb, vb, dzb = y[pick], v[pick], dz[pick]
            bb, mb = yb == 0, yb == 1
            ab, am = bb & (vb != "REVIEW"), mb & (vb != "REVIEW")
            boots["coverage"].append(float((vb != "REVIEW").sum() / len(pick)))
            if bb.any() and mb.any():
                boots["roc_auc"].append(float(roc_auc_score(yb, dzb)))
            if ab.any():
                boots["accepted_fpr"].append(float(((vb == "MALWARE") & ab).sum() / int(ab.sum())))
            if am.any():
                boots["accepted_tpr"].append(float(((vb == "MALWARE") & am).sum() / int(am.sum())))
        res["ci_95"] = {
            k: [round(float(np.quantile(vals, 0.025)), 4), round(float(np.quantile(vals, 0.975)), 4)]
            for k, vals in boots.items() if vals
        }
    return res


def eval_scored_dike(bundle_v51: VersionedBundle, bundle_v6: VersionedBundle) -> Dict[str, Any]:
    man = pd.read_csv(DIKE_MANIFEST, low_memory=False)
    man["sha_l"] = man["sha256"].astype(str).str.lower()
    sp6 = pd.read_csv(SPLITS_V6, low_memory=False)
    v6_shas = set(sp6["sha256"].astype(str).str.lower())

    v5_df = pd.read_csv(DIKE_V5_PREDS, low_memory=False)
    v5_df["sha_l"] = v5_df["sha256"].astype(str).str.lower()
    scored = v5_df[v5_df["decision"] == "PREDICTED"].copy()
    scored = scored.merge(
        man[["sha_l", "linker_ver", "leak_in_protocol_v5", "leak_in_any_manifest"]],
        on="sha_l",
        how="left",
    )
    scored["leak_in_protocol_v6"] = scored["sha_l"].isin(v6_shas)
    scored["is_older_or_other_linker"] = ~scored["linker_ver"].astype(str).str.startswith("14.")

    if OUT_SCORED_CSV.exists():
        cached_scored = pd.read_csv(OUT_SCORED_CSV, low_memory=False)
        if len(cached_scored) == len(scored):
            print(f"[Part A] Reusing cached {len(cached_scored)} scored Dike rows from {OUT_SCORED_CSV.name}", flush=True)
            scored = cached_scored
            leakfree_v6 = scored[~scored["leak_in_protocol_v6"]].copy()
            return {
                "n_scored_graphs": int(len(scored)),
                "leak_in_protocol_v5": int(scored["leak_in_protocol_v5"].fillna(False).astype(bool).sum()),
                "leak_in_protocol_v6": int(scored["leak_in_protocol_v6"].sum()),
                "v5_1_0": {
                    "overall": _metrics_from_df(scored, "v51_verdict", "delta_z"),
                    "leakfree_v6": _metrics_from_df(leakfree_v6, "v51_verdict", "delta_z"),
                    "by_toolchain": {
                        str(tc): _metrics_from_df(g, "v51_verdict", "delta_z")
                        for tc, g in scored.groupby(scored["toolchain_tag"].fillna("unknown"))
                    },
                    "by_linker": {
                        "older_or_other": _metrics_from_df(scored[scored["is_older_or_other_linker"]], "v51_verdict", "delta_z"),
                        "msvc_14x": _metrics_from_df(scored[~scored["is_older_or_other_linker"]], "v51_verdict", "delta_z"),
                    },
                },
                "v6_0_0_pilot": {
                    "overall": _metrics_from_df(scored, "v6_verdict", "v6_delta_z"),
                    "leakfree_v6": _metrics_from_df(leakfree_v6, "v6_verdict", "v6_delta_z"),
                    "by_toolchain": {
                        str(tc): _metrics_from_df(g, "v6_verdict", "v6_delta_z")
                        for tc, g in scored.groupby(scored["toolchain_tag"].fillna("unknown"))
                    },
                    "by_linker": {
                        "older_or_other": _metrics_from_df(scored[scored["is_older_or_other_linker"]], "v6_verdict", "v6_delta_z"),
                        "msvc_14x": _metrics_from_df(scored[~scored["is_older_or_other_linker"]], "v6_verdict", "v6_delta_z"),
                    },
                },
            }

    print(f"[Part A] Scoring {len(scored)} cached Dike PCC CFGs with v6.0.0 Pilot...", flush=True)
    v51_verdicts: List[str] = []
    v6_dzs: List[float] = []
    v6_probs: List[float] = []
    v6_spreads: List[float] = []
    v6_verdicts: List[str] = []

    for i, row in enumerate(scored.itertuples(index=False), 1):
        sha = str(row.sha_l)
        arch = "x86" if pd.isna(row.arch_key) else str(row.arch_key)
        tc = "" if pd.isna(row.toolchain_tag) else str(row.toolchain_tag)
        # Exact v5.1.0 re-triage from stored 3-seed delta_zs
        try:
            s5_dzs = [float(x) for x in ast.literal_eval(str(row.seed_delta_zs))]
        except Exception:
            s5_dzs = [float(row.delta_z)]
        v51_v, _ = bundle_v51.triage_from_logits(
            delta_z=float(row.delta_z), arch_key=arch, toolchain_tag=tc, seed_delta_zs=s5_dzs
        )
        v51_verdicts.append(v51_v)

        cfg_p = DIKE_CFGS_PCC / f"{sha}.json"
        cfg_dict = json.loads(cfg_p.read_text(encoding="utf-8"))
        feat = extract_and_featurize(bundle_v6, cfg_dict=cfg_dict, reduce_pcc=True, is_already_reduced=True)
        pred = predict_ensemble_with_attention(bundle_v6, feat["x"], feat["edge_index"])
        v6_dz = float(pred["mean_delta_z"])
        s6_dzs = [float(x) for x in pred["seed_delta_zs"]]
        v6_v, _ = bundle_v6.triage_from_logits(
            delta_z=v6_dz, arch_key=arch, toolchain_tag=tc, seed_delta_zs=s6_dzs
        )
        v6_dzs.append(round(v6_dz, 4))
        v6_probs.append(round(float(pred["mean_p_mal"]), 4))
        v6_spreads.append(round(float(max(s6_dzs) - min(s6_dzs)), 4))
        v6_verdicts.append(v6_v)
        if i % 1000 == 0 or i == len(scored):
            print(f"  [Part A progress] {i}/{len(scored)}", flush=True)

    scored["v51_verdict"] = v51_verdicts
    scored["v6_delta_z"] = v6_dzs
    scored["v6_prob_mal"] = v6_probs
    scored["v6_seed_spread"] = v6_spreads
    scored["v6_verdict"] = v6_verdicts

    OUT_SCORED_CSV.parent.mkdir(parents=True, exist_ok=True)
    scored[
        [
            "sha_l", "label", "class", "arch_key", "toolchain_tag", "linker_ver",
            "is_older_or_other_linker", "leak_in_protocol_v5", "leak_in_protocol_v6",
            "delta_z", "v51_verdict", "v6_delta_z", "v6_prob_mal", "v6_seed_spread", "v6_verdict",
            "num_nodes", "num_edges",
        ]
    ].to_csv(OUT_SCORED_CSV, index=False)

    leakfree_v6 = scored[~scored["leak_in_protocol_v6"]].copy()
    out: Dict[str, Any] = {
        "n_scored_graphs": int(len(scored)),
        "leak_in_protocol_v5": int(scored["leak_in_protocol_v5"].fillna(False).astype(bool).sum()),
        "leak_in_protocol_v6": int(scored["leak_in_protocol_v6"].sum()),
        "v5_1_0": {
            "overall": _metrics_from_df(scored, "v51_verdict", "delta_z"),
            "leakfree_v6": _metrics_from_df(leakfree_v6, "v51_verdict", "delta_z"),
            "by_toolchain": {
                str(tc): _metrics_from_df(g, "v51_verdict", "delta_z")
                for tc, g in scored.groupby(scored["toolchain_tag"].fillna("unknown"))
            },
            "by_linker": {
                "older_or_other": _metrics_from_df(scored[scored["is_older_or_other_linker"]], "v51_verdict", "delta_z"),
                "msvc_14x": _metrics_from_df(scored[~scored["is_older_or_other_linker"]], "v51_verdict", "delta_z"),
            },
        },
        "v6_0_0_pilot": {
            "overall": _metrics_from_df(scored, "v6_verdict", "v6_delta_z"),
            "leakfree_v6": _metrics_from_df(leakfree_v6, "v6_verdict", "v6_delta_z"),
            "by_toolchain": {
                str(tc): _metrics_from_df(g, "v6_verdict", "v6_delta_z")
                for tc, g in scored.groupby(scored["toolchain_tag"].fillna("unknown"))
            },
            "by_linker": {
                "older_or_other": _metrics_from_df(scored[scored["is_older_or_other_linker"]], "v6_verdict", "v6_delta_z"),
                "msvc_14x": _metrics_from_df(scored[~scored["is_older_or_other_linker"]], "v6_verdict", "v6_delta_z"),
            },
        },
    }
    return out


def _inspect_packed_pe_candidate_a(raw_path: Path) -> Dict[str, Any]:
    import pefile

    info = StaticPEInspector.inspect_pe(str(raw_path), max_raw_pe_size_mb=15.0)
    if not info.get("is_pe"):
        return {"cat": "invalid_pe", "info": info}
    packer_markers = ("upx", "aspack", "mpress", ".enigma", "themida", ".vmp")
    sec_names = [s.lower() for s in (info.get("section_names") or [])]
    if any(any(m in s for m in packer_markers) for s in sec_names):
        cat = "upx_section" if any("upx" in s for s in sec_names) else "other_packer_section"
        return {"cat": cat, "info": info}

    has_exec_high = False
    try:
        pe = pefile.PE(str(raw_path), fast_load=True)
        for sec in getattr(pe, "sections", []):
            if (sec.Characteristics & 0x20000000) and float(sec.get_entropy()) >= 7.2:
                has_exec_high = True
                break
        pe.close()
    except Exception:
        has_exec_high = True

    if has_exec_high:
        return {"cat": "exec_high_entropy", "info": info}

    other_gate = (
        info.get("too_large")
        or info.get("is_installer")
        or info.get("is_frozen_script")
        or info.get("is_dotnet")
        or info.get("is_mixed_mode")
        or info.get("is_dll")
        or info.get("arch_key") not in ("x86", "x64")
    )
    if other_gate:
        return {"cat": "non_exec_entropy_other_gate", "info": info}
    return {"cat": "candidate_a_admitted", "info": info}


def _extract_cfg_pcc_job(sha: str, file_path: str, timeout_s: int) -> Tuple[str, str, float]:
    out_p = DIKE_PACKED_CFGS_PCC / f"{sha}.json"
    if out_p.exists():
        return sha, "CACHED", 0.0
    cfg, t_s, err_code, _ = run_angr_subprocess(file_path, timeout_s=timeout_s, memory_cap_mb=4096)
    if cfg is None:
        return sha, str(err_code or "TIMEOUT"), t_s
    red = compress_cfg(cfg)
    DIKE_PACKED_CFGS_PCC.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(red), encoding="utf-8")
    return sha, "SUCCESS", t_s


def _score_extracted_item(
    bundle: VersionedBundle,
    screener: GraphStructuralScreener,
    cfg_path: Path,
    arch_key: str,
    toolchain_tag: str,
) -> Dict[str, Any]:
    cfg_dict = json.loads(cfg_path.read_text(encoding="utf-8"))
    feat = extract_and_featurize(bundle, cfg_dict=cfg_dict, reduce_pcc=True, is_already_reduced=True)
    x, ei = feat["x"], feat["edge_index"]
    n_nodes, n_edges = int(x.shape[0]), int(ei.shape[1])
    fatal, _, _ = screener.screen(num_nodes=n_nodes, num_edges=n_edges, is_dotnet=False, is_mixed_mode=False, is_pe=True)
    if fatal is not None:
        return {"status": "ABSTAINED", "code": "ZERO_NODES" if fatal.name == "EMPTY_CFG" else fatal.name, "nodes": n_nodes}
    pred = predict_ensemble_with_attention(bundle, x, ei)
    dz = float(pred["mean_delta_z"])
    verdict, _ = bundle.triage_from_logits(
        delta_z=dz, arch_key=arch_key, toolchain_tag=toolchain_tag, seed_delta_zs=pred["seed_delta_zs"]
    )
    return {
        "status": "PREDICTED",
        "verdict": verdict,
        "direct_verdict": "MALWARE" if dz >= 0.0 else "BENIGN",
        "delta_z": round(dz, 4),
        "nodes": n_nodes,
    }


def eval_packed_dike(
    bundle_v51: VersionedBundle,
    bundle_v6: VersionedBundle,
    *,
    n_canda_mal_sample: int = 100,
    workers: int = 6,
) -> Dict[str, Any]:
    man = pd.read_csv(DIKE_MANIFEST, low_memory=False)
    packed_df = man[man["prescreen_abstention_code"] == "PACKED"].copy()
    packed_df["sha_l"] = packed_df["sha256"].astype(str).str.lower()

    print(f"[Part B] Scanning all {len(packed_df)} Dike PACKED PEs for UPX vs Candidate A...", flush=True)
    cat_counts: Dict[str, Counter] = {"benign": Counter(), "malware": Counter()}
    upx_rows: List[Dict[str, Any]] = []
    canda_ben_rows: List[Dict[str, Any]] = []
    canda_mal_rows: List[Dict[str, Any]] = []

    for row in packed_df.itertuples(index=False):
        raw_p = DIKE_ROOT / str(row.raw_path)
        if not raw_p.exists():
            continue
        cls_name = "benign" if int(row.label) == 0 else "malware"
        pr = "" if pd.isna(row.packed_reason) else str(row.packed_reason).lower()
        row_arch = "x86" if pd.isna(row.arch_key) else str(row.arch_key)
        row_tc = "" if pd.isna(row.toolchain_tag) else str(row.toolchain_tag)
        if pr.startswith("packer_section:"):
            cat = "upx_section" if "upx" in pr else "other_packer_section"
        elif pr.startswith("high_entropy_exec:"):
            cat = "exec_high_entropy"
        else:
            other_gate = (
                float(row.raw_size_mb or 0.0) > 15.0
                or bool(row.is_installer)
                or bool(row.is_frozen_script)
                or bool(row.is_dotnet)
                or bool(row.is_mixed_mode)
                or bool(row.is_dll)
                or row_arch not in ("x86", "x64")
            )
            cat = "non_exec_entropy_other_gate" if other_gate else "candidate_a_admitted"
        cat_counts[cls_name][cat] += 1
        rec = {
            "sha256": str(row.sha_l),
            "label": int(row.label),
            "class": cls_name,
            "raw_path": str(raw_p),
            "arch_key": row_arch,
            "toolchain_tag": row_tc,
            "cat": cat,
        }
        if cat == "upx_section":
            upx_rows.append(rec)
        elif cat == "candidate_a_admitted":
            if int(row.label) == 0:
                canda_ben_rows.append(rec)
            else:
                canda_mal_rows.append(rec)

    # 1) Static UPX unpacking on all UPX-section rows
    upx_outcomes = Counter()
    upx_extract_jobs: List[Tuple[Dict[str, Any], Path]] = []
    upx_tmpdir = tempfile.TemporaryDirectory(prefix="dike_upx_")
    try:
        for rec in upx_rows:
            ures = safe_upx_unpack(rec["raw_path"], upx_tmpdir.name, timeout_s=15, max_unpacked_mb=15.0)
            if not ures.ok or not ures.unpacked_path:
                upx_outcomes[f"unpack_fail:{ures.reason.split(':')[0]}"] += 1
                continue
            uinfo = ures.unpacked_pe_info or {}
            if uinfo.get("is_dotnet"):
                upx_outcomes["post_unpack_abstain:DOTNET"] += 1
                continue
            if uinfo.get("is_dll"):
                upx_outcomes["post_unpack_abstain:DLL"] += 1
                continue
            if uinfo.get("is_packed"):
                upx_outcomes[f"post_unpack_abstain:PACKED:{uinfo.get('packed_reason')}"] += 1
                continue
            if uinfo.get("arch_key") not in ("x86", "x64"):
                upx_outcomes["post_unpack_abstain:UNSUPPORTED_ARCH"] += 1
                continue
            upx_outcomes["post_unpack_PASS"] += 1
            rec["unpacked_arch_key"] = str(uinfo.get("arch_key"))
            rec["unpacked_toolchain"] = str((uinfo.get("toolchain") or {}).get("toolchain_tag") or "")
            upx_extract_jobs.append((rec, Path(ures.unpacked_path)))

        print(f"[Part B] UPX unpack outcomes: {dict(upx_outcomes)}; extracting {len(upx_extract_jobs)} unpacked CFGs...", flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {
                ex.submit(
                    _extract_cfg_pcc_job,
                    rec["sha256"],
                    str(up_path),
                    60 if rec["unpacked_arch_key"] == "x86" else 120,
                ): rec
                for rec, up_path in upx_extract_jobs
            }
            for fut in concurrent.futures.as_completed(futs):
                rec = futs[fut]
                _, st, _ = fut.result()
                rec["extract_status"] = st
    finally:
        upx_tmpdir.cleanup()

    # 2) Stratified sample of Candidate A malware + all Candidate A benign
    rng = np.random.default_rng(43)
    picked_mal: List[Dict[str, Any]] = []
    if canda_mal_rows:
        m_df = pd.DataFrame(canda_mal_rows)
        n_pick = min(n_canda_mal_sample, len(m_df))
        picked_idx = rng.choice(len(m_df), size=n_pick, replace=False)
        picked_mal = m_df.iloc[picked_idx].to_dict(orient="records")
    canda_eval_rows = canda_ben_rows + picked_mal

    print(
        f"[Part B] Extracting Candidate A CFGs: {len(canda_ben_rows)} benign + {len(picked_mal)}/{len(canda_mal_rows)} malware...",
        flush=True,
    )
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {
            ex.submit(
                _extract_cfg_pcc_job,
                rec["sha256"],
                rec["raw_path"],
                60 if rec["arch_key"] == "x86" else 120,
            ): rec
            for rec in canda_eval_rows
        }
        for i, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            rec = futs[fut]
            _, st, _ = fut.result()
            rec["extract_status"] = st
            if i % 25 == 0 or i == len(canda_eval_rows):
                print(f"  [Candidate A extraction] {i}/{len(canda_eval_rows)}", flush=True)

    # Score extracted graphs with v5.1.0 and v6.0.0 Pilot
    screener = GraphStructuralScreener()
    pred_records: List[Dict[str, Any]] = []
    for cohort_name, items in (("upx_unpacked", [r for r, _ in upx_extract_jobs]), ("candidate_a", canda_eval_rows)):
        for rec in items:
            cfg_p = DIKE_PACKED_CFGS_PCC / f"{rec['sha256']}.json"
            if not cfg_p.exists():
                pred_records.append({
                    "cohort": cohort_name, "sha256": rec["sha256"], "label": rec["label"],
                    "arch_key": rec.get("unpacked_arch_key", rec["arch_key"]),
                    "toolchain_tag": rec.get("unpacked_toolchain", rec["toolchain_tag"]),
                    "status": rec.get("extract_status", "FAILED"),
                })
                continue
            arch = rec.get("unpacked_arch_key", rec["arch_key"])
            tc = rec.get("unpacked_toolchain", rec["toolchain_tag"])
            s5 = _score_extracted_item(bundle_v51, screener, cfg_p, arch, tc)
            s6 = _score_extracted_item(bundle_v6, screener, cfg_p, arch, tc)
            pred_records.append({
                "cohort": cohort_name,
                "sha256": rec["sha256"],
                "label": rec["label"],
                "arch_key": arch,
                "toolchain_tag": tc,
                "status": s6["status"],
                "nodes": s6.get("nodes", 0),
                "v51_verdict": s5.get("verdict", s5.get("code")),
                "v51_direct": s5.get("direct_verdict"),
                "v51_dz": s5.get("delta_z"),
                "v6_verdict": s6.get("verdict", s6.get("code")),
                "v6_direct": s6.get("direct_verdict"),
                "v6_dz": s6.get("delta_z"),
            })

    pdf = pd.DataFrame(pred_records)
    pdf.to_csv(OUT_PACKED_CSV, index=False)

    def _summ_cohort(cname: str) -> Dict[str, Any]:
        sub = pdf[pdf["cohort"] == cname]
        pred_sub = sub[sub["status"] == "PREDICTED"]
        out_c: Dict[str, Any] = {
            "total_attempted": int(len(sub)),
            "predicted_count": int(len(pred_sub)),
            "extract_or_screen_abstain": Counter(sub[sub["status"] != "PREDICTED"]["status"].tolist()),
        }
        for tag, vcol, dcol, dzcol in (("v5_1_0", "v51_verdict", "v51_direct", "v51_dz"), ("v6_0_0_pilot", "v6_verdict", "v6_direct", "v6_dz")):
            verdict_by_cls = {}
            for lbl, lname in ((0, "benign"), (1, "malware")):
                g = pred_sub[pred_sub["label"] == lbl]
                if not g.empty:
                    verdict_by_cls[lname] = {
                        "n": int(len(g)),
                        "calibrated": Counter(g[vcol].tolist()),
                        "direct_p05": Counter(g[dcol].tolist()),
                        "median_dz": round(float(g[dzcol].median()), 4),
                    }
            out_c[tag] = verdict_by_cls
        return out_c

    return {
        "dike_packed_partition_4370": {k: dict(v) for k, v in cat_counts.items()},
        "upx_unpack_audit": dict(upx_outcomes),
        "upx_unpacked_scoring": _summ_cohort("upx_unpacked"),
        "candidate_a_eval_scoring": _summ_cohort("candidate_a"),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--canda-sample", type=int, default=100)
    parser.add_argument("--workers", type=int, default=6)
    args = parser.parse_args()

    bundle_v51 = load_v51_bundle()
    bundle_v6 = load_v6_bundle()

    part_a = eval_scored_dike(bundle_v51, bundle_v6)
    part_b = eval_packed_dike(bundle_v51, bundle_v6, n_canda_mal_sample=args.canda_sample, workers=args.workers)

    report = {"part_a_scored_dike_4062": part_a, "part_b_packed_dike_4370": part_b}
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("\n=== DONE -> outputs_v6/dike_v6_and_packed_eval.json ===", flush=True)
    print(json.dumps({
        "part_a_v51_overall": part_a["v5_1_0"]["overall"],
        "part_a_v6_overall": part_a["v6_0_0_pilot"]["overall"],
        "part_b_partition": part_b["dike_packed_partition_4370"],
        "part_b_upx": part_b["upx_unpack_audit"],
        "part_b_upx_scored": part_b["upx_unpacked_scoring"],
        "part_b_canda_scored": part_b["candidate_a_eval_scoring"],
    }, indent=2), flush=True)


if __name__ == "__main__":
    main()
