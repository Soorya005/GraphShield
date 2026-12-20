"""
Close remaining offline thesis gaps M3, M4, and M6 cleanly:
  - M4: 3-seed OOF cluster-bootstrap 95% CIs at p=0.5 (v4, v5) and v5.1.0 rescore on v4.
  - M3a: GNNExplainer perturbation faithfulness on v5 and v6 (canonical_test, n=60).
  - M3b: Full-corpus v5 PCC reduction stats (2,841 CV CFGs) + paired unreduced vs PCC
         inference benchmark on n=60 live EXEs (30 benign + 30 Dike malware) for v5.1.0 & v6.
  - M6: Live UPX `upx -d` vs pre-UPX logit/verdict parity control (n=95) on v5.1.0 & v6.

Writes outputs_v6/thesis_gaps_m3_m4_m6.json without modifying deployed v5.1.0 config.
"""
from __future__ import annotations

import concurrent.futures
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
import torch
import torch.nn.functional as F
from sklearn.metrics import accuracy_score, roc_auc_score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.eval_dike_v6_and_packed import load_v51_bundle, load_v6_bundle  # noqa: E402
from scripts.eval_v6_oof_and_external import apply_triage_vec, compute_metrics  # noqa: E402
from scripts.run_explainer_faithfulness_v2 import _drop_nodes, _score_graph  # noqa: E402
from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.abstention import StaticPEInspector  # noqa: E402
from src.models.explainer import GraphShieldExplainer  # noqa: E402
from src.models.upx_unpacker import find_upx_binary, safe_upx_unpack  # noqa: E402
from src.web.bundle import REVIEW_TOOLCHAIN_TAGS, VersionedBundle, extract_and_featurize, predict_ensemble_with_attention, run_angr_subprocess  # noqa: E402

WSL_V3_DATA = Path.home() / "graphshield_v3" / "data_v3"
WSL_V6_ROOT = Path.home() / "graphshield_v6"
DIKE_ROOT = Path("/home/sungod/v5_public_eval")
DIKE_MANIFEST = PROJECT_ROOT / "data_v5_public_eval" / "manifests" / "dike_cohort_manifest.csv"
OUT_JSON = PROJECT_ROOT / "outputs_v6" / "thesis_gaps_m3_m4_m6.json"
SEEDS = (43, 44, 45)


def _load_oof_3seed(outputs_dir: Path, splits_csv: Path) -> pd.DataFrame:
    sp = pd.read_csv(splits_csv, low_memory=False)
    sp["sha_l"] = sp["sha256"].astype(str).str.lower()
    dfs = []
    for s in SEEDS:
        df = pd.read_csv(outputs_dir / f"oof_predictions_v3_seed{s}.csv")
        df["sha_l"] = df["sha256"].astype(str).str.lower()
        dfs.append(df[["sha_l", "y_true", "raw_logit_diff", "y_prob", "architecture", "family", "group_id"]].rename(
            columns={"raw_logit_diff": f"dz_{s}", "y_prob": f"prob_{s}"}
        ))
    ens = dfs[0]
    for nxt in dfs[1:]:
        ens = ens.merge(nxt[["sha_l", *[c for c in nxt.columns if c.startswith(("dz_", "prob_"))]]], on="sha_l", how="inner")
    dz_mat = ens[[f"dz_{s}" for s in SEEDS]].to_numpy(dtype=np.float64)
    ens["mean_dz"] = dz_mat.mean(axis=1)
    ens["seed_spread"] = dz_mat.max(axis=1) - dz_mat.min(axis=1)
    ens["mean_prob"] = ens[[f"prob_{s}" for s in SEEDS]].mean(axis=1)
    return ens.merge(sp[["sha_l", "vendor_group", "toolchain_tag"]].drop_duplicates("sha_l"), on="sha_l", how="left")


def _cluster_ci_p05(df: pd.DataFrame, n_boot: int = 1000, seed: int = 43) -> Dict[str, Any]:
    rng = np.random.default_rng(seed)
    y = df["y_true"].to_numpy(dtype=int)
    dz = df["mean_dz"].to_numpy(dtype=np.float64)
    pred = (dz >= 0.0).astype(int)
    ben, mal = y == 0, y == 1
    pt = {
        "n": int(len(df)),
        "n_ben": int(ben.sum()),
        "n_mal": int(mal.sum()),
        "roc_auc": round(float(roc_auc_score(y, dz)), 4),
        "fpr_p05": round(float(((pred == 1) & ben).sum() / max(1, int(ben.sum()))), 4),
        "tpr_p05": round(float(((pred == 1) & mal).sum() / max(1, int(mal.sum()))), 4),
    }
    bdf = df[ben].copy()
    mdf = df[mal].copy()
    bdf["_cl"] = bdf["vendor_group"].fillna(bdf["group_id"]).astype(str).str.lower()
    mdf["_cl"] = mdf["family"].fillna(mdf["group_id"]).astype(str).str.lower()
    bg = [g for _, g in bdf.groupby("_cl")]
    mg = [g for _, g in mdf.groupby("_cl")]
    boots = {"roc_auc": [], "fpr_p05": [], "tpr_p05": []}
    for _ in range(n_boot):
        sub = pd.concat([
            *[bg[i] for i in rng.integers(0, len(bg), size=len(bg))],
            *[mg[i] for i in rng.integers(0, len(mg), size=len(mg))],
        ], ignore_index=True)
        yb = sub["y_true"].to_numpy(dtype=int)
        dzb = sub["mean_dz"].to_numpy(dtype=np.float64)
        pb = (dzb >= 0.0).astype(int)
        boots["roc_auc"].append(float(roc_auc_score(yb, dzb)))
        boots["fpr_p05"].append(float(((pb == 1) & (yb == 0)).sum() / max(1, int((yb == 0).sum()))))
        boots["tpr_p05"].append(float(((pb == 1) & (yb == 1)).sum() / max(1, int((yb == 1).sum()))))
    pt["ci_95"] = {k: [round(float(np.quantile(v, 0.025)), 4), round(float(np.quantile(v, 0.975)), 4)] for k, v in boots.items()}
    return pt


def _cluster_ci_v51_rescore(df: pd.DataFrame, n_boot: int = 1000, seed: int = 43) -> Dict[str, Any]:
    rng = np.random.default_rng(seed)

    def _verdicts(sub: pd.DataFrame) -> np.ndarray:
        out = np.empty(len(sub), dtype=object)
        for arch, thr, sc in (
            ("x86", (-1.3534, 3.3894), None),
            ("x64", (-3.0552, 2.9423), 2.5),
        ):
            m = (sub["architecture"] == arch).to_numpy()
            if m.any():
                out[m] = apply_triage_vec(sub.iloc[m], thr[0], thr[1], sc)
        return out

    pt = compute_metrics(df, _verdicts(df))
    bdf = df[df["y_true"] == 0].copy()
    mdf = df[df["y_true"] == 1].copy()
    bdf["_cl"] = bdf["vendor_group"].fillna(bdf["group_id"]).astype(str).str.lower()
    mdf["_cl"] = mdf["family"].fillna(mdf["group_id"]).astype(str).str.lower()
    bg = [g for _, g in bdf.groupby("_cl")]
    mg = [g for _, g in mdf.groupby("_cl")]
    boots: Dict[str, List[float]] = {"accepted_fpr": [], "accepted_tpr": [], "coverage": []}
    for _ in range(n_boot):
        sub = pd.concat([
            *[bg[i] for i in rng.integers(0, len(bg), size=len(bg))],
            *[mg[i] for i in rng.integers(0, len(mg), size=len(mg))],
        ], ignore_index=True)
        m = compute_metrics(sub, _verdicts(sub))
        for k in boots:
            boots[k].append(float(m[k]))
    pt["ci_95"] = {k: [round(float(np.quantile(v, 0.025)), 4), round(float(np.quantile(v, 0.975)), 4)] for k, v in boots.items()}
    return pt


def run_m4() -> Dict[str, Any]:
    print("[M4] Computing seed-pooled cluster CIs for v4 and v5 OOF...", flush=True)
    v4 = _load_oof_3seed(PROJECT_ROOT / "outputs_v4", PROJECT_ROOT / "data_v3" / "manifests" / "protocol_splits_v4.csv")
    v5 = _load_oof_3seed(PROJECT_ROOT / "outputs_v5", PROJECT_ROOT / "data_v3" / "manifests" / "protocol_splits_v5.csv")
    return {
        "v4_oof_p05": _cluster_ci_p05(v4),
        "v5_oof_p05": _cluster_ci_p05(v5),
        "v4_oof_rescored_v5_1_0": _cluster_ci_v51_rescore(v4),
    }


def _run_faithfulness(bundle: VersionedBundle, test_csv: Path, stage2_dir: Path, n_per_cls: int = 30) -> Dict[str, Any]:
    rng = np.random.default_rng(42)
    df = pd.read_csv(test_csv)
    df["sha"] = df["sha256"].astype(str).str.lower()
    sub = df[(df["num_nodes"] >= 30) & (df["num_nodes"] <= 1500)].copy()
    sample = pd.concat([
        sub[sub["y_true"] == 1].sort_values("y_prob", ascending=False).head(n_per_cls),
        sub[sub["y_true"] == 0].sort_values("y_prob", ascending=True).head(n_per_cls),
    ], ignore_index=True)

    explainer = GraphShieldExplainer(bundle.model, epochs=40)
    rows = []
    for r in sample.itertuples(index=False):
        pt_p = stage2_dir / f"{r.sha}.pt"
        if not pt_p.exists():
            continue
        data = torch.load(pt_p, map_location="cpu", weights_only=False)
        x, ei = data.x.float(), data.edge_index.long()
        if x.size(0) < 25:
            continue
        p0, dz0 = _score_graph(bundle, x, ei)
        expl = explainer.explainer(x, ei, batch=torch.zeros(x.size(0), dtype=torch.long))
        nm = expl.node_mask
        if nm is not None:
            imp = nm.squeeze(-1).abs().sum(dim=1).detach().cpu().numpy() if nm.dim() == 2 else nm.abs().detach().cpu().numpy()
        else:
            imp = np.zeros(x.size(0), dtype=np.float32)
            em = expl.edge_mask.detach().cpu().numpy()
            enp = ei.numpy()
            for idx_e, w in enumerate(em):
                imp[enp[0, idx_e]] += float(w)
                imp[enp[1, idx_e]] += float(w)
        order = np.argsort(-imp)
        rec: Dict[str, Any] = {"sha256": r.sha, "y_true": int(r.y_true)}
        for k in (5, 10, 20):
            xk, eik = _drop_nodes(x, ei, order[:k])
            pk, dzk = _score_graph(bundle, xk, eik)
            rec[f"topk_{k}_pd"] = abs(p0 - pk)
            rec[f"topk_{k}_zd"] = abs(dz0 - dzk)
            rpd, rzd = [], []
            for _ in range(15):
                rk = rng.choice(x.size(0), size=min(k, x.size(0) - 1), replace=False)
                xr, eir = _drop_nodes(x, ei, rk)
                pr, dzr = _score_graph(bundle, xr, eir)
                rpd.append(abs(p0 - pr))
                rzd.append(abs(dz0 - dzr))
            rec[f"rand_{k}_pd"] = float(np.mean(rpd))
            rec[f"rand_{k}_zd"] = float(np.mean(rzd))
        rows.append(rec)

    rdf = pd.DataFrame(rows)
    summary: Dict[str, Any] = {"n_graphs": int(len(rdf))}
    for k in (5, 10, 20):
        diffs = (rdf[f"topk_{k}_pd"] - rdf[f"rand_{k}_pd"]).to_numpy()
        boots = [float(np.mean(rng.choice(diffs, size=len(diffs), replace=True))) for _ in range(1000)]
        summary[f"k={k}"] = {
            "topk_prob_drop_mean": round(float(rdf[f"topk_{k}_pd"].mean()), 4),
            "randk_prob_drop_mean": round(float(rdf[f"rand_{k}_pd"].mean()), 4),
            "delta_prob_drop_mean": round(float(diffs.mean()), 4),
            "delta_prob_drop_ci95": [round(float(np.quantile(boots, 0.025)), 4), round(float(np.quantile(boots, 0.975)), 4)],
            "topk_logit_drop_mean": round(float(rdf[f"topk_{k}_zd"].mean()), 4),
            "randk_logit_drop_mean": round(float(rdf[f"rand_{k}_zd"].mean()), 4),
        }
    return summary


def run_m3a(b_v5: VersionedBundle, b_v6: VersionedBundle) -> Dict[str, Any]:
    print("[M3a] Running GNNExplainer perturbation faithfulness on v5 and v6...", flush=True)
    return {
        "v5_seed43": _run_faithfulness(b_v5, PROJECT_ROOT / "outputs_v5" / "canonical_test_predictions_v3_seed43.csv", WSL_V3_DATA / "stage2_cache_v5"),
        "v6_seed43": _run_faithfulness(b_v6, PROJECT_ROOT / "outputs_v6" / "canonical_test_predictions_v3_seed43.csv", WSL_V6_ROOT / "stage2_cache_v6"),
    }


def run_m3b_pcc(b_v5: VersionedBundle, b_v6: VersionedBundle) -> Dict[str, Any]:
    print("[M3b] Computing v5 full-corpus PCC reduction + 60-file paired unreduced vs PCC ablation...", flush=True)
    sp5 = pd.read_csv(PROJECT_ROOT / "data_v3" / "manifests" / "protocol_splits_v5.csv", low_memory=False)
    cv5 = sp5[sp5["split"].isin(["train", "val", "test"]) & sp5["extraction_status"].isin(["SUCCESS", "REUSED_NORM_T_DR_T"])].copy()
    cv5["sha"] = cv5["sha256"].astype(str).str.lower()

    cfgs_root = WSL_V3_DATA / "processed" / "cfgs_v3_uniform"
    sha_to_cfg = {p.name.replace("_cfg.json", "").lower(): p for p in cfgs_root.rglob("*_cfg.json")}
    tot_on = tot_pn = tot_oe = tot_pe = n_ok = 0
    per_graph_pct = []
    for sha in cv5["sha"]:
        cp = sha_to_cfg.get(sha)
        if not cp:
            continue
        d = json.loads(cp.read_text(encoding="utf-8"))
        nodes = d.get("nodes") or []
        edges = d.get("edges") or []
        pn, pe = len(nodes), len(edges)
        rem_n = sum(len(e.get("original_nodes") or []) for e in edges if e.get("is_compressed"))
        comp_e = sum(1 for e in edges if e.get("is_compressed"))
        exp_e = sum(len(e.get("original_edges") or []) for e in edges if e.get("is_compressed"))
        on = pn + rem_n
        oe = pe - comp_e + exp_e
        tot_on += on
        tot_pn += pn
        tot_oe += oe
        tot_pe += pe
        n_ok += 1
        per_graph_pct.append((1.0 - pn / max(1, on)) * 100.0)

    # Paired unreduced vs PCC inference on 30 small benign + 30 small Dike malware
    ben_raw = sorted([p for p in (PROJECT_ROOT / "data_v3" / "raw" / "benign").rglob("*") if p.is_file() and 20_000 <= p.stat().st_size <= 450_000])[:30]
    dike = pd.read_csv(DIKE_MANIFEST, low_memory=False)
    mal_rows = dike[(dike["label"] == 1) & (dike["prescreen_abstention_code"].isna()) & (dike["raw_size_mb"] <= 0.45)].head(30)
    targets = [(str(p), 0) for p in ben_raw] + [(str(DIKE_ROOT / str(r.raw_path)), 1) for r in mal_rows.itertuples(index=False)]

    def _extract_raw(item: Tuple[str, int]):
        fp, lbl = item
        cfg, _, err, _ = run_angr_subprocess(fp, timeout_s=60, memory_cap_mb=4096)
        if cfg is None or len(cfg.get("nodes") or []) == 0:
            return None
        return fp, lbl, cfg, compress_cfg(cfg)

    paired = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        for res in ex.map(_extract_raw, targets):
            if res is not None:
                paired.append(res)

    def _eval_bundle(bundle: VersionedBundle) -> Dict[str, Any]:
        ys, p_o, p_p, dz_o, dz_p, ms_o, ms_p = [], [], [], [], [], [], []
        for _, lbl, cfg_o, cfg_p in paired:
            fo = extract_and_featurize(bundle, cfg_dict=cfg_o, reduce_pcc=False, max_nodes_abstain=500000)
            fp = extract_and_featurize(bundle, cfg_dict=cfg_p, reduce_pcc=False, is_already_reduced=True, max_nodes_abstain=500000)
            if fo.get("error_code") or fp.get("error_code"):
                continue
            t1 = time.perf_counter()
            po = predict_ensemble_with_attention(bundle, fo["x"], fo["edge_index"])
            mo = (time.perf_counter() - t1) * 1000.0
            t2 = time.perf_counter()
            pp = predict_ensemble_with_attention(bundle, fp["x"], fp["edge_index"])
            mp = (time.perf_counter() - t2) * 1000.0
            ys.append(lbl)
            p_o.append(po["mean_p_mal"])
            p_p.append(pp["mean_p_mal"])
            dz_o.append(po["mean_delta_z"])
            dz_p.append(pp["mean_delta_z"])
            ms_o.append(mo)
            ms_p.append(mp)
        y_arr = np.asarray(ys)
        pred_o = (np.asarray(p_o) >= 0.5).astype(int)
        pred_p = (np.asarray(p_p) >= 0.5).astype(int)
        return {
            "n_paired": len(ys),
            "median_orig_ms": round(float(np.median(ms_o)), 2),
            "median_pcc_ms": round(float(np.median(ms_p)), 2),
            "flip_disagreement_pct": round(float((pred_o != pred_p).mean() * 100.0), 2),
            "mean_abs_dz_diff": round(float(np.mean(np.abs(np.asarray(dz_o) - np.asarray(dz_p)))), 4),
            "orig_auc": round(float(roc_auc_score(y_arr, p_o)), 4),
            "pcc_auc": round(float(roc_auc_score(y_arr, p_p)), 4),
            "orig_acc": round(float(accuracy_score(y_arr, pred_o)), 4),
            "pcc_acc": round(float(accuracy_score(y_arr, pred_p)), 4),
        }

    return {
        "full_corpus_v5_cv": {
            "n_graphs": n_ok,
            "pooled_node_reduction_pct": round((1.0 - tot_pn / max(1, tot_on)) * 100.0, 2),
            "mean_per_graph_node_reduction_pct": round(float(np.mean(per_graph_pct)), 2),
            "pooled_edge_reduction_pct": round((1.0 - tot_pe / max(1, tot_oe)) * 100.0, 2),
        },
        "paired_live_v5_1_0": _eval_bundle(b_v5),
        "paired_live_v6_0_0": _eval_bundle(b_v6),
    }


def run_m6_upx(b_v5: VersionedBundle, b_v6: VersionedBundle) -> Dict[str, Any]:
    print("[M6] Running n=95 UPX pack -> upx -d -> parity check on v5.1.0 and v6.0.0 Pilot...", flush=True)
    upx_bin = find_upx_binary()
    upx_df = pd.read_csv(PROJECT_ROOT / "outputs_v2" / "upx_benign_test_v2.csv")
    upx_ok = upx_df[upx_df["pack_ok"] == True].copy()
    target_shas = set(upx_ok["sha256"].astype(str).str.lower())

    raw_map = {p.stem.lower(): p for p in (PROJECT_ROOT / "data_v3" / "raw" / "benign").rglob("*") if p.is_file() and p.stem.lower() in target_shas}
    cfg_map = {p.name.replace("_cfg.json", "").lower(): p for p in (WSL_V3_DATA / "processed" / "cfgs_v3_uniform").rglob("*_cfg.json")}

    pairs = [(sha, raw_map[sha], cfg_map[sha]) for sha in sorted(target_shas) if sha in raw_map and sha in cfg_map]
    upx_cfg_dir = Path("/tmp/m6_upx_cfgs")
    upx_cfg_dir.mkdir(parents=True, exist_ok=True)

    def _unpack_and_cfg(item: Tuple[str, Path, Path]):
        sha, raw_p, orig_cfg_p = item
        out_p = upx_cfg_dir / f"{sha}.json"
        if out_p.exists():
            return sha, orig_cfg_p, out_p
        with tempfile.TemporaryDirectory(prefix="m6_upx_") as td:
            packed = Path(td) / f"packed_{sha}.exe"
            shutil.copy2(raw_p, packed)
            pr = subprocess.run([upx_bin, "-1", "-q", str(packed)], capture_output=True, text=True, timeout=20)
            if pr.returncode != 0:
                return None
            ur = safe_upx_unpack(str(packed), td, upx_bin=upx_bin)
            if not ur.ok or not ur.unpacked_path:
                return None
            cfg, _, _, _ = run_angr_subprocess(ur.unpacked_path, timeout_s=60, memory_cap_mb=4096)
            if cfg is None:
                return None
            out_p.write_text(json.dumps(compress_cfg(cfg)), encoding="utf-8")
            return sha, orig_cfg_p, out_p

    ready = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        for res in ex.map(_unpack_and_cfg, pairs):
            if res is not None:
                ready.append(res)

    sp5 = pd.read_csv(PROJECT_ROOT / "data_v3" / "manifests" / "protocol_splits_v5.csv", low_memory=False)
    sp5_shas = sp5["sha256"].astype(str).str.lower()
    arch_map = dict(zip(sp5_shas, sp5["architecture"].fillna("x64").astype(str)))
    tc_map = dict(zip(sp5_shas, sp5["toolchain_tag"].fillna("").astype(str)))

    def _compare(bundle: VersionedBundle) -> Dict[str, Any]:
        dz_orig, dz_unp, p_orig, p_unp, matches = [], [], [], [], []
        for sha, orig_cp, unp_cp in ready:
            fo = extract_and_featurize(bundle, cfg_dict=json.loads(orig_cp.read_text(encoding="utf-8")), reduce_pcc=True, is_already_reduced=True)
            fu = extract_and_featurize(bundle, cfg_dict=json.loads(unp_cp.read_text(encoding="utf-8")), reduce_pcc=True, is_already_reduced=True)
            po = predict_ensemble_with_attention(bundle, fo["x"], fo["edge_index"])
            pu = predict_ensemble_with_attention(bundle, fu["x"], fu["edge_index"])
            arch = arch_map.get(sha, "x64")
            tc = tc_map.get(sha, "")
            vo, _ = bundle.triage_from_logits(po["mean_delta_z"], arch, tc, po["seed_delta_zs"])
            vu, _ = bundle.triage_from_logits(pu["mean_delta_z"], arch, tc, pu["seed_delta_zs"])
            dz_orig.append(po["mean_delta_z"])
            dz_unp.append(pu["mean_delta_z"])
            p_orig.append(po["mean_p_mal"])
            p_unp.append(pu["mean_p_mal"])
            matches.append(vo == vu)
        diff = np.abs(np.asarray(dz_orig) - np.asarray(dz_unp))
        return {
            "n_pairs": len(ready),
            "mean_abs_dz_diff": round(float(diff.mean()), 6),
            "max_abs_dz_diff": round(float(diff.max()), 6),
            "corr_dz": round(float(np.corrcoef(dz_orig, dz_unp)[0, 1]), 6),
            "verdict_match_3way_count": int(sum(matches)),
            "p05_match_count": int(sum((a >= 0.5) == (b >= 0.5) for a, b in zip(p_orig, p_unp))),
        }

    return {"n_pairs_found": len(pairs), "n_pairs_verified": len(ready), "v5_1_0": _compare(b_v5), "v6_0_0_pilot": _compare(b_v6)}


def main() -> None:
    t0 = time.perf_counter()
    b_v5 = load_v51_bundle()
    b_v6 = load_v6_bundle()
    report: Dict[str, Any] = {}
    report["M4_cluster_cis"] = run_m4()
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    report["M3a_explainer_faithfulness"] = run_m3a(b_v5, b_v6)
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    report["M3b_pcc_ablation"] = run_m3b_pcc(b_v5, b_v6)
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    report["M6_upx_unpacked_parity"] = run_m6_upx(b_v5, b_v6)
    report["elapsed_s"] = round(time.perf_counter() - t0, 1)
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
