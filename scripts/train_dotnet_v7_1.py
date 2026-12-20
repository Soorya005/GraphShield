"""
Train and blind-test GraphShield .NET v7.1 CIL specialist (Ground Rule 4 pure-graph CIL features).

Fixes the blind TU Delft 2026 .NET malware gap caught in §23 (0.6327 AUC, 1/15 TPR):
  - Adds 2026 TU Delft HF `hf26_train` split ONLY (25 benign + 68 malware) to Dike + WinFW + MB v7.
  - Quarantines `hf26_blind_test` (13 benign + 43 unseen 2026 malware) strictly out of SVD/training/tuning.
  - Regularizes HistGradientBoosting (l2=1.0, max_leaf_nodes=15, min_samples_leaf=15) to curb
    overconfident -10.6 benign logits on unseen loader stubs.
  - Evaluates 5-fold group-disjoint CV AND single-shot blind `hf26_blind_test` across:
    rf_91d, reg_gbdt_91d, tree_ens_91d, gnn_3hop, and hybrid (gnn + trees).
Saves lightweight bundle to models_v7_proto/dotnet_v7_1/ and outputs_v6/dotnet_v7_1_eval.json.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
import torch
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import balanced_accuracy_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from torch_geometric.loader import DataLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.benchmark_public_models_v5 as bpm  # noqa: E402
import scripts.build_graph_features_v3 as bgf  # noqa: E402
import scripts.train_production_v3 as tp3  # noqa: E402
from scripts.train_dotnet_specialist_v7 import _extract_91d, _metrics, _prob_to_dz, _three_zone_sweep  # noqa: E402
from src.models.improved_graphsage import ImprovedGraphShield  # noqa: E402

DIKE_MANIFEST = PROJECT_ROOT / "data_v5_public_eval" / "manifests" / "dike_cohort_manifest.csv"
MB_MANIFEST = PROJECT_ROOT / "data_v3" / "manifests" / "v7_malware_manifest_dotnet.csv"
LOCAL_BEN_MANIFEST = PROJECT_ROOT / "data_v3" / "manifests" / "v7_confound_dotnet_benign.csv"
HF26_MANIFEST = PROJECT_ROOT / "data_v3" / "manifests" / "v7_hf_thcrull_manifest.csv"

DIKE_CFG_DIR = Path.home() / "graphshield_v7_proto" / "dotnet" / "cfgs_pcc"
MB_CFG_DIR = Path.home() / "graphshield_v7" / "processed" / "cfgs_dotnet" / "malware"
LOCAL_BEN_CFG_DIR = Path.home() / "graphshield_v7" / "processed" / "cfgs_dotnet" / "benign_local"
HF26_CFG_DIR = Path.home() / "graphshield_v7" / "hf26" / "cfgs_dotnet"

WORK_ROOT = Path.home() / "graphshield_v7" / "dotnet_v7_1"
STAGE1_DIR = WORK_ROOT / "stage1"
STAGE2_DIR = WORK_ROOT / "stage2"
MODELS_DIR = PROJECT_ROOT / "models_v7_proto" / "dotnet_v7_1"
OUT_JSON = PROJECT_ROOT / "outputs_v6" / "dotnet_v7_1_eval.json"


def _add_rec(recs: List[Dict[str, Any]], seen: set[str], sha: str, cfg_p: Path, lbl: int, arch: str, src: str, fam: str, grp: str, part: str) -> None:
    if sha in seen or not cfg_p.exists():
        return
    cfg = json.loads(cfg_p.read_text(encoding="utf-8"))
    if int(cfg.get("num_nodes", 0)) < 3:
        return
    npz_p = STAGE1_DIR / f"{sha}.npz"
    if not npz_p.exists():
        bgf._stage1_worker((sha, str(cfg_p), str(npz_p)))
    seen.add(sha)
    recs.append({
        "sha256": sha, "label": lbl, "architecture": arch, "source": src,
        "family": fam, "group_id": grp, "partition": part,
        "split": "train", "cv_fold": 0, "is_legacy": False, "cell_weight": 1.0,
        "file_size": 0, "nodes": int(cfg["num_nodes"]),
    })


def _eval_blind(df: pd.DataFrame, col: str, thr: Dict[str, Any] | None = None) -> Dict[str, Any]:
    y = df["y_true"].to_numpy(dtype=int)
    s = df[col].to_numpy(dtype=float)
    out = _metrics(y, s)
    if thr and "low" in thr and "high" in thr:
        lo, hi = float(thr["low"]), float(thr["high"])
        v = np.where(s >= hi, "MALWARE", np.where(s < lo, "BENIGN", "REVIEW"))
        ben, mal = y == 0, y == 1
        acc = v != "REVIEW"
        ab, am = ben & acc, mal & acc
        out["calibrated_coverage"] = round(float(acc.mean()), 4)
        out["accepted_fpr"] = round(float((v[ab] == "MALWARE").mean()), 4) if ab.any() else None
        out["accepted_tpr"] = round(float((v[am] == "MALWARE").mean()), 4) if am.any() else None
        out["ben_verdicts"] = {k: int(((v == k) & ben).sum()) for k in ("BENIGN", "REVIEW", "MALWARE")}
        out["mal_verdicts"] = {k: int(((v == k) & mal).sum()) for k in ("BENIGN", "REVIEW", "MALWARE")}
    return out


def main() -> None:
    t0 = time.perf_counter()
    for d in (STAGE1_DIR, STAGE2_DIR, MODELS_DIR):
        d.mkdir(parents=True, exist_ok=True)
    bgf.STAGE1_DIR = STAGE1_DIR
    tp3.STAGE1_DIR = STAGE1_DIR

    recs: List[Dict[str, Any]] = []
    seen: set[str] = set()

    # 1. Dike .NET
    dike = pd.read_csv(DIKE_MANIFEST, low_memory=False)
    for r in dike[dike["is_dotnet"].fillna(False).astype(bool)].itertuples(index=False):
        sha = str(r.sha256).lower()
        lbl = int(r.label)
        fam = str(r.family_primary or "dike_ben").strip().lower()
        _add_rec(recs, seen, sha, DIKE_CFG_DIR / f"{sha}.json", lbl, str(r.arch_key or "x86"), "dike_benign" if lbl == 0 else "dike_malware", fam, f"dike_b_{sha[:10]}" if lbl == 0 else f"dike_m_{fam}", "train")

    # 2. MalwareBazaar v7 .NET
    mb = pd.read_csv(MB_MANIFEST, low_memory=False)
    for r in mb[mb["status"] == "SUCCESS"].itertuples(index=False):
        sha = str(r.sha256).lower()
        fam = str(r.family or "unnamed").strip().lower()
        _add_rec(recs, seen, sha, MB_CFG_DIR / f"{sha}_reduced_cfg.json", 1, str(r.architecture or "x86"), "mb_v7_malware", fam, f"mb_{fam}" if fam != "unnamed" else f"mb_u_{sha[:10]}", "train")

    # 3. Windows .NET Framework benign
    lb = pd.read_csv(LOCAL_BEN_MANIFEST, low_memory=False)
    for r in lb[lb["status"] == "SUCCESS"].itertuples(index=False):
        sha = str(r.sha256).lower()
        stem = Path(str(r.name or sha)).stem.split(".")[0].lower()
        _add_rec(recs, seen, sha, LOCAL_BEN_CFG_DIR / f"{sha}_reduced_cfg.json", 0, str(r.architecture or "x86"), str(r.source or "win_dotnet_fw"), "benign_local", f"win_dn_{stem}", "train")

    # 4. TU Delft HF26 .NET (STRICT 70/30 quarantine: hf26_train vs hf26_blind_test!)
    hf = pd.read_csv(HF26_MANIFEST, low_memory=False)
    for r in hf[hf["bucket"] == "DOTNET_OK"].itertuples(index=False):
        sha = str(r.sha256).lower()
        lbl = int(r.label)
        sub = "malware" if lbl == 1 else "benign"
        part = str(r.partition)
        assert part in ("hf26_train", "hf26_blind_test")
        _add_rec(recs, seen, sha, HF26_CFG_DIR / sub / f"{sha}_reduced_cfg.json", lbl, str(r.arch or "x86"), f"hf26_{sub}", f"hf26_{sub}", f"hf26_{sha[:10]}", "hf26_blind_test" if part == "hf26_blind_test" else "train")

    df_all = pd.DataFrame(recs)
    df = df_all[df_all["partition"] == "train"].reset_index(drop=True)
    df_blind = df_all[df_all["partition"] == "hf26_blind_test"].reset_index(drop=True)
    assert not (set(df["sha256"]) & set(df_blind["sha256"])), "Blind leakage!"
    print(f"[DOTNET-v7.1] Train={len(df)} (ben={(df['label']==0).sum()}, mal={(df['label']==1).sum()}) | BLIND hf26={len(df_blind)} (ben={(df_blind['label']==0).sum()}, mal={(df_blind['label']==1).sum()})", flush=True)

    sgkf = StratifiedGroupKFold(n_splits=5)
    oof_rows = []
    infer_ms: List[float] = []
    for fold, (tr_idx, te_idx) in enumerate(sgkf.split(df, df["label"], df["group_id"])):
        tr_recs = df.iloc[tr_idx].to_dict(orient="records")
        te_recs = df.iloc[te_idx].to_dict(orient="records")
        n_b = max(1, sum(r["label"] == 0 for r in tr_recs))
        n_m = max(1, sum(r["label"] == 1 for r in tr_recs))
        tot = len(tr_recs)
        for r in tr_recs:
            r["_sample_weight"] = tot / (2.0 * (n_m if r["label"] == 1 else n_b))
        ben_tr = [r for r in tr_recs if r["label"] == 0]
        mal_tr = [r for r in tr_recs if r["label"] == 1]
        va_recs = ben_tr[: max(1, len(ben_tr) // 5)] + mal_tr[: max(1, len(mal_tr) // 5)]
        tr_sub = ben_tr[max(1, len(ben_tr) // 5) :] + mal_tr[max(1, len(mal_tr) // 5) :]

        svd = bgf.fit_svd_from_stage1([r["sha256"] for r in tr_sub], max_nodes_per_graph=500)
        fold_s2 = STAGE2_DIR / f"fold{fold}"
        fold_s2.mkdir(parents=True, exist_ok=True)
        X_tr, y_tr, _ = _extract_91d(tp3.GraphDiskDataset(tr_recs, fold_s2, svd=svd))
        te_ds = tp3.GraphDiskDataset(te_recs, fold_s2, svd=svd)
        X_te, y_te, te_shas = _extract_91d(te_ds)
        w_tr = np.asarray([tot / (2.0 * (n_m if y == 1 else n_b)) for y in y_tr], dtype=np.float32)

        rf = RandomForestClassifier(n_estimators=250, class_weight="balanced", random_state=43 + fold, n_jobs=-1).fit(X_tr, y_tr)
        gbdt = HistGradientBoostingClassifier(max_iter=150, learning_rate=0.05, max_leaf_nodes=15, min_samples_leaf=15, l2_regularization=1.0, random_state=43 + fold).fit(X_tr, y_tr, sample_weight=w_tr)
        ti = time.perf_counter()
        dz_rf = _prob_to_dz(rf.predict_proba(X_te)[:, 1])
        dz_gb = _prob_to_dz(gbdt.predict_proba(X_te)[:, 1])
        infer_ms.append(((time.perf_counter() - ti) * 1000.0) / max(1, len(X_te)))

        tp3._set_seed(43 + fold)
        tr_loader = DataLoader(tp3.GraphDiskDataset(tr_sub, fold_s2, svd=svd), batch_size=8, shuffle=True, num_workers=0)
        va_loader = DataLoader(tp3.GraphDiskDataset(va_recs, fold_s2, svd=svd), batch_size=8, shuffle=False, num_workers=0)
        te_loader = DataLoader(te_ds, batch_size=8, shuffle=False, num_workers=0)
        model = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
        model, scaler, _ = bpm._train_gnn_model(model, tr_loader, va_loader, epochs=15, lr=1e-3, batch_size=8, grad_accum=2, patience=6, device=torch.device("cpu"))
        pdf = tp3.predict_loader(model, scaler, te_loader, torch.device("cpu"))
        gnn_map = dict(zip(pdf["sha256"].astype(str).str.lower(), pdf["raw_logit_diff"].astype(float)))
        src_map = {r["sha256"]: r["source"] for r in te_recs}
        for h, y, zrf, zgb in zip(te_shas, y_te, dz_rf, dz_gb):
            zgnn = float(gnn_map.get(h, 0.0))
            oof_rows.append({
                "sha256": h, "fold": fold, "y_true": int(y), "source": src_map[h],
                "dz_rf": float(zrf), "dz_gbdt": float(zgb),
                "dz_tree_ens": float(0.5 * zrf + 0.5 * zgb), "dz_gnn": zgnn,
                "dz_hybrid": float(0.5 * zgnn + 0.25 * zrf + 0.25 * zgb),
            })
        print(f"[DOTNET-v7.1] Fold {fold} done (rf={roc_auc_score(y_te, dz_rf):.4f}, gb={roc_auc_score(y_te, dz_gb):.4f})", flush=True)

    oof = pd.DataFrame(oof_rows)
    oof.to_csv(PROJECT_ROOT / "outputs_v6" / "oof_dotnet_v7_1_predictions.csv", index=False)
    y_oof = oof["y_true"].to_numpy(dtype=int)
    thr_tree = _three_zone_sweep(y_oof, oof["dz_tree_ens"].to_numpy())
    thr_hyb = _three_zone_sweep(y_oof, oof["dz_hybrid"].to_numpy())

    # Fit final bundle on train_pool ONLY (hf26_blind_test strictly untouched!)
    all_tr = df.to_dict(orient="records")
    n_bt, n_mt = max(1, sum(r["label"] == 0 for r in all_tr)), max(1, sum(r["label"] == 1 for r in all_tr))
    for r in all_tr:
        r["_sample_weight"] = len(all_tr) / (2.0 * (n_mt if r["label"] == 1 else n_bt))
    svd_full = bgf.fit_svd_from_stage1([r["sha256"] for r in all_tr], max_nodes_per_graph=500)
    full_s2 = STAGE2_DIR / "full"
    full_s2.mkdir(parents=True, exist_ok=True)
    X_tr_f, y_tr_f, _ = _extract_91d(tp3.GraphDiskDataset(all_tr, full_s2, svd=svd_full))
    w_tr_f = np.asarray([len(y_tr_f) / (2.0 * (n_mt if y == 1 else n_bt)) for y in y_tr_f], dtype=np.float32)
    rf_full = RandomForestClassifier(n_estimators=250, class_weight="balanced", random_state=43, n_jobs=-1).fit(X_tr_f, y_tr_f)
    gb_full = HistGradientBoostingClassifier(max_iter=150, learning_rate=0.05, max_leaf_nodes=15, min_samples_leaf=15, l2_regularization=1.0, random_state=43).fit(X_tr_f, y_tr_f, sample_weight=w_tr_f)

    # Train final GNN on 85/15 split of train_pool (0 blind access)
    b_tr = [r for r in all_tr if r["label"] == 0]
    m_tr = [r for r in all_tr if r["label"] == 1]
    va_f = b_tr[: max(1, len(b_tr) // 7)] + m_tr[: max(1, len(m_tr) // 7)]
    tr_f = b_tr[max(1, len(b_tr) // 7) :] + m_tr[max(1, len(m_tr) // 7) :]
    tp3._set_seed(43)
    gnn_full = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
    gnn_full, scaler_full, _ = bpm._train_gnn_model(
        gnn_full,
        DataLoader(tp3.GraphDiskDataset(tr_f, full_s2, svd=svd_full), batch_size=8, shuffle=True, num_workers=0),
        DataLoader(tp3.GraphDiskDataset(va_f, full_s2, svd=svd_full), batch_size=8, shuffle=False, num_workers=0),
        epochs=15, lr=1e-3, batch_size=8, grad_accum=2, patience=6, device=torch.device("cpu"),
    )

    joblib.dump(rf_full, MODELS_DIR / "dotnet_rf_91d.joblib", compress=3)
    joblib.dump(gb_full, MODELS_DIR / "dotnet_reg_gbdt_91d.joblib", compress=3)
    np.savez_compressed(MODELS_DIR / "dotnet_svd_components.npz", components_=svd_full.components_.astype(np.float32))
    torch.save(gnn_full.state_dict(), MODELS_DIR / "dotnet_gnn_3hop.pt")
    torch.save(scaler_full.state_dict(), MODELS_DIR / "dotnet_scaler.pt")
    size_kb = round(sum(p.stat().st_size for p in MODELS_DIR.iterdir() if p.is_file()) / 1024.0, 1)

    # Single-shot blind evaluation on hf26_blind_test!
    bl_recs = df_blind.to_dict(orient="records")
    bl_ds = tp3.GraphDiskDataset(bl_recs, full_s2, svd=svd_full)
    X_bl, y_bl, bl_shas = _extract_91d(bl_ds)
    dz_bl_rf = _prob_to_dz(rf_full.predict_proba(X_bl)[:, 1])
    dz_bl_gb = _prob_to_dz(gb_full.predict_proba(X_bl)[:, 1])
    bl_pdf = tp3.predict_loader(gnn_full, scaler_full, DataLoader(bl_ds, batch_size=8, shuffle=False, num_workers=0), torch.device("cpu"))
    bl_gmap = dict(zip(bl_pdf["sha256"].astype(str).str.lower(), bl_pdf["raw_logit_diff"].astype(float)))
    bl_rows = []
    for h, y, zrf, zgb in zip(bl_shas, y_bl, dz_bl_rf, dz_bl_gb):
        zg = float(bl_gmap.get(h, 0.0))
        bl_rows.append({
            "sha256": h, "y_true": int(y), "dz_rf": float(zrf), "dz_gbdt": float(zgb),
            "dz_tree_ens": float(0.5 * zrf + 0.5 * zgb), "dz_gnn": zg,
            "dz_hybrid": float(0.5 * zg + 0.25 * zrf + 0.25 * zgb),
        })
    bl_df = pd.DataFrame(bl_rows)

    report = {
        "n_train": int(len(df)),
        "train_by_source": df["source"].value_counts().to_dict(),
        "n_blind_hf26": int(len(bl_df)),
        "elapsed_s": round(time.perf_counter() - t0, 1),
        "runtime_profile": {"tree_infer_ms_per_graph": round(float(np.mean(infer_ms)), 4), "bundle_size_kb": size_kb},
        "cv_5fold_oof": {
            m: _metrics(y_oof, oof[col].to_numpy())
            for m, col in (("rf_91d", "dz_rf"), ("reg_gbdt_91d", "dz_gbdt"), ("tree_ens_91d", "dz_tree_ens"), ("gnn_3hop", "dz_gnn"), ("hybrid", "dz_hybrid"))
        },
        "three_zone_thresholds_from_oof": {"tree_ens": thr_tree, "hybrid": thr_hyb},
        "blind_hf26_test_single_shot": {
            "rf_91d": _eval_blind(bl_df, "dz_rf"),
            "reg_gbdt_91d": _eval_blind(bl_df, "dz_gbdt"),
            "tree_ens_91d": _eval_blind(bl_df, "dz_tree_ens", thr_tree),
            "gnn_3hop": _eval_blind(bl_df, "dz_gnn"),
            "hybrid": _eval_blind(bl_df, "dz_hybrid", thr_hyb),
        },
    }
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
