"""
Train and evaluate the v7 .NET CIL specialist (pure-Python ECMA-335 CIL CFGs, Ground Rule 4).

Combines:
  - DikeDataset .NET CFGs already extracted with src/cfg/dotnet_cil.py (~/graphshield_v7_proto/dotnet/cfgs_pcc/)
  - 200 new MalwareBazaar .NET CFGs (32 families) from ~/graphshield_v7/processed/cfgs_dotnet/malware/
Strictly uniform extractor across both classes. Evaluates 5-fold family-disjoint StratifiedGroupKFold
comparing:
  1. Pure-graph 91D HistGradientBoostingClassifier
  2. Pure-graph 91D RandomForestClassifier
  3. Pure-graph 91D RF+GBDT ensemble (50/50 logit average)
  4. 3-hop ImprovedGraphShield GNN (with fold-local SVD)
Saves lightweight final specialist (GBDT + RF + pickle-free SVD components) into models_v7_proto/dotnet_v7/
and writes outputs_v6/dotnet_v7_specialist_eval.json. Leaves v5.1.0 untouched.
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
from src.models.improved_graphsage import ImprovedGraphShield  # noqa: E402

DIKE_MANIFEST = PROJECT_ROOT / "data_v5_public_eval" / "manifests" / "dike_cohort_manifest.csv"
MB_MANIFEST = PROJECT_ROOT / "data_v3" / "manifests" / "v7_malware_manifest_dotnet.csv"
LOCAL_BEN_MANIFEST = PROJECT_ROOT / "data_v3" / "manifests" / "v7_confound_dotnet_benign.csv"
DIKE_CFG_DIR = Path.home() / "graphshield_v7_proto" / "dotnet" / "cfgs_pcc"
MB_CFG_DIR = Path.home() / "graphshield_v7" / "processed" / "cfgs_dotnet" / "malware"
LOCAL_BEN_CFG_DIR = Path.home() / "graphshield_v7" / "processed" / "cfgs_dotnet" / "benign_local"
WORK_ROOT = Path.home() / "graphshield_v7" / "dotnet_train"
STAGE1_DIR = WORK_ROOT / "stage1"
STAGE2_DIR = WORK_ROOT / "stage2"
MODELS_DIR = PROJECT_ROOT / "models_v7_proto" / "dotnet_v7"
OUT_JSON = PROJECT_ROOT / "outputs_v6" / "dotnet_v7_specialist_eval.json"


def _prob_to_dz(p: np.ndarray) -> np.ndarray:
    pc = np.clip(p.astype(np.float64), 1e-6, 1.0 - 1e-6)
    return np.log(pc / (1.0 - pc))


def _extract_91d(ds_obj: Any) -> Tuple[np.ndarray, np.ndarray, List[str]]:
    xs, ys, shas = [], [], []
    for i in range(len(ds_obj)):
        d = ds_obj[i]
        if d is None:
            continue
        n_v, e_v = int(d.x.shape[0]), int(d.edge_index.shape[1])
        st = np.array([np.log1p(n_v), np.log1p(e_v), float(e_v) / max(1, n_v)], dtype=np.float32)
        if n_v > 0:
            pl = np.concatenate([d.x.mean(dim=0).numpy(), d.x.max(dim=0).values.numpy()], axis=0)
        else:
            pl = np.zeros(88, dtype=np.float32)
        xs.append(np.concatenate([st, pl], axis=0))
        ys.append(int(d.y.item()))
        shas.append(str(d.sha256).lower())
    return np.stack(xs), np.asarray(ys, dtype=int), shas


def _metrics(y: np.ndarray, dz: np.ndarray) -> Dict[str, Any]:
    pred = (dz >= 0.0).astype(int)
    ben, mal = y == 0, y == 1
    return {
        "n": int(len(y)),
        "n_ben": int(ben.sum()),
        "n_mal": int(mal.sum()),
        "roc_auc": round(float(roc_auc_score(y, dz)), 4),
        "bacc_at_0": round(float(balanced_accuracy_score(y, pred)), 4),
        "fpr_at_0": round(float(((pred == 1) & ben).sum() / max(1, int(ben.sum()))), 4),
        "tpr_at_0": round(float(((pred == 1) & mal).sum() / max(1, int(mal.sum()))), 4),
    }


def _three_zone_sweep(y: np.ndarray, dz: np.ndarray) -> Dict[str, Any]:
    ben_dz = dz[y == 0]
    mal_dz = dz[y == 1]
    lows = sorted({round(min(0.0, float(np.quantile(mal_dz, q))), 4) for q in (0.005, 0.01, 0.02, 0.03, 0.05, 0.08, 0.12)})
    highs = sorted({round(max(0.0, float(np.quantile(ben_dz, 1.0 - q))), 4) for q in (0.005, 0.01, 0.015, 0.02, 0.03, 0.05)})
    best = None
    for lo in lows:
        for hi in highs:
            if lo >= hi:
                continue
            v = np.where(dz >= hi, 1, np.where(dz < lo, 0, -1))
            acc = v != -1
            acc_b = (y == 0) & acc
            acc_m = (y == 1) & acc
            if acc_b.sum() == 0 or acc_m.sum() == 0:
                continue
            fpr = float((v[acc_b] == 1).mean())
            tpr = float((v[acc_m] == 1).mean())
            cov = float(acc.mean())
            if fpr <= 0.02 and tpr >= 0.95:
                if best is None or (cov, -fpr, tpr) > (best["coverage"], -best["accepted_fpr"], best["accepted_tpr"]):
                    best = {"low": lo, "high": hi, "coverage": round(cov, 4), "accepted_fpr": round(fpr, 4), "accepted_tpr": round(tpr, 4)}
    return best or {"constraints_met": False}


def main() -> None:
    t0 = time.perf_counter()
    STAGE1_DIR.mkdir(parents=True, exist_ok=True)
    STAGE2_DIR.mkdir(parents=True, exist_ok=True)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    bgf.STAGE1_DIR = STAGE1_DIR
    tp3.STAGE1_DIR = STAGE1_DIR

    recs: List[Dict[str, Any]] = []
    seen: set[str] = set()

    # 1. Dike .NET CFGs (benign + malware)
    dike = pd.read_csv(DIKE_MANIFEST, low_memory=False)
    for r in dike[dike["is_dotnet"].fillna(False).astype(bool)].itertuples(index=False):
        sha = str(r.sha256).lower()
        cfg_p = DIKE_CFG_DIR / f"{sha}.json"
        if sha in seen or not cfg_p.exists():
            continue
        cfg = json.loads(cfg_p.read_text(encoding="utf-8"))
        if int(cfg.get("num_nodes", 0)) < 3:
            continue
        npz_p = STAGE1_DIR / f"{sha}.npz"
        if not npz_p.exists():
            bgf._stage1_worker((sha, str(cfg_p), str(npz_p)))
        seen.add(sha)
        lbl = int(r.label)
        fam = str(r.family_primary or "dike_ben").strip().lower()
        recs.append({
            "sha256": sha, "label": lbl, "architecture": str(r.arch_key or "x86"),
            "family": fam, "source": "dike_benign" if lbl == 0 else "dike_malware",
            "group_id": f"dike_b_{sha[:10]}" if lbl == 0 else f"dike_m_{fam}",
            "split": "train", "cv_fold": 0, "is_legacy": False, "cell_weight": 1.0,
            "file_size": 0, "nodes": int(cfg["num_nodes"]),
        })

    # 2. MalwareBazaar v7 .NET CFGs (32 families)
    mb = pd.read_csv(MB_MANIFEST, low_memory=False)
    for r in mb[mb["status"] == "SUCCESS"].itertuples(index=False):
        sha = str(r.sha256).lower()
        cfg_p = MB_CFG_DIR / f"{sha}_reduced_cfg.json"
        if sha in seen or not cfg_p.exists():
            continue
        cfg = json.loads(cfg_p.read_text(encoding="utf-8"))
        if int(cfg.get("num_nodes", 0)) < 3:
            continue
        npz_p = STAGE1_DIR / f"{sha}.npz"
        if not npz_p.exists():
            bgf._stage1_worker((sha, str(cfg_p), str(npz_p)))
        seen.add(sha)
        fam = str(r.family or "unnamed").strip().lower()
        recs.append({
            "sha256": sha, "label": 1, "architecture": str(r.architecture or "x86"),
            "family": fam, "source": "mb_v7_malware",
            "group_id": f"mb_{fam}" if fam != "unnamed" else f"mb_u_{sha[:10]}",
            "split": "train", "cv_fold": 0, "is_legacy": False, "cell_weight": 1.0,
            "file_size": 0, "nodes": int(cfg["num_nodes"]),
        })

    # 3. Non-Dike local Windows .NET Framework benign CIL CFGs (closes Dike-only benign confound)
    if LOCAL_BEN_MANIFEST.exists():
        lb = pd.read_csv(LOCAL_BEN_MANIFEST, low_memory=False)
        for r in lb[lb["status"] == "SUCCESS"].itertuples(index=False):
            sha = str(r.sha256).lower()
            cfg_p = LOCAL_BEN_CFG_DIR / f"{sha}_reduced_cfg.json"
            if sha in seen or not cfg_p.exists():
                continue
            cfg = json.loads(cfg_p.read_text(encoding="utf-8"))
            if int(cfg.get("num_nodes", 0)) < 3:
                continue
            npz_p = STAGE1_DIR / f"{sha}.npz"
            if not npz_p.exists():
                bgf._stage1_worker((sha, str(cfg_p), str(npz_p)))
            seen.add(sha)
            src = str(r.source or "win_dotnet_fw")
            stem = Path(str(r.name or sha)).stem.split(".")[0].lower()
            recs.append({
                "sha256": sha, "label": 0, "architecture": str(r.architecture or "x86"),
                "family": "benign_local", "source": src,
                "group_id": f"win_dn_{stem}",
                "split": "train", "cv_fold": 0, "is_legacy": False, "cell_weight": 1.0,
                "file_size": 0, "nodes": int(cfg["num_nodes"]),
            })

    df = pd.DataFrame(recs)
    print(f"[DOTNET-v7] Corpus: n={len(df)} (ben={(df['label']==0).sum()}, mal={(df['label']==1).sum()}, sources={df['source'].value_counts().to_dict()})", flush=True)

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
        tr_ds_all = tp3.GraphDiskDataset(tr_recs, fold_s2, svd=svd)
        te_ds = tp3.GraphDiskDataset(te_recs, fold_s2, svd=svd)
        X_tr, y_tr, _ = _extract_91d(tr_ds_all)
        X_te, y_te, te_shas = _extract_91d(te_ds)
        w_tr = np.asarray([tot / (2.0 * (n_m if y == 1 else n_b)) for y in y_tr], dtype=np.float32)

        rf = RandomForestClassifier(n_estimators=250, class_weight="balanced", random_state=43 + fold, n_jobs=-1)
        rf.fit(X_tr, y_tr)
        gbdt = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.05, max_leaf_nodes=31, min_samples_leaf=10, random_state=43 + fold)
        gbdt.fit(X_tr, y_tr, sample_weight=w_tr)

        ti = time.perf_counter()
        dz_rf = _prob_to_dz(rf.predict_proba(X_te)[:, 1])
        dz_gbdt = _prob_to_dz(gbdt.predict_proba(X_te)[:, 1])
        infer_ms.append(((time.perf_counter() - ti) * 1000.0) / max(1, len(X_te)))

        # 3-hop GNN comparator
        tp3._set_seed(43 + fold)
        tr_loader = DataLoader(tp3.GraphDiskDataset(tr_sub, fold_s2, svd=svd), batch_size=8, shuffle=True, num_workers=0)
        va_loader = DataLoader(tp3.GraphDiskDataset(va_recs, fold_s2, svd=svd), batch_size=8, shuffle=False, num_workers=0)
        te_loader = DataLoader(te_ds, batch_size=8, shuffle=False, num_workers=0)
        model = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
        model, scaler, _ = bpm._train_gnn_model(model, tr_loader, va_loader, epochs=15, lr=1e-3, batch_size=8, grad_accum=2, patience=6, device=torch.device("cpu"))
        pdf = tp3.predict_loader(model, scaler, te_loader, torch.device("cpu"))
        gnn_map = dict(zip(pdf["sha256"].astype(str).str.lower(), pdf["raw_logit_diff"].astype(float)))
        src_map = {r["sha256"]: r["source"] for r in te_recs}
        fam_map = {r["sha256"]: r["family"] for r in te_recs}
        arch_map = {r["sha256"]: r["architecture"] for r in te_recs}

        for h, y, zrf, zgb in zip(te_shas, y_te, dz_rf, dz_gbdt):
            zgnn = float(gnn_map.get(h, 0.0))
            oof_rows.append({
                "sha256": h, "fold": fold, "y_true": int(y), "source": src_map[h], "family": fam_map[h],
                "architecture": arch_map[h], "dz_rf": float(zrf), "dz_gbdt": float(zgb),
                "dz_tree_ens": float(0.5 * zrf + 0.5 * zgb), "dz_gnn": zgnn,
                "dz_hybrid": float(0.5 * zgnn + 0.25 * zrf + 0.25 * zgb),
            })
        print(f"[DOTNET-v7] Fold {fold} done (te={len(te_shas)}, rf_auc={roc_auc_score(y_te, dz_rf):.4f}, gbdt_auc={roc_auc_score(y_te, dz_gbdt):.4f})", flush=True)

    oof = pd.DataFrame(oof_rows)
    oof.to_csv(PROJECT_ROOT / "outputs_v6" / "oof_dotnet_v7_predictions.csv", index=False)

    # Fit final lightweight production-candidate tree ensemble on all 351 CIL CFGs
    all_recs = df.to_dict(orient="records")
    svd_full = bgf.fit_svd_from_stage1([r["sha256"] for r in all_recs], max_nodes_per_graph=500)
    full_s2 = STAGE2_DIR / "full"
    full_s2.mkdir(parents=True, exist_ok=True)
    X_full, y_full, _ = _extract_91d(tp3.GraphDiskDataset(all_recs, full_s2, svd=svd_full))
    n_bf, n_mf = max(1, int((y_full == 0).sum())), max(1, int((y_full == 1).sum()))
    w_full = np.asarray([len(y_full) / (2.0 * (n_mf if y == 1 else n_bf)) for y in y_full], dtype=np.float32)
    rf_full = RandomForestClassifier(n_estimators=250, class_weight="balanced", random_state=43, n_jobs=-1).fit(X_full, y_full)
    gbdt_full = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.05, max_leaf_nodes=31, min_samples_leaf=10, random_state=43).fit(X_full, y_full, sample_weight=w_full)
    joblib.dump(rf_full, MODELS_DIR / "dotnet_rf_91d.joblib", compress=3)
    joblib.dump(gbdt_full, MODELS_DIR / "dotnet_gbdt_91d.joblib", compress=3)
    np.savez_compressed(MODELS_DIR / "dotnet_svd_components.npz", components=svd_full.components_.astype(np.float32))
    size_kb = round(sum(p.stat().st_size for p in MODELS_DIR.iterdir() if p.is_file()) / 1024.0, 1)

    y = oof["y_true"].to_numpy(dtype=int)
    report = {
        "n_total": int(len(oof)),
        "by_source": df["source"].value_counts().to_dict(),
        "n_malware_families": int(df[df["label"] == 1]["family"].nunique()),
        "elapsed_s": round(time.perf_counter() - t0, 1),
        "runtime_profile": {"tree_infer_ms_per_graph": round(float(np.mean(infer_ms)), 4), "bundle_size_kb": size_kb},
        "cv_5fold_family_disjoint": {
            "rf_91d": _metrics(y, oof["dz_rf"].to_numpy()),
            "gbdt_91d": _metrics(y, oof["dz_gbdt"].to_numpy()),
            "tree_ens_91d": _metrics(y, oof["dz_tree_ens"].to_numpy()),
            "gnn_3hop": _metrics(y, oof["dz_gnn"].to_numpy()),
            "hybrid_gnn_plus_trees": _metrics(y, oof["dz_hybrid"].to_numpy()),
        },
        "three_zone_tree_ens": _three_zone_sweep(y, oof["dz_tree_ens"].to_numpy()),
        "three_zone_hybrid": _three_zone_sweep(y, oof["dz_hybrid"].to_numpy()),
        "source_tpr_tree_ens_at_0": {
            src: round(float((g["dz_tree_ens"] >= 0.0).mean()), 4)
            for src, g in oof[oof["y_true"] == 1].groupby("source")
        },
        "source_fpr_tree_ens_at_0": {
            src: round(float((g["dz_tree_ens"] >= 0.0).mean()), 4)
            for src, g in oof[oof["y_true"] == 0].groupby("source")
        },
        "source_fpr_hybrid_at_0": {
            src: round(float((g["dz_hybrid"] >= 0.0).mean()), 4)
            for src, g in oof[oof["y_true"] == 0].groupby("source")
        },
        "caveat": "Benign .NET now spans two independent sources (DikeDataset n=136 + Windows .NET Framework n=133); non-Microsoft third-party OSS .NET benign apps should still be tested as an external check.",
    }
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
