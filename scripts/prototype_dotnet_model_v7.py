"""
Prototype .NET CIL specialist classifier (v7 track) using pure-Python ECMA-335 CIL CFGs.

Evaluates on DikeDataset's abstained .NET cohort already on disk (136 benign + 18 malware,
same-source cohort) using src/cfg/dotnet_cil.py -> compress_cfg -> 44-dim ImprovedGraphShield
with 3-fold stratified CV (isolated in ~/graphshield_v7_proto/dotnet/ and models_v7_proto/dotnet/).
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd
import torch
from sklearn.metrics import balanced_accuracy_score, roc_auc_score
from sklearn.model_selection import StratifiedKFold
from torch_geometric.loader import DataLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.benchmark_public_models_v5 as bpm  # noqa: E402
import scripts.build_graph_features_v3 as bgf  # noqa: E402
import scripts.train_production_v3 as tp3  # noqa: E402
from src.cfg.dotnet_cil import extract_dotnet_cil_cfg  # noqa: E402
from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.improved_graphsage import ImprovedGraphShield  # noqa: E402

DIKE_ROOT = Path("/home/sungod/v5_public_eval")
DIKE_MANIFEST = PROJECT_ROOT / "data_v5_public_eval" / "manifests" / "dike_cohort_manifest.csv"
PROTO_ROOT = Path.home() / "graphshield_v7_proto" / "dotnet"
CFG_DIR = PROTO_ROOT / "cfgs_pcc"
STAGE1_DIR = PROTO_ROOT / "stage1"
STAGE2_DIR = PROTO_ROOT / "stage2"
MODELS_DIR = PROJECT_ROOT / "models_v7_proto" / "dotnet"
OUT_JSON = PROJECT_ROOT / "outputs_v6" / "dotnet_prototype_eval.json"


def main() -> None:
    t0 = time.perf_counter()
    CFG_DIR.mkdir(parents=True, exist_ok=True)
    STAGE1_DIR.mkdir(parents=True, exist_ok=True)
    STAGE2_DIR.mkdir(parents=True, exist_ok=True)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    bgf.STAGE1_DIR = STAGE1_DIR
    tp3.STAGE1_DIR = STAGE1_DIR

    dike = pd.read_csv(DIKE_MANIFEST, low_memory=False)
    dn = dike[(dike["is_dotnet"].fillna(False).astype(bool)) & (dike["raw_size_mb"] <= 15.0)].copy()

    ok_recs: List[Dict[str, Any]] = []
    fail_counts: Dict[str, int] = {}
    for r in dn.itertuples(index=False):
        sha = str(r.sha256).lower()
        p = DIKE_ROOT / str(r.raw_path)
        if not p.exists():
            fail_counts["missing"] = fail_counts.get("missing", 0) + 1
            continue
        cfg_p = CFG_DIR / f"{sha}.json"
        if not cfg_p.exists():
            try:
                cfg = extract_dotnet_cil_cfg(str(p))
                red = compress_cfg(cfg) if cfg["num_nodes"] > 0 else cfg
                cfg_p.write_text(json.dumps(red), encoding="utf-8")
            except Exception:
                fail_counts["parse_err"] = fail_counts.get("parse_err", 0) + 1
                continue
        else:
            red = json.loads(cfg_p.read_text(encoding="utf-8"))

        if int(red.get("num_nodes", 0)) < 3:
            fail_counts["empty_or_tiny"] = fail_counts.get("empty_or_tiny", 0) + 1
            continue
        npz_p = STAGE1_DIR / f"{sha}.npz"
        if not npz_p.exists():
            bgf._stage1_worker((sha, str(cfg_p), str(npz_p)))
        ok_recs.append({
            "sha256": sha,
            "label": int(r.label),
            "architecture": str(r.arch_key or "x86"),
            "family": str(r.family_primary or "benign"),
            "group_id": f"dotnet_{sha[:10]}",
            "split": "train",
            "cv_fold": 0,
            "is_legacy": False,
            "cell_weight": 1.0,
            "file_size": int(r.file_size or 0),
            "nodes": int(red["num_nodes"]),
            "edges": int(red["num_edges"]),
        })

    print(f"[DOTNET-Proto] Extracted {len(ok_recs)}/{len(dn)} CIL CFGs (ben={sum(r['label']==0 for r in ok_recs)}, mal={sum(r['label']==1 for r in ok_recs)})", flush=True)
    df = pd.DataFrame(ok_recs)
    skf = StratifiedKFold(n_splits=3, shuffle=True, random_state=43)
    oof_rows = []
    for fold, (tr_idx, te_idx) in enumerate(skf.split(df, df["label"])):
        tr_recs = df.iloc[tr_idx].to_dict(orient="records")
        te_recs = df.iloc[te_idx].to_dict(orient="records")
        # Inverse class weight for 136:18 imbalance
        n_b = max(1, sum(r["label"] == 0 for r in tr_recs))
        n_m = max(1, sum(r["label"] == 1 for r in tr_recs))
        tot = len(tr_recs)
        for r in tr_recs:
            r["_sample_weight"] = tot / (2.0 * (n_m if r["label"] == 1 else n_b))

        ben_tr = [r for r in tr_recs if r["label"] == 0]
        mal_tr = [r for r in tr_recs if r["label"] == 1]
        n_vb = max(1, len(ben_tr) // 5)
        n_vm = max(1, len(mal_tr) // 5)
        va_recs = ben_tr[:n_vb] + mal_tr[:n_vm]
        tr_sub = ben_tr[n_vb:] + mal_tr[n_vm:]
        svd = bgf.fit_svd_from_stage1([r["sha256"] for r in tr_sub], max_nodes_per_graph=500)
        fold_s2 = STAGE2_DIR / f"fold{fold}"
        fold_s2.mkdir(parents=True, exist_ok=True)
        tr_loader = DataLoader(tp3.GraphDiskDataset(tr_sub, fold_s2, svd=svd), batch_size=8, shuffle=True, num_workers=0)
        va_loader = DataLoader(tp3.GraphDiskDataset(va_recs, fold_s2, svd=svd), batch_size=8, shuffle=False, num_workers=0)
        te_loader = DataLoader(tp3.GraphDiskDataset(te_recs, fold_s2, svd=svd), batch_size=8, shuffle=False, num_workers=0)

        tp3._set_seed(43 + fold)
        model = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
        model, scaler, _ = bpm._train_gnn_model(model, tr_loader, va_loader, epochs=15, lr=1e-3, batch_size=8, grad_accum=2, patience=6, device=torch.device("cpu"))
        if fold == 0:
            torch.save(model.state_dict(), MODELS_DIR / "dotnet_specialist_fold0.pt")
            torch.save(scaler.state_dict(), MODELS_DIR / "dotnet_scaler_fold0.pt")
            joblib.dump(svd, MODELS_DIR / "dotnet_svd_fold0.joblib")
        pdf = tp3.predict_loader(model, scaler, te_loader, torch.device("cpu"))

        # Pure graph 91D GBDT comparator (small-n friendly)
        from sklearn.ensemble import RandomForestClassifier
        tr_ds = tp3.GraphDiskDataset(tr_recs, fold_s2, svd=svd)
        te_ds = tp3.GraphDiskDataset(te_recs, fold_s2, svd=svd)
        def _feat_mat(ds_obj):
            xs = []
            for ii in range(len(ds_obj)):
                d = ds_obj[ii]
                if d is None:
                    continue
                n_v, e_v = int(d.x.shape[0]), int(d.edge_index.shape[1])
                st = np.array([np.log1p(n_v), np.log1p(e_v), float(e_v) / max(1, n_v)], dtype=np.float32)
                pl = np.concatenate([d.x.mean(dim=0).numpy(), d.x.max(dim=0).values.numpy()], axis=0)
                xs.append((str(d.sha256).lower(), int(d.y.item()), np.concatenate([st, pl])))
            return xs
        tr_items = _feat_mat(tr_ds)
        te_items = _feat_mat(te_ds)
        rf = RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=43 + fold)
        rf.fit(np.stack([t[2] for t in tr_items]), np.asarray([t[1] for t in tr_items]))
        rf_map = {t[0]: float(pr) for t, pr in zip(te_items, rf.predict_proba(np.stack([t[2] for t in te_items]))[:, 1])}
        pdf["rf_prob"] = pdf["sha256"].astype(str).str.lower().map(rf_map).fillna(0.5)
        oof_rows.append(pdf)

    oof = pd.concat(oof_rows, ignore_index=True)
    y = oof["y_true"].to_numpy(dtype=int)
    p = oof["y_prob"].to_numpy(dtype=float)
    pred = (p >= 0.5).astype(int)
    ben, mal = y == 0, y == 1
    report = {
        "n_dotnet_manifest": int(len(dn)),
        "n_extracted": int(len(ok_recs)),
        "failures": fail_counts,
        "median_pcc_nodes": int(df["nodes"].median()) if not df.empty else 0,
        "elapsed_s": round(time.perf_counter() - t0, 1),
        "cv_3fold_oof": {
            "n": int(len(oof)),
            "n_ben": int(ben.sum()),
            "n_mal": int(mal.sum()),
            "roc_auc": round(float(roc_auc_score(y, p)), 4),
            "bacc": round(float(balanced_accuracy_score(y, pred)), 4),
            "fpr_at_0.5": round(float(((pred == 1) & ben).sum() / max(1, int(ben.sum()))), 4),
            "tpr_at_0.5": round(float(((pred == 1) & mal).sum() / max(1, int(mal.sum()))), 4),
        },
        "cv_3fold_pure_graph_rf_91d": {
            "roc_auc": round(float(roc_auc_score(y, oof["rf_prob"].to_numpy(dtype=float))), 4),
            "bacc": round(float(balanced_accuracy_score(y, (oof["rf_prob"].to_numpy(dtype=float) >= 0.5).astype(int))), 4),
        },
        "caveat": "Small-n malware prototype (18 malware .NET binaries from DikeDataset); requires >= 200 diverse .NET malware families before deployment.",
    }
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
