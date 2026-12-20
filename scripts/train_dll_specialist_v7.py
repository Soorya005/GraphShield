"""
Train and evaluate the v7 .DLL Capstone specialist (uniform export-seeded Capstone CFGs, Ground Rule 4).

Strictly uniform extractor (src/cfg/capstone_cfg.py seed_exports=True + compress_cfg) across ALL classes:
  - Benign DLLs: Dike benign + Git/MSYS2 OSS DLLs + Windows SysWOW64 DLLs (local, read-only)
  - Malware DLLs: Dike malware DLLs (n=90) + 80 new MalwareBazaar v7 DLLs (19 families)
Evaluates 5-fold group-disjoint StratifiedGroupKFold comparing lightweight pure-graph 91D
RandomForest, HistGradientBoostingClassifier, RF+GBDT ensemble, and 3-hop ImprovedGraphShield GNN.
Saves lightweight artifacts to models_v7_proto/dll_v7/ and outputs_v6/dll_v7_specialist_eval.json.
"""
from __future__ import annotations

import concurrent.futures
import json
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd
import torch
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from torch_geometric.loader import DataLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.benchmark_public_models_v5 as bpm  # noqa: E402
import scripts.build_graph_features_v3 as bgf  # noqa: E402
import scripts.train_production_v3 as tp3  # noqa: E402
from scripts.train_dotnet_specialist_v7 import (  # noqa: E402
    _extract_91d,
    _metrics,
    _prob_to_dz,
    _three_zone_sweep,
)
from src.cfg.capstone_cfg import extract_capstone_cfg  # noqa: E402
from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.abstention import StaticPEInspector  # noqa: E402
from src.models.improved_graphsage import ImprovedGraphShield  # noqa: E402

DIKE_ROOT = Path("/home/sungod/v5_public_eval")
DIKE_MANIFEST = PROJECT_ROOT / "data_v5_public_eval" / "manifests" / "dike_cohort_manifest.csv"
MB_MANIFEST = PROJECT_ROOT / "data_v3" / "manifests" / "v7_malware_manifest_dll.csv"
MB_CFG_DIR = Path.home() / "graphshield_v7" / "processed" / "cfgs_dll_capstone" / "malware"
WORK_ROOT = Path.home() / "graphshield_v7" / "dll_train"
CFG_DIR = WORK_ROOT / "cfgs_capstone_local"
STAGE1_DIR = WORK_ROOT / "stage1"
STAGE2_DIR = WORK_ROOT / "stage2"
MODELS_DIR = PROJECT_ROOT / "models_v7_proto" / "dll_v7"
OUT_JSON = PROJECT_ROOT / "outputs_v6" / "dll_v7_specialist_eval.json"


def _collect_local_dlls(n_oss: int = 90, n_win: int = 60, n_dike_mal: int = 90) -> List[Dict[str, Any]]:
    rng = random.Random(43)
    dike = pd.read_csv(DIKE_MANIFEST, low_memory=False)
    d_dll = dike[(dike["prescreen_abstention_code"] == "DLL") & (dike["raw_size_mb"] <= 3.0)].copy()

    rows: List[Dict[str, Any]] = []
    for r in d_dll[d_dll["label"] == 0].itertuples(index=False):
        p = DIKE_ROOT / str(r.raw_path)
        if p.exists():
            rows.append({"sha256": str(r.sha256).lower(), "label": 0, "path": str(p), "arch": str(r.arch_key), "group": f"dike_ben_{str(r.sha256)[:8]}", "source": "dike_benign", "family": "benign"})

    oss_cand = []
    for src_tag, root in (
        ("git_mingw64", Path("/mnt/c/Program Files/Git/mingw64/bin")),
        ("git_usr", Path("/mnt/c/Program Files/Git/usr/bin")),
    ):
        if root.exists():
            for p in sorted(root.glob("*.dll")):
                if p.stat().st_size <= 3 * 1024 * 1024:
                    oss_cand.append((src_tag, p))
    rng.shuffle(oss_cand)
    picked_oss = 0
    for src_tag, p in oss_cand:
        if picked_oss >= n_oss:
            break
        info = StaticPEInspector.inspect_pe(str(p), max_raw_pe_size_mb=15.0)
        if info.get("is_pe") and info.get("is_dll") and not info.get("is_dotnet") and not info.get("is_packed") and info.get("arch_key") in ("x86", "x64"):
            rows.append({"sha256": f"oss_{picked_oss:04d}_{p.stem[:16]}", "label": 0, "path": str(p), "arch": str(info["arch_key"]), "group": f"oss_{p.stem.split('-')[0].lower()}", "source": src_tag, "family": "benign"})
            picked_oss += 1

    win_dir = Path("/mnt/c/Windows/SysWOW64")
    if win_dir.exists():
        win_files = sorted(win_dir.glob("*.dll"))
        rng.shuffle(win_files)
        picked_win = 0
        for p in win_files:
            if picked_win >= n_win:
                break
            if p.stat().st_size > 1_500_000:
                continue
            info = StaticPEInspector.inspect_pe(str(p), max_raw_pe_size_mb=15.0)
            if info.get("is_pe") and info.get("is_dll") and not info.get("is_dotnet") and not info.get("is_packed") and info.get("arch_key") in ("x86", "x64"):
                rows.append({"sha256": f"win_{picked_win:04d}_{p.stem[:16]}", "label": 0, "path": str(p), "arch": str(info["arch_key"]), "group": f"win_os_{picked_win % 10}", "source": "win_syswow64", "family": "benign"})
                picked_win += 1

    mal_df = d_dll[d_dll["label"] == 1].sample(n=min(n_dike_mal, int((d_dll["label"] == 1).sum())), random_state=43)
    for idx, r in enumerate(mal_df.itertuples(index=False)):
        p = DIKE_ROOT / str(r.raw_path)
        if p.exists():
            fam = str(r.family_primary or "dike_mal").strip().lower()
            rows.append({"sha256": str(r.sha256).lower(), "label": 1, "path": str(p), "arch": str(r.arch_key), "group": f"dike_m_{fam}_{idx % 6}", "source": "dike_malware", "family": fam})
    return rows


def _extract_cap(rec: Dict[str, Any]) -> Dict[str, Any]:
    out_p = CFG_DIR / f"{rec['sha256']}.json"
    if not out_p.exists():
        try:
            cfg = extract_capstone_cfg(rec["path"], seed_exports=True)
            red = compress_cfg(cfg) if int(cfg.get("num_nodes", 0)) > 0 else cfg
            out_p.write_text(json.dumps(red), encoding="utf-8")
        except Exception as exc:
            return {**rec, "status": "ERR", "nodes": 0, "err": str(exc)[:80]}
    else:
        red = json.loads(out_p.read_text(encoding="utf-8"))
    n = int(red.get("num_nodes", 0))
    return {**rec, "status": "SUCCESS" if n >= 3 else "EMPTY", "nodes": n, "cfg_path": str(out_p)}


def main() -> None:
    t0 = time.perf_counter()
    CFG_DIR.mkdir(parents=True, exist_ok=True)
    STAGE1_DIR.mkdir(parents=True, exist_ok=True)
    STAGE2_DIR.mkdir(parents=True, exist_ok=True)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    bgf.STAGE1_DIR = STAGE1_DIR
    tp3.STAGE1_DIR = STAGE1_DIR

    local_cands = _collect_local_dlls()
    print(f"[DLL-v7] Extracting uniform Capstone CFGs for {len(local_cands)} local/Dike DLLs...", flush=True)
    recs: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        for res in ex.map(_extract_cap, local_cands):
            if res["status"] == "SUCCESS":
                recs.append(res)

    # Add 80 MalwareBazaar v7 Capstone DLLs
    mb = pd.read_csv(MB_MANIFEST, low_memory=False)
    seen = {r["sha256"].lower() for r in recs}
    for r in mb[mb["status"] == "SUCCESS"].itertuples(index=False):
        sha = str(r.sha256).lower()
        cfg_p = MB_CFG_DIR / f"{sha}_reduced_cfg.json"
        if sha in seen or not cfg_p.exists():
            continue
        fam = str(r.family or "unnamed").strip().lower()
        recs.append({
            "sha256": sha, "label": 1, "arch": str(r.architecture or "x86"),
            "group": f"mb_{fam}" if fam != "unnamed" else f"mb_u_{sha[:10]}",
            "source": "mb_v7_malware", "family": fam, "cfg_path": str(cfg_p), "nodes": int(r.primary_nodes or 0),
        })
        seen.add(sha)

    for r in recs:
        npz_p = STAGE1_DIR / f"{r['sha256']}.npz"
        if not npz_p.exists():
            bgf._stage1_worker((r["sha256"], r["cfg_path"], str(npz_p)))
        r["architecture"] = r["arch"]
        r["group_id"] = r["group"]
        r["split"] = "train"
        r["cv_fold"] = 0
        r["is_legacy"] = False
        r["cell_weight"] = 1.0
        r["file_size"] = 0

    df = pd.DataFrame(recs)
    print(f"[DLL-v7] Corpus: n={len(df)} (ben={(df['label']==0).sum()}, mal={(df['label']==1).sum()}, sources={df['source'].value_counts().to_dict()})", flush=True)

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
        gbdt = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.05, max_leaf_nodes=31, min_samples_leaf=10, random_state=43 + fold).fit(X_tr, y_tr, sample_weight=w_tr)
        ti = time.perf_counter()
        dz_rf = _prob_to_dz(rf.predict_proba(X_te)[:, 1])
        dz_gbdt = _prob_to_dz(gbdt.predict_proba(X_te)[:, 1])
        infer_ms.append(((time.perf_counter() - ti) * 1000.0) / max(1, len(X_te)))

        tp3._set_seed(43 + fold)
        tr_loader = DataLoader(tp3.GraphDiskDataset(tr_sub, fold_s2, svd=svd), batch_size=8, shuffle=True, num_workers=0)
        va_loader = DataLoader(tp3.GraphDiskDataset(va_recs, fold_s2, svd=svd), batch_size=8, shuffle=False, num_workers=0)
        te_loader = DataLoader(te_ds, batch_size=8, shuffle=False, num_workers=0)
        model = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
        model, scaler, _ = bpm._train_gnn_model(model, tr_loader, va_loader, epochs=15, lr=1e-3, batch_size=8, grad_accum=2, patience=6, device=torch.device("cpu"))
        pdf = tp3.predict_loader(model, scaler, te_loader, torch.device("cpu"))
        gnn_map = dict(zip(pdf["sha256"].astype(str).str.lower(), pdf["raw_logit_diff"].astype(float)))
        src_map = {r["sha256"].lower(): r["source"] for r in te_recs}
        arch_map = {r["sha256"].lower(): r["architecture"] for r in te_recs}

        for h, y, zrf, zgb in zip(te_shas, y_te, dz_rf, dz_gbdt):
            zgnn = float(gnn_map.get(h, 0.0))
            oof_rows.append({
                "sha256": h, "fold": fold, "y_true": int(y), "source": src_map[h], "architecture": arch_map[h],
                "dz_rf": float(zrf), "dz_gbdt": float(zgb),
                "dz_tree_ens": float(0.5 * zrf + 0.5 * zgb), "dz_gnn": zgnn,
                "dz_hybrid": float(0.5 * zgnn + 0.25 * zrf + 0.25 * zgb),
            })
        print(f"[DLL-v7] Fold {fold} done (te={len(te_shas)}, rf_auc={roc_auc_score(y_te, dz_rf):.4f}, gbdt_auc={roc_auc_score(y_te, dz_gbdt):.4f})", flush=True)

    oof = pd.DataFrame(oof_rows)
    oof.to_csv(PROJECT_ROOT / "outputs_v6" / "oof_dll_v7_predictions.csv", index=False)

    all_recs = df.to_dict(orient="records")
    svd_full = bgf.fit_svd_from_stage1([r["sha256"] for r in all_recs], max_nodes_per_graph=500)
    full_s2 = STAGE2_DIR / "full"
    full_s2.mkdir(parents=True, exist_ok=True)
    X_full, y_full, _ = _extract_91d(tp3.GraphDiskDataset(all_recs, full_s2, svd=svd_full))
    n_bf, n_mf = max(1, int((y_full == 0).sum())), max(1, int((y_full == 1).sum()))
    w_full = np.asarray([len(y_full) / (2.0 * (n_mf if y == 1 else n_bf)) for y in y_full], dtype=np.float32)
    rf_full = RandomForestClassifier(n_estimators=250, class_weight="balanced", random_state=43, n_jobs=-1).fit(X_full, y_full)
    gbdt_full = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.05, max_leaf_nodes=31, min_samples_leaf=10, random_state=43).fit(X_full, y_full, sample_weight=w_full)
    joblib.dump(rf_full, MODELS_DIR / "dll_rf_91d.joblib", compress=3)
    joblib.dump(gbdt_full, MODELS_DIR / "dll_gbdt_91d.joblib", compress=3)
    np.savez_compressed(MODELS_DIR / "dll_svd_components.npz", components=svd_full.components_.astype(np.float32))
    size_kb = round(sum(p.stat().st_size for p in MODELS_DIR.iterdir() if p.is_file()) / 1024.0, 1)

    y = oof["y_true"].to_numpy(dtype=int)
    report = {
        "n_total": int(len(oof)),
        "by_source": df["source"].value_counts().to_dict(),
        "by_arch": df["architecture"].value_counts().to_dict(),
        "elapsed_s": round(time.perf_counter() - t0, 1),
        "runtime_profile": {"tree_infer_ms_per_graph": round(float(np.mean(infer_ms)), 4), "bundle_size_kb": size_kb},
        "cv_5fold_group_disjoint": {
            "rf_91d": _metrics(y, oof["dz_rf"].to_numpy()),
            "gbdt_91d": _metrics(y, oof["dz_gbdt"].to_numpy()),
            "tree_ens_91d": _metrics(y, oof["dz_tree_ens"].to_numpy()),
            "gnn_3hop": _metrics(y, oof["dz_gnn"].to_numpy()),
            "hybrid_gnn_plus_trees": _metrics(y, oof["dz_hybrid"].to_numpy()),
        },
        "three_zone_tree_ens": _three_zone_sweep(y, oof["dz_tree_ens"].to_numpy()),
        "three_zone_hybrid": _three_zone_sweep(y, oof["dz_hybrid"].to_numpy()),
        "source_fpr_tree_ens_at_0": {
            src: round(float((g["dz_tree_ens"] >= 0.0).mean()), 4)
            for src, g in oof[oof["y_true"] == 0].groupby("source")
        },
        "source_tpr_tree_ens_at_0": {
            src: round(float((g["dz_tree_ens"] >= 0.0).mean()), 4)
            for src, g in oof[oof["y_true"] == 1].groupby("source")
        },
        "caveat": "All 80 MalwareBazaar v7 DLLs are x86; benign DLLs come from OSS Git/MSYS2 + Windows SysWOW64 + Dike benign (source/arch confound disclosed until x64 malware DLLs and matched third-party benign DLLs are added).",
    }
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
