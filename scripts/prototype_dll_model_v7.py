"""
Prototype .DLL specialist classifier (v7 track) using export-seeded angr CFGs.

Uses local files only (no malware downloads):
  - Benign DLLs: Dike benign DLLs (n<=12) + Git/MSYS2 OSS third-party DLLs + small Windows DLLs
  - Malware DLLs: stratified sample from DikeDataset 913 abstained DLLs
Trains a 44-dim ImprovedGraphShield specialist on export-seeded CFGs (isolated in
~/graphshield_v7_proto/dll/ and models_v7_proto/) with 3-fold cluster-disjoint CV
(grouped by source/suite) and writes outputs_v6/dll_prototype_eval.json.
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
from sklearn.metrics import balanced_accuracy_score, roc_auc_score
from sklearn.model_selection import GroupKFold
from torch_geometric.loader import DataLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.benchmark_public_models_v5 as bpm  # noqa: E402
import scripts.build_graph_features_v3 as bgf  # noqa: E402
import scripts.train_production_v3 as tp3  # noqa: E402
from src.cfg.dll_extractor import run_dll_angr_subprocess  # noqa: E402
from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.abstention import StaticPEInspector  # noqa: E402
from src.models.improved_graphsage import ImprovedGraphShield  # noqa: E402

DIKE_ROOT = Path("/home/sungod/v5_public_eval")
DIKE_MANIFEST = PROJECT_ROOT / "data_v5_public_eval" / "manifests" / "dike_cohort_manifest.csv"
PROTO_ROOT = Path.home() / "graphshield_v7_proto" / "dll"
CFG_DIR = PROTO_ROOT / "cfgs_pcc"
STAGE1_DIR = PROTO_ROOT / "stage1"
STAGE2_DIR = PROTO_ROOT / "stage2"
MODELS_DIR = PROJECT_ROOT / "models_v7_proto" / "dll"
OUT_JSON = PROJECT_ROOT / "outputs_v6" / "dll_prototype_eval.json"


def _collect_local_dlls(n_oss: int = 45, n_win: int = 30, n_mal: int = 90) -> List[Dict[str, Any]]:
    rng = random.Random(43)
    dike = pd.read_csv(DIKE_MANIFEST, low_memory=False)
    d_dll = dike[(dike["prescreen_abstention_code"] == "DLL") & (dike["raw_size_mb"] <= 2.0)].copy()

    rows: List[Dict[str, Any]] = []
    for r in d_dll[d_dll["label"] == 0].itertuples(index=False):
        p = DIKE_ROOT / str(r.raw_path)
        if p.exists():
            rows.append({"sha256": str(r.sha256).lower(), "label": 0, "path": str(p), "arch": str(r.arch_key), "group": f"dike_ben_{r.sha256[:8]}", "source": "dike_benign"})

    oss_pools = [
        ("git_mingw64", sorted(Path("/mnt/c/Program Files/Git/mingw64/bin").glob("*.dll"))),
        ("git_usr", sorted(Path("/mnt/c/Program Files/Git/usr/bin").glob("*.dll"))),
    ]
    oss_cand = []
    for src_tag, files in oss_pools:
        for p in files:
            if p.stat().st_size <= 2 * 1024 * 1024:
                oss_cand.append((src_tag, p))
    rng.shuffle(oss_cand)
    picked_oss = 0
    for src_tag, p in oss_cand:
        if picked_oss >= n_oss:
            break
        info = StaticPEInspector.inspect_pe(str(p), max_raw_pe_size_mb=15.0)
        if info.get("is_pe") and info.get("is_dll") and not info.get("is_dotnet") and not info.get("is_packed") and info.get("arch_key") in ("x86", "x64"):
            rows.append({"sha256": f"oss_{picked_oss:04d}_{p.stem[:16]}", "label": 0, "path": str(p), "arch": str(info["arch_key"]), "group": f"oss_{p.stem.split('-')[0].lower()}", "source": src_tag})
            picked_oss += 1

    win_files = sorted(Path("/mnt/c/Windows/SysWOW64").glob("*.dll"))
    rng.shuffle(win_files)
    picked_win = 0
    for p in win_files:
        if picked_win >= n_win:
            break
        if p.stat().st_size > 1_000_000:
            continue
        info = StaticPEInspector.inspect_pe(str(p), max_raw_pe_size_mb=15.0)
        if info.get("is_pe") and info.get("is_dll") and not info.get("is_dotnet") and not info.get("is_packed") and info.get("arch_key") in ("x86", "x64"):
            rows.append({"sha256": f"win_{picked_win:04d}_{p.stem[:16]}", "label": 0, "path": str(p), "arch": str(info["arch_key"]), "group": f"win_os_{picked_win % 6}", "source": "win_syswow64"})
            picked_win += 1

    mal_df = d_dll[d_dll["label"] == 1].sample(n=min(n_mal, int((d_dll["label"] == 1).sum())), random_state=43)
    for idx, r in enumerate(mal_df.itertuples(index=False)):
        p = DIKE_ROOT / str(r.raw_path)
        if p.exists():
            rows.append({"sha256": str(r.sha256).lower(), "label": 1, "path": str(p), "arch": str(r.arch_key), "group": f"dike_mal_{r.family_primary}_{idx % 6}", "source": "dike_malware"})
    return rows


def _extract_worker(rec: Dict[str, Any]) -> Dict[str, Any]:
    out_p = CFG_DIR / f"{rec['sha256']}.json"
    if out_p.exists():
        red = json.loads(out_p.read_text(encoding="utf-8"))
        return {**rec, "status": "SUCCESS" if red.get("num_nodes", 0) > 0 else "EMPTY_CFG", "nodes": int(red.get("num_nodes", 0))}
    cfg, elapsed, err = run_dll_angr_subprocess(rec["path"], timeout_s=60)
    if cfg is None:
        return {**rec, "status": err or "ERROR", "nodes": 0, "elapsed_s": elapsed}
    red = compress_cfg(cfg)
    CFG_DIR.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(red), encoding="utf-8")
    return {**rec, "status": "SUCCESS" if red.get("num_nodes", 0) > 0 else "EMPTY_CFG", "nodes": int(red.get("num_nodes", 0)), "elapsed_s": elapsed}


def main() -> None:
    t0 = time.perf_counter()
    CFG_DIR.mkdir(parents=True, exist_ok=True)
    STAGE1_DIR.mkdir(parents=True, exist_ok=True)
    STAGE2_DIR.mkdir(parents=True, exist_ok=True)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    bgf.STAGE1_DIR = STAGE1_DIR
    tp3.STAGE1_DIR = STAGE1_DIR

    cands = _collect_local_dlls()
    print(f"[DLL-Proto] Extracting export-seeded CFGs for {len(cands)} local DLLs...", flush=True)
    extracted: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        for res in ex.map(_extract_worker, cands):
            extracted.append(res)

    ok = [r for r in extracted if r["status"] == "SUCCESS" and r["nodes"] >= 3]
    print(f"[DLL-Proto] Ready: {len(ok)}/{len(cands)} non-empty DLL CFGs (ben={sum(r['label']==0 for r in ok)}, mal={sum(r['label']==1 for r in ok)})", flush=True)

    for r in ok:
        npz_p = STAGE1_DIR / f"{r['sha256']}.npz"
        if not npz_p.exists():
            bgf._stage1_worker((r["sha256"], str(CFG_DIR / f"{r['sha256']}.json"), str(npz_p)))
        r["architecture"] = r["arch"]
        r["family"] = r.get("source", "dll")
        r["group_id"] = r["group"]
        r["split"] = "train"
        r["cv_fold"] = 0
        r["is_legacy"] = False
        r["cell_weight"] = 1.0
        r["file_size"] = 0
        r["_sample_weight"] = 1.0

    df = pd.DataFrame(ok)
    gkf = GroupKFold(n_splits=3)
    oof_rows = []
    for fold, (tr_idx, te_idx) in enumerate(gkf.split(df, df["label"], df["group"])):
        tr_recs = df.iloc[tr_idx].to_dict(orient="records")
        te_recs = df.iloc[te_idx].to_dict(orient="records")
        ben_tr = [r for r in tr_recs if r["label"] == 0]
        mal_tr = [r for r in tr_recs if r["label"] == 1]
        va_recs = ben_tr[: max(1, len(ben_tr) // 5)] + mal_tr[: max(1, len(mal_tr) // 5)]
        tr_sub = ben_tr[max(1, len(ben_tr) // 5) :] + mal_tr[max(1, len(mal_tr) // 5) :]

        svd = bgf.fit_svd_from_stage1([r["sha256"] for r in tr_sub], max_nodes_per_graph=500)
        fold_s2 = STAGE2_DIR / f"fold{fold}"
        fold_s2.mkdir(parents=True, exist_ok=True)
        tr_loader = DataLoader(tp3.GraphDiskDataset(tr_sub, fold_s2, svd=svd), batch_size=8, shuffle=True, num_workers=0)
        va_loader = DataLoader(tp3.GraphDiskDataset(va_recs, fold_s2, svd=svd), batch_size=8, shuffle=False, num_workers=0)
        te_loader = DataLoader(tp3.GraphDiskDataset(te_recs, fold_s2, svd=svd), batch_size=8, shuffle=False, num_workers=0)

        tp3._set_seed(43 + fold)
        model = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
        model, scaler, info = bpm._train_gnn_model(model, tr_loader, va_loader, epochs=12, lr=1e-3, batch_size=8, grad_accum=2, patience=5, device=torch.device("cpu"))
        if fold == 0:
            torch.save(model.state_dict(), MODELS_DIR / "dll_specialist_fold0.pt")
            torch.save(scaler.state_dict(), MODELS_DIR / "dll_scaler_fold0.pt")
            joblib.dump(svd, MODELS_DIR / "dll_svd_fold0.joblib")

        pdf = tp3.predict_loader(model, scaler, te_loader, torch.device("cpu"))
        src_map = {r["sha256"].lower(): r["source"] for r in te_recs}
        pdf["source"] = pdf["sha256"].astype(str).str.lower().map(src_map)
        pdf["fold"] = fold
        oof_rows.append(pdf)

    oof = pd.concat(oof_rows, ignore_index=True)
    y = oof["y_true"].to_numpy(dtype=int)
    p = oof["y_prob"].to_numpy(dtype=float)
    pred = (p >= 0.5).astype(int)
    ben = y == 0
    mal = y == 1
    report = {
        "n_attempted": len(cands),
        "n_extracted": len(ok),
        "by_source": {f"{k[0]}_y{k[1]}": int(v) for k, v in df.groupby(["source", "label"]).size().items()},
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
        "source_fpr_breakdown": {
            src: round(float((g["y_pred"] == 1).mean()), 4)
            for src, g in oof[oof["y_true"] == 0].groupby("source")
        },
        "caveat": "Prototype only: benign DLLs include OSS Git/MSYS2 + Windows SysWOW64 while malware DLLs come from DikeDataset (source/toolchain confound unresolved until matched MalwareBazaar DLLs are added).",
    }
    OUT_JSON.write_text(json.dumps({str(k) if isinstance(k, tuple) else k: v for k, v in report.items()}, indent=2, default=str), encoding="utf-8")
    print(json.dumps(report, indent=2, default=str), flush=True)


if __name__ == "__main__":
    main()
