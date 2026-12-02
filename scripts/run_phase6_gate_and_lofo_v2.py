"""
scripts/run_phase6_gate_and_lofo_v2.py
=======================================
1. Phase 6 Zero-Download Gate Check:
   - Inspects malware_toolchain_tags.csv (191 raw malware) vs stage1_cache & protocol_splits_v2.csv
   - Runs angr CFGFast(normalize=True) on non-overlapping Go / GCC-MinGW raw malware files (54 total)
     to determine exact usable count (>= 30 vs < 30 for MV-v3 Criterion 2 statistical power).
2. LOFO Comparator on top 4 non-legacy x86 families:
   - GuLoader, BuerLoader, Emotet, Conti (unchanged v2 recipe, per-fold SVD, SEED=42).
"""
from __future__ import annotations

import gc
import json
from pathlib import Path
import shutil
import sys
import time
from typing import Any, Dict, List

import pandas as pd
import torch
from torch_geometric.loader import DataLoader

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from scripts.build_graph_features_v3 import fit_svd_from_stage1
from scripts.train_production_v3 import (
    DATA_V3,
    MANIFESTS,
    SEED,
    GraphDiskDataset,
    _assert_quarantine_recs,
    _set_seed,
    compute_metrics,
    predict_loader,
    train_one_split,
)
from src.models.abstention import StaticPEInspector
from src.web.bundle import run_angr_subprocess

OUT_DIR = Path("/mnt/c/Users/SOORYA/projects/major project/malware/outputs_v2")
if not OUT_DIR.exists():
    OUT_DIR = PROJECT_ROOT / "outputs_v2"


def run_phase6_gate_check() -> Dict[str, Any]:
    mal_tags = pd.read_csv(MANIFESTS / "malware_toolchain_tags.csv")
    mal_tags["sha"] = mal_tags["sha256"].str.lower()
    splits = pd.read_csv(MANIFESTS / "protocol_splits_v2.csv")
    splits["sha"] = splits["sha256"].str.lower()
    s1_shas = {p.stem.lower() for p in (DATA_V3 / "stage1_cache").glob("*.npz")}

    v2_tv = set(splits.loc[splits["split"].isin(["train", "val"]), "sha"])
    in_s1 = set(mal_tags["sha"]) & s1_shas
    go_gcc = mal_tags[mal_tags["toolchain_tag"].isin(["go", "gcc_mingw", "go_buildinfo"])].copy()
    go_gcc["in_stage1"] = go_gcc["sha"].isin(s1_shas)
    go_gcc["in_v2_train_val"] = go_gcc["sha"].isin(v2_tv)

    # Map sha -> raw file path
    raw_mal_dir = Path("/mnt/c/Users/SOORYA/projects/major project/malware/data_v3/raw/malware")
    if not raw_mal_dir.exists():
        raw_mal_dir = DATA_V3 / "raw" / "malware"

    # Attempt angr only on non-overlapping Go/MinGW raw files (excluding packed/dotnet)
    sha_to_path: Dict[str, Path] = {}
    for p in sorted(raw_mal_dir.rglob("*")):
        if p.is_file() and "_angr_rtdb" not in str(p):
            sha_to_path[p.name.lower()] = p

    outcomes = []
    usable_non_overlap = 0
    for _, r in go_gcc.iterrows():
        sha = r["sha"]
        # Find path matching filename
        fpath = raw_mal_dir / str(r["family_dir"]) / str(r["filename"])
        if not fpath.exists():
            continue
        pe = StaticPEInspector.inspect_pe(str(fpath))
        if pe.get("is_packed") or pe.get("is_dotnet") or pe.get("is_dll") or pe.get("arch_key") not in ("x86", "x64"):
            status = "ABSTAIN_PRE"
            nodes = 0
        else:
            tmo = 60 if pe.get("arch_key") == "x86" else 120
            cfg, _, err_code, _ = run_angr_subprocess(str(fpath), timeout_s=tmo, memory_cap_mb=4096)
            if err_code:
                status = err_code
                nodes = 0
            else:
                nodes = len(cfg.get("nodes") or [])
                status = "SUCCESS" if nodes > 0 else "ZERO_NODES"
                if status == "SUCCESS" and not r["in_stage1"] and not r["in_v2_train_val"]:
                    usable_non_overlap += 1
        outcomes.append({
            "sha256": sha,
            "family_dir": str(r["family_dir"]),
            "toolchain_tag": str(r["toolchain_tag"]),
            "arch": pe.get("arch_key"),
            "in_stage1": bool(r["in_stage1"]),
            "in_v2_train_val": bool(r["in_v2_train_val"]),
            "status": status,
            "nodes": nodes,
        })

    res_df = pd.DataFrame(outcomes)
    res_df.to_csv(OUT_DIR / "phase6_go_mingw_gate_check.csv", index=False)
    return {
        "raw_malware_total": len(mal_tags),
        "raw_malware_in_stage1_cache": len(in_s1),
        "raw_go_gcc_total": len(go_gcc),
        "raw_go_gcc_in_stage1": int(go_gcc["in_stage1"].sum()),
        "raw_go_gcc_in_v2_train_val": int(go_gcc["in_v2_train_val"].sum()),
        "status_counts": res_df["status"].value_counts().to_dict() if len(res_df) else {},
        "usable_non_overlapping_go_mingw": usable_non_overlap,
        "criterion2_powered_ge_30": usable_non_overlap >= 30,
    }


def run_lofo_nonlegacy_x86(families: List[str]) -> Dict[str, Any]:
    splits_df = pd.read_csv(MANIFESTS / "protocol_splits_v2.csv")
    splits_df["sha256"] = splits_df["sha256"].str.lower()
    headline = [r for r in splits_df.to_dict(orient="records") if r["split"] in ("train", "val", "test")]
    stage2_dir = DATA_V3 / "stage2_cache_v2"

    results = {}
    for fam in families:
        _set_seed(SEED)
        te_mal = [r for r in headline if int(r["label"]) == 1 and str(r["family"]) == fam]
        te_ben = [r for r in headline if int(r["label"]) == 0 and int(r["cv_fold"]) == 0 and str(r["architecture"]) == "x86"]
        te_recs = te_mal + te_ben

        rem = [r for r in headline if not (int(r["label"]) == 1 and str(r["family"]) == fam) and not (int(r["label"]) == 0 and int(r["cv_fold"]) == 0 and str(r["architecture"]) == "x86")]
        va_recs = [r for r in rem if int(r["cv_fold"]) == 1]
        tr_recs = [r for r in rem if int(r["cv_fold"]) != 1]
        _assert_quarantine_recs(splits_df, tr_recs, va_recs, te_recs, include_legacy=False)

        svd_f = fit_svd_from_stage1([r["sha256"] for r in tr_recs], max_nodes_per_graph=500)
        tmp_dir = DATA_V3 / f"_tmp_lofo_{fam.lower()}"
        model, scaler, info = train_one_split(
            tr_recs, va_recs, tmp_dir, svd_f,
            epochs=20, lr=1e-3, batch_size=8, grad_accum=4,
            patience=6, cobaltstrike_cap=60, device=torch.device("cpu"),
        )
        te_ds = GraphDiskDataset(te_recs, tmp_dir, svd=svd_f)
        pred_df = predict_loader(model, scaler, DataLoader(te_ds, batch_size=8, shuffle=False), torch.device("cpu"))
        pred_df.to_csv(OUT_DIR / f"lofo_x86_{fam.lower()}_predictions.csv", index=False)
        metrics = compute_metrics(pred_df["y_true"].to_numpy(), pred_df["y_prob"].to_numpy(), pred_df["num_nodes"].to_numpy())
        results[fam] = {
            "n_malware": len(te_mal),
            "n_benign_x86": len(te_ben),
            "roc_auc": metrics["roc_auc"],
            "tpr_at_0.5": metrics["tpr"],
            "tpr_at_1pct_fpr": metrics["tpr_at_fpr_1pct"],
            "fpr_at_0.5": metrics["fpr"],
        }
        shutil.rmtree(tmp_dir, ignore_errors=True)
        gc.collect()
    return results


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    gate = run_phase6_gate_check()
    lofo = run_lofo_nonlegacy_x86(["GuLoader", "BuerLoader", "Emotet", "Conti"])
    report = {"phase6_go_mingw_gate": gate, "lofo_top4_nonlegacy_x86": lofo}
    (OUT_DIR / "phase6_gate_and_lofo_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
