"""
scripts/analyze_overnight_items1_to_3.py
========================================
Light CPU analysis for items (1), (2), and (3):
1. PCC ablation subset composition & OOD comparison (orig vs PCC)
2. Explainer faithfulness per-graph paired bootstrap 95% CIs + MinGW CRT fraction
3. LOFO top-4 x86 breakdown (toolchain + ranking vs fixed-threshold metrics)
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any, Dict, List

import numpy as np
import pandas as pd
from sklearn.metrics import balanced_accuracy_score, f1_score, roc_auc_score, roc_curve

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUT_V2 = PROJECT_ROOT / "outputs_v2"
MANIFESTS = PROJECT_ROOT / "data_v3" / "manifests"
PCC_DIR = PROJECT_ROOT / "data_v3" / "processed" / "cfgs_pcc"
SEED = 42


def _boot_ci(arr: np.ndarray, n_boot: int = 10000, seed: int = SEED) -> List[float]:
    rng = np.random.default_rng(seed)
    n = len(arr)
    idx = rng.integers(0, n, size=(n_boot, n))
    means = arr[idx].mean(axis=1)
    return [round(float(np.percentile(means, 2.5)), 4), round(float(np.percentile(means, 97.5)), 4)]


def analyze_pcc() -> None:
    print("=== 1. PCC Ablation Subset Composition & OOD Analysis ===")
    pcc = pd.read_csv(OUT_V2 / "pcc_ablation_paired.csv")
    pcc["sha"] = pcc["sha256"].str.lower()
    splits = pd.read_csv(MANIFESTS / "protocol_splits_v2.csv")
    splits["sha"] = splits["sha256"].str.lower()
    btags = pd.read_csv(MANIFESTS / "benign_toolchain_tags.csv")
    btags["sha"] = btags["sha256"].str.lower()
    mtags = pd.read_csv(MANIFESTS / "malware_toolchain_tags.csv")
    mtags["sha"] = mtags["sha256"].str.lower()
    all_tags = pd.concat([btags[["sha", "toolchain_tag"]], mtags[["sha", "toolchain_tag"]]], ignore_index=True).drop_duplicates("sha")

    df = pcc.merge(
        splits[["sha", "architecture", "family", "report_bucket", "cv_fold", "source"]],
        on="sha", how="left"
    ).merge(all_tags, on="sha", how="left")
    df["toolchain_tag"] = df["toolchain_tag"].fillna(
        pd.Series(np.where(df["label"] == 1, "malware_no_raw", "unknown"), index=df.index)
    )

    non_train = df[~df["split"].isin(["train", "unknown"])].copy()
    print(f"Total paired={len(df)} | non_train={len(non_train)} (benign={(non_train['label']==0).sum()}, malware={(non_train['label']==1).sum()})")
    print("\n-- Non-train split x label --")
    print(pd.crosstab(non_train["split"], non_train["label"]))
    print("\n-- Non-train architecture x label --")
    print(pd.crosstab(non_train["architecture"], non_train["label"]))
    print("\n-- Non-train report_bucket x label --")
    print(pd.crosstab(non_train["report_bucket"], non_train["label"]))
    print("\n-- Non-train toolchain_tag x label --")
    print(pd.crosstab(non_train["toolchain_tag"], non_train["label"]))
    print("\n-- Non-train cv_fold x label --")
    print(pd.crosstab(non_train["cv_fold"], non_train["label"]))

    # Disagreement & OOD shift diagnostics
    disagree = df[df["pred_orig"] != df["pred_pcc"]]
    print(f"\nDisagreement rate (all n={len(df)}): {len(disagree)}/{len(df)} ({len(disagree)/len(df)*100:.2f}%)")
    print(f"Disagreement directions: orig=0->pcc=1: {int(((df['pred_orig']==0)&(df['pred_pcc']==1)).sum())}, orig=1->pcc=0: {int(((df['pred_orig']==1)&(df['pred_pcc']==0)).sum())}")
    df["dlogit"] = df["logit_orig"] - df["logit_pcc"]
    df["node_red_pct"] = (1.0 - df["pcc_nodes"] / df["orig_nodes"].clip(lower=1)) * 100.0
    print(f"Logit shift (orig - pcc): mean={df['dlogit'].mean():+.4f} +/- {df['dlogit'].std():.4f}, median={df['dlogit'].median():+.4f}")
    print(f"Logit shift for DISAGREEING pairs: mean={disagree['logit_orig'].sub(disagree['logit_pcc']).mean():+.4f}, node_red%={((1-disagree['pcc_nodes']/disagree['orig_nodes'])*100).mean():.2f}% vs agreeing {((1-df[df['pred_orig']==df['pred_pcc']]['pcc_nodes']/df[df['pred_orig']==df['pred_pcc']]['orig_nodes'])*100).mean():.2f}%")

    # Performance on clean in-scope subset (excl abstain_packed, zero_node, unsupported_arch)
    clean_nt = non_train[non_train["split"].isin(["val", "test", "sealed_benign", "sealed_malware", "holdout_x64_benign_fpr", "holdout_v2_third_party"])]
    print(f"\nClean in-scope non-train n={len(clean_nt)} (ben={(clean_nt['label']==0).sum()}, mal={(clean_nt['label']==1).sum()}):")
    print(f"  AUC orig={roc_auc_score(clean_nt['label'], clean_nt['prob_orig']):.4f} | pcc={roc_auc_score(clean_nt['label'], clean_nt['prob_pcc']):.4f}")
    print(f"  Acc orig={(clean_nt['pred_orig']==clean_nt['label']).mean():.4f} | pcc={(clean_nt['pred_pcc']==clean_nt['label']).mean():.4f}")
    mal_clean = clean_nt[clean_nt["label"] == 1]
    ben_clean = clean_nt[clean_nt["label"] == 0]
    print(f"  Clean malware TPR: orig={mal_clean['pred_orig'].mean():.4f}, pcc={mal_clean['pred_pcc'].mean():.4f} (n={len(mal_clean)})")
    print(f"  Clean benign FPR : orig={ben_clean['pred_orig'].mean():.4f}, pcc={ben_clean['pred_pcc'].mean():.4f} (n={len(ben_clean)})")


def analyze_explainer() -> None:
    print("\n=== 2. Explainer Faithfulness: Per-Graph Paired Bootstrap CIs & MinGW CRT Check ===")
    ef = pd.read_csv(OUT_V2 / "explainer_faithfulness_v2.csv")
    for k in (5, 10, 20):
        dp = (ef[f"topk_{k}_prob_drop"] - ef[f"randk_{k}_prob_drop_mean"]).to_numpy()
        dz = (ef[f"topk_{k}_logit_drop"] - ef[f"randk_{k}_logit_drop_mean"]).to_numpy()
        print(
            f"  k={k:2d} (n={len(ef)}): "
            f"dProb={dp.mean():+.4f} CI95={_boot_ci(dp)} win%={(dp>0).mean()*100:.1f}% | "
            f"dLogit={dz.mean():+.4f} CI95={_boot_ci(dz)} win%={(dz>0).mean()*100:.1f}%"
        )
        for lbl_name, lbl in [("Benign", 0), ("Malware", 1)]:
            m = (ef["y_true"] == lbl).to_numpy()
            dp_s, dz_s = dp[m], dz[m]
            print(f"    {lbl_name:7s} (n={m.sum()}): dProb={dp_s.mean():+.4f} CI95={_boot_ci(dp_s)} | dLogit={dz_s.mean():+.4f} CI95={_boot_ci(dz_s)}")

    # Scan which graphs among the 45 have MinGW CRT functions in cfgs_pcc/*.json
    crt_prefixes = ("__mingw", "___w64", "_pei386", "__do_global", "maincrtstartup", "_matherr", "__security_init_cookie", "__main")
    rep = json.loads((OUT_V2 / "explainer_faithfulness_v2_report.json").read_text(encoding="utf-8"))
    print("\n-- Case Studies CRT/Hooked Block Fractions (top-10) --")
    for cs in rep["case_studies"]:
        tbs = cs["top_blocks"]
        n_crt = sum(1 for b in tbs if any(str(b.get("function_name") or "").lower().startswith(p) for p in crt_prefixes))
        n_hook = sum(1 for b in tbs if b.get("is_hooked"))
        print(f"  {cs['sha256'][:12]} ({cs['family']}): CRT_top10={n_crt}/{len(tbs)}, hooked_top10={n_hook}/{len(tbs)}")

    mingw_shas = []
    for sha in ef["sha256"].str.lower():
        p = PCC_DIR / f"{sha}_cfg.json"
        if not p.exists():
            continue
        nodes = json.load(open(p, "r", encoding="utf-8")).get("nodes", [])
        fnames = {str(n.get("function_name") or "").lower() for n in nodes}
        has_mingw = any("__mingw" in fn or "___w64" in fn for fn in fnames)
        if has_mingw:
            crt_nodes = sum(1 for n in nodes if any(str(n.get("function_name") or "").lower().startswith(cp) for cp in crt_prefixes))
            mingw_shas.append((sha, len(nodes), crt_nodes))
    print(f"\nMinGW-built graphs in explainer n=45 sample: {len(mingw_shas)} graphs")
    for sha, nn, nc in mingw_shas:
        row = ef[ef["sha256"].str.lower() == sha].iloc[0]
        print(f"  {sha[:12]} | y={row['y_true']} fam={row['family']} | N={nn} | baseline_CRT_nodes={nc}/{nn} ({nc/nn*100:.1f}%)")


def analyze_lofo() -> None:
    print("\n=== 3. Top-4 Non-Legacy x86 LOFO Breakdown ===")
    btags = pd.read_csv(MANIFESTS / "benign_toolchain_tags.csv")
    btags["sha"] = btags["sha256"].str.lower()
    mtags = pd.read_csv(MANIFESTS / "malware_toolchain_tags.csv")
    mtags["sha"] = mtags["sha256"].str.lower()
    all_tags = pd.concat([btags[["sha", "toolchain_tag"]], mtags[["sha", "toolchain_tag"]]], ignore_index=True).drop_duplicates("sha")

    for fam in ("GuLoader", "BuerLoader", "Emotet", "Conti"):
        df = pd.read_csv(OUT_V2 / f"lofo_x86_{fam.lower()}_predictions.csv")
        df["sha"] = df["sha256"].str.lower()
        df = df.merge(all_tags, on="sha", how="left")
        df["toolchain_tag"] = df["toolchain_tag"].fillna(
            pd.Series(np.where(df["y_true"] == 1, "malware_no_raw", "unknown"), index=df.index)
        )
        df["tc_group"] = np.where(df["toolchain_tag"] == "msvc_rich", "MSVC", np.where(df["toolchain_tag"] == "malware_no_raw", "Malware_NoRaw", "Non_MSVC"))

        y = df["y_true"].to_numpy()
        p = df["y_prob"].to_numpy()
        yp = df["y_pred"].to_numpy()
        auc = roc_auc_score(y, p)
        pauc5 = roc_auc_score(y, p, max_fpr=0.05)
        fpr, tpr, thr = roc_curve(y, p)
        idx1 = np.where(fpr <= 0.01)[0][-1]
        tpr1, fpr1, thr1 = float(tpr[idx1]), float(fpr[idx1]), float(thr[idx1])

        mal = df[df["y_true"] == 1]
        ben = df[df["y_true"] == 0]
        print(f"\n-- LOFO: {fam} (nM={len(mal)}, nB={len(ben)}) --")
        print(f"  Ranking : AUC={auc:.4f} | pAUC@5%={pauc5:.4f} | TPR@1%={tpr1:.4f} (at thr_prob={thr1:.4f}, achieved FPR={fpr1:.4f} on {len(ben)} Fold0 x86 benign)")
        print(f"  Fixed0.5: TPR={mal['y_pred'].mean():.4f} | FPR={ben['y_pred'].mean():.4f} | BAcc={balanced_accuracy_score(y, yp):.4f} | F1={f1_score(y, yp):.4f}")
        print("  Toolchain breakdown:")
        for (lbl, tcg), g in df.groupby(["y_true", "tc_group"]):
            rate_lbl = "TPR" if lbl == 1 else "FPR"
            print(f"    y={lbl} {tcg:14s}: n={len(g):3d} | hits@0.5={int(g['y_pred'].sum()):3d} ({rate_lbl}={g['y_pred'].mean()*100:.1f}%)")


def main():
    analyze_pcc()
    analyze_explainer()
    analyze_lofo()


if __name__ == "__main__":
    main()
