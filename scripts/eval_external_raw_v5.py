"""Evaluate promoted GraphShield v5 3-seed Fold-0 ensemble on unseen external raw PEs."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))
sys.path.insert(0, str(PROJECT_ROOT))

from src.web.pipeline import WebAnalysisPipeline  # noqa: E402


def _collect_targets(max_benign: int = 100) -> List[Dict[str, Any]]:
    splits = pd.read_csv(PROJECT_ROOT / "data_v3" / "manifests" / "protocol_splits_v5.csv")
    splits["sha256"] = splits["sha256"].str.lower()
    in_v5 = set(splits["sha256"])

    targets: List[Dict[str, Any]] = []
    # 1. External raw malware (in_v5 == False, excluding *_angr_rtdb* sidecar dirs)
    mal_root = PROJECT_ROOT / "data_v3" / "raw" / "malware"
    for p in sorted(mal_root.rglob("*")):
        if not p.is_file() or "_angr_rtdb" in str(p):
            continue
        try:
            sha = hashlib.sha256(p.read_bytes()).hexdigest().lower()
        except OSError:
            continue
        if sha in in_v5:
            continue
        targets.append({"path": p, "y_true": 1, "family": p.parent.name, "split": "external_raw_malware", "sha256": sha})

    # 2. Previously seen development-set benign PEs (sealed_benign + holdout_x64_benign_fpr)
    ben_root = PROJECT_ROOT / "data_v3" / "raw" / "benign"
    ben_map = {p.stem.lower(): p for p in ben_root.rglob("*") if p.is_file()}
    dev_ben = splits[splits["split"].isin(["sealed_benign", "holdout_x64_benign_fpr"]) & (splits["extraction_status"] == "SUCCESS")]
    added_ben = 0
    for row in dev_ben.itertuples(index=False):
        if added_ben >= max_benign:
            break
        p = ben_map.get(str(row.sha256).lower())
        if p and p.exists():
            targets.append({"path": p, "y_true": 0, "family": str(row.family), "split": f"prev_seen_dev:{row.split}", "sha256": str(row.sha256).lower()})
            added_ben += 1
    return targets


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--max-benign", type=int, default=100)
    args = parser.parse_args()

    targets = _collect_targets(max_benign=args.max_benign)
    n_mal = sum(1 for t in targets if t["y_true"] == 1)
    n_ben = sum(1 for t in targets if t["y_true"] == 0)
    print(f"[ExternalEval] Collected {n_mal} external raw malware + {n_ben} previously seen dev benign PEs", flush=True)

    pipe = WebAnalysisPipeline()
    rows: List[Dict[str, Any]] = []
    t0 = time.perf_counter()
    for i, t in enumerate(targets, 1):
        res = pipe.analyze_binary(str(t["path"]), arm="reduced")
        rows.append({
            "sha256": t["sha256"],
            "file": t["path"].name,
            "y_true": t["y_true"],
            "family": t["family"],
            "split": t["split"],
            "arch": res.pe_info.get("architecture", "unknown"),
            "decision": res.decision,
            "verdict": res.verdict,
            "abstention_code": res.abstention_code,
            "delta_z": res.delta_z,
            "p_mal": res.probability_malware,
            "num_nodes": res.graph_metrics.get("num_nodes", 0),
            "elapsed_s": res.elapsed_time_s,
        })
        if i % 25 == 0 or i == len(targets):
            print(f"  [{i}/{len(targets)}] elapsed={time.perf_counter()-t0:.1f}s", flush=True)

    df = pd.DataFrame(rows)
    out_dir = PROJECT_ROOT / "outputs_v5"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_csv = out_dir / "external_raw_eval_v5.csv"
    out_json = out_dir / "external_raw_eval_v5.json"
    df.to_csv(out_csv, index=False)

    summary: Dict[str, Any] = {"total": len(df), "n_malware": n_mal, "n_benign_previously_seen_dev": n_ben}
    for cls_name, y_val in (("external_malware", 1), ("previously_seen_dev_benign", 0)):
        sub = df[df["y_true"] == y_val]
        abst = sub[sub["decision"] == "ABSTAINED"]
        pred = sub[sub["decision"] == "PREDICTED"]
        summary[cls_name] = {
            "total": len(sub),
            "abstained": len(abst),
            "abstention_rate": round(len(abst) / max(1, len(sub)), 4),
            "abstention_codes": dict(Counter(abst["abstention_code"].fillna("NONE"))),
            "predicted": len(pred),
            "verdicts": dict(Counter(pred["verdict"].fillna("NONE"))),
        }

    pred_all = df[df["decision"] == "PREDICTED"].copy()
    if len(pred_all) and pred_all["y_true"].nunique() == 2:
        y = pred_all["y_true"].to_numpy()
        dz = pred_all["delta_z"].to_numpy(dtype=np.float64)
        p = pred_all["p_mal"].to_numpy(dtype=np.float64)
        yp_0 = (dz >= 0).astype(int)
        acc_sub = pred_all[pred_all["verdict"].isin(["BENIGN", "MALWARE"])]
        summary["predicted_metrics_dz0"] = {
            "n": len(pred_all),
            "accuracy": round(float(accuracy_score(y, yp_0)), 4),
            "precision": round(float(precision_score(y, yp_0, zero_division=0)), 4),
            "recall": round(float(recall_score(y, yp_0, zero_division=0)), 4),
            "f1": round(float(f1_score(y, yp_0, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y, p)), 4),
        }
        if len(acc_sub):
            ab = acc_sub[acc_sub["y_true"] == 0]
            am = acc_sub[acc_sub["y_true"] == 1]
            summary["three_zone_accepted"] = {
                "accepted_n": len(acc_sub),
                "review_n": int((pred_all["verdict"] == "REVIEW").sum()),
                "accepted_fpr": round(float((ab["verdict"] == "MALWARE").mean()), 4) if len(ab) else None,
                "accepted_tpr": round(float((am["verdict"] == "MALWARE").mean()), 4) if len(am) else None,
            }

    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
