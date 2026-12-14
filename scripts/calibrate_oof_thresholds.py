"""
Calibrate per-architecture 3-zone raw_logit_diff thresholds (low / high) strictly
on 3-seed OOF CV predictions, then run a read-only 3-zone triage comparison
between GraphShield v4 and v5 (3-seed Fold-0 ensembles + OOF).

Never reads holdout_* or sealed_* rows during threshold fitting.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.web.bundle import REVIEW_TOOLCHAIN_TAGS  # noqa: E402

SEEDS = [43, 44, 45]
MANIFESTS = PROJECT_ROOT / "data_v3" / "manifests"


def _load_oof_pooled(outputs_dir: Path, splits_df: pd.DataFrame) -> pd.DataFrame:
    """Load 3-seed OOF CSVs and assert zero leakage from holdout/sealed splits."""
    quarantined = set(
        splits_df.loc[
            splits_df["split"].isin(
                [
                    "sealed_benign",
                    "sealed_malware",
                    "holdout_x64_benign_fpr",
                    "holdout_v2_third_party",
                    "holdout_v3_toolchain",
                    "holdout_v4_third_party",
                ]
            ),
            "sha256",
        ].str.lower()
    )
    dfs = []
    for seed in SEEDS:
        df = pd.read_csv(outputs_dir / f"oof_predictions_v3_seed{seed}.csv")
        df["sha_l"] = df["sha256"].str.lower()
        assert not (set(df["sha_l"]) & quarantined), f"Quarantined SHA in {outputs_dir.name} seed {seed} OOF"
        df["seed"] = seed
        dfs.append(df)
    return pd.concat(dfs, ignore_index=True)


def fit_thresholds_from_oof(
    oof_pooled: pd.DataFrame,
    mal_fnr: float = 0.05,
    ben_fpr: float = 0.02,
) -> Dict[str, Dict[str, float]]:
    """
    Fit per-arch (x86, x64) raw_logit_diff thresholds strictly on OOF CV:
      - low  = min(0.0, q_{mal_fnr}(malware raw_logit_diff))  -> caps OOF malware leak into BENIGN
      - high = max(0.0, q_{1-ben_fpr}(benign raw_logit_diff)) -> caps OOF benign FP into MALWARE
    """
    out: Dict[str, Dict[str, float]] = {}
    for arch in ("x86", "x64"):
        sub = oof_pooled[oof_pooled["architecture"] == arch]
        mal_dz = sub.loc[sub["y_true"] == 1, "raw_logit_diff"].to_numpy(dtype=np.float64)
        ben_dz = sub.loc[sub["y_true"] == 0, "raw_logit_diff"].to_numpy(dtype=np.float64)
        low = min(0.0, float(np.quantile(mal_dz, mal_fnr)))
        high = max(0.0, float(np.quantile(ben_dz, 1.0 - ben_fpr)))
        assert low < high, f"Invalid thresholds for {arch}: low={low} >= high={high}"
        out[arch] = {"low": round(low, 4), "high": round(high, 4)}
    return out


def triage_zone(
    delta_z: float,
    arch_key: str,
    thresholds_by_arch: Dict[str, Dict[str, float]],
    toolchain_tag: Optional[str] = None,
) -> str:
    """Exact mirror of VersionedBundle.triage_from_logits verdict logic."""
    thr = thresholds_by_arch.get(arch_key, thresholds_by_arch["x64"])
    low, high = float(thr["low"]), float(thr["high"])
    if delta_z >= high:
        verdict = "MALWARE"
    elif delta_z >= low:
        verdict = "REVIEW"
    else:
        verdict = "BENIGN"
    if toolchain_tag in REVIEW_TOOLCHAIN_TAGS and verdict == "BENIGN":
        verdict = "REVIEW"
    return verdict


def eval_triage_df(
    df: pd.DataFrame,
    thresholds_by_arch: Dict[str, Dict[str, float]],
    score_col: str = "mean_dz",
    use_toolchain_routing: bool = False,
) -> Dict[str, Any]:
    """Compute BENIGN/REVIEW/MALWARE counts, accepted FPR/TPR, and REVIEW rate."""
    tags = df["toolchain_tag"].tolist() if (use_toolchain_routing and "toolchain_tag" in df.columns) else [None] * len(df)
    verdicts = np.array(
        [
            triage_zone(float(dz), str(arch), thresholds_by_arch, tag)
            for dz, arch, tag in zip(df[score_col], df["architecture"], tags)
        ]
    )
    y = df["y_true"].to_numpy(dtype=int)
    ben = y == 0
    mal = y == 1

    n_b = int((verdicts == "BENIGN").sum())
    n_r = int((verdicts == "REVIEW").sum())
    n_m = int((verdicts == "MALWARE").sum())

    fp_acc = int(((verdicts == "MALWARE") & ben).sum())
    tn_acc = int(((verdicts == "BENIGN") & ben).sum())
    tp_acc = int(((verdicts == "MALWARE") & mal).sum())
    fn_acc = int(((verdicts == "BENIGN") & mal).sum())

    n_ben = int(ben.sum())
    n_mal = int(mal.sum())
    n_ben_acc = fp_acc + tn_acc
    n_mal_acc = tp_acc + fn_acc

    return {
        "n": int(len(df)),
        "n_ben": n_ben,
        "n_mal": n_mal,
        "benign_count": n_b,
        "review_count": n_r,
        "malware_count": n_m,
        "review_rate": round(n_r / max(1, len(df)), 4),
        "fp_malware_zone": fp_acc,
        "fn_benign_zone": fn_acc,
        "accepted_ben_n": n_ben_acc,
        "accepted_mal_n": n_mal_acc,
        "accepted_fpr": round(fp_acc / n_ben_acc, 4) if n_ben_acc else None,
        "overall_fpr": round(fp_acc / n_ben, 4) if n_ben else None,
        "accepted_tpr": round(tp_acc / n_mal_acc, 4) if n_mal_acc else None,
        "overall_tpr": round(tp_acc / n_mal, 4) if n_mal else None,
    }


def _load_ensemble_split(
    outputs_dir: Path,
    tmpl: str,
    tag_map: Dict[str, Optional[str]],
) -> pd.DataFrame:
    """Mean raw_logit_diff per sample across seeds 43, 44, 45."""
    parts = []
    for seed in SEEDS:
        df = pd.read_csv(outputs_dir / tmpl.format(seed=seed))
        df["sha_l"] = df["sha256"].str.lower()
        parts.append(
            df[["sha_l", "y_true", "architecture", "raw_logit_diff"]].rename(
                columns={"raw_logit_diff": f"dz_{seed}"}
            )
        )
    merged = parts[0].merge(parts[1][["sha_l", "dz_44"]], on="sha_l").merge(
        parts[2][["sha_l", "dz_45"]], on="sha_l"
    )
    assert len(merged) == len(parts[0]), f"SHA mismatch in {outputs_dir.name}/{tmpl}"
    merged["mean_dz"] = merged[["dz_43", "dz_44", "dz_45"]].mean(axis=1)
    merged["toolchain_tag"] = merged["sha_l"].map(lambda s: tag_map.get(s))
    return merged


def evaluate_version(ver: str, mal_fnr: float, ben_fpr: float) -> Dict[str, Any]:
    outputs_dir = PROJECT_ROOT / f"outputs_{ver}"
    splits_df = pd.read_csv(MANIFESTS / f"protocol_splits_{ver}.csv")
    splits_df["sha_l"] = splits_df["sha256"].str.lower()
    tag_map = dict(
        zip(
            splits_df["sha_l"],
            splits_df["toolchain_tag"].where(splits_df["toolchain_tag"].notna(), None),
        )
    )

    oof_pooled = _load_oof_pooled(outputs_dir, splits_df)
    thresholds = fit_thresholds_from_oof(oof_pooled, mal_fnr=mal_fnr, ben_fpr=ben_fpr)
    oof_ens = _load_ensemble_split(outputs_dir, "oof_predictions_v3_seed{seed}.csv", tag_map)

    splits: List[Tuple[str, pd.DataFrame]] = [
        ("oof_ensemble", oof_ens),
        ("canonical_test", _load_ensemble_split(outputs_dir, "canonical_test_predictions_v3_seed{seed}.csv", tag_map)),
        ("holdout_x64_benign_fpr", _load_ensemble_split(outputs_dir, "canonical_holdout_x64_predictions_v3_seed{seed}.csv", tag_map)),
        ("holdout_v2_third_party", _load_ensemble_split(outputs_dir, "canonical_holdout_v2_third_party_predictions_v3_seed{seed}.csv", tag_map)),
        ("holdout_v3_toolchain", _load_ensemble_split(outputs_dir, "canonical_holdout_v3_toolchain_predictions_seed{seed}.csv", tag_map)),
        ("holdout_v4_third_party", _load_ensemble_split(outputs_dir, "canonical_holdout_v4_third_party_predictions_seed{seed}.csv", tag_map)),
    ]
    sealed_ens = _load_ensemble_split(outputs_dir, "canonical_sealed_predictions_v3_seed{seed}.csv", tag_map)
    splits.extend([
        ("sealed_all", sealed_ens),
        ("sealed_benign", sealed_ens[sealed_ens["y_true"] == 0].copy()),
        ("sealed_malware", sealed_ens[sealed_ens["y_true"] == 1].copy()),
    ])

    logit_only = {name: eval_triage_df(df, thresholds, use_toolchain_routing=False) for name, df in splits}
    with_toolchain = {name: eval_triage_df(df, thresholds, use_toolchain_routing=True) for name, df in splits}
    return {
        "version": ver,
        "oof_pooled_rows": int(len(oof_pooled)),
        "thresholds_by_arch": thresholds,
        "logit_only": logit_only,
        "with_toolchain_routing": with_toolchain,
    }


def _fmt_row(r: Dict[str, Any]) -> str:
    brm = f"{r['benign_count']}/{r['review_count']}/{r['malware_count']}"
    rev = f"{r['review_rate']*100:.1f}%"
    afpr = f"{r['accepted_fpr']*100:.2f}%" if r["accepted_fpr"] is not None else "—"
    ofpr = f"{r['overall_fpr']*100:.2f}%" if r["overall_fpr"] is not None else "—"
    atpr = f"{r['accepted_tpr']*100:.2f}%" if r["accepted_tpr"] is not None else "—"
    otpr = f"{r['overall_tpr']*100:.2f}%" if r["overall_tpr"] is not None else "—"
    return f"B/R/M={brm} | Rev={rev} | AccFPR={afpr} (all {ofpr}) | AccTPR={atpr} (all {otpr})"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mal-fnr", type=float, default=0.05)
    ap.add_argument("--ben-fpr", type=float, default=0.02)
    ap.add_argument(
        "--out-json",
        type=Path,
        default=PROJECT_ROOT / "outputs_v5" / "oof_threshold_calibration_v5_vs_v4.json",
    )
    args = ap.parse_args()

    res = {
        "rule": {
            "source": "pooled 3-seed OOF CV raw_logit_diff (seeds 43, 44, 45)",
            "mal_fnr_target": args.mal_fnr,
            "ben_fpr_target": args.ben_fpr,
            "low_def": "min(0.0, q_{mal_fnr}(OOF malware raw_logit_diff))",
            "high_def": "max(0.0, q_{1 - ben_fpr}(OOF benign raw_logit_diff))",
        },
        "v4": evaluate_version("v4", args.mal_fnr, args.ben_fpr),
        "v5": evaluate_version("v5", args.mal_fnr, args.ben_fpr),
    }

    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(res, indent=2), encoding="utf-8")

    print(f"Rule: low=min(0, mal_q{args.mal_fnr:.2f}), high=max(0, ben_q{1-args.ben_fpr:.2f}) on pooled 3-seed OOF")
    print(f"  v4 thresholds_by_arch: {res['v4']['thresholds_by_arch']}")
    print(f"  v5 thresholds_by_arch: {res['v5']['thresholds_by_arch']}")
    for mode in ("logit_only", "with_toolchain_routing"):
        print(f"\n=== 3-Zone Triage ({mode}) ===")
        for sp in res["v5"][mode]:
            print(f"{sp:24s} | v4: {_fmt_row(res['v4'][mode][sp])}")
            print(f"{'':24s} | v5: {_fmt_row(res['v5'][mode][sp])}")
    print(f"\n[Saved] {args.out_json}")


if __name__ == "__main__":
    main()
