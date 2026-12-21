"""
Extra external evaluations for the GraphShield `.NET` CIL specialist (v7.1):

  1. TU Delft 2026 HF blind-310 `.NET` subset (n=66 scored: 51 benign / 15 malware):
     re-extract/cache the 66 CIL CFGs from the frozen HF zips (static only, no execution,
     raw files deleted in finally) and score both v7.0 and v7.1. v7.0 is re-scored from
     its saved tree bundle as a sanity check against outputs_v6/external_hf_thcrull_summary.json.
  2. Cached 75 non-Microsoft third-party .NET benign CFGs (Git / ASUS / Common Files):
     score both v7.0 and v7.1.
  3. Sealed hf26_blind_test (n=56: 13 benign / 43 malware): re-score v7.1 and add
     1,000-resample bootstrap 95% CIs (reproduces outputs_v6/dotnet_v7_1_eval.json).

Ground rules: pure-graph 44D/91D features only, static parsing only, no deployed
models_v5/ or config/webapp_config.json changes. Writes:
  - outputs_v6/dotnet_v7_1_external_eval.json
  - outputs_v6/dotnet_v7_1_blind310_predictions.csv
  - outputs_v6/dotnet_v7_1_external_benign_predictions.csv
  - outputs_v6/dotnet_v7_1_hf26_blind_predictions.csv
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import shutil
import sys
import time
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import joblib
import numpy as np
import pandas as pd
import torch
from scipy import sparse
from sklearn.metrics import balanced_accuracy_score, roc_auc_score
from torch_geometric.data import Data

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.build_graph_features_v3 as bgf  # noqa: E402
from scripts.retrieve_and_extract_v3_malware import _find_7zz, _unpack_infected_zip  # noqa: E402
from scripts.train_production_v3 import TemperatureScaler  # noqa: E402
from src.cfg.dotnet_cil import extract_dotnet_cil_cfg  # noqa: E402
from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.abstention import StaticPEInspector  # noqa: E402
from src.models.improved_graphsage import ImprovedGraphShield  # noqa: E402

WORK_DIR = Path.home() / "graphshield_v7" / "external_eval"
BLIND_CFG_DIR = WORK_DIR / "blind310_dotnet_cfgs"
BLIND_STAGING = WORK_DIR / "blind310_staging"
NPZ_DIR = WORK_DIR / "v71_eval_npz"
EXT_CFG_DIR = WORK_DIR / "dotnet_cfgs"
HF26_CFG_DIR = Path.home() / "graphshield_v7" / "hf26" / "cfgs_dotnet"

BLIND_CSV = PROJECT_ROOT / "outputs_v6" / "external_hf_thcrull_predictions.csv"
HF26_MANIFEST = PROJECT_ROOT / "data_v3" / "manifests" / "v7_hf_thcrull_manifest.csv"
V7_DIR = PROJECT_ROOT / "models_v7_proto" / "dotnet_v7"
V71_DIR = PROJECT_ROOT / "models_v7_proto" / "dotnet_v7_1"
V71_EVAL_JSON = PROJECT_ROOT / "outputs_v6" / "dotnet_v7_1_eval.json"
V7_EVAL_JSON = PROJECT_ROOT / "outputs_v6" / "dotnet_v7_specialist_eval.json"
EXT_JSON = PROJECT_ROOT / "outputs_v6" / "external_hf_thcrull_summary.json"

OUT_JSON = PROJECT_ROOT / "outputs_v6" / "dotnet_v7_1_external_eval.json"
OUT_BLIND_CSV = PROJECT_ROOT / "outputs_v6" / "dotnet_v7_1_blind310_predictions.csv"
OUT_EXT_CSV = PROJECT_ROOT / "outputs_v6" / "dotnet_v7_1_external_benign_predictions.csv"
OUT_HF26_CSV = PROJECT_ROOT / "outputs_v6" / "dotnet_v7_1_hf26_blind_predictions.csv"

HF_RAW = "https://huggingface.co/datasets/Thcrull/win-exe-malware-analysis/resolve/main/"
FALLBACK_V70_THR = (-1.8826, 0.7153)
FALLBACK_V71_TREE_THR = (-1.8366, 0.8916)
FALLBACK_V71_HYB_THR = (-1.5304, 0.8776)


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for ch in iter(lambda: fh.read(65536), b""):
            h.update(ch)
    return h.hexdigest().lower()


def _prob_to_dz(p: np.ndarray) -> np.ndarray:
    pc = np.clip(p.astype(np.float64), 1e-6, 1.0 - 1e-6)
    return np.log(pc / (1.0 - pc))


def _verdict(dz: float, lo: float, hi: float) -> str:
    if dz >= hi:
        return "MALWARE"
    if dz >= lo:
        return "REVIEW"
    return "BENIGN"


def _wilson(k: int, n: int, z: float = 1.959963984540054) -> List[Optional[float]]:
    if n <= 0:
        return [None, None]
    p = k / n
    denom = 1.0 + z * z / n
    centre = (p + z * z / (2.0 * n)) / denom
    half = z * np.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n) / denom
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


class DotNetBundle:
    def __init__(self, model_dir: Path, *, with_gnn: bool) -> None:
        self.model_dir = model_dir
        self.with_gnn = with_gnn
        svd_path = model_dir / "dotnet_svd_components.npz"
        z = np.load(svd_path)
        svd_key = "components_" if "components_" in z.files else "components"
        self.svd = z[svd_key].astype(np.float32)
        rf_path = model_dir / "dotnet_rf_91d.joblib"
        gb_path = model_dir / ("dotnet_reg_gbdt_91d.joblib" if with_gnn else "dotnet_gbdt_91d.joblib")
        self.rf = joblib.load(rf_path)
        self.gbdt = joblib.load(gb_path)
        self.gnn = None
        self.scaler = None
        if with_gnn:
            self.gnn = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
            self.gnn.load_state_dict(torch.load(model_dir / "dotnet_gnn_3hop.pt", map_location="cpu", weights_only=True))
            self.gnn.eval()
            self.scaler = TemperatureScaler()
            self.scaler.load_state_dict(torch.load(model_dir / "dotnet_scaler.pt", map_location="cpu", weights_only=True))
            self.scaler.eval()


def _pack_stage1(b12: np.ndarray, tok: sparse.csr_matrix, ei: np.ndarray, svd: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    n_v = int(b12.shape[0])
    e_v = int(ei.shape[1]) if ei.ndim == 2 else 0
    if n_v > 0:
        svd32 = (tok @ svd.T).astype(np.float32)
        x44 = np.concatenate([b12, svd32], axis=1).astype(np.float32)
        pool88 = np.concatenate([x44.mean(axis=0), x44.max(axis=0)], axis=0)
    else:
        x44 = np.zeros((0, 44), dtype=np.float32)
        pool88 = np.zeros(88, dtype=np.float32)
    stat3 = np.array([np.log1p(n_v), np.log1p(e_v), float(e_v) / max(1, n_v)], dtype=np.float32)
    x91 = np.concatenate([stat3, pool88], axis=0).reshape(1, -1).astype(np.float32)
    return x91, x44


def _gnn_dz(model: DotNetBundle, x44: np.ndarray, ei: np.ndarray) -> float:
    """Raw GNN logit margin (logit[1] - logit[0]).

    Matches ``train_production_v3.predict_loader`` (``raw_logit_diff``), which is the
    score from which the v7.1 OOF hybrid thresholds were calibrated. Temperature scaling
    uses a single positive scalar, so probability/AUC ranking is unchanged, but the
    hybrid blend must use raw margins to match the frozen training/eval report.
    """
    data = Data(x=torch.from_numpy(x44), edge_index=torch.from_numpy(ei))
    batch = torch.zeros(x44.shape[0], dtype=torch.long)
    with torch.no_grad():
        logits = model.gnn(data.x, data.edge_index, batch)
        return float((logits[0, 1] - logits[0, 0]).item())


def _score_records(recs: List[Dict[str, Any]], b70: DotNetBundle, b71: DotNetBundle) -> pd.DataFrame:
    """Featurize each CFG once; produce v7.0 tree scores and v7.1 tree/GNN/hybrid scores."""
    X70: List[np.ndarray] = []
    X71: List[np.ndarray] = []
    gnn_inputs: List[Tuple[np.ndarray, np.ndarray]] = []
    for r in recs:
        cfg_p = Path(r["cfg_path"])
        npz_p = Path(r["npz_path"])
        if not npz_p.exists():
            bgf._stage1_worker((r["sha256"], str(cfg_p), str(npz_p)))
        z = np.load(npz_p)
        b12 = z["struct_feats"].astype(np.float32)
        tok = sparse.csr_matrix(
            (z["tok_data"], z["tok_indices"], z["tok_indptr"]),
            shape=tuple(int(q) for q in z["tok_shape"]),
        )
        ei = z["edge_index"].astype(np.int64)
        x91_70, _ = _pack_stage1(b12, tok, ei, b70.svd)
        x91_71, x44_71 = _pack_stage1(b12, tok, ei, b71.svd)
        X70.append(x91_70)
        X71.append(x91_71)
        gnn_inputs.append((x44_71, ei))

    X70 = np.concatenate(X70, axis=0)
    X71 = np.concatenate(X71, axis=0)
    dz70_rf = _prob_to_dz(b70.rf.predict_proba(X70)[:, 1])
    dz70_gb = _prob_to_dz(b70.gbdt.predict_proba(X70)[:, 1])
    dz71_rf = _prob_to_dz(b71.rf.predict_proba(X71)[:, 1])
    dz71_gb = _prob_to_dz(b71.gbdt.predict_proba(X71)[:, 1])
    dz71_gnn = np.asarray([_gnn_dz(b71, x44, ei) for x44, ei in gnn_inputs], dtype=np.float64)

    rows: List[Dict[str, Any]] = []
    for i, r in enumerate(recs):
        dz70_tree = float(0.5 * dz70_rf[i] + 0.5 * dz70_gb[i])
        dz71_tree = float(0.5 * dz71_rf[i] + 0.5 * dz71_gb[i])
        dz71_hyb = float(0.5 * dz71_gnn[i] + 0.25 * dz71_rf[i] + 0.25 * dz71_gb[i])
        rows.append({
            **{k: v for k, v in r.items() if k not in ("cfg_path", "npz_path")},
            "dz_v70_rf": float(dz70_rf[i]),
            "dz_v70_gbdt": float(dz70_gb[i]),
            "dz_v70_tree": dz70_tree,
            "dz_v71_rf": float(dz71_rf[i]),
            "dz_v71_gbdt": float(dz71_gb[i]),
            "dz_v71_tree": dz71_tree,
            "dz_v71_gnn": float(dz71_gnn[i]),
            "dz_v71_hybrid": dz71_hyb,
        })
    return pd.DataFrame(rows)


def _point_metrics(y: np.ndarray, dz: np.ndarray, verdict: np.ndarray) -> Dict[str, Any]:
    y = y.astype(int)
    pred = (dz >= 0.0).astype(int)
    ben, mal = y == 0, y == 1
    acc = verdict != "REVIEW"
    acc_ben, acc_mal = ben & acc, mal & acc
    out: Dict[str, Any] = {
        "n": int(len(y)),
        "n_ben": int(ben.sum()),
        "n_mal": int(mal.sum()),
        "roc_auc": round(float(roc_auc_score(y, dz)), 4) if ben.any() and mal.any() else None,
        "bacc_at_0": round(float(balanced_accuracy_score(y, pred)), 4) if ben.any() and mal.any() else None,
        "fpr_at_0": round(float(((pred == 1) & ben).sum() / max(1, int(ben.sum()))), 4) if ben.any() else None,
        "tpr_at_0": round(float(((pred == 1) & mal).sum() / max(1, int(mal.sum()))), 4) if mal.any() else None,
        "coverage": round(float(acc.mean()), 4),
        "accepted_fpr": round(float((verdict[acc_ben] == "MALWARE").mean()), 4) if acc_ben.any() else None,
        "accepted_tpr": round(float((verdict[acc_mal] == "MALWARE").mean()), 4) if acc_mal.any() else None,
        "ben_verdicts": {k: int(((verdict == k) & ben).sum()) for k in ("BENIGN", "REVIEW", "MALWARE")},
        "mal_verdicts": {k: int(((verdict == k) & mal).sum()) for k in ("BENIGN", "REVIEW", "MALWARE")},
    }
    return out


def _bootstrap_metrics(
    y: np.ndarray,
    dz: np.ndarray,
    verdict: np.ndarray,
    *,
    n_boot: int = 1000,
    seed: int = 43,
) -> Dict[str, Any]:
    y = y.astype(int)
    dz = dz.astype(np.float64)
    verdict = verdict.astype(str)
    point = _point_metrics(y, dz, verdict)
    ben_idx = np.flatnonzero(y == 0)
    mal_idx = np.flatnonzero(y == 1)
    if len(ben_idx) == 0 or len(mal_idx) == 0:
        return {"point": point, "ci_95": {}}
    rng = np.random.default_rng(seed)
    keys = ("roc_auc", "bacc_at_0", "fpr_at_0", "tpr_at_0", "coverage", "accepted_fpr", "accepted_tpr")
    boots: Dict[str, List[float]] = {k: [] for k in keys}
    for _ in range(n_boot):
        idx = np.concatenate([
            rng.choice(ben_idx, size=len(ben_idx), replace=True),
            rng.choice(mal_idx, size=len(mal_idx), replace=True),
        ])
        m = _point_metrics(y[idx], dz[idx], verdict[idx])
        for k in keys:
            if m[k] is not None:
                boots[k].append(float(m[k]))
    ci = {}
    for k, vals in boots.items():
        if vals:
            ci[k] = [round(float(np.quantile(vals, 0.025)), 4), round(float(np.quantile(vals, 0.975)), 4)]
    return {"point": point, "ci_95": ci}


def _score_by_arch(df: pd.DataFrame, score_col: str, lo: float, hi: float) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for arch in sorted(df["arch"].dropna().astype(str).unique()):
        sub = df[df["arch"].astype(str) == arch]
        y = sub["label"].to_numpy(dtype=int)
        dz = sub[score_col].to_numpy(dtype=np.float64)
        v = np.asarray([_verdict(float(x), lo, hi) for x in dz], dtype=object)
        out[arch] = _point_metrics(y, dz, v)
    return out


def _unpack_any(zip_p: Path, dest: Path, sevenzz: Optional[str]) -> List[Path]:
    dest.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(zip_p) as zf:
            if not any(i.flag_bits & 1 for i in zf.infolist()):
                out = []
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    target = dest / Path(info.filename).name
                    with zf.open(info) as src, target.open("wb") as fh:
                        shutil.copyfileobj(src, fh)
                    out.append(target)
                return out
    except Exception:
        pass
    return _unpack_infected_zip(zip_p, dest, sevenzz)


def _download_blind310_one(row: Dict[str, Any], sevenzz: Optional[str], timeout_s: int, max_mb: int = 16) -> Tuple[str, str]:
    sha = str(row["sha256"]).lower()
    out_p = BLIND_CFG_DIR / f"{sha}.json"
    if out_p.exists():
        try:
            old = json.loads(out_p.read_text(encoding="utf-8"))
            if int(old.get("num_nodes", 0)) >= 3:
                return sha, "CACHED"
        except Exception:
            pass
    tmp_dir = BLIND_STAGING / sha[:16]
    zip_p = tmp_dir / "s.zip"
    up_dir = tmp_dir / "u"
    try:
        tmp_dir.mkdir(parents=True, exist_ok=True)
        url = HF_RAW + urllib.parse.quote(str(row["rel_path"]), safe="/")
        req = urllib.request.Request(url, headers={"User-Agent": "GraphShield-Research/1.0"})
        with urllib.request.urlopen(req, timeout=timeout_s) as resp, zip_p.open("wb") as fh:
            total = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_mb * 1024 * 1024:
                    raise ValueError(f"zip>{max_mb}MB")
                fh.write(chunk)
        files = _unpack_any(zip_p, up_dir, sevenzz)
        pe_files = [f for f in files if f.is_file() and f.stat().st_size > 1000]
        if not pe_files:
            return sha, "NO_PE"
        pe_p: Optional[Path] = None
        for f in pe_files:
            if _sha256_file(f) == sha:
                pe_p = f
                break
        if pe_p is None:
            pe_p = pe_files[0]
            actual = _sha256_file(pe_p)
            if actual != sha:
                return sha, f"SHA_MISMATCH:{actual[:12]}"
        ins = StaticPEInspector().inspect_pe(str(pe_p), max_raw_pe_size_mb=15.0)
        if not ins.get("is_pe"):
            return sha, "NOT_PE"
        if not (ins.get("is_dotnet") and not ins.get("is_mixed_mode")):
            return sha, "NOT_DOTNET"
        if ins.get("is_packed"):
            return sha, "DOTNET_PACKED"
        cfg = extract_dotnet_cil_cfg(str(pe_p))
        red = compress_cfg(cfg) if int(cfg.get("num_nodes", 0)) > 0 else cfg
        if int(red.get("num_nodes", 0)) < 3:
            return sha, "EMPTY_CFG"
        out_p.write_text(json.dumps(red), encoding="utf-8")
        return sha, "EXTRACTED"
    except Exception as exc:
        return sha, f"ERR:{type(exc).__name__}:{str(exc)[:70]}"
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _load_thresholds() -> Tuple[Tuple[float, float], Tuple[float, float], Tuple[float, float]]:
    v70 = FALLBACK_V70_THR
    v71_tree = FALLBACK_V71_TREE_THR
    v71_hyb = FALLBACK_V71_HYB_THR
    if V7_EVAL_JSON.exists():
        d = json.loads(V7_EVAL_JSON.read_text(encoding="utf-8"))
        t = d.get("three_zone_tree_ens", {})
        if "low" in t and "high" in t:
            v70 = (float(t["low"]), float(t["high"]))
    if V71_EVAL_JSON.exists():
        d = json.loads(V71_EVAL_JSON.read_text(encoding="utf-8"))
        t = d.get("three_zone_thresholds_from_oof", {})
        if "tree_ens" in t:
            v71_tree = (float(t["tree_ens"]["low"]), float(t["tree_ens"]["high"]))
        if "hybrid" in t:
            v71_hyb = (float(t["hybrid"]["low"]), float(t["hybrid"]["high"]))
    return v70, v71_tree, v71_hyb


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--download-timeout", type=int, default=30)
    args = ap.parse_args()
    t0 = time.perf_counter()

    BLIND_CFG_DIR.mkdir(parents=True, exist_ok=True)
    BLIND_STAGING.mkdir(parents=True, exist_ok=True)
    NPZ_DIR.mkdir(parents=True, exist_ok=True)
    bgf.STAGE1_DIR = NPZ_DIR

    thr70, thr71_tree, thr71_hyb = _load_thresholds()
    print(f"[v7.1-extra] thresholds: v7.0={thr70} v7.1_tree={thr71_tree} v7.1_hybrid={thr71_hyb}", flush=True)
    b70 = DotNetBundle(V7_DIR, with_gnn=False)
    b71 = DotNetBundle(V71_DIR, with_gnn=True)
    print("[v7.1-extra] loaded v7.0 (trees) + v7.1 (trees + GNN + scaler) bundles", flush=True)

    report: Dict[str, Any] = {
        "models": {
            "v7.0": str(V7_DIR.relative_to(PROJECT_ROOT)).replace("\\", "/"),
            "v7.1": str(V71_DIR.relative_to(PROJECT_ROOT)).replace("\\", "/"),
        },
        "thresholds": {
            "v7.0_tree_ens": {"low": thr70[0], "high": thr70[1]},
            "v7.1_tree_ens": {"low": thr71_tree[0], "high": thr71_tree[1]},
            "v7.1_hybrid": {"low": thr71_hyb[0], "high": thr71_hyb[1]},
        },
        "bootstrap": {"n_boot": 1000, "seed": 43, "ci": "stratified percentile 95%"},
    }

    # ------------------------------------------------------------------
    # 1. Cached 75 third-party non-Microsoft .NET benign CFGs (v7.0 vs v7.1)
    # ------------------------------------------------------------------
    t1 = time.perf_counter()
    ext_cfgs = sorted(EXT_CFG_DIR.glob("*.json"))
    if len(ext_cfgs) != 75:
        raise RuntimeError(f"Expected 75 cached third-party benign CFGs, found {len(ext_cfgs)}")
    ext_recs = [
        {
            "sha256": p.stem,
            "label": 0,
            "cfg_path": str(p),
            "npz_path": str(NPZ_DIR / f"ext75_{p.stem}.npz"),
        }
        for p in ext_cfgs
    ]
    ext_scored = _score_records(ext_recs, b70, b71)
    ext_scored["verdict_v70_tree"] = [
        _verdict(float(z), thr70[0], thr70[1]) for z in ext_scored["dz_v70_tree"]
    ]
    ext_scored["verdict_v71_tree"] = [
        _verdict(float(z), thr71_tree[0], thr71_tree[1]) for z in ext_scored["dz_v71_tree"]
    ]
    ext_scored["verdict_v71_hybrid"] = [
        _verdict(float(z), thr71_hyb[0], thr71_hyb[1]) for z in ext_scored["dz_v71_hybrid"]
    ]
    ext_scored.to_csv(OUT_EXT_CSV, index=False)

    def _benign_fpr(dz: np.ndarray) -> Dict[str, Any]:
        fp = int((dz >= 0.0).sum())
        n = int(len(dz))
        return {
            "n": n,
            "fp_at_0": fp,
            "fpr_at_0": round(fp / n, 4) if n else None,
            "fpr_at_0_wilson_95": _wilson(fp, n),
            "median_dz": round(float(np.median(dz)), 4) if n else None,
            "min_dz": round(float(np.min(dz)), 4) if n else None,
            "max_dz": round(float(np.max(dz)), 4) if n else None,
        }

    def _benign_verdicts(v: Sequence[str]) -> Dict[str, int]:
        return {k: int(sum(1 for x in v if x == k)) for k in ("BENIGN", "REVIEW", "MALWARE")}

    ext_report: Dict[str, Any] = {
        "n_scored": int(len(ext_scored)),
        "elapsed_s": round(time.perf_counter() - t1, 1),
        "v7_0_tree_ens": {
            **_benign_fpr(ext_scored["dz_v70_tree"].to_numpy(dtype=float)),
            "three_zone_at_v7_0": _benign_verdicts(ext_scored["verdict_v70_tree"]),
        },
        "v7_1_models": {
            "rf_91d": _benign_fpr(ext_scored["dz_v71_rf"].to_numpy(dtype=float)),
            "reg_gbdt_91d": _benign_fpr(ext_scored["dz_v71_gbdt"].to_numpy(dtype=float)),
            "tree_ens_91d": {
                **_benign_fpr(ext_scored["dz_v71_tree"].to_numpy(dtype=float)),
                "three_zone_at_v7_1": _benign_verdicts(ext_scored["verdict_v71_tree"]),
            },
            "gnn_3hop": _benign_fpr(ext_scored["dz_v71_gnn"].to_numpy(dtype=float)),
            "hybrid": {
                **_benign_fpr(ext_scored["dz_v71_hybrid"].to_numpy(dtype=float)),
                "three_zone_at_v7_1": _benign_verdicts(ext_scored["verdict_v71_hybrid"]),
            },
        },
    }
    report["external_thirdparty_dotnet_benign_75"] = ext_report
    print(f"[v7.1-extra] 75 benign: v7.1 hybrid FPR@0={ext_report['v7_1_models']['hybrid']['fpr_at_0']} "
          f"verdicts={ext_report['v7_1_models']['hybrid']['three_zone_at_v7_1']}", flush=True)

    # ------------------------------------------------------------------
    # 2. Blind-310 .NET subset (n=66): cache CFGs, score v7.0 vs v7.1
    # ------------------------------------------------------------------
    t2 = time.perf_counter()
    raw_csv = pd.read_csv(BLIND_CSV, low_memory=False)
    blind_rows = raw_csv[raw_csv["bucket"] == "DOTNET_SCORED"].copy()
    blind_rows["sha256"] = blind_rows["sha256"].astype(str).str.lower()
    assert len(blind_rows) == 66, f"Expected 66 blind-310 DOTNET_SCORED rows, got {len(blind_rows)}"
    sevenzz = _find_7zz()
    dl_records = blind_rows[["sha256", "rel_path"]].to_dict(orient="records")
    status_counts: Dict[str, int] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
        futs = [ex.submit(_download_blind310_one, r, sevenzz, args.download_timeout) for r in dl_records]
        for i, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            sha, status = fut.result()
            key = status.split(":", 1)[0]
            status_counts[key] = status_counts.get(key, 0) + 1
            if key != "CACHED":
                print(f"[v7.1-extra] blind310 {i}/{len(dl_records)} {sha[:10]} -> {status}", flush=True)
    leftover = sum(1 for p in BLIND_STAGING.rglob("*") if p.is_file()) if BLIND_STAGING.exists() else 0
    shutil.rmtree(BLIND_STAGING, ignore_errors=True)
    print(f"[v7.1-extra] blind310 extraction status: {status_counts} leftover_raw={leftover}", flush=True)

    blind_recs = []
    missing: List[str] = []
    for r in blind_rows.itertuples(index=False):
        sha = str(r.sha256).lower()
        cfg_p = BLIND_CFG_DIR / f"{sha}.json"
        if not cfg_p.exists():
            missing.append(sha)
            continue
        blind_recs.append({
            "sha256": sha,
            "label": int(r.label),
            "arch": str(r.arch),
            "cfg_path": str(cfg_p),
            "npz_path": str(NPZ_DIR / f"blind310_{sha}.npz"),
        })
    if missing:
        raise RuntimeError(f"Missing {len(missing)} blind310 CFGs: {missing[:5]}")
    blind_scored = _score_records(blind_recs, b70, b71)
    # Reconstruct v7.0 verdict from re-scored tree ensemble; compare to frozen CSV.
    old_map = blind_rows.set_index("sha256")[["dotnet_dz_ens", "dotnet_verdict"]].to_dict(orient="index")
    blind_scored["verdict_v70_tree"] = [
        _verdict(float(z), thr70[0], thr70[1]) for z in blind_scored["dz_v70_tree"]
    ]
    blind_scored["verdict_v71_tree"] = [
        _verdict(float(z), thr71_tree[0], thr71_tree[1]) for z in blind_scored["dz_v71_tree"]
    ]
    blind_scored["verdict_v71_hybrid"] = [
        _verdict(float(z), thr71_hyb[0], thr71_hyb[1]) for z in blind_scored["dz_v71_hybrid"]
    ]
    old_dz = np.asarray([float(old_map[s]["dotnet_dz_ens"]) for s in blind_scored["sha256"]], dtype=float)
    old_verdict = np.asarray([str(old_map[s]["dotnet_verdict"]) for s in blind_scored["sha256"]], dtype=object)
    blind_scored["v7_0_frozen_csv_dz"] = old_dz
    blind_scored["v7_0_frozen_csv_verdict"] = old_verdict
    blind_scored["v7_0_rescore_max_abs_diff"] = np.abs(blind_scored["dz_v70_tree"].to_numpy(dtype=float) - old_dz)
    blind_scored.to_csv(OUT_BLIND_CSV, index=False)

    y = blind_scored["label"].to_numpy(dtype=int)
    arch_series = blind_scored["arch"].astype(str)

    def _model_report(dz_col: str, verdict_col: str, with_ci: bool = True) -> Dict[str, Any]:
        dz = blind_scored[dz_col].to_numpy(dtype=float)
        v = blind_scored[verdict_col].astype(str).to_numpy()
        out = _bootstrap_metrics(y, dz, v) if with_ci else {"point": _point_metrics(y, dz, v), "ci_95": {}}
        out["by_arch"] = _score_by_arch(
            blind_scored, dz_col,
            thr70[0] if "v70" in dz_col else (thr71_tree[0] if "tree" in dz_col else thr71_hyb[0]),
            thr70[1] if "v70" in dz_col else (thr71_tree[1] if "tree" in dz_col else thr71_hyb[1]),
        )
        return out

    blind_report: Dict[str, Any] = {
        "n_scored": int(len(blind_scored)),
        "n_ben": int((y == 0).sum()),
        "n_mal": int((y == 1).sum()),
        "by_label_arch": {
            f"y{int(lbl)}_{arch}": int(((y == lbl) & (arch_series == arch)).sum())
            for lbl in (0, 1) for arch in sorted(arch_series.unique())
            if ((y == lbl) & (arch_series == arch)).sum() > 0
        },
        "extraction_status": status_counts,
        "leftover_raw_files": leftover,
        "freestanding_note": (
            "This n=66 .NET subset was previously scored with v7.0 in RESULTS_DRAFT.md §23 and motivated "
            "the v7.1 retrain; it is an external development/model-selection set, NOT an untouched blind "
            "test for v7.1. The untouched single-shot v7.1 test is sealed hf26_blind_test (n=56)."
        ),
        "v7_0_tree_ens": _model_report("dz_v70_tree", "verdict_v70_tree"),
        "v7_0_sanity_check_vs_frozen_csv": {
            "max_abs_dz_diff": round(float(blind_scored["v7_0_rescore_max_abs_diff"].max()), 4),
            "mean_abs_dz_diff": round(float(blind_scored["v7_0_rescore_max_abs_diff"].mean()), 4),
            "verdict_agreement": round(float((blind_scored["verdict_v70_tree"].astype(str).to_numpy() == old_verdict).mean()), 4),
        },
        "v7_1_models": {
            "rf_91d": _bootstrap_metrics(
                y, blind_scored["dz_v71_rf"].to_numpy(dtype=float),
                np.asarray([_verdict(float(z), thr71_tree[0], thr71_tree[1]) for z in blind_scored["dz_v71_rf"]], dtype=object),
            ),
            "reg_gbdt_91d": _bootstrap_metrics(
                y, blind_scored["dz_v71_gbdt"].to_numpy(dtype=float),
                np.asarray([_verdict(float(z), thr71_tree[0], thr71_tree[1]) for z in blind_scored["dz_v71_gbdt"]], dtype=object),
            ),
            "tree_ens_91d": _model_report("dz_v71_tree", "verdict_v71_tree"),
            "gnn_3hop": _bootstrap_metrics(
                y, blind_scored["dz_v71_gnn"].to_numpy(dtype=float),
                np.asarray([_verdict(float(z), thr71_tree[0], thr71_tree[1]) for z in blind_scored["dz_v71_gnn"]], dtype=object),
            ),
            "hybrid": _model_report("dz_v71_hybrid", "verdict_v71_hybrid"),
        },
        "elapsed_s_scoring": round(time.perf_counter() - t2, 1),
    }
    report["blind310_dotnet_rescore"] = blind_report
    print(f"[v7.1-extra] blind310 (n={len(blind_scored)}): "
          f"v7.0 AUC={blind_report['v7_0_tree_ens']['point']['roc_auc']} TPR@0={blind_report['v7_0_tree_ens']['point']['tpr_at_0']} | "
          f"v7.1 hybrid AUC={blind_report['v7_1_models']['hybrid']['point']['roc_auc']} "
          f"TPR@0={blind_report['v7_1_models']['hybrid']['point']['tpr_at_0']} "
          f"BAcc={blind_report['v7_1_models']['hybrid']['point']['bacc_at_0']}", flush=True)

    # ------------------------------------------------------------------
    # 3. Sealed hf26_blind_test (n=56): v7.1 + bootstrap CIs, reproduce existing numbers
    # ------------------------------------------------------------------
    t3 = time.perf_counter()
    hf = pd.read_csv(HF26_MANIFEST, low_memory=False)
    hf_b = hf[(hf["partition"] == "hf26_blind_test") & (hf["bucket"] == "DOTNET_OK")].copy()
    assert len(hf_b) == 56, f"Expected 56 hf26_blind_test DOTNET_OK rows, got {len(hf_b)}"
    hf_recs = []
    for r in hf_b.itertuples(index=False):
        sha = str(r.sha256).lower()
        sub = "malware" if int(r.label) == 1 else "benign"
        cfg_p = HF26_CFG_DIR / sub / f"{sha}_reduced_cfg.json"
        if not cfg_p.exists():
            raise FileNotFoundError(cfg_p)
        hf_recs.append({
            "sha256": sha,
            "label": int(r.label),
            "arch": str(r.arch),
            "cfg_path": str(cfg_p),
            "npz_path": str(NPZ_DIR / f"hf26blind_{sha}.npz"),
        })
    hf_scored = _score_records(hf_recs, b70, b71)
    hf_scored["verdict_v71_tree"] = [
        _verdict(float(z), thr71_tree[0], thr71_tree[1]) for z in hf_scored["dz_v71_tree"]
    ]
    hf_scored["verdict_v71_hybrid"] = [
        _verdict(float(z), thr71_hyb[0], thr71_hyb[1]) for z in hf_scored["dz_v71_hybrid"]
    ]
    hf_scored.to_csv(OUT_HF26_CSV, index=False)
    yh = hf_scored["label"].to_numpy(dtype=int)
    hf_report: Dict[str, Any] = {
        "n_scored": int(len(hf_scored)),
        "elapsed_s": round(time.perf_counter() - t3, 1),
        "v7_1_models": {
            "rf_91d": _bootstrap_metrics(
                yh, hf_scored["dz_v71_rf"].to_numpy(dtype=float),
                np.asarray([_verdict(float(z), thr71_tree[0], thr71_tree[1]) for z in hf_scored["dz_v71_rf"]], dtype=object),
            ),
            "reg_gbdt_91d": _bootstrap_metrics(
                yh, hf_scored["dz_v71_gbdt"].to_numpy(dtype=float),
                np.asarray([_verdict(float(z), thr71_tree[0], thr71_tree[1]) for z in hf_scored["dz_v71_gbdt"]], dtype=object),
            ),
            "tree_ens_91d": _bootstrap_metrics(
                yh, hf_scored["dz_v71_tree"].to_numpy(dtype=float), hf_scored["verdict_v71_tree"].astype(str).to_numpy()
            ),
            "gnn_3hop": _bootstrap_metrics(
                yh, hf_scored["dz_v71_gnn"].to_numpy(dtype=float),
                np.asarray([_verdict(float(z), thr71_tree[0], thr71_tree[1]) for z in hf_scored["dz_v71_gnn"]], dtype=object),
            ),
            "hybrid": _bootstrap_metrics(
                yh, hf_scored["dz_v71_hybrid"].to_numpy(dtype=float), hf_scored["verdict_v71_hybrid"].astype(str).to_numpy()
            ),
        },
    }
    # Sanity check against the frozen training/eval report (if present).
    if V71_EVAL_JSON.exists():
        old = json.loads(V71_EVAL_JSON.read_text(encoding="utf-8"))["blind_hf26_test_single_shot"]["hybrid"]
        newp = hf_report["v7_1_models"]["hybrid"]["point"]
        hf_report["sanity_check_vs_dotnet_v7_1_eval_json"] = {
            "old": {k: old.get(k) for k in ("roc_auc", "bacc_at_0", "fpr_at_0", "tpr_at_0", "calibrated_coverage", "accepted_fpr", "accepted_tpr")},
            "new": {
                "roc_auc": newp["roc_auc"], "bacc_at_0": newp["bacc_at_0"],
                "fpr_at_0": newp["fpr_at_0"], "tpr_at_0": newp["tpr_at_0"],
                "calibrated_coverage": newp["coverage"], "accepted_fpr": newp["accepted_fpr"],
                "accepted_tpr": newp["accepted_tpr"],
            },
        }
    report["sealed_hf26_blind_test_56"] = hf_report
    print(f"[v7.1-extra] hf26_blind (n={len(hf_scored)}): hybrid AUC={hf_report['v7_1_models']['hybrid']['point']['roc_auc']} "
          f"BAcc={hf_report['v7_1_models']['hybrid']['point']['bacc_at_0']} "
          f"cov={hf_report['v7_1_models']['hybrid']['point']['coverage']} "
          f"AccFPR={hf_report['v7_1_models']['hybrid']['point']['accepted_fpr']} "
          f"AccTPR={hf_report['v7_1_models']['hybrid']['point']['accepted_tpr']}", flush=True)

    report["elapsed_s_total"] = round(time.perf_counter() - t0, 1)
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[v7.1-extra] wrote {OUT_JSON} ({report['elapsed_s_total']}s)", flush=True)


if __name__ == "__main__":
    main()
