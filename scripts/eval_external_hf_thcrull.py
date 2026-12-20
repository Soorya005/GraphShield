"""
Blind external evaluation on Hugging Face `Thcrull/win-exe-malware-analysis` (TU Delft 2026, MIT).

Safety & integrity:
  - Streams zipped samples strictly into WSL2 ext4 (/home/sungod/graphshield_v7/external_hf_thcrull/staging).
  - Never executes any sample; deletes every zip and extracted PE in finally.
  - Excludes every SHA-256 present in v5, v6, v7, and DikeDataset manifests (0% train/test overlap).
  - Evaluates a deterministic stratified sample (default: 150 malware + 100 PortableApps + 60 Benign-NET):
      * Native PASS (<= 4 MB): uniform angr CFG -> frozen v5.1.0 & v6.0.0 Pilot (calibrated + direct p=0.5)
      * .NET (<= 5 MB): ECMA-335 CIL CFG -> dotnet_v7 tree bundle (direct p=0.5 + 3-zone)
      * x86 .DLL (<= 5 MB): Capstone export-seeded CFG -> dll_v7 rf_91d (x64 DLLs cleanly reported as abstained)
Writes outputs_v6/external_hf_thcrull_predictions.csv and outputs_v6/external_hf_thcrull_summary.json.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import shutil
import sys
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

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
from scripts.collect_v3_toolchain_benign import detect_actual_compiler  # noqa: E402
from scripts.retrieve_and_extract_v3_malware import (  # noqa: E402
    _assert_ext4_path,
    _find_7zz,
    _unpack_infected_zip,
)
from scripts.train_production_v3 import TemperatureScaler  # noqa: E402
from src.cfg.capstone_cfg import extract_capstone_cfg  # noqa: E402
from src.cfg.dotnet_cil import extract_dotnet_cil_cfg  # noqa: E402
from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.abstention import StaticPEInspector  # noqa: E402
from src.models.improved_graphsage import ImprovedGraphShield  # noqa: E402
from src.web.bundle import REVIEW_TOOLCHAIN_TAGS, run_angr_subprocess  # noqa: E402

HF_API = "https://huggingface.co/api/datasets/Thcrull/win-exe-malware-analysis"
HF_RAW = "https://huggingface.co/datasets/Thcrull/win-exe-malware-analysis/resolve/main/"
WSL_WORK = Path.home() / "graphshield_v7" / "external_hf_thcrull"
STAGING = WSL_WORK / "staging"
TMP_DIR = WSL_WORK / "tmp"
OUT_CSV = PROJECT_ROOT / "outputs_v6" / "external_hf_thcrull_predictions.csv"
OUT_JSON = PROJECT_ROOT / "outputs_v6" / "external_hf_thcrull_summary.json"

V5_THR = {"x86": (-1.3534, 3.3894, None), "x64": (-3.0552, 2.9423, 2.5)}
V6_THR = {"x86": (-1.5940, 2.8736, None), "x64": (-4.5818, 3.8334, 4.0)}
DOTNET_V7_THR = (-1.8826, 0.7153)


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for ch in iter(lambda: fh.read(65536), b""):
            h.update(ch)
    return h.hexdigest().lower()


def _load_known_shas() -> Set[str]:
    known: Set[str] = set()
    for p in (
        *(PROJECT_ROOT / "data_v3" / "manifests").glob("*.csv"),
        PROJECT_ROOT / "data_v5_public_eval" / "manifests" / "dike_cohort_manifest.csv",
    ):
        if not p.exists():
            continue
        try:
            df = pd.read_csv(p, usecols=["sha256"], low_memory=False)
            known.update(df["sha256"].dropna().astype(str).str.strip().str.lower())
        except Exception:
            continue
    return known


def _load_gnn_ensemble(models_dir: Path, svd_comp_path: Path) -> Tuple[List[Tuple[Any, Any]], np.ndarray]:
    z = np.load(svd_comp_path)
    svd_comp = z[z.files[0]].astype(np.float32)
    ens = []
    for s in (43, 44, 45):
        mp = models_dir / f"best_production_graphshield_v3_seed{s}.pt"
        sp = models_dir / f"temperature_scaler_v3_seed{s}.pt"
        if not mp.exists():
            mp = models_dir / "best_production_graphshield_v3.pt"
        if not sp.exists():
            sp = models_dir / "temperature_scaler_v3.pt"
        m = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
        m.load_state_dict(torch.load(mp, map_location="cpu", weights_only=True))
        m.eval()
        sc = TemperatureScaler()
        sc.load_state_dict(torch.load(sp, map_location="cpu", weights_only=True))
        sc.eval()
        ens.append((m, sc))
    return ens, svd_comp


def _cfg_to_stage1(cfg_red: Dict[str, Any], sha: str) -> Tuple[np.ndarray, sparse.csr_matrix, np.ndarray]:
    cfg_p = TMP_DIR / f"{sha}_cfg.json"
    npz_p = TMP_DIR / f"{sha}.npz"
    cfg_p.write_text(json.dumps(cfg_red), encoding="utf-8")
    try:
        bgf._stage1_worker((sha, str(cfg_p), str(npz_p)))
        z = np.load(npz_p)
        b12 = z["struct_feats"].astype(np.float32)
        tok = sparse.csr_matrix((z["tok_data"], z["tok_indices"], z["tok_indptr"]), shape=tuple(int(x) for x in z["tok_shape"]))
        ei = z["edge_index"].astype(np.int64)
        return b12, tok, ei
    finally:
        cfg_p.unlink(missing_ok=True)
        npz_p.unlink(missing_ok=True)


def _score_gnn(ens: List[Tuple[Any, Any]], svd_comp: np.ndarray, b12: np.ndarray, tok: sparse.csr_matrix, ei: np.ndarray) -> Tuple[float, float]:
    svd32 = (tok @ svd_comp.T).astype(np.float32)
    x44 = np.hstack([b12, svd32]).astype(np.float32)
    data = Data(x=torch.from_numpy(x44), edge_index=torch.from_numpy(ei))
    batch = torch.zeros(x44.shape[0], dtype=torch.long)
    dzs = []
    with torch.no_grad():
        for m, sc in ens:
            logits = m(data.x, data.edge_index, batch)
            sl = sc(logits)
            dzs.append(float((sl[0, 1] - sl[0, 0]).item()))
    arr = np.asarray(dzs, dtype=np.float64)
    return float(arr.mean()), float(arr.max() - arr.min())


def _score_91d_trees(rf: Any, gbdt: Any, svd_comp: np.ndarray, b12: np.ndarray, tok: sparse.csr_matrix, ei: np.ndarray) -> Tuple[float, float, float]:
    n_v = int(b12.shape[0])
    e_v = int(ei.shape[1]) if ei.ndim == 2 else 0
    svd32 = (tok @ svd_comp.T).astype(np.float32)
    x44 = np.hstack([b12, svd32]).astype(np.float32)
    pool88 = np.concatenate([x44.mean(axis=0), x44.max(axis=0)], axis=0)
    stat3 = np.array([np.log1p(n_v), np.log1p(e_v), float(e_v) / max(1, n_v)], dtype=np.float32)
    X = np.concatenate([stat3, pool88], axis=0).reshape(1, -1)
    p_rf = float(np.clip(rf.predict_proba(X)[0, 1], 1e-6, 1.0 - 1e-6))
    p_gb = float(np.clip(gbdt.predict_proba(X)[0, 1], 1e-6, 1.0 - 1e-6))
    z_rf = float(np.log(p_rf / (1.0 - p_rf)))
    z_gb = float(np.log(p_gb / (1.0 - p_gb)))
    return z_rf, z_gb, 0.5 * (z_rf + z_gb)


def _triage(dz: float, spread: float, arch: str, tc: str, thr_map: Dict[str, Tuple[float, float, Optional[float]]]) -> str:
    lo, hi, sp = thr_map.get(arch, thr_map["x64"])
    v = "MALWARE" if dz >= hi else ("REVIEW" if dz >= lo else "BENIGN")
    if sp is not None and spread >= sp:
        v = "REVIEW"
    if tc in REVIEW_TOOLCHAIN_TAGS and v == "BENIGN":
        v = "REVIEW"
    return v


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


def _summary_slice(df: pd.DataFrame, score_col: str, verd_col: Optional[str] = None) -> Dict[str, Any]:
    if df.empty:
        return {"n": 0}
    y = df["label"].to_numpy(dtype=int)
    s = df[score_col].to_numpy(dtype=float)
    pred = (s >= 0.0).astype(int)
    ben, mal = y == 0, y == 1
    out: Dict[str, Any] = {
        "n": int(len(df)), "n_ben": int(ben.sum()), "n_mal": int(mal.sum()),
        "roc_auc": round(float(roc_auc_score(y, s)), 4) if ben.any() and mal.any() else None,
        "direct_p05_bacc": round(float(balanced_accuracy_score(y, pred)), 4) if ben.any() and mal.any() else None,
        "direct_p05_fpr": round(float(((pred == 1) & ben).sum() / max(1, int(ben.sum()))), 4) if ben.any() else None,
        "direct_p05_tpr": round(float(((pred == 1) & mal).sum() / max(1, int(mal.sum()))), 4) if mal.any() else None,
    }
    if verd_col and verd_col in df.columns:
        v = df[verd_col].astype(str).to_numpy()
        acc = v != "REVIEW"
        acc_b = ben & acc
        acc_m = mal & acc
        out["calibrated_coverage"] = round(float(acc.mean()), 4)
        out["accepted_fpr"] = round(float((v[acc_b] == "MALWARE").mean()), 4) if acc_b.any() else None
        out["accepted_tpr"] = round(float((v[acc_m] == "MALWARE").mean()), 4) if acc_m.any() else None
        out["ben_verdicts"] = {k: int(((v == k) & ben).sum()) for k in ("BENIGN", "REVIEW", "MALWARE")}
        out["mal_verdicts"] = {k: int(((v == k) & mal).sum()) for k in ("BENIGN", "REVIEW", "MALWARE")}
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n-mal", type=int, default=150)
    ap.add_argument("--n-portable", type=int, default=100)
    ap.add_argument("--n-net-ben", type=int, default=60)
    args = ap.parse_args()

    _assert_ext4_path(WSL_WORK)
    STAGING.mkdir(parents=True, exist_ok=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    bgf.STAGE1_DIR = TMP_DIR

    meta = json.loads(urllib.request.urlopen(HF_API, timeout=20).read().decode())
    zips = [s["rfilename"] for s in meta.get("siblings", []) if s["rfilename"].endswith(".zip")]
    known = _load_known_shas()
    rng = random.Random(43)

    mal_zips = [z for z in zips if z.startswith("malware_samples/") and Path(z).stem.lower() not in known]
    port_zips = [z for z in zips if z.startswith("benign_samples/PortableApps/")]
    net_zips = [z for z in zips if z.startswith("benign_samples/Benign-NET-netwindows/")]
    rng.shuffle(mal_zips)
    rng.shuffle(port_zips)
    rng.shuffle(net_zips)

    plan: List[Tuple[str, int, str]] = [
        *[("hf_malware", 1, z) for z in mal_zips[: args.n_mal]],
        *[("hf_portable", 0, z) for z in port_zips[: args.n_portable]],
        *[("hf_benign_net", 0, z) for z in net_zips[: args.n_net_ben]],
    ]
    print(f"[HF-Thcrull] Plan: {len(plan)} samples (mal={args.n_mal}, portable={args.n_portable}, net_ben={args.n_net_ben}; 0 overlap w/ v5/v6/v7/Dike)", flush=True)

    sevenzz = _find_7zz()
    inspector = StaticPEInspector()
    v5_ens, v5_svd = _load_gnn_ensemble(PROJECT_ROOT / "models_v5", PROJECT_ROOT / "models_v5" / "fitted_svd_32_v5_components.npz")
    v6_svd_p = PROJECT_ROOT / "models_v6" / "fitted_svd_32_v6_components.npz"
    if not v6_svd_p.exists():
        svd_obj = joblib.load(PROJECT_ROOT / "models_v6" / "fitted_svd_32_v6.joblib")
        v6_svd = svd_obj.components_.astype(np.float32)
        v6_ens = []
        for s in (43, 44, 45):
            tag = f"_seed{s}" if s != 43 else ""
            m = ImprovedGraphShield(in_channels=44, hidden_channels=64, num_classes=2, num_layers=3, dropout=0.5)
            m.load_state_dict(torch.load(PROJECT_ROOT / "models_v6" / f"best_production_graphshield_v3{tag}.pt", map_location="cpu", weights_only=True))
            m.eval()
            sc = TemperatureScaler()
            sc.load_state_dict(torch.load(PROJECT_ROOT / "models_v6" / f"best_production_scaler_v3{tag}.pt", map_location="cpu", weights_only=True))
            sc.eval()
            v6_ens.append((m, sc))
    else:
        v6_ens, v6_svd = _load_gnn_ensemble(PROJECT_ROOT / "models_v6", v6_svd_p)

    dn_svd = np.load(PROJECT_ROOT / "models_v7_proto" / "dotnet_v7" / "dotnet_svd_components.npz")["components"].astype(np.float32)
    dn_rf = joblib.load(PROJECT_ROOT / "models_v7_proto" / "dotnet_v7" / "dotnet_rf_91d.joblib")
    dn_gb = joblib.load(PROJECT_ROOT / "models_v7_proto" / "dotnet_v7" / "dotnet_gbdt_91d.joblib")
    dll_svd = np.load(PROJECT_ROOT / "models_v7_proto" / "dll_v7" / "dll_svd_components.npz")["components"].astype(np.float32)
    dll_rf = joblib.load(PROJECT_ROOT / "models_v7_proto" / "dll_v7" / "dll_rf_91d.joblib")

    rows: List[Dict[str, Any]] = []
    t0 = time.perf_counter()
    for idx, (src, lbl, rel) in enumerate(plan, 1):
        zip_p = STAGING / f"s_{idx}.zip"
        up_d = STAGING / f"u_{idx}"
        rec: Dict[str, Any] = {
            "source": src, "label": lbl, "rel_path": rel, "sha256": "",
            "bucket": "ERROR", "arch": "", "toolchain": "", "file_size": 0,
            "v5_dz": np.nan, "v5_spread": np.nan, "v5_verdict": "",
            "v6_dz": np.nan, "v6_spread": np.nan, "v6_verdict": "",
            "dotnet_dz_rf": np.nan, "dotnet_dz_gb": np.nan, "dotnet_dz_ens": np.nan, "dotnet_verdict": "",
            "dll_dz_rf": np.nan, "note": "",
        }
        try:
            url = HF_RAW + urllib.parse.quote(rel, safe="/")
            req = urllib.request.Request(url, headers={"User-Agent": "GraphShield-Research/1.0"})
            with urllib.request.urlopen(req, timeout=25) as resp, zip_p.open("wb") as fh:
                total = 0
                while True:
                    ch = resp.read(65536)
                    if not ch:
                        break
                    total += len(ch)
                    if total > 16 * 1024 * 1024:
                        raise ValueError("zip>16MB")
                    fh.write(ch)
            files = _unpack_any(zip_p, up_d, sevenzz)
            pe_files = [f for f in files if f.is_file() and f.stat().st_size > 1000]
            if not pe_files:
                rec["bucket"] = "UNPACK_FAIL"
                continue
            pe_p = pe_files[0]
            sha = _sha256_file(pe_p)
            rec["sha256"] = sha
            rec["file_size"] = int(pe_p.stat().st_size)
            if sha in known:
                rec["bucket"] = "SKIP_OVERLAP"
                continue
            known.add(sha)

            ins = inspector.inspect_pe(str(pe_p), max_raw_pe_size_mb=15.0)
            arch = str(ins.get("arch_key") or "unsupported")
            rec["arch"] = arch
            if not ins.get("is_pe"):
                rec["bucket"] = "NOT_PE"
                continue
            if ins.get("is_installer"):
                rec["bucket"] = "INSTALLER"
                continue
            if ins.get("is_frozen_script"):
                rec["bucket"] = "FROZEN_SCRIPT"
                continue
            if ins.get("is_dotnet") and not ins.get("is_mixed_mode"):
                if ins.get("is_packed"):
                    rec["bucket"] = "DOTNET_PACKED"
                    continue
                cfg = extract_dotnet_cil_cfg(str(pe_p))
                red = compress_cfg(cfg) if int(cfg.get("num_nodes", 0)) > 0 else cfg
                if int(red.get("num_nodes", 0)) < 3:
                    rec["bucket"] = "DOTNET_EMPTY"
                    continue
                b12, tok, ei = _cfg_to_stage1(red, sha)
                zrf, zgb, zens = _score_91d_trees(dn_rf, dn_gb, dn_svd, b12, tok, ei)
                rec["dotnet_dz_rf"], rec["dotnet_dz_gb"], rec["dotnet_dz_ens"] = round(zrf, 4), round(zgb, 4), round(zens, 4)
                rec["dotnet_verdict"] = "MALWARE" if zens >= DOTNET_V7_THR[1] else ("REVIEW" if zens >= DOTNET_V7_THR[0] else "BENIGN")
                rec["bucket"] = "DOTNET_SCORED"
                continue
            if ins.get("is_dll"):
                if arch != "x86" or ins.get("is_packed"):
                    rec["bucket"] = "DLL_ABSTAINED"
                    continue
                cfg = extract_capstone_cfg(str(pe_p), seed_exports=True)
                red = compress_cfg(cfg) if int(cfg.get("num_nodes", 0)) > 0 else cfg
                if int(red.get("num_nodes", 0)) < 3:
                    rec["bucket"] = "DLL_EMPTY"
                    continue
                b12, tok, ei = _cfg_to_stage1(red, sha)
                zrf, _, _ = _score_91d_trees(dll_rf, dll_rf, dll_svd, b12, tok, ei)
                rec["dll_dz_rf"] = round(zrf, 4)
                rec["bucket"] = "DLL_X86_SCORED"
                continue
            if ins.get("is_packed"):
                rec["bucket"] = "PACKED"
                continue
            if arch not in ("x86", "x64"):
                rec["bucket"] = "UNSUPPORTED_ARCH"
                continue
            if rec["file_size"] > 4_194_304:
                rec["bucket"] = "SKIP_GT4MB"
                continue

            tc = str(detect_actual_compiler(pe_p, ins, pe_p.name) or "")
            rec["toolchain"] = tc
            acfg, _, aerr, _ = run_angr_subprocess(str(pe_p), timeout_s=45, memory_cap_mb=4096)
            if acfg is None or int(acfg.get("num_nodes", 0)) < 3:
                rec["bucket"] = aerr or "EMPTY_CFG"
                continue
            red = compress_cfg(acfg)
            b12, tok, ei = _cfg_to_stage1(red, sha)
            v5_dz, v5_sp = _score_gnn(v5_ens, v5_svd, b12, tok, ei)
            v6_dz, v6_sp = _score_gnn(v6_ens, v6_svd, b12, tok, ei)
            rec["v5_dz"], rec["v5_spread"], rec["v5_verdict"] = round(v5_dz, 4), round(v5_sp, 4), _triage(v5_dz, v5_sp, arch, tc, V5_THR)
            rec["v6_dz"], rec["v6_spread"], rec["v6_verdict"] = round(v6_dz, 4), round(v6_sp, 4), _triage(v6_dz, v6_sp, arch, tc, V6_THR)
            rec["bucket"] = "NATIVE_SCORED"
        except Exception as exc:
            rec["note"] = str(exc)[:100]
        finally:
            zip_p.unlink(missing_ok=True)
            shutil.rmtree(up_d, ignore_errors=True)
            rows.append(rec)
            if idx % 25 == 0:
                pd.DataFrame(rows).to_csv(OUT_CSV, index=False)
                print(f"[HF-Thcrull] {idx}/{len(plan)} | elapsed={time.perf_counter()-t0:.0f}s | last={src}:{rec['bucket']}", flush=True)

    df = pd.DataFrame(rows)
    df.to_csv(OUT_CSV, index=False)
    nat = df[df["bucket"] == "NATIVE_SCORED"].copy()
    dn = df[df["bucket"] == "DOTNET_SCORED"].copy()
    dl = df[df["bucket"] == "DLL_X86_SCORED"].copy()

    report: Dict[str, Any] = {
        "dataset": "Thcrull/win-exe-malware-analysis (TU Delft 2026, MIT)",
        "n_attempted": int(len(df)),
        "elapsed_s": round(time.perf_counter() - t0, 1),
        "leftover_raw_files": sum(1 for _ in STAGING.rglob("*") if _.is_file()),
        "bucket_counts": df.groupby(["label", "bucket"]).size().to_dict(),
        "native_v5_1_0": {
            "overall": _summary_slice(nat, "v5_dz", "v5_verdict"),
            "x86": _summary_slice(nat[nat["arch"] == "x86"], "v5_dz", "v5_verdict"),
            "x64": _summary_slice(nat[nat["arch"] == "x64"], "v5_dz", "v5_verdict"),
        },
        "native_v6_0_0_pilot": {
            "overall": _summary_slice(nat, "v6_dz", "v6_verdict"),
            "x86": _summary_slice(nat[nat["arch"] == "x86"], "v6_dz", "v6_verdict"),
            "x64": _summary_slice(nat[nat["arch"] == "x64"], "v6_dz", "v6_verdict"),
        },
        "dotnet_v7_tree_ens": _summary_slice(dn, "dotnet_dz_ens", "dotnet_verdict"),
        "dll_v7_x86_rf": _summary_slice(dl, "dll_dz_rf"),
    }
    report["bucket_counts"] = {f"y{k[0]}_{k[1]}": int(v) for k, v in report["bucket_counts"].items()}
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    import urllib.parse
    main()
