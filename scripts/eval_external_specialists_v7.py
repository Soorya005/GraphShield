"""
Blind external evaluations for saved lightweight v7 specialist tree bundles (models_v7_proto/):
  1. dll_v7    -> All ~835 unseen held-out DikeDataset .DLLs (0 overlap with dll_v7 training).
  2. dotnet_v7 -> Local non-Microsoft third-party .NET benign assemblies under Program Files
                  (0 overlap with Dike or Windows .NET Framework training benign).
  3. Optional quick check of Dike PACKED non-exec? (already evaluated in §15).
Writes outputs_v6/external_specialists_v7_eval.json without touching v5.1.0 or downloading malware.
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import balanced_accuracy_score, roc_auc_score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import scripts.build_graph_features_v3 as bgf  # noqa: E402
from src.cfg.capstone_cfg import extract_capstone_cfg  # noqa: E402
from src.cfg.dotnet_cil import extract_dotnet_cil_cfg  # noqa: E402
from src.cfg.reducer import compress_cfg  # noqa: E402
from src.models.abstention import StaticPEInspector  # noqa: E402

DIKE_ROOT = Path("/home/sungod/v5_public_eval")
DIKE_MANIFEST = PROJECT_ROOT / "data_v5_public_eval" / "manifests" / "dike_cohort_manifest.csv"
DLL_MODEL_DIR = PROJECT_ROOT / "models_v7_proto" / "dll_v7"
DOTNET_MODEL_DIR = PROJECT_ROOT / "models_v7_proto" / "dotnet_v7"
WORK_DIR = Path.home() / "graphshield_v7" / "external_eval"
OUT_JSON = PROJECT_ROOT / "outputs_v6" / "external_specialists_v7_eval.json"


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for ch in iter(lambda: fh.read(65536), b""):
            h.update(ch)
    return h.hexdigest().lower()


def _prob_to_dz(p: np.ndarray) -> np.ndarray:
    pc = np.clip(p.astype(np.float64), 1e-6, 1.0 - 1e-6)
    return np.log(pc / (1.0 - pc))


def _featurize_91d_from_cfg(cfg_path: Path, svd_comp: np.ndarray, tmp_npz: Path) -> np.ndarray:
    """Use exact Stage-1 + SVD projection + Stage-2 91D pooling (zero PE metadata)."""
    from scipy import sparse

    if not tmp_npz.exists():
        bgf._stage1_worker((tmp_npz.stem, str(cfg_path), str(tmp_npz)))
    z = np.load(tmp_npz)
    base12 = z["struct_feats"].astype(np.float32)
    tok = sparse.csr_matrix(
        (z["tok_data"], z["tok_indices"], z["tok_indptr"]),
        shape=tuple(int(x) for x in z["tok_shape"]),
    )
    edge_index = z["edge_index"]
    n_v = int(base12.shape[0])
    e_v = int(edge_index.shape[1]) if edge_index.ndim == 2 else 0
    if n_v > 0:
        svd32 = (tok @ svd_comp.T).astype(np.float32)
        x44 = np.concatenate([base12, svd32], axis=1)
        pool88 = np.concatenate([x44.mean(axis=0), x44.max(axis=0)], axis=0)
    else:
        pool88 = np.zeros(88, dtype=np.float32)
    stat3 = np.array([np.log1p(n_v), np.log1p(e_v), float(e_v) / max(1, n_v)], dtype=np.float32)
    return np.concatenate([stat3, pool88], axis=0)


def _eval_unseen_dike_dlls() -> Dict[str, Any]:
    t0 = time.perf_counter()
    dike = pd.read_csv(DIKE_MANIFEST, low_memory=False)
    tr_df = pd.read_csv(PROJECT_ROOT / "outputs_v6" / "oof_dll_v7_predictions.csv")
    tr_shas = set(tr_df["sha256"].astype(str).str.lower())

    dll = dike[dike["prescreen_abstention_code"] == "DLL"].copy()
    dll["sha_l"] = dll["sha256"].astype(str).str.lower()
    unseen = dll[~dll["sha_l"].isin(tr_shas)].copy()
    print(f"[EXT-DLL] Unseen held-out Dike DLLs: {len(unseen)} (ben={(unseen['label']==0).sum()}, mal={(unseen['label']==1).sum()})", flush=True)

    cfg_dir = WORK_DIR / "dll_cfgs"
    npz_dir = WORK_DIR / "dll_npz"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    npz_dir.mkdir(parents=True, exist_ok=True)
    bgf.STAGE1_DIR = npz_dir

    svd_comp = np.load(DLL_MODEL_DIR / "dll_svd_components.npz")["components"]
    rf = joblib.load(DLL_MODEL_DIR / "dll_rf_91d.joblib")
    gbdt = joblib.load(DLL_MODEL_DIR / "dll_gbdt_91d.joblib")

    def _work(row: Tuple[str, str, int, str]) -> Dict[str, Any] | None:
        sha, rel, lbl, arch = row
        p = DIKE_ROOT / rel
        if not p.exists():
            return None
        cp = cfg_dir / f"{sha}.json"
        if not cp.exists():
            try:
                cfg = extract_capstone_cfg(str(p), seed_exports=True)
                red = compress_cfg(cfg) if int(cfg.get("num_nodes", 0)) > 0 else cfg
                if int(red.get("num_nodes", 0)) < 3:
                    return None
                cp.write_text(json.dumps(red), encoding="utf-8")
            except Exception:
                return None
        try:
            x91 = _featurize_91d_from_cfg(cp, svd_comp, npz_dir / f"{sha}.npz")
            return {"sha256": sha, "label": lbl, "arch": arch, "x91": x91}
        except Exception:
            return None

    items = [(str(r.sha_l), str(r.raw_path), int(r.label), str(r.arch_key or "x86")) for r in unseen.itertuples(index=False)]
    rows = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        for res in ex.map(_work, items):
            if res is not None:
                rows.append(res)

    X = np.stack([r["x91"] for r in rows])
    y = np.asarray([r["label"] for r in rows], dtype=int)
    arch = np.asarray([r["arch"] for r in rows])
    dz_rf = _prob_to_dz(rf.predict_proba(X)[:, 1])
    dz_gb = _prob_to_dz(gbdt.predict_proba(X)[:, 1])
    dz_ens = 0.5 * dz_rf + 0.5 * dz_gb

    out: Dict[str, Any] = {
        "n_unseen_manifest": int(len(unseen)),
        "n_scored": int(len(rows)),
        "n_ben": int((y == 0).sum()),
        "n_mal": int((y == 1).sum()),
        "by_arch": {f"{a}_y{lbl}": int(((arch == a) & (y == lbl)).sum()) for a in sorted(set(arch)) for lbl in (0, 1) if ((arch == a) & (y == lbl)).sum() > 0},
        "elapsed_s": round(time.perf_counter() - t0, 1),
    }
    for name, s in (("rf_91d", dz_rf), ("gbdt_91d", dz_gb), ("tree_ens_91d", dz_ens)):
        pred = (s >= 0.0).astype(int)
        ben, mal = y == 0, y == 1
        out[name] = {
            "roc_auc": round(float(roc_auc_score(y, s)), 4) if ben.any() and mal.any() else None,
            "bacc_at_0": round(float(balanced_accuracy_score(y, pred)), 4) if ben.any() and mal.any() else None,
            "fpr_at_0": round(float(((pred == 1) & ben).sum() / max(1, int(ben.sum()))), 4),
            "tpr_at_0": round(float(((pred == 1) & mal).sum() / max(1, int(mal.sum()))), 4),
            "mal_caught": int(((pred == 1) & mal).sum()),
            "mal_total": int(mal.sum()),
            "ben_fp": int(((pred == 1) & ben).sum()),
            "ben_total": int(ben.sum()),
            "x64_mal_caught": int(((pred == 1) & mal & (arch == "x64")).sum()),
            "x64_mal_total": int((mal & (arch == "x64")).sum()),
        }
    return out


def _eval_external_thirdparty_dotnet_benign(max_files: int = 80) -> Dict[str, Any]:
    t0 = time.perf_counter()
    dike_shas: Set[str] = set(pd.read_csv(DIKE_MANIFEST, usecols=["sha256"])["sha256"].dropna().astype(str).str.lower())
    win_csv = PROJECT_ROOT / "data_v3" / "manifests" / "v7_confound_dotnet_benign.csv"
    win_shas: Set[str] = set(pd.read_csv(win_csv, usecols=["sha256"])["sha256"].dropna().astype(str).str.lower()) if win_csv.exists() else set()
    excl = dike_shas | win_shas

    # Non-Microsoft third-party app folders under Program Files (read-only scan)
    skip_dirs = {"windows defender", "windowsapps", "microsoft", "internet explorer", "windows nt", "windows photo viewer", "windows mail", "windows multimedia platform", "windows portable devices", "windows security", "reference assemblies", "dotnet"}
    roots = [Path("/mnt/c/Program Files"), Path("/mnt/c/Program Files (x86)")]
    cands: List[Tuple[str, Path]] = []
    for root in roots:
        if not root.exists():
            continue
        for app_dir in sorted(root.iterdir()):
            if not app_dir.is_dir() or app_dir.name.lower() in skip_dirs:
                continue
            if "microsoft" in app_dir.name.lower() or "windows" in app_dir.name.lower():
                continue
            try:
                for p in app_dir.rglob("*"):
                    if p.suffix.lower() not in (".exe", ".dll") or not p.is_file():
                        continue
                    try:
                        sz = p.stat().st_size
                    except OSError:
                        continue
                    if 10_000 <= sz <= 4_000_000:
                        cands.append((app_dir.name, p))
                        if len(cands) >= 600:
                            break
            except OSError:
                continue
            if len(cands) >= 600:
                break

    cfg_dir = WORK_DIR / "dotnet_cfgs"
    npz_dir = WORK_DIR / "dotnet_npz"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    npz_dir.mkdir(parents=True, exist_ok=True)
    bgf.STAGE1_DIR = npz_dir

    svd_comp = np.load(DOTNET_MODEL_DIR / "dotnet_svd_components.npz")["components"]
    rf = joblib.load(DOTNET_MODEL_DIR / "dotnet_rf_91d.joblib")
    gbdt = joblib.load(DOTNET_MODEL_DIR / "dotnet_gbdt_91d.joblib")

    seen_sha: Set[str] = set()
    rows = []
    for app, p in cands:
        if len(rows) >= max_files:
            break
        try:
            info = StaticPEInspector.inspect_pe(str(p), max_raw_pe_size_mb=15.0)
            if not (info.get("is_pe") and info.get("is_dotnet") and not info.get("is_packed")):
                continue
            sha = _sha256_file(p)
            if sha in excl or sha in seen_sha:
                continue
            cfg = extract_dotnet_cil_cfg(str(p))
            red = compress_cfg(cfg) if int(cfg.get("num_nodes", 0)) > 0 else cfg
            if int(red.get("num_nodes", 0)) < 5:
                continue
            cp = cfg_dir / f"{sha}.json"
            cp.write_text(json.dumps(red), encoding="utf-8")
            x91 = _featurize_91d_from_cfg(cp, svd_comp, npz_dir / f"{sha}.npz")
            seen_sha.add(sha)
            rows.append({"sha256": sha, "app": app, "name": p.name, "arch": str(info.get("arch_key") or ""), "x91": x91})
        except Exception:
            continue

    print(f"[EXT-DOTNET] Third-party non-MS .NET benign scored: {len(rows)}", flush=True)
    if not rows:
        return {"n_scored": 0, "note": "No third-party non-MS .NET binaries found under Program Files"}

    X = np.stack([r["x91"] for r in rows])
    dz_rf = _prob_to_dz(rf.predict_proba(X)[:, 1])
    dz_gb = _prob_to_dz(gbdt.predict_proba(X)[:, 1])
    dz_ens = 0.5 * dz_rf + 0.5 * dz_gb
    apps = pd.Series([r["app"] for r in rows])
    return {
        "n_scored": int(len(rows)),
        "by_app": apps.value_counts().head(15).to_dict(),
        "by_arch": pd.Series([r["arch"] for r in rows]).value_counts().to_dict(),
        "elapsed_s": round(time.perf_counter() - t0, 1),
        "rf_91d_fpr_at_0": round(float((dz_rf >= 0.0).mean()), 4),
        "gbdt_91d_fpr_at_0": round(float((dz_gb >= 0.0).mean()), 4),
        "tree_ens_91d_fpr_at_0": round(float((dz_ens >= 0.0).mean()), 4),
        "tree_ens_91d_fp_count": int((dz_ens >= 0.0).sum()),
        "tree_ens_91d_fp_examples": [
            {"app": r["app"], "name": r["name"], "arch": r["arch"], "dz_ens": round(float(z), 3)}
            for r, z in zip(rows, dz_ens) if z >= 0.0
        ][:15],
        "tree_ens_91d_3zone_at_v7_thresh": {
            "benign": int((dz_ens < -1.8826).sum()),
            "review": int(((dz_ens >= -1.8826) & (dz_ens < 0.7153)).sum()),
            "malware_fp": int((dz_ens >= 0.7153).sum()),
        },
    }


def main() -> None:
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    report = {
        "blind_unseen_dike_dlls": _eval_unseen_dike_dlls(),
        "blind_external_thirdparty_dotnet_benign": _eval_external_thirdparty_dotnet_benign(),
    }
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
