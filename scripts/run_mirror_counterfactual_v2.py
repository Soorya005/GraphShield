"""
scripts/run_mirror_counterfactual_v2.py
=======================================
Mirror Counterfactual on 100 OOF x86 benign files (split == 'test', Fold 0;
excluding sealed_* and single-use holdouts) with raw PEs on disk.

Extracts each under BOTH:
  (a) CFGFast(normalize=True, data_references=True)   [live bundle.py setting]
  (b) CFGFast(normalize=False, resolve_indirect_jumps=False) [2026-10-31_night malware setting]
Scores both with best_production_graphshield_v3.pt + temperature_scaler_v3.pt,
and computes paired logit shift (norm=F,rij=F minus norm=T,dr=T), direction,
verdict flips, node/edge changes + correlation, and split by original cache batch.
"""
from __future__ import annotations

import datetime
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time
from typing import Dict, Optional, Tuple

import numpy as np
import pandas as pd
from scipy import stats
import torch
import torch.nn.functional as F

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.web.bundle import VersionedBundle, extract_and_featurize
from src.web.config import WebAppConfig

SEED = 42
WIN_ROOT = Path("/mnt/c/Users/SOORYA/projects/major project/malware")
RAW_MAP_JSON = Path("/mnt/c/Users/SOORYA/.gemini/antigravity/brain/8cf0c91e-a2a1-4712-a9c6-f849bdac12cf/scratch/raw_sha_map.json")

_ANGR_NORMF_WORKER = """
import json, sys
file_path, out_json, mem_mb = sys.argv[1], sys.argv[2], int(sys.argv[3])
try:
    import resource
    lim = mem_mb * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (lim, lim))
except Exception:
    pass
import angr
from angr.analyses.cfg.cfg_fast import CFGFast

@staticmethod
def _safe_cxx_frame_handler3(node):
    bs = getattr(node, "byte_string", None)
    return bool(bs) and node.size >= 13 and bs[:13] == b"\\x55\\x8b\\xec\\x83\\xec\\x08\\x53\\x56\\x57\\xfc\\x89\\x45\\xfc"

CFGFast._block_is_cxx_frame_handler3 = _safe_cxx_frame_handler3

proj = angr.Project(file_path, auto_load_libs=False)
cfg = proj.analyses.CFGFast(normalize=False, resolve_indirect_jumps=False)
nodes = list(cfg.graph.nodes)
node_map = {n.addr: i for i, n in enumerate(nodes)}
raw_nodes = []
for n in nodes:
    mnems = []
    try:
        blk = proj.factory.block(n.addr, size=n.size)
        mnems = [ins.mnemonic for ins in blk.capstone.insns]
    except Exception:
        pass
    f_name = None
    f_addr = hex(n.function_address) if getattr(n, "function_address", None) is not None else None
    try:
        fn = proj.kb.functions.get(n.function_address, None)
        if fn:
            f_name = fn.name
    except Exception:
        pass
    try:
        is_hooked = bool(proj.is_hooked(n.addr))
    except Exception:
        is_hooked = False
    raw_nodes.append({
        "address": hex(n.addr),
        "size": int(getattr(n, "size", 0) or 0),
        "instruction_count": len(mnems),
        "mnemonics": mnems,
        "function_address": f_addr,
        "function_name": f_name,
        "is_hooked": is_hooked,
    })
raw_edges = []
for u, v in cfg.graph.edges:
    if u.addr in node_map and v.addr in node_map:
        ed = cfg.graph.get_edge_data(u, v) or {}
        raw_edges.append({
            "source": hex(u.addr),
            "target": hex(v.addr),
            "jumpkind": ed.get("jumpkind", "Ijk_Boring"),
        })
out = {
    "file": file_path,
    "entry_point": hex(proj.entry) if getattr(proj, "entry", None) is not None else None,
    "num_nodes": len(raw_nodes),
    "num_edges": len(raw_edges),
    "nodes": raw_nodes,
    "edges": raw_edges,
}
with open(out_json, "w", encoding="utf-8") as fh:
    json.dump(out, fh)
"""


def _run_normf_subprocess(file_path: str, timeout_s: int = 60, memory_cap_mb: int = 4096) -> Tuple[Optional[dict], Optional[str]]:
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        out_json = tf.name
    try:
        proc = subprocess.run(
            [sys.executable, "-c", _ANGR_NORMF_WORKER, file_path, out_json, str(memory_cap_mb)],
            capture_output=True, text=True, timeout=timeout_s,
        )
        if proc.returncode != 0:
            return None, "ANGR_CRASH"
        with open(out_json, "r", encoding="utf-8") as fh:
            return json.load(fh), None
    except subprocess.TimeoutExpired:
        return None, "TIMEOUT"
    except Exception:
        return None, "ANGR_CRASH"
    finally:
        Path(out_json).unlink(missing_ok=True)


def _score(bundle: VersionedBundle, x: np.ndarray, ei: np.ndarray) -> Tuple[float, float, str]:
    with torch.no_grad():
        x_t = torch.from_numpy(x.astype(np.float32))
        ei_t = torch.from_numpy(ei.astype(np.int64))
        batch_t = torch.zeros(x_t.shape[0], dtype=torch.long)
        raw = bundle.model(x_t, ei_t, batch_t)
        scaled = bundle.scaler(raw) if bundle.scaler is not None else raw
        p_mal = float(F.softmax(scaled, dim=1)[0, 1].item())
        dz = float((raw[0, 1] - raw[0, 0]).item())
    verdict, _ = bundle.triage_from_logits(dz, arch_key="x86")
    return dz, p_mal, verdict


def _classify_batch(sha: str, cfgs_dir: Path, b_reext: set) -> str:
    cp = cfgs_dir / f"{sha}_cfg.json"
    dt_h = datetime.datetime.fromtimestamp(cp.stat().st_mtime).strftime("%Y-%m-%d %H") if cp.exists() else "missing"
    if sha in b_reext or dt_h.startswith("2026-11-28"):
        return "norm=T,dr=T"
    if "2026-10-30 17" <= dt_h <= "2026-10-31 16":
        return "norm=T,dr=F"
    return f"other ({dt_h})"


def main():
    t0 = time.perf_counter()
    data_root = PROJECT_ROOT
    out_dir = WIN_ROOT / "outputs_v2" if (WIN_ROOT / "outputs_v2").exists() else (PROJECT_ROOT / "outputs_v2")
    raw_map_rel = json.loads(RAW_MAP_JSON.read_text(encoding="utf-8"))
    raw_base = WIN_ROOT if WIN_ROOT.exists() else PROJECT_ROOT
    raw_map = {k: str(raw_base / v) for k, v in raw_map_rel.items()}

    m_dir = WIN_ROOT / "data_v3/manifests" if (WIN_ROOT / "data_v3/manifests").exists() else (data_root / "data_v3/manifests")
    b_reext = (
        set(pd.read_csv(m_dir / "benign_x86_extraction_outcomes.csv").query("status == 'SUCCESS'")["sha256"].str.lower())
        | set(pd.read_csv(m_dir / "benign_x86_reext_63_outcomes.csv").query("status == 'SUCCESS'")["sha256"].str.lower())
        | set(pd.read_csv(m_dir / "benign_v2_extraction_outcomes.csv").query("status == 'SUCCESS'")["sha256"].str.lower())
        | {p.name.replace("_cfg.json", "").lower() for p in (data_root / "reext_424").glob("*_cfg.json")}
    )

    sp = pd.read_csv(data_root / "data_v3/manifests/protocol_splits_v2.csv")
    sp["sha_l"] = sp["sha256"].str.lower()
    pool = sp[(sp["label"] == 0) & (sp["architecture"] == "x86") & (sp["split"] == "test")].copy()
    pool = pool[pool["sha_l"].isin(raw_map)].sort_values("sha_l").reset_index(drop=True)

    idxs = list(range(len(pool)))
    random.Random(SEED).shuffle(idxs)
    picked = pool.iloc[idxs[:100]].copy()

    cfg = WebAppConfig.load()
    mc = cfg.models["reduced_arm"]
    bundle = VersionedBundle.load_v2(
        data_root / mc.checkpoint_path, data_root / mc.scaler_path, data_root / mc.svd_path
    )
    cfgs_dir = data_root / "data_v3/processed/cfgs_pcc"

    rows = []
    for i, r in enumerate(picked.itertuples(index=False), 1):
        sha = r.sha_l
        raw_p = raw_map[sha]
        orig_batch = _classify_batch(sha, cfgs_dir, b_reext)

        # (a) norm=T, dr=T
        fr_t = extract_and_featurize(bundle, file_path=raw_p, reduce_pcc=True, is_already_reduced=False, timeout_s=60)
        if fr_t.get("error_code"):
            st_t, n_t, e_t, dz_t, p_t, v_t = str(fr_t["error_code"]), 0, 0, None, None, None
        else:
            st_t = "OK"
            n_t, e_t = int(fr_t["x"].shape[0]), int(fr_t["edge_index"].shape[1])
            dz_t, p_t, v_t = _score(bundle, fr_t["x"], fr_t["edge_index"])

        # (b) norm=F, rij=F
        cfg_f, err_f = _run_normf_subprocess(raw_p, timeout_s=60, memory_cap_mb=4096)
        if err_f or cfg_f is None:
            st_f, n_f, e_f, dz_f, p_f, v_f = str(err_f or "ANGR_CRASH"), 0, 0, None, None, None
        else:
            fr_f = extract_and_featurize(bundle, cfg_dict=cfg_f, reduce_pcc=True, is_already_reduced=False)
            if fr_f.get("error_code"):
                st_f, n_f, e_f, dz_f, p_f, v_f = str(fr_f["error_code"]), 0, 0, None, None, None
            else:
                st_f = "OK"
                n_f, e_f = int(fr_f["x"].shape[0]), int(fr_f["edge_index"].shape[1])
                dz_f, p_f, v_f = _score(bundle, fr_f["x"], fr_f["edge_index"])

        both_ok = (st_t == "OK") and (st_f == "OK")
        shift = (dz_f - dz_t) if both_ok else None
        sdir = None if shift is None else ("unchanged" if abs(shift) < 1e-4 else ("up" if shift > 0 else "down"))
        flip_3way = None if not both_ok else (v_f != v_t)
        flip_p05 = None if not both_ok else ((p_f >= 0.5) != (p_t >= 0.5))
        rows.append({
            "sha256": sha, "source": r.source, "orig_cache_batch": orig_batch,
            "status_normT": st_t, "nodes_normT": n_t, "edges_normT": e_t,
            "dz_normT": None if dz_t is None else round(dz_t, 5),
            "p_normT": None if p_t is None else round(p_t, 5),
            "verdict_normT": v_t,
            "status_normF": st_f, "nodes_normF": n_f, "edges_normF": e_f,
            "dz_normF": None if dz_f is None else round(dz_f, 5),
            "p_normF": None if p_f is None else round(p_f, 5),
            "verdict_normF": v_f,
            "shift_normF_minus_normT": None if shift is None else round(shift, 5),
            "shift_dir": sdir,
            "delta_nodes": (n_f - n_t) if both_ok else None,
            "delta_edges": (e_f - e_t) if both_ok else None,
            "rel_delta_nodes": round((n_f - n_t) / max(1, n_t), 5) if both_ok else None,
            "rel_delta_edges": round((e_f - e_t) / max(1, e_t), 5) if both_ok else None,
            "flip_3way": flip_3way,
            "flip_p05": flip_p05,
        })
        if i % 20 == 0 or i == len(picked):
            print(f"  [Mirror CF] {i}/{len(picked)} done ({time.perf_counter()-t0:.1f}s)", flush=True)

    df = pd.DataFrame(rows)
    df.to_csv(out_dir / "mirror_counterfactual_x86_100_v2.csv", index=False)

    ok = df[(df["status_normT"] == "OK") & (df["status_normF"] == "OK")].copy()
    corrs = {}
    for col in ["delta_nodes", "delta_edges", "rel_delta_nodes", "rel_delta_edges"]:
        if len(ok) >= 3 and ok[col].std() > 0 and ok["shift_normF_minus_normT"].std() > 0:
            pr, pp = stats.pearsonr(ok["shift_normF_minus_normT"], ok[col])
            sr, sp_v = stats.spearmanr(ok["shift_normF_minus_normT"], ok[col])
            corrs[col] = {"pearson_r": round(float(pr), 4), "pearson_p": round(float(pp), 4),
                          "spearman_rho": round(float(sr), 4), "spearman_p": round(float(sp_v), 4)}
        else:
            corrs[col] = {"pearson_r": None}

    by_batch = {}
    for b, g in df.groupby("orig_cache_batch"):
        g_ok = g[(g["status_normT"] == "OK") & (g["status_normF"] == "OK")]
        by_batch[b] = {
            "n": len(g),
            "n_both_ok": len(g_ok),
            "mean_shift": round(float(g_ok["shift_normF_minus_normT"].mean()), 4) if len(g_ok) else None,
            "median_shift": round(float(g_ok["shift_normF_minus_normT"].median()), 4) if len(g_ok) else None,
            "directions": g_ok["shift_dir"].value_counts().to_dict(),
            "flips_3way": int(g_ok["flip_3way"].sum()) if len(g_ok) else 0,
            "flips_p05": int(g_ok["flip_p05"].sum()) if len(g_ok) else 0,
        }

    summary = {
        "n_sampled": len(df),
        "n_both_ok": len(ok),
        "status_normT": df["status_normT"].value_counts().to_dict(),
        "status_normF": df["status_normF"].value_counts().to_dict(),
        "mean_shift_normF_minus_normT": round(float(ok["shift_normF_minus_normT"].mean()), 4) if len(ok) else None,
        "median_shift_normF_minus_normT": round(float(ok["shift_normF_minus_normT"].median()), 4) if len(ok) else None,
        "min_shift": round(float(ok["shift_normF_minus_normT"].min()), 4) if len(ok) else None,
        "max_shift": round(float(ok["shift_normF_minus_normT"].max()), 4) if len(ok) else None,
        "directions": ok["shift_dir"].value_counts().to_dict(),
        "verdict_normT_counts": ok["verdict_normT"].value_counts().to_dict(),
        "verdict_normF_counts": ok["verdict_normF"].value_counts().to_dict(),
        "flips_3way_count": int(ok["flip_3way"].sum()) if len(ok) else 0,
        "flips_p05_count": int(ok["flip_p05"].sum()) if len(ok) else 0,
        "mean_delta_nodes": round(float(ok["delta_nodes"].mean()), 1) if len(ok) else None,
        "median_delta_nodes": round(float(ok["delta_nodes"].median()), 1) if len(ok) else None,
        "mean_delta_edges": round(float(ok["delta_edges"].mean()), 1) if len(ok) else None,
        "median_delta_edges": round(float(ok["delta_edges"].median()), 1) if len(ok) else None,
        "shift_vs_size_correlations": corrs,
        "by_orig_cache_batch": by_batch,
        "elapsed_s": round(time.perf_counter() - t0, 1),
    }
    (out_dir / "mirror_counterfactual_x86_100_v2_report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
