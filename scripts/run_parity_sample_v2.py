"""
scripts/run_parity_sample_v2.py
===============================
Step 3: Stratified random (SEED=42) live-vs-cached parity check on 15 x86 + 15 x64
(x64 filtered to num_nodes > 100; NOT sorted by file_size).
Records the extraction batch of each cached CFG and reports parity per batch;
for any mismatch under bundle.py's CFGFast(normalize=True, data_references=True),
tests the alternative CFGFast settings (dr=False and norm=False,rij=False) to
confirm which reproduces the cached CFG.
"""
from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
import random
import sys
import time
from typing import Dict, List, Optional

import numpy as np
import pandas as pd
import torch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.cfg.reducer import compress_cfg
from src.features.cfg_parser import parse_cfg_dict
from src.features.fit_svd import transform_tokens
from src.features.structural_features import compute_structural_features
from src.features.text_features import graph_tokens
from src.web.bundle import VersionedBundle, extract_and_featurize
from src.web.config import WebAppConfig

SEED = 42
WIN_ROOT = Path("/mnt/c/Users/SOORYA/projects/major project/malware")
RAW_MAP_JSON = Path("/mnt/c/Users/SOORYA/.gemini/antigravity/brain/8cf0c91e-a2a1-4712-a9c6-f849bdac12cf/scratch/raw_sha_map.json")


def _classify_batch(sha: str, dt_h: str, b_v2: set, b_x86: set, b_re63: set, reext_dir: set) -> str:
    if sha in b_v2 or sha in b_x86 or sha in b_re63 or sha in reext_dir or dt_h.startswith("2026-11-28"):
        return "2026-11-28 (norm=T,dr=T)"
    if "2026-10-30 17" <= dt_h <= "2026-10-31 16":
        return "2026-10-30_31 (norm=T,dr=F)"
    if "2026-10-31 22" <= dt_h <= "2026-11-01 00":
        return "2026-10-31_night (norm=F,rij=F)"
    return f"unknown ({dt_h})"


def _stratified_pick(sub: pd.DataFrame, n_total: int, seed: int) -> pd.DataFrame:
    """Deterministic stratified random sample across (label, split, batch)."""
    rng = random.Random(seed)
    groups: Dict[tuple, List[int]] = {}
    for idx, r in sub.iterrows():
        key = (int(r["label"]), str(r["split"]), str(r["batch"]))
        groups.setdefault(key, []).append(idx)
    for k in groups:
        rng.shuffle(groups[k])

    # Ensure >=1 per non-empty stratum if possible, then proportional fill
    chosen: List[int] = []
    keys = sorted(groups.keys())
    # Guarantee malware + every split/batch stratum gets 1 first (round-robin in shuffled stratum order)
    # Prioritize smaller strata (e.g. malware, holdouts) first so they aren't rounded down to 0
    keys_prio = sorted(keys, key=lambda k: len(groups[k]))
    for k in keys_prio:
        if len(chosen) < n_total and groups[k]:
            chosen.append(groups[k].pop(0))

    # Proportional remainder
    rem_pool: List[int] = []
    for k in keys:
        rem_pool.extend(groups[k])
    rng.shuffle(rem_pool)
    need = n_total - len(chosen)
    if need > 0:
        chosen.extend(rem_pool[:need])
    return sub.loc[chosen].copy()


def _probe_alt_cfgfast(raw_path: str, bundle: VersionedBundle, cached_data, norm: bool, rij: bool, dr: bool) -> dict:
    import angr
    from angr.analyses.cfg.cfg_fast import CFGFast

    CFGFast._block_is_cxx_frame_handler3 = staticmethod(
        lambda node: bool(getattr(node, "byte_string", None))
        and node.size >= 13
        and node.byte_string[:13] == b"\x55\x8b\xec\x83\xec\x08\x53\x56\x57\xfc\x89\x45\xfc"
    )
    proj = angr.Project(raw_path, auto_load_libs=False)
    cfg = proj.analyses.CFGFast(normalize=norm, resolve_indirect_jumps=rij, data_references=dr)
    raw_nodes = []
    for n in cfg.graph.nodes:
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
    node_map = {n.addr: i for i, n in enumerate(cfg.graph.nodes)}
    raw_edges = []
    for u, v in cfg.graph.edges:
        if u.addr in node_map and v.addr in node_map:
            ed = cfg.graph.get_edge_data(u, v) or {}
            raw_edges.append({"source": hex(u.addr), "target": hex(v.addr), "jumpkind": ed.get("jumpkind", "Ijk_Boring")})
    raw_cfg = {
        "entry_point": hex(proj.entry) if getattr(proj, "entry", None) is not None else None,
        "nodes": raw_nodes,
        "edges": raw_edges,
        "num_nodes": len(raw_nodes),
        "num_edges": len(raw_edges),
    }
    fr = extract_and_featurize(bundle, cfg_dict=raw_cfg, reduce_pcc=True, is_already_reduced=False)
    if fr.get("error_code"):
        return {"ok": False, "error": fr.get("error_code")}
    x_alt = torch.from_numpy(fr["x"])
    ei_alt = torch.from_numpy(fr["edge_index"])
    shape_ok = (tuple(x_alt.shape) == tuple(cached_data.x.shape)) and (tuple(ei_alt.shape) == tuple(cached_data.edge_index.shape))
    ei_eq = bool(torch.equal(ei_alt, cached_data.edge_index)) if shape_ok else False
    feat_diff = float((x_alt - cached_data.x).abs().max()) if shape_ok else float("nan")
    with torch.no_grad():
        o1 = bundle.model(x_alt, ei_alt, torch.zeros(x_alt.shape[0], dtype=torch.long))
        o2 = bundle.model(cached_data.x, cached_data.edge_index, torch.zeros(cached_data.x.shape[0], dtype=torch.long))
        dz_diff = abs(float(o1[0, 1] - o1[0, 0]) - float(o2[0, 1] - o2[0, 0]))
    return {
        "ok": True,
        "nodes": int(x_alt.shape[0]),
        "edges": int(ei_alt.shape[1]),
        "shape_ok": shape_ok,
        "ei_eq": ei_eq,
        "max_feat_diff": feat_diff,
        "abs_dz_diff": dz_diff,
    }


def main():
    t0 = time.perf_counter()
    data_root = PROJECT_ROOT
    out_dir = WIN_ROOT / "outputs_v2" if (WIN_ROOT / "outputs_v2").exists() else (PROJECT_ROOT / "outputs_v2")
    raw_map_rel = json.loads(RAW_MAP_JSON.read_text(encoding="utf-8"))
    raw_base = WIN_ROOT if WIN_ROOT.exists() else PROJECT_ROOT
    raw_map = {k: str(raw_base / v) for k, v in raw_map_rel.items()}

    sp = pd.read_csv(data_root / "data_v3/manifests/protocol_splits_v2.csv")
    sp["sha_l"] = sp["sha256"].str.lower()
    st = pd.read_csv(data_root / "data_v3/manifests/cfg_summary_stats.csv")
    st["sha_l"] = st["sha256"].str.lower()
    sp = sp.merge(st[["sha_l", "num_nodes", "num_edges"]], on="sha_l", how="left")

    m_dir = WIN_ROOT / "data_v3/manifests" if (WIN_ROOT / "data_v3/manifests").exists() else (data_root / "data_v3/manifests")
    b_x86 = set(pd.read_csv(m_dir / "benign_x86_extraction_outcomes.csv").query("status == 'SUCCESS'")["sha256"].str.lower())
    b_re63 = set(pd.read_csv(m_dir / "benign_x86_reext_63_outcomes.csv").query("status == 'SUCCESS'")["sha256"].str.lower())
    b_v2 = set(pd.read_csv(m_dir / "benign_v2_extraction_outcomes.csv").query("status == 'SUCCESS'")["sha256"].str.lower())
    reext_dir = {p.name.replace("_cfg.json", "").lower() for p in (data_root / "reext_424").glob("*_cfg.json")}
    cfgs_dir = data_root / "data_v3/processed/cfgs_pcc"

    elig = sp[sp["split"].isin(["train", "val", "test", "holdout_x64_benign_fpr", "holdout_v2_third_party"])].copy()
    elig = elig[elig["sha_l"].isin(raw_map)].copy()
    elig["has_pt"] = [(data_root / f"data_v3/stage2_cache_v2/{s}.pt").exists() for s in elig["sha_l"]]
    elig = elig[elig["has_pt"]].copy()

    batches = []
    for sha in elig["sha_l"]:
        cp = cfgs_dir / f"{sha}_cfg.json"
        dt_h = datetime.datetime.fromtimestamp(cp.stat().st_mtime).strftime("%Y-%m-%d %H") if cp.exists() else "missing"
        batches.append(_classify_batch(sha, dt_h, b_v2, b_x86, b_re63, reext_dir))
    elig["batch"] = batches

    x86_pick = _stratified_pick(elig[elig["architecture"] == "x86"], 15, SEED)
    x64_pick = _stratified_pick(elig[(elig["architecture"] == "x64") & (elig["num_nodes"] > 100)], 15, SEED + 1)
    picks = pd.concat([x86_pick, x64_pick], ignore_index=True)

    cfg = WebAppConfig.load()
    mc = cfg.models["reduced_arm"]
    bundle = VersionedBundle.load_v2(
        data_root / mc.checkpoint_path,
        data_root / mc.scaler_path,
        data_root / mc.svd_path,
    )

    rows = []
    for i, r in enumerate(picks.itertuples(index=False), 1):
        sha = r.sha_l
        raw_p = raw_map[sha]
        pt_p = data_root / f"data_v3/stage2_cache_v2/{sha}.pt"
        cached = torch.load(pt_p, weights_only=False)
        timeout_s = 120 if r.architecture == "x64" else 60
        fr = extract_and_featurize(
            bundle, file_path=raw_p, reduce_pcc=True, is_already_reduced=False, timeout_s=timeout_s
        )
        if fr.get("error_code"):
            rows.append({
                "sha256": sha, "arch": r.architecture, "label": r.label, "split": r.split,
                "batch": r.batch, "file_size_kb": round(r.file_size / 1024.0, 1),
                "cache_nodes": int(cached.x.shape[0]), "cache_edges": int(cached.edge_index.shape[1]),
                "live_nodes": 0, "live_edges": 0, "live_status": fr.get("error_code"),
                "shape_ok": False, "ei_eq": False, "max_feat_diff": None,
                "dz_live": None, "dz_cache": None, "abs_dz_diff": None,
                "alt_reproduced_by": None, "alt_details": None,
            })
            print(f"[{i:2d}/30] {r.architecture} {sha[:12]} {r.batch:28s} ERR={fr.get('error_code')}", flush=True)
            continue

        x1 = torch.from_numpy(fr["x"])
        ei1 = torch.from_numpy(fr["edge_index"])
        shape_ok = (tuple(x1.shape) == tuple(cached.x.shape)) and (tuple(ei1.shape) == tuple(cached.edge_index.shape))
        ei_eq = bool(torch.equal(ei1, cached.edge_index)) if shape_ok else False
        feat_diff = float((x1 - cached.x).abs().max()) if shape_ok else float("nan")
        with torch.no_grad():
            o1 = bundle.model(x1, ei1, torch.zeros(x1.shape[0], dtype=torch.long))
            o2 = bundle.model(cached.x, cached.edge_index, torch.zeros(cached.x.shape[0], dtype=torch.long))
            dz1 = float(o1[0, 1] - o1[0, 0])
            dz2 = float(o2[0, 1] - o2[0, 0])
        dz_diff = abs(dz1 - dz2)

        alt_repro = None
        alt_details = None
        if not (shape_ok and ei_eq and dz_diff <= 1e-4):
            alts = [("norm=T,rij=T,dr=F", (True, True, False))]
            if "norm=F" in r.batch:
                alts.append(("norm=F,rij=F,dr=T", (False, False, True)))
                alts.append(("norm=F,rij=F,dr=F", (False, False, False)))
            det = {}
            for aname, (nm, rj, dr) in alts:
                ares = _probe_alt_cfgfast(raw_p, bundle, cached, nm, rj, dr)
                det[aname] = ares
                if ares.get("shape_ok") and ares.get("ei_eq") and ares.get("abs_dz_diff", 99) <= 1e-4 and alt_repro is None:
                    alt_repro = aname
            alt_details = json.dumps(det)

        rows.append({
            "sha256": sha, "arch": r.architecture, "label": int(r.label), "split": r.split,
            "batch": r.batch, "file_size_kb": round(r.file_size / 1024.0, 1),
            "cache_nodes": int(cached.x.shape[0]), "cache_edges": int(cached.edge_index.shape[1]),
            "live_nodes": int(x1.shape[0]), "live_edges": int(ei1.shape[1]), "live_status": "OK",
            "shape_ok": shape_ok, "ei_eq": ei_eq,
            "max_feat_diff": None if np.isnan(feat_diff) else feat_diff,
            "dz_live": round(dz1, 5), "dz_cache": round(dz2, 5), "abs_dz_diff": dz_diff,
            "alt_reproduced_by": alt_repro, "alt_details": alt_details,
        })
        print(
            f"[{i:2d}/30] {r.architecture} lbl={r.label} {sha[:12]} {r.batch:28s} "
            f"n={x1.shape[0]:5d}/{cached.x.shape[0]:5d} ei_eq={str(ei_eq):5s} "
            f"feat_d={feat_diff:.2e} dz_d={dz_diff:.2e} alt={alt_repro}",
            flush=True,
        )

    df = pd.DataFrame(rows)
    df.to_csv(out_dir / "parity_sample_30_v2.csv", index=False)

    per_batch = {}
    for batch, g in df.groupby("batch"):
        exact_n = int((g["shape_ok"] & g["ei_eq"] & (g["abs_dz_diff"].fillna(99) <= 1e-4)).sum())
        per_batch[batch] = {
            "n": len(g),
            "exact_match_live_drT": exact_n,
            "mismatches": len(g) - exact_n,
            "reproduced_by_alt": g["alt_reproduced_by"].value_counts(dropna=False).to_dict(),
            "max_abs_dz_diff_live_drT": round(float(g["abs_dz_diff"].max()), 5) if g["abs_dz_diff"].notna().any() else None,
        }
    summary = {
        "n_total": len(df),
        "n_exact_match_live_drT": int((df["shape_ok"] & df["ei_eq"] & (df["abs_dz_diff"].fillna(99) <= 1e-4)).sum()),
        "per_batch": per_batch,
        "elapsed_s": round(time.perf_counter() - t0, 1),
    }
    (out_dir / "parity_sample_30_v2_report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
