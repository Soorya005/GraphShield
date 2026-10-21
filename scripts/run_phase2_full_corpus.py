"""
GraphShield Phase 2 — Full-Corpus Protected Chain Compression Runner
=====================================================================

Processes all 8,616 verified CFGs from Phase 1.
Writes reduced artifacts to data/processed/reduced/{benign,malware}/
Runs the provenance verifier on every reduced CFG.
Generates three output reports:
  - data/reports/phase2_full_reduction_report.txt
  - data/reports/phase2_full_reduction_metrics.csv
  - data/reports/phase2_full_reduction_validation.csv

Safety guarantees:
  - Input files are NEVER written to or modified.
  - Atomic writes for reduced artifacts (write to .tmp, then rename).
  - One CFG at a time in memory — no full-corpus memory load.
  - Pre-hash / post-hash checks on every input file.
  - If a reduced artifact already exists, verify it before reusing.
  - Do NOT process the 614 intentionally unfinished Zeroaccess samples.
  - Do NOT overwrite any Phase 1/1.5/Phase 2 pilot/Phase 3 verifier reports.

Progress is printed every 100 CFGs.
"""

import os
import sys
import json
import hashlib
import time
import csv
import tempfile
import shutil
import traceback
import collections
import statistics

import pandas as pd
import numpy as np

# ── Path setup ─────────────────────────────────────────────────────────────────
SCRIPT_DIR   = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src", "cfg"))

from reducer  import compress_cfg
from verifier import verify_reduction

# ── Paths ──────────────────────────────────────────────────────────────────────
MANIFEST_PATH  = os.path.join(PROJECT_ROOT, "data", "processed", "manifest.csv")
PROCESSED_DIR  = os.path.join(PROJECT_ROOT, "data", "processed")
REDUCED_DIR    = os.path.join(PROJECT_ROOT, "data", "processed", "reduced")
REPORTS_DIR    = os.path.join(PROJECT_ROOT, "data", "reports")

REPORT_TXT     = os.path.join(REPORTS_DIR, "phase2_full_reduction_report.txt")
METRICS_CSV    = os.path.join(REPORTS_DIR, "phase2_full_reduction_metrics.csv")
VALIDATION_CSV = os.path.join(REPORTS_DIR, "phase2_full_reduction_validation.csv")

# Guard: do NOT overwrite these
PROTECTED_REPORTS = {
    "phase1_extraction_checkpoint.txt",
    "phase1_corpus_quality_audit.txt",
    "phase1_5_diagnostic_report.txt",
    "phase2_reduction_pilot.txt",
    "phase2_verification.txt",
    "phase3_verifier_pilot.txt",
}

PROGRESS_EVERY = 100   # print progress every N CFGs


# ── Utilities ──────────────────────────────────────────────────────────────────

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def atomic_write_json(data: dict, dest_path: str) -> None:
    """Write JSON atomically: write to tmp, then rename."""
    dir_ = os.path.dirname(dest_path)
    os.makedirs(dir_, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=dir_, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        shutil.move(tmp_path, dest_path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def percentile(data: list, p: float) -> float:
    if not data:
        return float("nan")
    return float(np.percentile(data, p))


def fmt_pct(v) -> str:
    if v != v:   # nan
        return "N/A"
    return f"{v:.2f}%"


def fmt_f(v, dec=2) -> str:
    if v != v:
        return "N/A"
    return f"{v:.{dec}f}"


# ── Manifest loading ───────────────────────────────────────────────────────────

def load_eligible(manifest_path: str) -> pd.DataFrame:
    df = pd.read_csv(manifest_path)
    success = df[df["status"] == "success"].copy()
    # Exclude the 614 intentionally unprocessed Zeroaccess samples that have
    # already been marked not-to-process.  The 53 Zeroaccess samples that ARE
    # present in the success set (they were extracted before the intentional
    # stop) are included normally.
    # The unprocessed ones simply won't appear with status='success', so no
    # additional exclusion is needed.
    success = success.sort_values(["label", "family", "official_split", "filename"])
    success = success.reset_index(drop=True)
    return success


# ── Per-CFG processing ─────────────────────────────────────────────────────────

def process_one(row: pd.Series, processed_dir: str, reduced_dir: str) -> dict:
    """
    Compress and verify a single CFG.
    Returns a result dict with all metrics and validation outcome.
    Never raises — exceptions are caught and recorded.
    """
    fname        = row["filename"]
    label        = row["label"]
    family       = row.get("family", "unknown")
    split        = row.get("official_split", "unknown")
    label_str    = "benign" if label == 0 else "malware"
    stem         = os.path.splitext(fname)[0]
    orig_path    = os.path.join(processed_dir, label_str, f"{stem}_cfg.json")
    red_dir      = os.path.join(reduced_dir, label_str)
    red_path     = os.path.join(red_dir, f"{stem}_cfg_reduced.json")

    result = {
        "filename":       fname,
        "label":          label_str,
        "family":         family,
        "split":          split,
        "orig_path":      orig_path,
        "red_path":       red_path,
        "status":         "unknown",
        "failure_reason": "",
        "orig_nodes":     0,
        "red_nodes":      0,
        "orig_edges":     0,
        "red_edges":      0,
        "node_red_abs":   0,
        "node_red_pct":   0.0,
        "edge_red_abs":   0,
        "edge_red_pct":   0.0,
        "orig_cc":        0,
        "red_cc":         0,
        "cc_changed":     False,
        "prov_checked":   0,
        "prov_failures":  0,
        "n_issues":       0,
        "issues":         "",
        "orig_hash":      "",
        "post_hash":      "",
        "hash_changed":   False,
        "zero_node":      False,
        "reused":         False,
        "runtime_s":      0.0,
    }

    t0 = time.time()

    # ── 1. Input file existence ─────────────────────────────────────────────
    if not os.path.exists(orig_path):
        result["status"] = "skipped"
        result["failure_reason"] = "orig_file_not_found"
        result["runtime_s"] = time.time() - t0
        return result

    # ── 2. Hash the input BEFORE reading ────────────────────────────────────
    try:
        pre_hash = sha256_file(orig_path)
        result["orig_hash"] = pre_hash
    except Exception as ex:
        result["status"] = "failed"
        result["failure_reason"] = f"hash_error: {ex}"
        result["runtime_s"] = time.time() - t0
        return result

    # ── 3. Load original CFG ────────────────────────────────────────────────
    try:
        with open(orig_path, "r", encoding="utf-8") as f:
            orig_cfg = json.load(f)
    except Exception as ex:
        result["status"] = "failed"
        result["failure_reason"] = f"json_load_error: {ex}"
        result["runtime_s"] = time.time() - t0
        return result

    # ── 4. Verify hash unchanged after read ─────────────────────────────────
    post_read_hash = sha256_file(orig_path)
    if post_read_hash != pre_hash:
        result["status"] = "failed"
        result["failure_reason"] = "hash_changed_after_read"
        result["hash_changed"] = True
        result["runtime_s"] = time.time() - t0
        return result

    orig_n = len(orig_cfg.get("nodes", []))
    orig_e = len(orig_cfg.get("edges", []))
    result["orig_nodes"] = orig_n
    result["orig_edges"] = orig_e
    result["zero_node"]  = (orig_n == 0)

    # ── 5. Check for existing reduced artifact ───────────────────────────────
    if os.path.exists(red_path):
        try:
            with open(red_path, "r", encoding="utf-8") as f:
                existing_red = json.load(f)
            ver = verify_reduction(orig_cfg, existing_red)
            if ver.ok:
                # Reuse the existing verified artifact
                red_n = len(existing_red.get("nodes", []))
                red_e = len(existing_red.get("edges", []))
                result.update({
                    "status":       "success",
                    "red_nodes":    red_n,
                    "red_edges":    red_e,
                    "node_red_abs": orig_n - red_n,
                    "node_red_pct": (orig_n - red_n) / orig_n * 100 if orig_n else 0.0,
                    "edge_red_abs": orig_e - red_e,
                    "edge_red_pct": (orig_e - red_e) / orig_e * 100 if orig_e else 0.0,
                    "orig_cc":      ver.stats.get("orig_cc", 0),
                    "red_cc":       ver.stats.get("red_cc", 0),
                    "cc_changed":   ver.stats.get("orig_cc", 0) != ver.stats.get("red_cc", 0),
                    "prov_checked": ver.stats.get("prov_checked", 0),
                    "prov_failures":ver.stats.get("prov_failures", 0),
                    "n_issues":     len(ver.issues),
                    "issues":       "; ".join(ver.issues),
                    "reused":       True,
                })
                result["runtime_s"] = time.time() - t0
                return result
            else:
                # Existing artifact is invalid — re-reduce
                pass
        except Exception:
            pass   # corrupt existing artifact — re-reduce

    # ── 6. Compress ─────────────────────────────────────────────────────────
    try:
        red_cfg = compress_cfg(orig_cfg)
    except Exception as ex:
        result["status"] = "failed"
        result["failure_reason"] = f"compress_error: {ex}\n{traceback.format_exc()}"
        result["runtime_s"] = time.time() - t0
        return result

    # ── 7. Verify hash unchanged after compression ───────────────────────────
    post_compress_hash = sha256_file(orig_path)
    if post_compress_hash != pre_hash:
        result["status"]         = "failed"
        result["failure_reason"] = "hash_changed_after_compress"
        result["hash_changed"]   = True
        result["post_hash"]      = post_compress_hash
        result["runtime_s"]      = time.time() - t0
        return result
    result["post_hash"] = post_compress_hash

    # ── 8. Verify the reduction ──────────────────────────────────────────────
    try:
        ver = verify_reduction(orig_cfg, red_cfg)
    except Exception as ex:
        result["status"] = "failed"
        result["failure_reason"] = f"verifier_exception: {ex}\n{traceback.format_exc()}"
        result["runtime_s"] = time.time() - t0
        return result

    red_n = len(red_cfg.get("nodes", []))
    red_e = len(red_cfg.get("edges", []))

    result.update({
        "red_nodes":    red_n,
        "red_edges":    red_e,
        "node_red_abs": orig_n - red_n,
        "node_red_pct": (orig_n - red_n) / orig_n * 100 if orig_n else 0.0,
        "edge_red_abs": orig_e - red_e,
        "edge_red_pct": (orig_e - red_e) / orig_e * 100 if orig_e else 0.0,
        "orig_cc":      ver.stats.get("orig_cc", 0),
        "red_cc":       ver.stats.get("red_cc", 0),
        "cc_changed":   ver.stats.get("orig_cc", 0) != ver.stats.get("red_cc", 0),
        "prov_checked": ver.stats.get("prov_checked", 0),
        "prov_failures":ver.stats.get("prov_failures", 0),
        "n_issues":     len(ver.issues),
        "issues":       "; ".join(ver.issues),
    })

    if not ver.ok:
        result["status"] = "failed"
        result["failure_reason"] = f"verification_failed: {'; '.join(ver.issues)}"
        result["runtime_s"] = time.time() - t0
        return result

    # ── 9. Atomic write of reduced artifact ──────────────────────────────────
    try:
        atomic_write_json(red_cfg, red_path)
    except Exception as ex:
        result["status"] = "failed"
        result["failure_reason"] = f"write_error: {ex}"
        result["runtime_s"] = time.time() - t0
        return result

    result["status"]    = "success"
    result["runtime_s"] = time.time() - t0
    return result


# ── Report generation ──────────────────────────────────────────────────────────

def bucket(pct: float) -> str:
    if pct == 0.0:
        return "0%"
    elif pct <= 25.0:
        return ">0-25%"
    elif pct <= 50.0:
        return ">25-50%"
    elif pct <= 75.0:
        return ">50-75%"
    else:
        return ">75%"


def node_stats_block(values: list, label: str) -> list[str]:
    """Return formatted statistics lines for a list of percentage values."""
    lines = []
    if not values:
        lines.append(f"  {label}: no data")
        return lines
    lines.append(f"  {label} (n={len(values)}):")
    lines.append(f"    Mean        : {fmt_pct(statistics.mean(values))}")
    lines.append(f"    Median      : {fmt_pct(statistics.median(values))}")
    lines.append(f"    P25         : {fmt_pct(percentile(values, 25))}")
    lines.append(f"    P75         : {fmt_pct(percentile(values, 75))}")
    lines.append(f"    P95         : {fmt_pct(percentile(values, 95))}")
    lines.append(f"    Min         : {fmt_pct(min(values))}")
    lines.append(f"    Max         : {fmt_pct(max(values))}")
    return lines


def write_text_report(df_results: pd.DataFrame, run_meta: dict, path: str) -> None:
    success = df_results[df_results["status"] == "success"]
    failed  = df_results[df_results["status"] == "failed"]
    skipped = df_results[df_results["status"] == "skipped"]

    node_pcts = success["node_red_pct"].tolist()
    edge_pcts = success["edge_red_pct"].tolist()
    node_abs  = success["node_red_abs"].tolist()
    edge_abs  = success["edge_red_abs"].tolist()

    lines = []
    W = 80

    def sec(title):
        lines.append("\n" + "=" * W)
        lines.append(f"  {title}")
        lines.append("=" * W)

    def sub(title):
        lines.append(f"\n  {title}")
        lines.append("  " + "-" * (W - 2))

    lines.append("=" * W)
    lines.append("  GRAPHSHIELD PHASE 2 — FULL-CORPUS PROTECTED CHAIN COMPRESSION REPORT")
    lines.append("=" * W)
    lines.append(f"  Generated  : {run_meta['timestamp']}")
    lines.append(f"  Total runtime  : {run_meta['total_runtime_s']:.1f}s  ({run_meta['total_runtime_s']/60:.1f} min)")
    lines.append(f"  Avg per CFG    : {run_meta['avg_per_cfg_s']:.3f}s")

    # ── A. Overview ──────────────────────────────────────────────────────────
    sec("A. OVERVIEW")
    lines.append(f"  Eligible CFGs          : {run_meta['eligible']}")
    lines.append(f"  Processed              : {run_meta['processed']}")
    lines.append(f"  Successful reductions  : {len(success)}")
    lines.append(f"    of which reused      : {int(success['reused'].sum()) if 'reused' in success.columns else 0}")
    lines.append(f"  Failed                 : {len(failed)}")
    lines.append(f"  Skipped                : {len(skipped)}")
    lines.append(f"  Zero-node CFGs (total) : {int(df_results['zero_node'].sum())}")

    # ── B. Zero-node breakdown ───────────────────────────────────────────────
    sec("B. ZERO-NODE CFG BREAKDOWN")
    zero = df_results[df_results["zero_node"]]
    lines.append(f"  Total zero-node        : {len(zero)}")
    lines.append(f"  Zero-node benign       : {len(zero[zero['label']=='benign'])}")
    lines.append(f"  Zero-node malware      : {len(zero[zero['label']=='malware'])}")
    for fam in ["Locker","Mediyes","Winwebsec","Zbot","Zeroaccess","benign"]:
        cnt = len(zero[zero["family"]==fam])
        if cnt:
            lines.append(f"    {fam:<15}: {cnt}")
    for sp in ["train","test"]:
        cnt = len(zero[zero["split"]==sp])
        if cnt:
            lines.append(f"    split={sp:<8}: {cnt}")
    lines.append("  Reducer handling       : zero-node CFGs returned unchanged (safe no-op)")
    lines.append("  Zero-node CFGs ARE included in provenance verification pass")
    lines.append("  (provenance_checked=0, no compressed edges → verifier returns ok=True)")

    # ── C. Node reduction statistics ─────────────────────────────────────────
    sec("C. NODE REDUCTION STATISTICS  (successful CFGs only)")
    lines.append(f"  Total nodes before     : {int(success['orig_nodes'].sum())}")
    lines.append(f"  Total nodes after      : {int(success['red_nodes'].sum())}")
    lines.append(f"  Total nodes removed    : {int(success['node_red_abs'].sum())}")
    lines.extend(node_stats_block(node_pcts, "Node reduction %"))

    sec("D. EDGE REDUCTION STATISTICS  (successful CFGs only)")
    lines.append(f"  Total edges before     : {int(success['orig_edges'].sum())}")
    lines.append(f"  Total edges after      : {int(success['red_edges'].sum())}")
    lines.append(f"  Total edges removed    : {int(success['edge_red_abs'].sum())}")
    lines.extend(node_stats_block(edge_pcts, "Edge reduction %"))

    # ── E. Reduction buckets ─────────────────────────────────────────────────
    sec("E. NODE REDUCTION BUCKETS")
    bucket_counts = collections.Counter(bucket(p) for p in node_pcts)
    for b in ["0%", ">0-25%", ">25-50%", ">50-75%", ">75%"]:
        lines.append(f"  {b:<12} : {bucket_counts.get(b, 0)}")

    # ── F. By class ──────────────────────────────────────────────────────────
    sec("F. STRATIFICATION BY CLASS")
    for lbl in ["benign", "malware"]:
        sub_df = success[success["label"] == lbl]
        lines.extend(node_stats_block(sub_df["node_red_pct"].tolist(), f"{lbl.upper()}"))
        lines.append(f"    Edge mean : {fmt_pct(sub_df['edge_red_pct'].mean())}")

    # ── G. By malware family ─────────────────────────────────────────────────
    sec("G. STRATIFICATION BY MALWARE FAMILY")
    for fam in ["Locker", "Mediyes", "Winwebsec", "Zbot", "Zeroaccess", "benign"]:
        sub_df = success[success["family"] == fam]
        if len(sub_df) == 0:
            continue
        lines.extend(node_stats_block(sub_df["node_red_pct"].tolist(), fam))
        lines.append(f"    Edge mean : {fmt_pct(sub_df['edge_red_pct'].mean())}")

    # ── H. By split ──────────────────────────────────────────────────────────
    sec("H. STRATIFICATION BY SPLIT")
    # Cross-tabulate label × split
    for lbl in ["benign", "malware"]:
        for sp in ["train", "test"]:
            key = f"{lbl}_{sp}"
            sub_df = success[(success["label"] == lbl) & (success["split"] == sp)]
            if len(sub_df) == 0:
                continue
            lines.extend(node_stats_block(sub_df["node_red_pct"].tolist(), key))

    # ── I. By structural category ─────────────────────────────────────────────
    sec("I. STRATIFICATION BY STRUCTURAL CATEGORY")
    cats = {
        "<500 nodes":    success[success["orig_nodes"] < 500],
        "500-5000 nodes":success[(success["orig_nodes"] >= 500) & (success["orig_nodes"] < 5000)],
        ">5000 nodes":   success[success["orig_nodes"] >= 5000],
        "Fragmented CC>1":success[success["orig_cc"] > 1],
        "Connected CC=1": success[success["orig_cc"] == 1],
        "Self-loop heavy (self_loop_count>5)":
            success[success["orig_nodes"] > 0],  # will filter below
    }
    # Self-loop heavy: use manifest self_loop_count where available
    # (loaded separately below)
    for cat_name, sub_df in [
        ("<500 nodes",     success[success["orig_nodes"] < 500]),
        ("500-5000 nodes", success[(success["orig_nodes"] >= 500) & (success["orig_nodes"] < 5000)]),
        (">5000 nodes",    success[success["orig_nodes"] >= 5000]),
        ("Fragmented CC>1",success[success["orig_cc"] > 1]),
        ("Connected CC=1", success[success["orig_cc"] == 1]),
    ]:
        if len(sub_df) == 0:
            continue
        lines.extend(node_stats_block(sub_df["node_red_pct"].tolist(), cat_name))

    # ── J. Preservation metrics ───────────────────────────────────────────────
    sec("J. PRESERVATION METRICS")
    prot_violations = int((df_results["n_issues"] > 0).sum())
    # Count specific issue types
    cycle_dest = sum(
        1 for iss in df_results["issues"].fillna("")
        if "CYCLE_DESTROYED" in iss
    )
    prot_removed = sum(
        1 for iss in df_results["issues"].fillna("")
        if "PROTECTED_NODE_REMOVED" in iss
    )
    hash_changed_count = int(df_results["hash_changed"].sum())
    cc_changed_count   = int(df_results["cc_changed"].sum())
    prov_checked_total = int(df_results["prov_checked"].sum())
    prov_fail_total    = int(df_results["prov_failures"].sum())
    malformed_count    = sum(
        1 for iss in df_results["issues"].fillna("")
        if "MALFORMED_EDGE" in iss
    )
    det_fail_count     = sum(
        1 for iss in df_results["issues"].fillna("")
        if "DETERMINISM" in iss
    )
    struct_fail_count  = sum(
        1 for iss in df_results["issues"].fillna("")
        if "STRUCTURAL" in iss
    )

    lines.append(f"  Protected-node violations   : {prot_removed}")
    lines.append(f"  Cycle/SCC destroyed         : {cycle_dest}")
    lines.append(f"  CC count changes            : {cc_changed_count}")
    lines.append(f"  Provenance records checked  : {prov_checked_total:,}")
    lines.append(f"  Provenance failures         : {prov_fail_total}")
    lines.append(f"  Malformed edge references   : {malformed_count}")
    lines.append(f"  Structural validity failures: {struct_fail_count}")
    lines.append(f"  Determinism failures        : {det_fail_count}")
    lines.append(f"  Original hash changes       : {hash_changed_count}")
    lines.append(f"  CFGs with any issue         : {prot_violations}")

    # ── K. Failures ──────────────────────────────────────────────────────────
    if len(failed) > 0:
        sec("K. FAILED CFGs")
        for _, r in failed.iterrows():
            lines.append(f"  {r['filename']}")
            lines.append(f"    label={r['label']}  family={r['family']}  split={r['split']}")
            lines.append(f"    reason: {str(r['failure_reason'])[:200]}")
    else:
        sec("K. FAILED CFGs")
        lines.append("  NONE — all eligible CFGs processed successfully.")

    if len(skipped) > 0:
        sec("L. SKIPPED CFGs")
        for _, r in skipped.iterrows():
            lines.append(f"  {r['filename']}  reason: {r['failure_reason']}")

    lines.append("\n" + "=" * W)

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    import datetime

    # Safety check: do not overwrite protected reports
    for prot in PROTECTED_REPORTS:
        dest = os.path.join(REPORTS_DIR, prot)
        if os.path.exists(dest):
            pass   # protected reports are never written to; only listed for clarity

    for new_report in [REPORT_TXT, METRICS_CSV, VALIDATION_CSV]:
        bname = os.path.basename(new_report)
        if bname in PROTECTED_REPORTS:
            print(f"ERROR: would overwrite protected report {bname}. Aborting.")
            sys.exit(1)

    os.makedirs(REDUCED_DIR, exist_ok=True)
    os.makedirs(os.path.join(REDUCED_DIR, "benign"), exist_ok=True)
    os.makedirs(os.path.join(REDUCED_DIR, "malware"), exist_ok=True)
    os.makedirs(REPORTS_DIR, exist_ok=True)

    print("Loading manifest...")
    df_eligible = load_eligible(MANIFEST_PATH)
    n_eligible  = len(df_eligible)
    print(f"Eligible CFGs: {n_eligible}")

    results    = []
    t_start    = time.time()
    n_success  = 0
    n_failed   = 0
    n_skipped  = 0

    for i, (_, row) in enumerate(df_eligible.iterrows(), start=1):
        res = process_one(row, PROCESSED_DIR, REDUCED_DIR)
        results.append(res)

        if res["status"] == "success":
            n_success += 1
        elif res["status"] == "failed":
            n_failed  += 1
            print(f"  [FAIL] {res['filename']}: {str(res['failure_reason'])[:120]}")
        else:
            n_skipped += 1

        if i % PROGRESS_EVERY == 0 or i == n_eligible:
            elapsed = time.time() - t_start
            rate    = i / elapsed if elapsed > 0 else 0
            eta     = (n_eligible - i) / rate if rate > 0 else float("nan")
            eta_str = f"{eta:.0f}s" if eta == eta else "N/A"
            print(
                f"[{i:>5}/{n_eligible}]  "
                f"ok={n_success}  fail={n_failed}  skip={n_skipped}  "
                f"elapsed={elapsed:.0f}s  eta={eta_str}"
            )

    total_runtime = time.time() - t_start
    avg_per_cfg   = total_runtime / n_eligible if n_eligible else 0.0

    print(f"\nRun complete in {total_runtime:.1f}s ({total_runtime/60:.1f} min)")
    print(f"Success={n_success}  Failed={n_failed}  Skipped={n_skipped}")

    # ── Build DataFrames ──────────────────────────────────────────────────────
    df_results = pd.DataFrame(results)

    run_meta = {
        "timestamp":        datetime.datetime.now().isoformat(timespec="seconds"),
        "eligible":         n_eligible,
        "processed":        len(df_results),
        "total_runtime_s":  total_runtime,
        "avg_per_cfg_s":    avg_per_cfg,
    }

    # ── Write metrics CSV ─────────────────────────────────────────────────────
    metrics_cols = [
        "filename","label","family","split","status","failure_reason",
        "orig_nodes","red_nodes","node_red_abs","node_red_pct",
        "orig_edges","red_edges","edge_red_abs","edge_red_pct",
        "orig_cc","red_cc","cc_changed","zero_node","reused","runtime_s",
    ]
    df_results[[c for c in metrics_cols if c in df_results.columns]].to_csv(
        METRICS_CSV, index=False, encoding="utf-8"
    )
    print(f"Metrics CSV  : {METRICS_CSV}")

    # ── Write validation CSV ──────────────────────────────────────────────────
    val_cols = [
        "filename","label","family","split","status","failure_reason",
        "prov_checked","prov_failures","n_issues","cc_changed",
        "hash_changed","orig_hash","post_hash","issues",
    ]
    df_results[[c for c in val_cols if c in df_results.columns]].to_csv(
        VALIDATION_CSV, index=False, encoding="utf-8"
    )
    print(f"Validation CSV: {VALIDATION_CSV}")

    # ── Write text report ─────────────────────────────────────────────────────
    write_text_report(df_results, run_meta, REPORT_TXT)
    print(f"Report TXT   : {REPORT_TXT}")

    # ── Final summary to stdout ───────────────────────────────────────────────
    success = df_results[df_results["status"] == "success"]
    print("\n" + "=" * 60)
    print("FINAL SUMMARY")
    print("=" * 60)
    print(f"A. Eligible CFGs                : {n_eligible}")
    print(f"B. Processed                    : {len(df_results)}")
    print(f"C. Successful reductions        : {n_success}")
    print(f"D. Failed                       : {n_failed}")
    print(f"E. Skipped                      : {n_skipped}")

    if len(success):
        node_pcts = success["node_red_pct"].tolist()
        edge_pcts = success["edge_red_pct"].tolist()
        print(f"F. Total nodes before           : {int(success['orig_nodes'].sum()):,}")
        print(f"   Total nodes after            : {int(success['red_nodes'].sum()):,}")
        print(f"G. Mean node reduction          : {statistics.mean(node_pcts):.2f}%")
        print(f"   Median node reduction        : {statistics.median(node_pcts):.2f}%")
        print(f"   P25 node reduction           : {percentile(node_pcts, 25):.2f}%")
        print(f"   P75 node reduction           : {percentile(node_pcts, 75):.2f}%")
        print(f"   P95 node reduction           : {percentile(node_pcts, 95):.2f}%")
        print(f"H. Total edges before           : {int(success['orig_edges'].sum()):,}")
        print(f"   Total edges after            : {int(success['red_edges'].sum()):,}")
        print(f"I. Mean edge reduction          : {statistics.mean(edge_pcts):.2f}%")
        print(f"   Median edge reduction        : {statistics.median(edge_pcts):.2f}%")
        print(f"   P25 edge reduction           : {percentile(edge_pcts, 25):.2f}%")
        print(f"   P75 edge reduction           : {percentile(edge_pcts, 75):.2f}%")
        print(f"   P95 edge reduction           : {percentile(edge_pcts, 95):.2f}%")

    # Preservation
    prot_removed = sum(1 for iss in df_results["issues"].fillna("") if "PROTECTED_NODE_REMOVED" in iss)
    cycle_dest   = sum(1 for iss in df_results["issues"].fillna("") if "CYCLE_DESTROYED" in iss)
    prov_fail    = int(df_results["prov_failures"].sum())
    cc_changed   = int(df_results["cc_changed"].sum())
    hash_chng    = int(df_results["hash_changed"].sum())
    det_fail     = sum(1 for iss in df_results["issues"].fillna("") if "DETERMINISM" in iss)
    prov_total   = int(df_results["prov_checked"].sum())
    zero_total   = int(df_results["zero_node"].sum())

    print(f"J. Cycle violations             : {cycle_dest}")
    print(f"K. Protected-node violations    : {prot_removed}")
    print(f"L. Provenance failures          : {prov_fail} / {prov_total:,} checked")
    print(f"M. CC count changes             : {cc_changed}")
    print(f"N. Original hash changes        : {hash_chng}")
    print(f"O. Determinism failures         : {det_fail}")
    print(f"P. Zero-node CFGs               : {zero_total}")

    if len(success):
        print("\nQ. By class:")
        for lbl in ["benign","malware"]:
            sub = success[success["label"]==lbl]
            if len(sub):
                print(f"   {lbl:<10}: n={len(sub)}  mean={statistics.mean(sub['node_red_pct'].tolist()):.2f}%")
        print("\nR. By malware family:")
        for fam in ["Locker","Mediyes","Winwebsec","Zbot","Zeroaccess"]:
            sub = success[success["family"]==fam]
            if len(sub):
                print(f"   {fam:<12}: n={len(sub)}  mean={statistics.mean(sub['node_red_pct'].tolist()):.2f}%")
        print("\nS. By split:")
        for lbl in ["benign","malware"]:
            for sp in ["train","test"]:
                sub = success[(success["label"]==lbl)&(success["split"]==sp)]
                if len(sub):
                    print(f"   {lbl}_{sp:<10}: n={len(sub)}  mean={statistics.mean(sub['node_red_pct'].tolist()):.2f}%")

    print("=" * 60)

    # Abort with error code if any failures
    if n_failed > 0 or prot_removed > 0 or cycle_dest > 0 or prov_fail > 0:
        print("\nWARNING: run completed with failures. See reports for details.")
        sys.exit(1)
    else:
        print("\nAll checks PASSED. Full corpus reduction complete.")
        sys.exit(0)


if __name__ == "__main__":
    main()
