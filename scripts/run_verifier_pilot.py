"""
GraphShield Phase 3 Prep — Run verifier against the 20-sample pilot.
Uses verify_reduction() from src/cfg/verifier.py on the same 20 samples
used in the Phase 2 pilot, producing per-sample verification results.
"""

import os
import sys
import json
import hashlib
import pandas as pd

sys.path.insert(0, "src/cfg")
from reducer  import compress_cfg
from verifier import verify_reduction

manifest_path = r"data/processed/manifest.csv"
processed_dir = r"data/processed"
report_path   = r"data/reports/phase3_verifier_pilot.txt"

os.makedirs("data/reports", exist_ok=True)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ── same 20 pilot samples ─────────────────────────────────────────────────────
df_manifest = pd.read_csv(manifest_path)
success = df_manifest[df_manifest["status"] == "success"]
benign  = success[success["label"] == 0]
malware = success[success["label"] == 1]

high_dens_name = "3ced80d540461a1c6cc7cd2390d75ddd2814f682.exe"
benign_samples  = benign.sample(n=10, random_state=42)
malware_pool    = malware[malware["filename"] != high_dens_name].sample(n=9, random_state=42)
high_dens_row   = malware[malware["filename"] == high_dens_name]
malware_samples = (pd.concat([malware_pool, high_dens_row])
                   if len(high_dens_row) else malware.sample(n=10, random_state=42))
pilot = pd.concat([benign_samples, malware_samples]).reset_index(drop=True)

rows  = []
lines = []
lines.append("=" * 80)
lines.append("  GRAPHSHIELD PHASE 3 PREP — VERIFIER PILOT RUN (20 SAMPLES)")
lines.append("=" * 80)

total_prov_checked  = 0
total_prov_failures = 0
total_issues        = 0
fail_samples        = []

for _, row in pilot.iterrows():
    fname  = row["filename"]
    label  = row["label"]
    folder = "benign" if label == 0 else "malware"
    stem   = os.path.splitext(fname)[0]
    jpath  = os.path.join(processed_dir, folder, f"{stem}_cfg.json")

    if not os.path.exists(jpath):
        rows.append({"filename": fname, "status": "FILE_NOT_FOUND"})
        continue

    pre_hash = sha256_file(jpath)
    with open(jpath, "r", encoding="utf-8") as f:
        orig_cfg = json.load(f)
    post_hash = sha256_file(jpath)

    if pre_hash != post_hash:
        rows.append({"filename": fname, "status": "HASH_CHANGED_ON_READ"})
        fail_samples.append(fname)
        continue

    red_cfg = compress_cfg(orig_cfg)

    post_reduce_hash = sha256_file(jpath)
    if pre_hash != post_reduce_hash:
        rows.append({"filename": fname, "status": "HASH_CHANGED_AFTER_REDUCE"})
        fail_samples.append(fname)
        continue

    result = verify_reduction(orig_cfg, red_cfg)

    total_prov_checked  += result.stats.get("prov_checked", 0)
    total_prov_failures += result.stats.get("prov_failures", 0)
    n_issues = len(result.issues)
    total_issues += n_issues

    if not result.ok:
        fail_samples.append(fname)

    rows.append({
        "filename":      fname,
        "label":         "benign" if label == 0 else "malware",
        "orig_nodes":    result.stats["orig_nodes"],
        "red_nodes":     result.stats["red_nodes"],
        "orig_edges":    result.stats["orig_edges"],
        "red_edges":     result.stats["red_edges"],
        "orig_cc":       result.stats["orig_cc"],
        "red_cc":        result.stats["red_cc"],
        "prov_checked":  result.stats.get("prov_checked", 0),
        "prov_failures": result.stats.get("prov_failures", 0),
        "n_issues":      n_issues,
        "ok":            result.ok,
        "issues":        "; ".join(result.issues) if result.issues else "",
    })

df = pd.DataFrame(rows)

# ── summary ──────────────────────────────────────────────────────────────────
lines.append(f"\nSamples processed : {len(df)}")
lines.append(f"Passed            : {df['ok'].sum() if 'ok' in df.columns else 'N/A'}")
lines.append(f"Failed            : {(~df['ok']).sum() if 'ok' in df.columns else 'N/A'}")
lines.append(f"Total provenance records checked : {total_prov_checked}")
lines.append(f"Total provenance failures        : {total_prov_failures}")
lines.append(f"Total issues                     : {total_issues}")

lines.append("\nPER-SAMPLE RESULTS")
lines.append("-" * 80)
lines.append(f"{'Filename':<42} {'Lbl':<7} {'OrigN':>6} {'RedN':>6} "
             f"{'CC':>3} {'Prov':>5} {'Fail':>4} {'OK':<5} Issues")
lines.append("-" * 80)
for _, r in df.iterrows():
    if "orig_nodes" not in r or pd.isna(r.get("orig_nodes")):
        lines.append(f"{r['filename'][:42]:<42}  {r.get('status','?')}")
        continue
    fname_t = r["filename"][:40] + ".." if len(r["filename"]) > 42 else r["filename"]
    ok_str  = "PASS" if r["ok"] else "FAIL"
    lines.append(
        f"{fname_t:<42} {r['label']:<7} {int(r['orig_nodes']):>6} {int(r['red_nodes']):>6} "
        f"{int(r['orig_cc']):>3} {int(r['prov_checked']):>5} {int(r['prov_failures']):>4} "
        f"{ok_str:<5} {r['issues'][:60]}"
    )

lines.append("")
if fail_samples:
    lines.append("FAILED SAMPLES:")
    for fs in fail_samples:
        lines.append(f"  !! {fs}")
else:
    lines.append("ALL 20 SAMPLES PASSED VERIFIER — no issues found.")

lines.append("\n" + "=" * 80)
report = "\n".join(lines)
print(report)

with open(report_path, "w", encoding="utf-8") as f:
    f.write(report)
print(f"\nReport saved to {report_path}")
