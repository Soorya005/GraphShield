"""
Amendment 1: Fix manifest `architecture` column from PE Machine field.

stage1_pilot_builder.py:73 mapped anything != 0x8664 to 'x86', mislabeling ARM64,
Thumb2, etc. as x86. This script replaces architecture from the PE audit cache
(which read the actual PE Machine header) for every row whose sha256 appears there.

Mapping:
  0x14c  -> x86
  0x8664 -> x64
  other  -> ABSTAIN_UNSUPPORTED_ARCH

Rows not in the audit cache (CFGs already extracted) are left untouched;
angr loaded them successfully, so their arch is effectively confirmed.
"""

import json
import shutil
from pathlib import Path
from datetime import datetime

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "data_v3/manifests/dataset_manifest.csv"
AUDIT_PATH = ROOT / "data_v3/manifests/pe_audit_cache.json"

MACHINE_MAP = {
    "0x14c": "x86",
    "0x8664": "x64",
}


def main():
    df = pd.read_csv(MANIFEST_PATH)
    audit: dict = json.loads(AUDIT_PATH.read_text())

    # Build sha256 -> corrected_arch from cache
    corrected: dict[str, str] = {}
    for sha, entry in audit.items():
        machine = entry.get("machine", "")
        corrected[sha] = MACHINE_MAP.get(machine, "ABSTAIN_UNSUPPORTED_ARCH")

    # Apply corrections only to rows in the audit cache
    before = df["architecture"].value_counts().to_dict()
    mask = df["sha256"].isin(corrected)
    df.loc[mask, "architecture"] = df.loc[mask, "sha256"].map(corrected)
    after = df["architecture"].value_counts().to_dict()

    # Backup original
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup = MANIFEST_PATH.with_suffix(f".bak_{ts}.csv")
    shutil.copy(MANIFEST_PATH, backup)
    print(f"Backup: {backup.name}")

    df.to_csv(MANIFEST_PATH, index=False)
    print("Saved updated manifest.\n")

    # --- Summary ---
    print("=== Architecture distribution BEFORE fix ===")
    for k, v in sorted(before.items(), key=lambda x: -x[1]):
        print(f"  {k:30s}: {v:5d}")

    print("\n=== Architecture distribution AFTER fix ===")
    for k, v in sorted(after.items(), key=lambda x: -x[1]):
        print(f"  {k:30s}: {v:5d}")

    changed = (df.loc[mask, "architecture"] != pd.read_csv(backup)[df.index[mask]]["architecture"] if False else None)
    n_updated = mask.sum()
    print(f"\nRows updated from cache: {n_updated} / {len(df)}")
    print(f"Rows not in cache (left unchanged): {len(df) - n_updated}")

    # --- Cross-tab: arch x label x extracted status ---
    cfgs_dir = ROOT / "data_v3/processed/cfgs_pcc"
    extracted = {p.stem for p in cfgs_dir.glob("*.json")}
    df["extracted"] = df["sha256"].isin(extracted)

    print("\n=== Arch x Label x Extracted cross-tab ===")
    ct = df.groupby(["architecture", "label", "extracted"]).size().reset_index(name="n")
    ct["label_str"] = ct["label"].map({0: "benign", 1: "malware"})
    ct["extracted_str"] = ct["extracted"].map({True: "extracted", False: "missing"})
    for _, row in ct.sort_values(["architecture", "label_str", "extracted_str"]).iterrows():
        print(f"  arch={row['architecture']:30s} | {row['label_str']:7s} | {row['extracted_str']:9s} : {row['n']:5d}")

    # --- Arch-only baseline floor ---
    # Rule: predict malware if x86; predict benign if x64 (or anything else)
    df["arch_pred"] = (df["architecture"] == "x86").astype(int)
    correct = (df["arch_pred"] == df["label"]).sum()
    total = len(df)
    print(f"\n=== Arch-only baseline (x86=malware, else=benign) ===")
    print(f"  Accuracy on full manifest: {correct}/{total} = {correct/total:.3f}")

    # Only extracted rows
    df_ext = df[df["extracted"]]
    correct_ext = (df_ext["arch_pred"] == df_ext["label"]).sum()
    print(f"  Accuracy on extracted only: {correct_ext}/{len(df_ext)} = {correct_ext/len(df_ext):.3f}")

    # --- ABSTAIN_UNSUPPORTED_ARCH count ---
    n_abstain = (df["architecture"] == "ABSTAIN_UNSUPPORTED_ARCH").sum()
    print(f"\n  ABSTAIN_UNSUPPORTED_ARCH rows: {n_abstain}")
    if n_abstain:
        print(df[df["architecture"] == "ABSTAIN_UNSUPPORTED_ARCH"][["sha256", "label", "family", "file_size"]].head(10).to_string(index=False))


if __name__ == "__main__":
    main()
