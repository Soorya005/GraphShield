"""
Download & Catalog New Independent Evaluation Dataset
======================================================
Downloads independent test samples across 24+ distinct malware families
(from open academic research archives: theZoo) and 10+ benign utilities.

Organizes into a separate directory:
  data/new_eval_dataset/
    ├── malware/                  (Quarantined samples & encrypted zips)
    ├── benign/                   (Clean modern utilities)
    ├── dataset_manifest.csv      (Complete index with SHA256, family, arch)
    └── README.md                 (Instructions for user testing)

Does NOT retrain models. Safe and isolated for independent testing.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import sys
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

try:
    import pefile
except ImportError:
    pefile = None

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TARGET_DIR = PROJECT_ROOT / "data" / "new_eval_dataset"
MALWARE_DIR = TARGET_DIR / "malware"
BENIGN_DIR = TARGET_DIR / "benign"
ARCHIVE_DIR = TARGET_DIR / "encrypted_archives"

for d in [TARGET_DIR, MALWARE_DIR, BENIGN_DIR, ARCHIVE_DIR]:
    d.mkdir(parents=True, exist_ok=True)


# ==============================================================================
# SAMPLE DEFINITIONS
# ==============================================================================

NEW_MALWARE_FAMILIES = [
    # Ransomware Families
    {"name": "Locky", "family": "Ransomware.Locky", "repo_folder": "Ransomware.Locky", "type": "Ransomware", "desc": "Locky cryptoworm (2016-2018)"},
    {"name": "Petya", "family": "Ransomware.Petya", "repo_folder": "Ransomware.Petya", "type": "Ransomware", "desc": "Petya MBR/filesystem overwriting ransomware"},
    {"name": "Petrwrap", "family": "Ransomware.Petrwrap", "repo_folder": "Ransomware.Petrwrap", "type": "Ransomware", "desc": "Petrwrap / NotPetya global campaign strain"},
    {"name": "Cryptowall", "family": "Ransomware.Cryptowall", "repo_folder": "Ransomware.Cryptowall", "type": "Ransomware", "desc": "CryptoWall v3/v4 evasive ransomware"},
    {"name": "Hive", "family": "Ransomware.Hive", "repo_folder": "Ransomware.Hive", "type": "Ransomware", "desc": "Hive RaaS high-impact enterprise ransomware"},
    {"name": "Satana", "family": "Ransomware.Satana", "repo_folder": "Ransomware.Satana", "type": "Ransomware", "desc": "Satana dual-stage MBR and user-file encryptor"},
    {"name": "Thanos", "family": "Ransomware.Thanos", "repo_folder": "Ransomware.Thanos", "type": "Ransomware", "desc": "Thanos ransomware builder / Hakbit strain"},
    {"name": "Mamba", "family": "Ransomware.Mamba", "repo_folder": "Ransomware.Mamba", "type": "Ransomware", "desc": "Mamba / HDDCryptor full disk encryptor"},
    {"name": "XData", "family": "Ransomware.XData", "repo_folder": "Ransomware.XData", "type": "Ransomware", "desc": "XData fast-spreading ransomware variant"},
    {"name": "Matsnu", "family": "Ransomware.Matsnu", "repo_folder": "Ransomware.Matsnu", "type": "Ransomware", "desc": "Matsnu extortion cryptor"},
    {"name": "Vipasana", "family": "Ransomware.Vipasana", "repo_folder": "Ransomware.Vipasana", "type": "Ransomware", "desc": "Vipasana user-directory cryptor"},
    {"name": "Rex", "family": "Ransomware.Rex", "repo_folder": "Ransomware.Rex", "type": "Ransomware", "desc": "Rex p2p spreading ransomware bot"},
    {"name": "CryptoLocker_10Sep2013", "family": "Ransomware.CryptoLocker", "repo_folder": "CryptoLocker_10Sep2013", "type": "Ransomware", "desc": "Original Gameover Zeus CryptoLocker payload"},

    # Trojans, Backdoors, & Worms
    {"name": "Regin", "family": "Trojan.Regin", "repo_folder": "Trojan.Regin", "type": "APT / Espionage", "desc": "Sophisticated modular cyber-espionage platform"},
    {"name": "Sinowal", "family": "Trojan.Sinowal", "repo_folder": "Trojan.Sinowal", "type": "Bootkit / Trojan", "desc": "Torpig / Mebroot bootkit and banking stealer"},
    {"name": "Asprox", "family": "Trojan.Asprox", "repo_folder": "Trojan.Asprox", "type": "Botnet / Dropper", "desc": "Asprox SQL injection & spam botnet dropper"},
    {"name": "Shylock_Skype", "family": "Trojan.Shylock", "repo_folder": "Trojan.Shylock.Skype", "type": "Banking Trojan", "desc": "Shylock man-in-the-browser financial trojan"},
    {"name": "Duqu_Stuxnet", "family": "Trojan.Duqu", "repo_folder": "TrojanWin32.Duqu.Stuxnet", "type": "APT Platform", "desc": "Duqu information-stealing framework"},
    {"name": "GreenBug_x64", "family": "Trojan.GreenBug", "repo_folder": "Win64.Trojan.GreenBug", "type": "Backdoor", "desc": "GreenBug 64-bit target backdoor"},
    {"name": "Conficker_Kido", "family": "NetWorm.Conficker", "repo_folder": "Net-Worm.Win32.Kido", "type": "Network Worm", "desc": "Conficker / Kido MS08-067 worm"},
    {"name": "Dyreza", "family": "Trojan.Dyre", "repo_folder": "Dyre", "type": "Banking Trojan", "desc": "Dyreza SSL-stripping banking trojan"},
    {"name": "BlackEnergy2", "family": "Trojan.BlackEnergy", "repo_folder": "BlackEnergy2.1", "type": "ICS / SCADA Dropper", "desc": "BlackEnergy critical infrastructure malware"},
    {"name": "Taleret_Dropper", "family": "Dropper.Taleret", "repo_folder": "Dropper.Taleret", "type": "Dropper", "desc": "Multi-stage payload dropper"},
    {"name": "Stabuniq", "family": "Trojan.Stabuniq", "repo_folder": "Trojan.Stabuniq", "type": "Banking Trojan", "desc": "Stabuniq / Murofet financial trojan"},
    {"name": "Tapaoux", "family": "Trojan.Tapaoux", "repo_folder": "Trojan.Tapaoux", "type": "Trojan", "desc": "Tapaoux backdoor injector"},
]

NEW_BENIGN_APPS = [
    {
        "name": "procdump.exe",
        "url": "https://download.sysinternals.com/files/Procdump.zip",
        "zip_target": "procdump.exe",
        "category": "Sysinternals Utility",
        "desc": "Process Dump crash monitor and dump generator",
    },
    {
        "name": "whois.exe",
        "url": "https://download.sysinternals.com/files/WhoIs.zip",
        "zip_target": "whois.exe",
        "category": "Sysinternals Utility",
        "desc": "Internet domain and IP WHOIS lookup utility",
    },
    {
        "name": "livekd.exe",
        "url": "https://download.sysinternals.com/files/LiveKD.zip",
        "zip_target": "livekd.exe",
        "category": "Sysinternals Utility",
        "desc": "Live kernel debugger utility",
    },
    {
        "name": "ru.exe",
        "url": "https://download.sysinternals.com/files/RegistryUsage.zip",
        "zip_target": "ru.exe",
        "category": "Sysinternals Utility",
        "desc": "Registry space usage analyzer",
    },
    {
        "name": "du.exe",
        "url": "https://download.sysinternals.com/files/DU.zip",
        "zip_target": "du.exe",
        "category": "Sysinternals Utility",
        "desc": "Disk usage reporting tool",
    },
    {
        "name": "coreinfo.exe",
        "url": "https://download.sysinternals.com/files/Coreinfo.zip",
        "zip_target": "Coreinfo.exe",
        "category": "Sysinternals Utility",
        "desc": "CPU and cache memory topology inspector",
    },
    {
        "name": "sync.exe",
        "url": "https://download.sysinternals.com/files/Sync.zip",
        "zip_target": "sync.exe",
        "category": "Sysinternals Utility",
        "desc": "File system disk cache flush tool",
    },
    {
        "name": "pipelist.exe",
        "url": "https://download.sysinternals.com/files/PipeList.zip",
        "zip_target": "pipelist.exe",
        "category": "Sysinternals Utility",
        "desc": "Named pipes listing tool",
    },
    {
        "name": "movefile.exe",
        "url": "https://download.sysinternals.com/files/PendMoves.zip",
        "zip_target": "movefile.exe",
        "category": "Sysinternals Utility",
        "desc": "Pending file rename and move scheduling utility",
    },
    {
        "name": "accesschk.exe",
        "url": "https://download.sysinternals.com/files/AccessChk.zip",
        "zip_target": "accesschk.exe",
        "category": "Sysinternals Utility",
        "desc": "Security ACL and effective access verification tool",
    },
    {
        "name": "busybox.exe",
        "url": "https://frippery.org/files/busybox/busybox.exe",
        "zip_target": None,
        "category": "Standalone Utility",
        "desc": "BusyBox multi-call standalone executable for Windows (w32)",
    },
    {
        "name": "jq.exe",
        "url": "https://github.com/jqlang/jq/releases/download/jq-1.7.1/jq-windows-amd64.exe",
        "zip_target": None,
        "category": "Developer Tool",
        "desc": "Lightweight command-line JSON processor (AMD64)",
    },
]


def inspect_pe_metadata(file_bytes: bytes) -> Dict[str, Any]:
    """Extract PE headers, architecture, and .NET flags from raw bytes."""
    meta = {
        "is_pe": False,
        "architecture": "unknown",
        "is_dotnet": False,
        "subsystem": "unknown",
        "sections_count": 0,
    }
    if not file_bytes.startswith(b"MZ"):
        return meta

    meta["is_pe"] = True
    if pefile is None:
        return meta

    try:
        pe = pefile.PE(data=file_bytes, fast_load=True)
        meta["sections_count"] = len(pe.sections)
        machine = pe.FILE_HEADER.Machine
        if machine == 0x14C:
            meta["architecture"] = "x86"
        elif machine == 0x8664:
            meta["architecture"] = "x64"
        elif machine == 0xAA64:
            meta["architecture"] = "arm64"
        else:
            meta["architecture"] = f"machine_0x{machine:04x}"

        # Subsystem
        sub = getattr(pe.OPTIONAL_HEADER, "Subsystem", 0)
        meta["subsystem"] = "GUI" if sub == 2 else "CLI" if sub == 3 else f"sub_{sub}"

        # .NET Check
        if hasattr(pe, "OPTIONAL_HEADER") and hasattr(pe.OPTIONAL_HEADER, "DATA_DIRECTORY"):
            if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 14:
                com_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
                if com_dir.VirtualAddress != 0 and com_dir.Size != 0:
                    meta["is_dotnet"] = True
        pe.close()
    except Exception:
        pass

    return meta


# ==============================================================================
# DOWNLOAD WORKFLOWS
# ==============================================================================

def download_malware_sample(sample_def: Dict[str, str]) -> Optional[Dict[str, Any]]:
    name = sample_def["name"]
    folder = sample_def["repo_folder"]
    url = f"https://raw.githubusercontent.com/ytisf/theZoo/master/malware/Binaries/{folder}/{folder}.zip"

    # Destination paths
    zip_dest = ARCHIVE_DIR / f"{name}.zip"
    bin_dest = MALWARE_DIR / f"{name}.bin"
    exe_dest = MALWARE_DIR / f"{name}.exe"

    file_bytes = None

    if exe_dest.exists() and exe_dest.stat().st_size > 0:
        print(f"  [cached] Malware {name}.exe already downloaded.")
        file_bytes = exe_dest.read_bytes()
    else:
        print(f"  [fetching] {name} from {url}...")
        try:
            resp = requests.get(url, timeout=45)
            if resp.status_code != 200:
                print(f"    -> FAILED: HTTP {resp.status_code}")
                return None

            zip_dest.write_bytes(resp.content)

            with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
                # Find target member
                members = [m for m in zf.namelist() if not m.endswith("/")]
                target_member = None
                for m in members:
                    if m.lower().endswith((".exe", ".bin")):
                        target_member = m
                        break
                if target_member is None and members:
                    target_member = members[0]

                if target_member:
                    file_bytes = zf.read(target_member, pwd=b"infected")
                    # Save both as .exe (for PE parsing/inference) and .bin
                    exe_dest.write_bytes(file_bytes)
                    bin_dest.write_bytes(file_bytes)
                    print(f"    -> Extracted {target_member} ({len(file_bytes):,} bytes)")
                else:
                    print("    -> No binary member found in zip")
                    return None
        except Exception as exc:
            print(f"    -> Download error: {exc}")
            return None

    if file_bytes is None:
        return None

    sha256 = hashlib.sha256(file_bytes).hexdigest()
    pe_meta = inspect_pe_metadata(file_bytes)

    return {
        "sample_id": f"malware_{name.lower()}",
        "filename": f"{name}.exe",
        "relative_path": f"malware/{name}.exe",
        "category": "Malware",
        "family": sample_def["family"],
        "threat_type": sample_def["type"],
        "description": sample_def["desc"],
        "ground_truth_label": 1,
        "ground_truth_class": "MALWARE",
        "file_size_bytes": len(file_bytes),
        "sha256": sha256,
        "is_pe": pe_meta["is_pe"],
        "architecture": pe_meta["architecture"],
        "is_dotnet": pe_meta["is_dotnet"],
        "source": "theZoo Academic Archive",
        "source_url": url,
    }


def download_benign_sample(sample_def: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    name = sample_def["name"]
    url = sample_def["url"]
    dest_exe = BENIGN_DIR / name

    file_bytes = None

    if dest_exe.exists() and dest_exe.stat().st_size > 0:
        print(f"  [cached] Benign {name} already downloaded.")
        file_bytes = dest_exe.read_bytes()
    else:
        print(f"  [fetching] {name} from {url}...")
        try:
            resp = requests.get(url, timeout=45)
            if resp.status_code != 200:
                print(f"    -> FAILED: HTTP {resp.status_code}")
                return None

            if sample_def.get("zip_target"):
                # Handle zip member extraction
                with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
                    target_name = None
                    pat = sample_def["zip_target"].lower()
                    for m in zf.namelist():
                        if pat in m.lower():
                            target_name = m
                            break
                    if target_name is None:
                        for m in zf.namelist():
                            if m.lower().endswith(".exe"):
                                target_name = m
                                break
                    if target_name:
                        file_bytes = zf.read(target_name)
                        dest_exe.write_bytes(file_bytes)
                        print(f"    -> Extracted {target_name} ({len(file_bytes):,} bytes)")
                    else:
                        print("    -> No matching exe in zip")
                        return None
            else:
                # Direct executable binary
                file_bytes = resp.content
                dest_exe.write_bytes(file_bytes)
                print(f"    -> Downloaded standalone binary ({len(file_bytes):,} bytes)")

        except Exception as exc:
            print(f"    -> Download error: {exc}")
            return None

    if file_bytes is None:
        return None

    sha256 = hashlib.sha256(file_bytes).hexdigest()
    pe_meta = inspect_pe_metadata(file_bytes)

    return {
        "sample_id": f"benign_{name.replace('.exe', '').lower()}",
        "filename": name,
        "relative_path": f"benign/{name}",
        "category": "Benign",
        "family": "CleanUtility",
        "threat_type": sample_def["category"],
        "description": sample_def["desc"],
        "ground_truth_label": 0,
        "ground_truth_class": "BENIGN",
        "file_size_bytes": len(file_bytes),
        "sha256": sha256,
        "is_pe": pe_meta["is_pe"],
        "architecture": pe_meta["architecture"],
        "is_dotnet": pe_meta["is_dotnet"],
        "source": "Official Distribution",
        "source_url": url,
    }


def write_dataset_readme(records: List[Dict[str, Any]]):
    """Write markdown documentation for testing the new dataset."""
    readme_path = TARGET_DIR / "README.md"
    n_mal = sum(1 for r in records if r["category"] == "Malware")
    n_ben = sum(1 for r in records if r["category"] == "Benign")

    content = f"""# Independent Evaluation Dataset (New Families & Applications)
## Fresh Test Cohort for GraphShield Detection Testing

This folder contains an **independent, held-out evaluation dataset** curated to test GraphShield against:
1. **Unseen Zero-Day Malware Families** (Ransomware, Banking Trojans, APT Platforms, Network Worms).
2. **Modern Benign Windows Applications & Sysinternals Utilities** (Testing for False Positives).

### Dataset Summary
- **Total Samples Collected:** {len(records)}
- **Malware Samples:** {n_mal} distinct historical & contemporary threat families
- **Benign Samples:** {n_ben} clean Windows system & developer tools
- **Master Manifest:** [`dataset_manifest.csv`](file:///c:/Users/SOORYA/projects/major%20project/malware/data/new_eval_dataset/dataset_manifest.csv)

---

### Folder Structure
```
data/new_eval_dataset/
  ├── malware/                    # Extracted raw binaries (.exe & .bin)
  ├── benign/                     # Clean Windows executables (.exe)
  ├── encrypted_archives/         # Password-protected zips (pwd: "infected")
  ├── dataset_manifest.csv        # Complete metadata index with SHA256 & ground truth
  └── README.md                   # This documentation
```

---

### Malware Families Included ({n_mal} Families)
| Name | Family | Threat Type | Architecture | Description |
| :--- | :--- | :--- | :---: | :--- |
"""
    for r in records:
        if r["category"] == "Malware":
            content += f"| **{r['filename']}** | `{r['family']}` | {r['threat_type']} | `{r['architecture']}` | {r['description']} |\n"

    content += f"""
---

### Clean Benign Applications ({n_ben} Binaries)
| Name | Category | Architecture | Description |
| :--- | :--- | :---: | :--- |
"""
    for r in records:
        if r["category"] == "Benign":
            content += f"| **{r['filename']}** | {r['threat_type']} | `{r['architecture']}` | {r['description']} |\n"

    content += """
---

### How to Test This Dataset with GraphShield

#### Option A: Interactive Web UI (Visual Inspection)
1. Ensure the web server is running:
   ```powershell
   .venv\\Scripts\\python.exe -m uvicorn src.web.app:app --port 8000
   ```
2. Open `http://127.0.0.1:8000/` in your browser.
3. Drag & drop any executable from `data/new_eval_dataset/malware/` or `data/new_eval_dataset/benign/` into the upload zone.
4. Click **Run GraphShield Analysis** to see the calibrated prediction, abstention status, and graph telemetry.

#### Option B: Automated Batch Evaluation Script
Run the automated batch test script:
```powershell
.venv\\Scripts\\python.exe scripts/test_new_dataset.py
```
This will evaluate all samples across both Original and Reduced arms, calculate accuracy, precision, and recall on the new cohort, and generate `outputs/new_dataset_evaluation_report.csv`.
"""
    with open(readme_path, "w", encoding="utf-8") as fh:
        fh.write(content)
    print(f"Created: {readme_path}")


def main():
    print("=" * 75)
    print("DOWNLOADING INDEPENDENT EVALUATION DATASET (NEW FAMILIES)")
    print(f"Target Directory: {TARGET_DIR}")
    print("=" * 75)

    all_records = []

    print("\n--- 1. Downloading 24+ New Malware Families (theZoo Academic Archive) ---")
    for sample in NEW_MALWARE_FAMILIES:
        rec = download_malware_sample(sample)
        if rec:
            all_records.append(rec)
        time.sleep(0.3)

    print("\n--- 2. Downloading 10+ Modern Clean Benign Binaries ---")
    for sample in NEW_BENIGN_APPS:
        rec = download_benign_sample(sample)
        if rec:
            all_records.append(rec)
        time.sleep(0.3)

    print("\n--- 3. Compiling Dataset Manifest & Documentation ---")
    manifest_path = TARGET_DIR / "dataset_manifest.csv"
    if all_records:
        keys = list(all_records[0].keys())
        with open(manifest_path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=keys)
            writer.writeheader()
            writer.writerows(all_records)
        print(f"Created Manifest: {manifest_path} ({len(all_records)} samples cataloged)")

        write_dataset_readme(all_records)

    n_mal = sum(1 for r in all_records if r["category"] == "Malware")
    n_ben = sum(1 for r in all_records if r["category"] == "Benign")
    print("\n" + "=" * 75)
    print(f"DOWNLOAD COMPLETE! Total: {len(all_records)} samples ({n_mal} malware, {n_ben} benign)")
    print(f"Folder: {TARGET_DIR}")
    print("=" * 75)


if __name__ == "__main__":
    main()
