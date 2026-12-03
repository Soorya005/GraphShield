"""Download official 7-Zip, Notepad++, and VLC releases inside WSL2 ext4,
verify SHA-256 checksums, unpack without executing any PE, and score live
through WebAnalysisPipeline(arm="reduced").
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

WIN_OUT_DIR = Path("/mnt/c/Users/SOORYA/projects/major project/malware/outputs_v2")
WORK_DIR = Path.home() / "demo_downloads_v3"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def fetch_text(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "GraphShield-Research/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", errors="replace")


def download_file(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "GraphShield-Research/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as out:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)


def parse_sha256_text(text: str, target_name: str) -> str:
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line)
        if m and Path(m.group(2).strip()).name == target_name:
            return m.group(1).lower()
    m = re.search(r"\b([0-9a-fA-F]{64})\b", text)
    if m:
        return m.group(1).lower()
    raise RuntimeError(f"Could not parse SHA-256 for {target_name} from:\n{text[:300]}")


def verify_and_download(name: str, url: str, expected_sha: str, dest: Path) -> str:
    if dest.exists() and sha256_file(dest) == expected_sha:
        print(f"[reuse] {name}: SHA-256 verified ({expected_sha})")
        return expected_sha
    print(f"[download] {name} <- {url}")
    download_file(url, dest)
    actual = sha256_file(dest)
    if actual != expected_sha:
        raise RuntimeError(f"SHA-256 mismatch for {name}: expected {expected_sha}, got {actual}")
    print(f"[verified] {name}: {actual}")
    return actual


def prepare_official_apps() -> tuple[list[dict], dict]:
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    provenance: dict = {}

    # 1. 7-Zip (official ip7z/7zip latest release)
    rel_7z = json.loads(fetch_text("https://api.github.com/repos/ip7z/7zip/releases/latest"))
    tag_7z = rel_7z["tag_name"]
    assets_7z = {a["name"]: a for a in rel_7z["assets"]}
    linux_asset = next(a for n, a in assets_7z.items() if n.endswith("-linux-x64.tar.xz"))
    win_asset = next(a for n, a in assets_7z.items() if re.match(r"^7z\d+-x64\.exe$", n))

    linux_sha_exp = linux_asset["digest"].split(":", 1)[-1].lower()
    win_sha_exp = win_asset["digest"].split(":", 1)[-1].lower()

    linux_tar = WORK_DIR / linux_asset["name"]
    win_exe = WORK_DIR / win_asset["name"]
    verify_and_download(linux_asset["name"], linux_asset["browser_download_url"], linux_sha_exp, linux_tar)
    verify_and_download(win_asset["name"], win_asset["browser_download_url"], win_sha_exp, win_exe)

    tools_dir = WORK_DIR / "7zip_tool"
    tools_dir.mkdir(exist_ok=True)
    with tarfile.open(linux_tar, "r:xz") as tf:
        tf.extract("7zz", path=tools_dir, filter="data")
    sevenzz = tools_dir / "7zz"
    os.chmod(sevenzz, 0o755)

    unpack_7z = WORK_DIR / "7zip_unpacked"
    if not (unpack_7z / "7zFM.exe").exists():
        unpack_7z.mkdir(exist_ok=True)
        proc = subprocess.run(
            [str(sevenzz), "x", f"-o{unpack_7z}", "-y", str(win_exe)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"7zz unpack failed: {proc.stderr or proc.stdout}")

    provenance["7-Zip"] = {
        "release": tag_7z,
        "archive": win_asset["name"],
        "url": win_asset["browser_download_url"],
        "archive_sha256": win_sha_exp,
        "sha256_source": "GitHub releases API asset digest (ip7z/7zip)",
    }

    # 2. Notepad++ (official notepad-plus-plus latest release)
    rel_npp = json.loads(fetch_text("https://api.github.com/repos/notepad-plus-plus/notepad-plus-plus/releases/latest"))
    tag_npp = rel_npp["tag_name"]
    assets_npp = {a["name"]: a for a in rel_npp["assets"]}
    npp_zip_asset = next(a for n, a in assets_npp.items() if n.endswith(".portable.x64.zip"))
    npp_sha_asset = next(a for n, a in assets_npp.items() if n.endswith(".checksums.sha256"))

    npp_sha_text = fetch_text(npp_sha_asset["browser_download_url"])
    npp_sha_exp = parse_sha256_text(npp_sha_text, npp_zip_asset["name"])
    npp_api_sha = npp_zip_asset["digest"].split(":", 1)[-1].lower()
    if npp_sha_exp != npp_api_sha:
        raise RuntimeError(f"Notepad++ checksum disagreement: file={npp_sha_exp}, api={npp_api_sha}")

    npp_zip = WORK_DIR / npp_zip_asset["name"]
    verify_and_download(npp_zip_asset["name"], npp_zip_asset["browser_download_url"], npp_sha_exp, npp_zip)

    unpack_npp = WORK_DIR / "npp_unpacked"
    if not (unpack_npp / "notepad++.exe").exists():
        unpack_npp.mkdir(exist_ok=True)
        with zipfile.ZipFile(npp_zip, "r") as zf:
            zf.extractall(unpack_npp)

    provenance["Notepad++"] = {
        "release": tag_npp,
        "archive": npp_zip_asset["name"],
        "url": npp_zip_asset["browser_download_url"],
        "archive_sha256": npp_sha_exp,
        "sha256_source": f"{npp_sha_asset['name']} + GitHub releases API asset digest",
    }

    # 3. VLC (official get.videolan.org/vlc)
    vlc_index = fetch_text("https://get.videolan.org/vlc/")
    vers = re.findall(r'href="([0-9]+\.[0-9]+\.[0-9]+)/"', vlc_index)
    latest_vlc = sorted(vers, key=lambda v: [int(x) for x in v.split(".")])[-1]
    vlc_base = f"https://get.videolan.org/vlc/{latest_vlc}/win64/"
    vlc_win64_html = fetch_text(vlc_base)
    vlc_zip_name = next(
        m for m in re.findall(r'href="(vlc-[^"]*win64\.zip)"', vlc_win64_html)
    )
    vlc_sha_text = fetch_text(vlc_base + vlc_zip_name + ".sha256")
    vlc_sha_exp = parse_sha256_text(vlc_sha_text, vlc_zip_name)

    vlc_zip = WORK_DIR / vlc_zip_name
    verify_and_download(vlc_zip_name, vlc_base + vlc_zip_name, vlc_sha_exp, vlc_zip)

    unpack_vlc = WORK_DIR / "vlc_unpacked"
    vlc_exe_hits = list(unpack_vlc.rglob("vlc.exe")) if unpack_vlc.exists() else []
    if not vlc_exe_hits:
        unpack_vlc.mkdir(exist_ok=True)
        with zipfile.ZipFile(vlc_zip, "r") as zf:
            zf.extractall(unpack_vlc)
        vlc_exe_hits = list(unpack_vlc.rglob("vlc.exe"))

    provenance["VLC"] = {
        "release": latest_vlc,
        "archive": vlc_zip_name,
        "url": vlc_base + vlc_zip_name,
        "archive_sha256": vlc_sha_exp,
        "sha256_source": vlc_base + vlc_zip_name + ".sha256",
    }

    targets = [
        {"app": "7-Zip", "release": tag_7z, "role": "GUI", "path": unpack_7z / "7zFM.exe"},
        {"app": "7-Zip", "release": tag_7z, "role": "CLI", "path": unpack_7z / "7z.exe"},
        {"app": "Notepad++", "release": tag_npp, "role": "GUI", "path": unpack_npp / "notepad++.exe"},
        {"app": "VLC", "release": latest_vlc, "role": "GUI", "path": vlc_exe_hits[0]},
    ]
    return targets, provenance


def main() -> int:
    targets, provenance = prepare_official_apps()
    from src.web.pipeline import WebAnalysisPipeline

    pipeline = WebAnalysisPipeline()
    rows = []
    for t in targets:
        p: Path = t["path"]
        assert p.exists(), f"Missing extracted target {p}"
        res = pipeline.analyze_binary(str(p), arm="reduced")
        row = {
            "app": t["app"],
            "release": t["release"],
            "role": t["role"],
            "filename": res.filename,
            "sha256": res.sha256,
            "arch": res.pe_info.get("architecture"),
            "raw_size_mb": round(float(res.pe_info.get("raw_size_mb") or 0.0), 3),
            "decision": res.decision,
            "verdict": res.verdict,
            "abstention_code": res.abstention_code,
            "abstention_reason": res.abstention_reason,
            "probability_malware": res.probability_malware,
            "delta_z": res.delta_z,
            "tau_threshold": res.tau_threshold,
            "num_nodes": res.graph_metrics.get("num_nodes"),
            "num_edges": res.graph_metrics.get("num_edges"),
            "angr_time_s": res.angr_time_s,
            "elapsed_time_s": res.elapsed_time_s,
            "cache_hit": res.cache_hit,
            "review_reasons": ";".join(res.review_reasons or []),
            "warnings": ";".join(res.warnings or []),
            "cfg_source": "live_angr_ext4",
        }
        rows.append(row)
        print(
            f"[{row['app']} {row['role']}] {row['filename']} ({row['arch']}, {row['raw_size_mb']} MB): "
            f"decision={row['decision']} verdict={row['verdict']} code={row['abstention_code']} "
            f"p_mal={row['probability_malware']} dz={row['delta_z']} "
            f"nodes={row['num_nodes']} edges={row['num_edges']} t={row['elapsed_time_s']}s"
        )

    WIN_OUT_DIR.mkdir(parents=True, exist_ok=True)
    csv_path = WIN_OUT_DIR / "demo_official_apps_v2.csv"
    json_path = WIN_OUT_DIR / "demo_official_apps_v2.json"

    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    payload = {
        "note": "Official release binaries unpacked in WSL2 ext4 without execution and scored live via WebAnalysisPipeline(arm='reduced').",
        "provenance": provenance,
        "results": rows,
    }
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)

    print(f"Saved -> {csv_path} and {json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
