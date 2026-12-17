"""Download and stage the DikeDataset PE subset on WSL2 ext4.

Raw malware must never be stored on the Windows filesystem (/mnt/c) because
Defender may delete or quarantine samples.  This script therefore refuses to
write raw samples under /mnt/ unless --allow-windows-fs is explicitly passed.

Preferred source
----------------
Figshare archive ``Dataset.rar`` (2.40 GB, MD5 a4dd3e1d5df21b73827cab03bd66fc17)
from the dataset record DOI 10.6084/m9.figshare.6635642.v1, extracted with a
local ``unrar`` binary.  Official label CSVs are fetched from the DikeDataset
GitHub mirror.  A slower GitHub-clone fallback (--source github) is also
implemented.

Output layout under ``--data-root`` (default /home/sungod/v5_public_eval)::

    dikedataset/
      archive/Dataset.rar
      extracted/Dataset/...       # original archive tree (kept intact)
      labels/{benign,malware}.csv
      raw/benign/<sha256>.exe     # hardlinked PE files (type == 0 in labels)
      raw/malware/<sha256>.exe
      download_summary.json
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import shutil
import subprocess
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA_ROOT = Path("/home/sungod/v5_public_eval")
FIGSHARE_URL = "https://ndownloader.figshare.com/files/12149696"
FIGSHARE_MD5 = "a4dd3e1d5df21b73827cab03bd66fc17"
FIGSHARE_EXPECTED_BYTES = 2_399_094_363
LABEL_BASE_URL = "https://raw.githubusercontent.com/iosifache/DikeDataset/main/labels"
REPO_URL = "https://github.com/iosifache/DikeDataset.git"


def _sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest().lower()


def _md5_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.md5()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest().lower()


def _ensure_safe_root(data_root: Path, allow_windows_fs: bool) -> None:
    resolved = data_root.resolve()
    if not allow_windows_fs and str(resolved).startswith("/mnt/"):
        raise SystemExit(
            f"Refusing to stage raw malware under Windows mount {resolved}. "
            "Use a WSL2 ext4 path such as /home/sungod/v5_public_eval."
        )


def _download_file(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "curl", "-L", "--fail", "--retry", "5", "--retry-delay", "5",
        "-C", "-", "-o", str(dest), url,
    ]
    print(f"[Dike] Downloading {url} -> {dest}", flush=True)
    proc = subprocess.run(cmd)
    if proc.returncode != 0:
        raise SystemExit(f"curl download failed with exit code {proc.returncode}")


def _fetch_labels(labels_dir: Path) -> Dict[str, List[Dict[str, str]]]:
    labels_dir.mkdir(parents=True, exist_ok=True)
    out: Dict[str, List[Dict[str, str]]] = {}
    for cls in ("benign", "malware"):
        path = labels_dir / f"{cls}.csv"
        if not path.exists() or path.stat().st_size == 0:
            url = f"{LABEL_BASE_URL}/{cls}.csv"
            print(f"[Dike] Fetching labels {url} -> {path}", flush=True)
            urllib.request.urlretrieve(url, path)
        with path.open("r", encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        type_counts = Counter(str(r.get("type", "")).strip() for r in rows)
        pe_rows = [r for r in rows if str(r.get("type", "")).strip() == "0"]
        out[cls] = pe_rows
        print(
            f"[Dike] {cls} labels: total={len(rows)} | type_counts={dict(type_counts)} | PE(type=0)={len(pe_rows)}",
            flush=True,
        )
    return out


def _link_sample(src: Path, dst: Path) -> None:
    if dst.exists():
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)


def _stage_from_extracted_tree(
    extract_dir: Path,
    pe_rows_by_class: Dict[str, List[Dict[str, str]]],
    raw_root: Path,
) -> Dict[str, Any]:
    label_map: Dict[str, str] = {}
    for cls, rows in pe_rows_by_class.items():
        for row in rows:
            sha = str(row.get("hash", "")).strip().lower()
            if sha:
                label_map.setdefault(sha, cls)

    raw_dirs = {cls: raw_root / cls for cls in ("benign", "malware")}
    for d in raw_dirs.values():
        d.mkdir(parents=True, exist_ok=True)

    stats: Dict[str, Any] = {
        "files_seen": 0,
        "matched_pe_files": 0,
        "linked_new": 0,
        "already_present": 0,
        "unmatched_files": 0,
        "conflicting_hash": 0,
        "by_class": {"benign": 0, "malware": 0},
        "by_class_bytes": {"benign": 0, "malware": 0},
        "unmatched_examples": [],
        "missing_label_hashes": [],
    }
    found_hashes = set()
    all_files = sorted(p for p in extract_dir.rglob("*") if p.is_file())
    print(f"[Dike] Hashing/extracting {len(all_files)} archive files...", flush=True)
    for idx, p in enumerate(all_files, 1):
        stats["files_seen"] += 1
        try:
            sha = _sha256_file(p)
        except OSError:
            continue
        cls = label_map.get(sha)
        if cls is None:
            stats["unmatched_files"] += 1
            if len(stats["unmatched_examples"]) < 10:
                stats["unmatched_examples"].append(str(p.relative_to(extract_dir)))
            continue
        dst = raw_dirs[cls] / f"{sha}.exe"
        if dst.exists():
            stats["already_present"] += 1
        else:
            _link_sample(p, dst)
            stats["linked_new"] += 1
        stats["matched_pe_files"] += 1
        stats["by_class"][cls] += 1
        stats["by_class_bytes"][cls] += p.stat().st_size
        found_hashes.add(sha)
        if idx % 1000 == 0:
            print(
                f"[Dike] {idx}/{len(all_files)} files | matched={stats['matched_pe_files']} "
                f"| unmatched={stats['unmatched_files']}",
                flush=True,
            )

    missing = sorted(h for h in label_map if h not in found_hashes)
    stats["missing_label_hashes"] = missing
    stats["missing_label_count"] = len(missing)
    stats["unique_label_hashes"] = len(label_map)
    stats["unique_matched_hashes"] = len(found_hashes)
    return stats


def _clone_repo(repo_dir: Path, repo_url: str) -> None:
    if (repo_dir / "files").is_dir() and (repo_dir / "labels").is_dir():
        print(f"[Dike] Existing repository found at {repo_dir}; skipping clone.", flush=True)
        return
    if repo_dir.exists():
        backup = repo_dir.with_name(repo_dir.name + ".partial")
        if backup.exists():
            backup = repo_dir.with_name(repo_dir.name + f".partial_{int(__import__('time').time())}")
        repo_dir.rename(backup)
        print(f"[Dike] Moved incomplete repo dir to {backup}.", flush=True)
    repo_dir.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["git", "clone", "--depth", "1", "--single-branch", repo_url, str(repo_dir)]
    print(f"[Dike] Cloning {repo_url} -> {repo_dir}", flush=True)
    proc = subprocess.run(cmd)
    if proc.returncode != 0:
        raise SystemExit(f"git clone failed with exit code {proc.returncode}")


def _stage_from_github(repo_dir: Path, pe_rows_by_class: Dict[str, List[Dict[str, str]]], raw_root: Path) -> Dict[str, Any]:
    seen_hashes: Dict[str, str] = {}
    stats: Dict[str, Any] = {"by_class": {}, "total_pe_bytes": 0}
    for cls, rows in pe_rows_by_class.items():
        src_dir = repo_dir / "files" / cls
        raw_dir = raw_root / cls
        raw_dir.mkdir(parents=True, exist_ok=True)
        cstats = {
            "label_pe_rows": len(rows),
            "unique_hashes": 0,
            "linked_new": 0,
            "already_present": 0,
            "missing_in_repo": 0,
            "sha256_mismatch": 0,
            "duplicate_label_rows": 0,
            "total_bytes": 0,
            "missing_hashes": [],
            "mismatch_hashes": [],
        }
        seen_local = set()
        for row in rows:
            sha = str(row.get("hash", "")).strip().lower()
            if not sha or sha in seen_local:
                cstats["duplicate_label_rows"] += int(bool(sha))
                continue
            seen_local.add(sha)
            if sha in seen_hashes and seen_hashes[sha] != cls:
                cstats["sha256_mismatch"] += 1
                cstats["mismatch_hashes"].append(sha)
                continue
            seen_hashes[sha] = cls
            candidates = sorted(src_dir.glob(f"{sha}.*"))
            if not candidates:
                cstats["missing_in_repo"] += 1
                cstats["missing_hashes"].append(sha)
                continue
            src = candidates[0]
            actual = _sha256_file(src)
            if actual != sha:
                cstats["sha256_mismatch"] += 1
                cstats["mismatch_hashes"].append(sha)
                continue
            dst = raw_dir / f"{sha}.exe"
            if dst.exists():
                cstats["already_present"] += 1
            else:
                _link_sample(src, dst)
                cstats["linked_new"] += 1
            cstats["unique_hashes"] += 1
            cstats["total_bytes"] += src.stat().st_size
            stats["total_pe_bytes"] += src.stat().st_size
        stats["by_class"][cls] = cstats
        print(
            f"[Dike] {cls} done: {cstats['unique_hashes']} files, "
            f"{cstats['total_bytes'] / (1024**3):.2f} GiB, "
            f"missing={cstats['missing_in_repo']} mismatch={cstats['sha256_mismatch']}",
            flush=True,
        )
    return stats


def _find_unrar(user_bin: str | None) -> Path:
    candidates = [
        user_bin,
        os.environ.get("UNRAR_BIN"),
        shutil.which("unrar"),
        shutil.which("unrar-nonfree"),
        "/tmp/opencode/unrar_pkg/usr/bin/unrar-nonfree",
    ]
    for cand in candidates:
        if cand and Path(cand).exists():
            return Path(cand)
    raise SystemExit(
        "No unrar binary found. Install locally (apt-get download unrar && dpkg-deb -x) "
        "or pass --unrar-bin /path/to/unrar."
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, default=DEFAULT_DATA_ROOT)
    parser.add_argument("--source", choices=("figshare", "github"), default="figshare")
    parser.add_argument("--repo-url", default=REPO_URL)
    parser.add_argument("--archive-url", default=FIGSHARE_URL)
    parser.add_argument("--unrar-bin", default=None)
    parser.add_argument("--allow-windows-fs", action="store_true")
    args = parser.parse_args()

    data_root: Path = args.data_root.expanduser()
    _ensure_safe_root(data_root, args.allow_windows_fs)
    ds_root = data_root / "dikedataset"
    raw_root = ds_root / "raw"

    summary: Dict[str, Any] = {
        "data_root": str(data_root),
        "source": args.source,
        "source_note": "DikeDataset / figshare DOI 10.6084/m9.figshare.6635642.v1",
    }

    if args.source == "figshare":
        archive_dir = ds_root / "archive"
        archive_path = archive_dir / "Dataset.rar"
        if not archive_path.exists() or archive_path.stat().st_size != FIGSHARE_EXPECTED_BYTES:
            _download_file(args.archive_url, archive_path)
        actual_md5 = _md5_file(archive_path)
        print(
            f"[Dike] Archive size={archive_path.stat().st_size} md5={actual_md5} "
            f"expected_md5={FIGSHARE_MD5}",
            flush=True,
        )
        if actual_md5 != FIGSHARE_MD5:
            raise SystemExit(f"MD5 mismatch for {archive_path}: {actual_md5} != {FIGSHARE_MD5}")

        labels_dir = ds_root / "labels"
        pe_rows = _fetch_labels(labels_dir)

        extract_dir = ds_root / "extracted"
        marker = extract_dir / ".extracted_ok"
        if not marker.exists():
            unrar_bin = _find_unrar(args.unrar_bin)
            extract_dir.mkdir(parents=True, exist_ok=True)
            print(f"[Dike] Extracting {archive_path} with {unrar_bin} -> {extract_dir}", flush=True)
            proc = subprocess.run(
                [str(unrar_bin), "x", "-o+", "-idq", str(archive_path), str(extract_dir) + os.sep]
            )
            if proc.returncode != 0:
                raise SystemExit(f"unrar extraction failed with exit code {proc.returncode}")
            marker.write_text("ok\n", encoding="utf-8")
        else:
            print(f"[Dike] Extraction marker exists at {marker}; skipping unrar.", flush=True)

        stats = _stage_from_extracted_tree(extract_dir, pe_rows, raw_root)
        stats["archive_md5"] = actual_md5
        stats["archive_size"] = archive_path.stat().st_size
        summary["staging"] = stats
    else:
        repo_dir = ds_root / "repo"
        _clone_repo(repo_dir, args.repo_url)
        pe_rows = _fetch_labels(repo_dir / "labels")
        stats = _stage_from_github(repo_dir, pe_rows, raw_root)
        summary["staging"] = stats

    summary["total_pe_files_in_raw"] = {
        cls: len(list((raw_root / cls).glob("*.exe"))) for cls in ("benign", "malware")
    }
    summary_path = ds_root / "download_summary.json"
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"[Dike] Saved {summary_path}", flush=True)
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
