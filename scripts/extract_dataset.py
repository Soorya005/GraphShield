"""
scripts/extract_dataset.py
Robust Batch CFG extractor for the GraphShield project.

Features:
- Manifest-driven resume: skips verified SUCCESS records with valid CFG artifacts on disk.
- Safe filesystem operations: protects against file disappearances (e.g. antivirus quarantine).
- Atomic manifest writes: uses temporary files and atomic replace to guarantee crash-safe CSV integrity.
- Retry capability: retries previous TIMEOUT and FAILURE records when files are restored.
- Deterministic ordering: processes files in strict (label, family, filename) order.
- Dry-run mode: inspects dataset and manifest without modifying anything on disk.
- Controlled verification: supports --sample-limit for testing without full batch execution.

Usage:
    python scripts/extract_dataset.py --dataset-root "C:/Users/SOORYA/Downloads/Dataset (1)/Dataset"
                                      --output-dir data/processed
                                      [--dry-run]
                                      [--sample-limit N]
                                      [--retry-failed / --no-retry-failed]
                                      [--timeout 120]
                                      [--max-file-size-mb 5.0]

Writes:
    data/processed/{label}/{stem}_cfg.json  — one per sample
    data/processed/manifest.csv             — running manifest (atomically updated)
    data/processed/manifest.csv.bak         — safety backup before modifications
"""

import argparse
import csv
import hashlib
import json
import os
import random
import shutil
import sys
import time
from concurrent.futures import ProcessPoolExecutor, TimeoutError as FuturesTimeout
from pathlib import Path

# ── project root on sys.path ──────────────────────────────────────────────────
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# Non-MZ files confirmed by Phase 0 scan — skipped as skip_non_pe
NON_MZ_FILENAMES = {
    'adaminstall.exe', 'aspnetca.exe', 'BootExpCfg.exe', 'evntwin.exe',
    'ldifde.exe', 'LockAppHost.exe', 'LogCollector.exe',
    'SettingSyncHost.exe', 'sysprep.exe', 'iissetup.exe',
}

MANIFEST_COLUMNS = [
    'filename', 'label', 'family', 'official_split',
    'num_nodes', 'num_edges', 'extraction_time_s',
    'status', 'failure_reason',
    'self_loop_count', 'self_loop_hooked', 'self_loop_regular',
    'num_connected_components', 'largest_component_fraction',
    'entry_point_reachability', 'hooked_node_count',
    'duplicate_address_count', 'sha256',
]


def sha256(path: Path) -> str:
    """Safely compute SHA-256 hash in 64KB chunks."""
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def is_pe(path: Path) -> bool:
    """Check if file starts with MZ header."""
    try:
        with open(path, 'rb') as f:
            return f.read(2) == b'MZ'
    except Exception:
        return False


def is_valid_cfg(cfg_path: Path) -> bool:
    """
    Verify that a CFG artifact exists, is non-empty, and contains valid JSON
    with both 'nodes' and 'edges' keys.
    """
    try:
        if not cfg_path.is_file() or cfg_path.stat().st_size == 0:
            return False
        with open(cfg_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return isinstance(data, dict) and 'nodes' in data and 'edges' in data
    except Exception:
        return False


def discover_files(dataset_root: Path):
    """
    Walk the dataset root, assign label/family/split, and return deterministically
    sorted list of file records.
    """
    files = []
    for f in dataset_root.rglob('*.exe'):
        parts = f.relative_to(dataset_root).parts
        class_folder = parts[0].lower()

        split_folder = parts[1].lower() if len(parts) > 1 else ''
        if 'train' in split_folder:
            official_split = 'train'
        elif 'test' in split_folder:
            official_split = 'test'
        else:
            official_split = 'unknown'

        if class_folder == 'benign':
            label = 0
            family = 'benign'
        else:
            label = 1
            family = parts[2] if len(parts) > 2 else 'unknown'

        files.append({
            'path': f,
            'label': label,
            'family': family,
            'official_split': official_split,
        })

    # Deterministic sorting: Benign first, then Malware by family and filename
    files.sort(key=lambda x: (x['label'], x['family'], x['path'].name.lower()))
    return files


def load_existing_manifest(manifest_path: Path) -> dict[tuple[str, int], dict]:
    """
    Load existing manifest into a dict keyed by (filename, label).
    Preserves exact row dictionaries.
    """
    manifest = {}
    if not manifest_path.is_file():
        return manifest

    try:
        with open(manifest_path, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                if 'filename' in row and 'label' in row:
                    try:
                        lbl = int(row['label'])
                    except ValueError:
                        lbl = row['label']
                    key = (row['filename'], lbl)
                    manifest[key] = row
    except Exception as e:
        print(f'[WARN] Error reading existing manifest {manifest_path}: {e}')

    return manifest


def save_manifest_atomic(manifest_path: Path, manifest_dict: dict[tuple[str, int], dict]):
    """
    Atomically write the manifest dictionary to disk.
    Writes to a temporary file, flushes/syncs, and renames atomically to prevent
    corruption on interruption.
    """
    temp_path = manifest_path.with_suffix('.tmp')
    try:
        with open(temp_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=MANIFEST_COLUMNS, extrasaction='ignore')
            writer.writeheader()
            for row in manifest_dict.values():
                writer.writerow(row)
            f.flush()
            os.fsync(f.fileno())

        # Atomic replace on Windows with retry loop for transient file locks (e.g. from IDE/queries)
        max_retries = 10
        for attempt in range(max_retries):
            try:
                os.replace(temp_path, manifest_path)
                break
            except PermissionError as pe:
                if attempt == max_retries - 1:
                    raise
                time.sleep(0.5)
    except Exception as e:
        print(f'[ERROR] Failed atomic manifest save to {manifest_path}: {e}')
        if temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass
        raise


def _worker(file_path_str: str, output_path_str: str) -> dict:
    """
    Worker function called in a subprocess.
    Imports angr inside the worker to avoid pickling issues.
    Returns a result dict; does NOT raise — all errors become 'failure' status.
    """
    import sys
    from pathlib import Path
    PROJECT_ROOT = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(PROJECT_ROOT))
    from src.cfg.extractor import extract_cfg

    try:
        result = extract_cfg(file_path_str, output_path_str)
        return {'status': 'success', 'data': result}
    except Exception as e:
        return {
            'status': 'failure',
            'failure_reason': f'{type(e).__name__}: {e}',
            'data': None,
        }


def process_file(item: dict, output_dir: Path, timeout: int,
                 max_file_size_mb: float) -> dict:
    """
    Process a single file with safe filesystem operations:
    - Verifies file exists before accessing
    - Safely computes SHA-256, size, and PE header
    - Catches FileNotFoundError / OSError / PermissionError at every step
    - Cleans up partial CFGs if extraction fails or times out
    - Returns a complete manifest row dict without ever raising exceptions.
    """
    path = item['path']
    label_str = 'benign' if item['label'] == 0 else 'malware'
    row = {
        'filename': path.name,
        'label': item['label'],
        'family': item['family'],
        'official_split': item['official_split'],
        'num_nodes': '',
        'num_edges': '',
        'extraction_time_s': '',
        'status': '',
        'failure_reason': '',
        'self_loop_count': '',
        'self_loop_hooked': '',
        'self_loop_regular': '',
        'num_connected_components': '',
        'largest_component_fraction': '',
        'entry_point_reachability': '',
        'hooked_node_count': '',
        'duplicate_address_count': '',
        'sha256': '',
    }

    # 1. Safe source file existence and stat check
    try:
        if not path.is_file():
            row['status'] = 'failure'
            row['failure_reason'] = 'Source file missing or removed by OS/antivirus'
            print(f'  [FAIL missing file] {path.name}')
            return row
        stat_res = path.stat()
    except (FileNotFoundError, PermissionError, OSError) as e:
        row['status'] = 'failure'
        row['failure_reason'] = f'Filesystem access error: {type(e).__name__}: {e}'
        print(f'  [FAIL filesystem] {path.name}: {e}')
        return row

    # 2. Safe SHA-256 calculation
    try:
        row['sha256'] = sha256(path)
    except (FileNotFoundError, PermissionError, OSError) as e:
        row['status'] = 'failure'
        row['failure_reason'] = f'Cannot read file for sha256: {type(e).__name__}: {e}'
        print(f'  [FAIL sha256] {path.name}: {e}')
        return row
    except Exception as e:
        row['sha256'] = f'error:{e}'

    # 3. File size cap check
    size_mb = stat_res.st_size / (1024 * 1024)
    if size_mb > max_file_size_mb:
        row['status'] = 'skip_size_cap'
        row['failure_reason'] = f'{size_mb:.2f} MB > {max_file_size_mb} MB cap'
        print(f'  [SKIP size] {path.name} ({size_mb:.2f} MB)')
        return row

    # 4. Safe Non-MZ (PE) check
    try:
        if path.name in NON_MZ_FILENAMES or not is_pe(path):
            row['status'] = 'skip_non_pe'
            row['failure_reason'] = 'Non-MZ / not a PE binary'
            print(f'  [SKIP non-PE] {path.name}')
            return row
    except (FileNotFoundError, PermissionError, OSError) as e:
        row['status'] = 'failure'
        row['failure_reason'] = f'Cannot read PE header: {type(e).__name__}: {e}'
        print(f'  [FAIL header] {path.name}: {e}')
        return row

    # 5. Determine output path
    label_dir = output_dir / label_str
    label_dir.mkdir(parents=True, exist_ok=True)
    output_path = label_dir / f'{path.stem}_cfg.json'

    # 6. Dispatch to subprocess with timeout
    t0 = time.perf_counter()
    try:
        with ProcessPoolExecutor(max_workers=1) as executor:
            future = executor.submit(_worker, str(path), str(output_path))
            result = future.result(timeout=timeout)
    except FuturesTimeout:
        elapsed = time.perf_counter() - t0
        row['status'] = 'timeout'
        row['failure_reason'] = f'Exceeded {timeout}s timeout'
        row['extraction_time_s'] = f'{elapsed:.2f}'
        # Clean up any partial output file from timed-out run
        if output_path.exists():
            try:
                output_path.unlink()
            except OSError:
                pass
        print(f'  [TIMEOUT] {path.name}')
        return row
    except Exception as e:
        elapsed = time.perf_counter() - t0
        row['status'] = 'failure'
        row['failure_reason'] = f'Executor error: {type(e).__name__}: {e}'
        row['extraction_time_s'] = f'{elapsed:.2f}'
        if output_path.exists():
            try:
                output_path.unlink()
            except OSError:
                pass
        print(f'  [ERROR] {path.name}: {e}')
        return row

    elapsed = time.perf_counter() - t0
    row['extraction_time_s'] = f'{elapsed:.2f}'

    if result['status'] == 'failure':
        row['status'] = 'failure'
        row['failure_reason'] = result['failure_reason']
        if output_path.exists():
            try:
                output_path.unlink()
            except OSError:
                pass
        print(f'  [FAIL] {path.name}: {result["failure_reason"]}')
        return row

    # 7. Verify CFG artifact was written properly
    if not output_path.is_file() or output_path.stat().st_size == 0:
        row['status'] = 'failure'
        row['failure_reason'] = 'CFG output file missing or empty after extraction'
        if output_path.exists():
            try:
                output_path.unlink()
            except OSError:
                pass
        print(f'  [FAIL artifact] {path.name}: output file missing/empty')
        return row

    # 8. Populate stats from result
    data = result['data']
    row['status'] = 'success'
    quality = data.get('quality', {})
    validation = data.get('validation', {})
    row['num_nodes'] = data.get('num_nodes', '')
    row['num_edges'] = data.get('num_edges', '')
    row['duplicate_address_count'] = quality.get('duplicate_address_count', '')
    row['self_loop_count'] = quality.get('self_loop_count', '')
    row['num_connected_components'] = quality.get('connected_components', '')
    row['largest_component_fraction'] = quality.get('largest_component_fraction', '')
    row['entry_point_reachability'] = quality.get('entry_point_reachability', '')
    row['hooked_node_count'] = quality.get('hooked_node_count', '')
    row['self_loop_hooked'] = validation.get('self_loops_hooked', '')
    row['self_loop_regular'] = validation.get('self_loops_regular', '')

    print(f'  [OK] {path.name}: {data["num_nodes"]}N {data["num_edges"]}E '
          f'in {elapsed:.1f}s')
    return row


def print_manifest_stats(rows: list):
    """Print summary statistics from manifest rows."""
    successes = [r for r in rows if r['status'] == 'success']
    failures = [r for r in rows if r['status'] == 'failure']
    timeouts = [r for r in rows if r['status'] == 'timeout']
    skips = [r for r in rows if r['status'].startswith('skip')]

    print()
    print('=' * 60)
    print('EXTRACTION MANIFEST STATISTICS')
    print('=' * 60)
    print(f'Total in manifest: {len(rows)}')
    print(f'  Success:         {len(successes)}')
    print(f'  Failure:         {len(failures)}')
    print(f'  Timeout:         {len(timeouts)}')
    print(f'  Skipped:         {len(skips)}')
    print(f'Success rate:      {100*len(successes)/max(1,len(rows)):.1f}%')
    print()

    if successes:
        nodes = [int(r['num_nodes']) for r in successes if str(r['num_nodes']).isdigit()]
        edges = [int(r['num_edges']) for r in successes if str(r['num_edges']).isdigit()]
        comps = [int(r['num_connected_components'])
                 for r in successes if str(r['num_connected_components']).isdigit()]
        times = [float(r['extraction_time_s'])
                 for r in successes if r['extraction_time_s']]

        def pct(lst, p):
            s = sorted(lst)
            idx = int(p / 100 * len(s))
            return s[min(idx, len(s)-1)]

        if nodes:
            print(f'Node count    — min:{min(nodes)}  p25:{pct(nodes,25)}  '
                  f'median:{pct(nodes,50)}  p75:{pct(nodes,75)}  max:{max(nodes)}')
        if edges:
            print(f'Edge count    — min:{min(edges)}  p25:{pct(edges,25)}  '
                  f'median:{pct(edges,50)}  p75:{pct(edges,75)}  max:{max(edges)}')
        if comps:
            print(f'Conn. comps   — min:{min(comps)}  median:{pct(comps,50)}  max:{max(comps)}')
        if times:
            print(f'Extract time  — min:{min(times):.1f}s  median:{pct(times,50):.1f}s  '
                  f'max:{max(times):.1f}s')

    print()
    by_class = {}
    for r in rows:
        lbl_val = r['label']
        cls = 'benign' if str(lbl_val) in ('0', 0) else 'malware'
        k = (cls, r['status'])
        by_class[k] = by_class.get(k, 0) + 1

    for (cls, st), cnt in sorted(by_class.items()):
        print(f'  {cls:8s} | {st:15s} : {cnt}')

    print('=' * 60)


def parse_args():
    parser = argparse.ArgumentParser(description='GraphShield batch CFG extractor')
    parser.add_argument('--dataset-root', type=Path,
                        default=Path(r'C:\Users\SOORYA\Downloads\Dataset (1)\Dataset'))
    parser.add_argument('--output-dir', type=Path,
                        default=PROJECT_ROOT / 'data' / 'processed')
    parser.add_argument('--pilot', action='store_true',
                        help='Run only a small pilot subset')
    parser.add_argument('--pilot-n', type=int, default=50,
                        help='Number of samples per class in pilot mode')
    parser.add_argument('--timeout', type=int, default=120,
                        help='Per-sample subprocess timeout in seconds')
    parser.add_argument('--max-file-size-mb', type=float, default=5.0,
                        help='Skip files larger than this (MB)')
    parser.add_argument('--seed', type=int, default=42)

    # Robustness & resume options
    parser.add_argument('--resume', dest='resume', action='store_true', default=True,
                        help='Resume from existing manifest (default: True)')
    parser.add_argument('--no-resume', dest='resume', action='store_false',
                        help='Ignore existing manifest and re-extract all')
    parser.add_argument('--retry-failed', dest='retry_failed', action='store_true', default=True,
                        help='Retry samples marked as failure or timeout in manifest (default: True)')
    parser.add_argument('--no-retry-failed', dest='retry_failed', action='store_false',
                        help='Do not retry previous failures/timeouts')
    parser.add_argument('--dry-run', action='store_true',
                        help='Inspect manifest and dataset, report what would be done without modifying files')
    parser.add_argument('--sample-limit', type=int, default=None,
                        help='Stop after processing this many new/retried samples (useful for validation tests)')

    return parser.parse_args()


def main():
    args = parse_args()
    random.seed(args.seed)

    print(f'[GraphShield] Batch CFG Extractor')
    print(f'  Dataset root   : {args.dataset_root}')
    print(f'  Output dir     : {args.output_dir}')
    print(f'  Pilot mode     : {args.pilot} (n={args.pilot_n} per class)')
    print(f'  Timeout        : {args.timeout}s')
    print(f'  Size cap       : {args.max_file_size_mb} MB')
    print(f'  Resume enabled : {args.resume}')
    print(f'  Retry failed   : {args.retry_failed}')
    print(f'  Dry-run mode   : {args.dry_run}')
    if args.sample_limit:
        print(f'  Sample limit   : {args.sample_limit}')
    print()

    args.output_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = args.output_dir / 'manifest.csv'
    backup_path = args.output_dir / 'manifest.csv.bak'

    # Load existing manifest if resuming
    existing_manifest = {}
    if args.resume and manifest_path.is_file():
        existing_manifest = load_existing_manifest(manifest_path)
        print(f'Loaded existing manifest with {len(existing_manifest)} records.')
        # Ensure backup exists before modifications
        if not args.dry_run and not backup_path.exists():
            shutil.copyfile(manifest_path, backup_path)
            print(f'Created manifest safety backup: {backup_path}')

    # Discover all candidate files
    all_files = discover_files(args.dataset_root)
    print(f'Discovered {len(all_files)} .exe files in dataset root')

    if args.pilot:
        benign = [f for f in all_files if f['label'] == 0 and f['official_split'] == 'train']
        malware = [f for f in all_files if f['label'] == 1 and f['official_split'] == 'train']

        malware_by_family = {}
        for m in malware:
            malware_by_family.setdefault(m['family'], []).append(m)

        n_families = len(malware_by_family)
        per_family = max(1, args.pilot_n // n_families)
        sampled_malware = []
        for fam, fam_files in malware_by_family.items():
            sampled_malware.extend(random.sample(fam_files, min(per_family, len(fam_files))))
        sampled_malware = sampled_malware[:args.pilot_n]

        sampled_benign = random.sample(benign, min(args.pilot_n, len(benign)))
        files_to_process = sampled_benign + sampled_malware
        files_to_process.sort(key=lambda x: (x['label'], x['family'], x['path'].name.lower()))

        family_counts = {}
        for f in sampled_malware:
            family_counts[f['family']] = family_counts.get(f['family'], 0) + 1

        print(f'Pilot: {len(sampled_benign)} benign + {len(sampled_malware)} malware')
        print(f'Malware family distribution: {family_counts}')
        print()
    else:
        files_to_process = all_files

    # Categorize candidate files against manifest and disk artifacts
    plan = {
        'skip_cached_success': [],
        'skip_cached_non_pe': [],
        'skip_cached_failure': [],
        'stale_success_reextract': [],
        'retry_eligible': [],
        'new_candidate': [],
    }

    for item in files_to_process:
        key = (item['path'].name, item['label'])
        label_str = 'benign' if item['label'] == 0 else 'malware'
        cfg_path = args.output_dir / label_str / f'{item["path"].stem}_cfg.json'

        if args.resume and key in existing_manifest:
            m_row = existing_manifest[key]
            status = m_row.get('status', '')

            if status == 'success':
                if is_valid_cfg(cfg_path):
                    plan['skip_cached_success'].append((item, m_row))
                else:
                    plan['stale_success_reextract'].append((item, m_row))
            elif status.startswith('skip_'):
                plan['skip_cached_non_pe'].append((item, m_row))
            elif status in ('timeout', 'failure'):
                if args.retry_failed:
                    plan['retry_eligible'].append((item, m_row))
                else:
                    plan['skip_cached_failure'].append((item, m_row))
            else:
                plan['retry_eligible'].append((item, m_row))
        else:
            plan['new_candidate'].append(item)

    print('=' * 60)
    print('RESUME PLAN INSPECTION')
    print('=' * 60)
    print(f'  Candidate files to evaluate        : {len(files_to_process)}')
    print(f'  1. Cached SUCCESS (CFG verified)   : {len(plan["skip_cached_success"])} (will skip)')
    print(f'  2. Cached SKIPS (e.g. non-MZ)      : {len(plan["skip_cached_non_pe"])} (will skip)')
    print(f'  3. Stale SUCCESS (CFG invalid/gone): {len(plan["stale_success_reextract"])} (will re-extract)')
    print(f'  4. Eligible for RETRY (fail/t-out) : {len(plan["retry_eligible"])} ({"will retry" if args.retry_failed else "will skip"})')
    print(f'  5. Skipped previous failures       : {len(plan["skip_cached_failure"])}')
    print(f'  6. NEW candidates (not in manifest): {len(plan["new_candidate"])} (will extract)')
    to_run_count = (len(plan['stale_success_reextract']) +
                    len(plan['new_candidate']) +
                    (len(plan['retry_eligible']) if args.retry_failed else 0))
    print(f'  Total executions required          : {to_run_count}')
    if args.sample_limit:
        print(f'  Will stop after sample limit       : {args.sample_limit}')
    print('=' * 60)
    print()

    if args.dry_run:
        print('[DRY-RUN] Exiting without extracting or writing any files.')
        return

    # Execution loop
    actionable_items = []
    for item, _ in plan['stale_success_reextract']:
        actionable_items.append(('reextract', item))
    if args.retry_failed:
        for item, _ in plan['retry_eligible']:
            actionable_items.append(('retry', item))
    for item in plan['new_candidate']:
        actionable_items.append(('new', item))

    # Keep track of active manifest state
    # Seed with all existing records so we never lose prior rows
    active_manifest = dict(existing_manifest)

    processed_in_this_run = 0
    total_to_run = len(actionable_items)
    if args.sample_limit:
        total_to_run = min(total_to_run, args.sample_limit)

    print(f'Starting execution on {total_to_run} target items...')

    for action_type, item in actionable_items:
        if args.sample_limit is not None and processed_in_this_run >= args.sample_limit:
            print(f'\n[SAMPLE LIMIT] Reached limit of {args.sample_limit} items. Halting gracefully.')
            break

        processed_in_this_run += 1
        key = (item['path'].name, item['label'])
        print(f'[{processed_in_this_run}/{total_to_run}] ({action_type.upper()}) '
              f'{item["family"]:12s} | {item["path"].name}')

        row = process_file(item, args.output_dir, args.timeout, args.max_file_size_mb)

        # Update in-memory manifest dict and atomically save
        active_manifest[key] = row
        save_manifest_atomic(manifest_path, active_manifest)

    # Final summary statistics across full manifest
    print_manifest_stats(list(active_manifest.values()))
    print(f'Manifest updated atomically: {manifest_path}')


if __name__ == '__main__':
    main()
