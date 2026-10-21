"""
scripts/generate_splits.py
Generate primary and x86-controlled split JSON files.

Usage:
    python scripts/generate_splits.py
    python scripts/generate_splits.py --dataset-root "C:/path/to/dataset"
    python scripts/generate_splits.py --seed 42 --kfold-k 5

Writes:
    data/splits/primary_split.json
    data/splits/x86_split.json

Both files follow the split schema documented in src/utils/splits.py.

WARNINGS embedded in output:
  - Primary split contains both x86 and x64 — architecture confound present
  - x86 split controls arch confound only — other confounds may remain
  - Neither split should be interpreted as a real-world generalization test
"""

import argparse
import logging
import sys
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s'
)
logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.utils.splits import generate_primary_split, generate_x86_split


def parse_args():
    parser = argparse.ArgumentParser(description='GraphShield split generator')
    parser.add_argument(
        '--dataset-root', type=Path,
        default=Path(r'C:\Users\SOORYA\Downloads\Dataset (1)\Dataset'),
    )
    parser.add_argument('--output-dir', type=Path,
                        default=PROJECT_ROOT / 'data' / 'splits')
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--kfold-k', type=int, default=5)
    return parser.parse_args()


def print_split_summary(name: str, doc: dict):
    meta  = doc['metadata']
    train = doc['train']
    test  = doc['test']
    stats = meta['stats']

    print()
    print(f'  === {name} ===')
    print(f'  Split type   : {meta["split_type"]}')
    print(f'  Arch filter  : {meta["arch_filter"]}')
    print(f'  Dedup removed: {meta["dedup_removed"]}')
    print(f'  Train total  : {len(train)}')
    print(f'    benign     : {stats["train_label_counts"].get("benign", 0)}')
    print(f'    malware    : {stats["train_label_counts"].get("malware", 0)}')
    tr_b = stats["train_label_counts"].get("benign", 0)
    tr_m = stats["train_label_counts"].get("malware", 0)
    if tr_b > 0:
        print(f'    ratio      : {tr_m / tr_b:.1f}:1 malware:benign')
    print(f'  Test total   : {len(test)}')
    print(f'    benign     : {stats["test_label_counts"].get("benign", 0)}')
    print(f'    malware    : {stats["test_label_counts"].get("malware", 0)}')
    te_b = stats["test_label_counts"].get("benign", 0)
    te_m = stats["test_label_counts"].get("malware", 0)
    if te_b > 0:
        print(f'    ratio      : {te_m / te_b:.1f}:1 malware:benign')
    print(f'  Class weights: {meta["class_weights"]}')
    print(f'  k-fold k     : {meta["kfold_k"]}  seed: {meta["seed"]}')

    # Per-family train counts
    fam = stats['train_family_counts']
    print(f'  Malware families (train):')
    for f, c in sorted(fam.items()):
        if f != 'benign':
            print(f'    {f:14s}: {c}')


def main():
    args = parse_args()

    if not args.dataset_root.exists():
        logger.error(f'Dataset root not found: {args.dataset_root}')
        sys.exit(1)

    print()
    print('GraphShield — Split Generator')
    print(f'Dataset root : {args.dataset_root}')
    print(f'Output dir   : {args.output_dir}')
    print(f'Seed         : {args.seed}')
    print(f'k-fold k     : {args.kfold_k}')
    print()
    print('NOTE: This will scan ~9,970 PE files — may take 3-6 minutes.')
    print()

    # ── Primary split ──────────────────────────────────────────────────────
    primary_path = args.output_dir / 'primary_split.json'
    logger.info('Generating primary split (all architectures)...')
    primary_doc = generate_primary_split(
        dataset_root=args.dataset_root,
        output_path=primary_path,
        seed=args.seed,
        kfold_k=args.kfold_k,
    )

    # ── x86 split ─────────────────────────────────────────────────────────
    x86_path = args.output_dir / 'x86_split.json'
    logger.info('Generating x86-controlled split...')
    x86_doc = generate_x86_split(
        dataset_root=args.dataset_root,
        output_path=x86_path,
        seed=args.seed,
        kfold_k=args.kfold_k,
    )

    # ── Summary ────────────────────────────────────────────────────────────
    print()
    print('=' * 60)
    print('SPLIT GENERATION COMPLETE')
    print('=' * 60)
    print_split_summary('PRIMARY SPLIT (Experiments A, B, C)', primary_doc)
    print_split_summary('X86-CONTROLLED SPLIT (Experiments D, E)', x86_doc)

    print()
    print('Split files written:')
    print(f'  {primary_path}')
    print(f'  {x86_path}')
    print()
    print('IMPORTANT — read before proceeding:')
    print('  The x86 split controls the CPU-architecture confound ONLY.')
    print('  Other provenance differences (era, linker, ecosystem) may remain.')
    print('  x86 benign test set is small (~143 samples) — expect high')
    print('  variance on minority-class metrics. Report ± std from k-fold.')
    print('  Class-weighted loss IS REQUIRED for Experiments D and E.')
    print('  Do NOT use accuracy as the primary metric for x86 experiments.')


if __name__ == '__main__':
    main()
