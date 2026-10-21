"""
src/utils/splits.py
===================
Dataset split generation for GraphShield.

Produces two split files:
  data/splits/primary_split.json   — full dataset, official train/test boundary
  data/splits/x86_split.json       — x86-only subset, same boundary (Experiments D & E)

Design principles (per research spec):
  - The official train/test boundary is NEVER violated
  - SHA-256 deduplication is applied before any split is written; duplicates
    are logged but not silently discarded
  - x86 filter is architecture-only; other provenance confounds may remain
    (this is documented in the split metadata, not silently assumed away)
  - k-fold indices are pre-generated and stored in the split file so that
    every downstream script uses the SAME folds — no re-seeding
  - Class weights for weighted-loss training are computed and stored alongside
    each split; they are NOT applied here, merely reported
  - Temporal split: NOT implemented — no reliable timestamp metadata exists
    in this dataset (documented as a limitation)
  - Cross-family generalization probe: flagged for future work; not implemented
    here because the same families appear in both train and test

Output schema (both split files share the same structure):
  {
    "metadata": {
      "split_type":   "primary" | "x86_controlled",
      "description":  str,
      "created":      ISO-8601 timestamp,
      "seed":         int,
      "dataset_root": str,
      "dedup_removed": int,          # samples removed by SHA-256 dedup
      "arch_filter":  str | null,    # "x86" | null
      "arch_note":    str,           # documents what is/isn't controlled
      "class_weights": {             # for weighted-loss training
        "benign":  float,
        "malware": float
      }
    },
    "train": [                       # training pool (val carved from here)
      {
        "filename":       str,       # basename
        "path":           str,       # relative to dataset_root
        "label":          0|1,       # 0=benign, 1=malware
        "family":         str,       # "benign" or malware family name
        "sha256":         str,
        "arch":           "x86"|"x64"|"other",
        "official_split": "train"
      },
      ...
    ],
    "test": [ ... ],                 # held-out test — NEVER used for fitting
    "kfold": {                       # stratified k-fold indices into train list
      "k": 5,
      "seed": int,
      "folds": [
        {
          "fold": 0,
          "train_indices": [...],    # indices into train list
          "val_indices":   [...]
        },
        ...
      ]
    }
  }
"""

import hashlib
import json
import logging
import pefile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

# ── Constants ─────────────────────────────────────────────────────────────────

MACHINE_X86 = 0x014C   # IMAGE_FILE_MACHINE_I386
MACHINE_X64 = 0x8664   # IMAGE_FILE_MACHINE_AMD64

NON_MZ_FILENAMES = {
    'adaminstall.exe', 'aspnetca.exe', 'BootExpCfg.exe', 'evntwin.exe',
    'ldifde.exe', 'LockAppHost.exe', 'LogCollector.exe',
    'SettingSyncHost.exe', 'sysprep.exe', 'iissetup.exe',
}


# ── Low-level helpers ─────────────────────────────────────────────────────────

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def get_pe_arch(path: Path) -> str:
    """Return 'x86', 'x64', or 'other(0xXXXX)'."""
    if path.name in NON_MZ_FILENAMES:
        return 'non_pe'
    try:
        with open(path, 'rb') as f:
            if f.read(2) != b'MZ':
                return 'non_pe'
        pe = pefile.PE(str(path), fast_load=True)
        m = pe.FILE_HEADER.Machine
        pe.close()
        if m == MACHINE_X86:
            return 'x86'
        elif m == MACHINE_X64:
            return 'x64'
        else:
            return f'other(0x{m:04x})'
    except Exception:
        return 'parse_error'


def get_file_meta(path: Path, dataset_root: Path) -> Dict:
    """Derive label, family, official_split from folder structure."""
    parts = path.relative_to(dataset_root).parts
    split_folder = parts[1].lower() if len(parts) > 1 else ''
    official_split = ('train' if 'train' in split_folder
                      else 'test' if 'test' in split_folder
                      else 'unknown')
    if parts[0].lower() == 'benign':
        label, family = 0, 'benign'
    else:
        label = 1
        family = parts[2] if len(parts) > 2 else 'unknown'
    return {
        'filename': path.name,
        'path': str(path.relative_to(dataset_root)),
        'label': label,
        'family': family,
        'official_split': official_split,
    }


# ── Core split builder ────────────────────────────────────────────────────────

def build_sample_list(
    dataset_root: Path,
    arch_filter: Optional[str] = None,
    log_prefix: str = '',
) -> tuple:
    """
    Walk dataset_root, compute SHA-256, determine architecture, apply
    optional arch_filter ('x86'|'x64'|None).

    Returns:
        (train_samples, test_samples, n_dedup_removed, stats)
    """
    logger.info(f'{log_prefix}Scanning {dataset_root}...')
    all_samples: List[Dict] = []

    for f in sorted(dataset_root.rglob('*.exe')):
        meta = get_file_meta(f, dataset_root)
        arch = get_pe_arch(f)
        meta['arch'] = arch
        if arch in ('non_pe', 'parse_error'):
            logger.warning(f'{log_prefix}  Skip ({arch}): {meta["path"]}')
            continue
        try:
            meta['sha256'] = sha256_file(f)
        except Exception as e:
            logger.warning(f'{log_prefix}  SHA-256 error {meta["path"]}: {e}')
            continue
        all_samples.append(meta)

    logger.info(f'{log_prefix}  Total valid PE samples: {len(all_samples)}')

    # SHA-256 deduplication — keep first occurrence, log the rest
    seen_hashes: Dict[str, str] = {}
    dedup_removed = 0
    unique_samples: List[Dict] = []
    for s in all_samples:
        h = s['sha256']
        if h in seen_hashes:
            logger.info(
                f'{log_prefix}  Dedup: {s["path"]} '
                f'(same hash as {seen_hashes[h]})'
            )
            dedup_removed += 1
        else:
            seen_hashes[h] = s['path']
            unique_samples.append(s)

    logger.info(f'{log_prefix}  After dedup: {len(unique_samples)} '
                f'({dedup_removed} duplicates removed)')

    # Architecture filter
    if arch_filter is not None:
        pre_filter = len(unique_samples)
        unique_samples = [s for s in unique_samples if s['arch'] == arch_filter]
        logger.info(
            f'{log_prefix}  After {arch_filter} filter: {len(unique_samples)} '
            f'({pre_filter - len(unique_samples)} excluded by arch filter)'
        )

    # Split into train / test by official_split field
    train_samples = [s for s in unique_samples if s['official_split'] == 'train']
    test_samples  = [s for s in unique_samples if s['official_split'] == 'test']

    # Stats
    stats = _compute_stats(train_samples, test_samples)

    return train_samples, test_samples, dedup_removed, stats


def _compute_stats(train: List[Dict], test: List[Dict]) -> Dict:
    """Compute class/family counts for logging."""
    def counts(samples):
        by_label = defaultdict(int)
        by_family = defaultdict(int)
        for s in samples:
            by_label['benign' if s['label'] == 0 else 'malware'] += 1
            by_family[s['family']] += 1
        return dict(by_label), dict(by_family)

    tr_label, tr_fam = counts(train)
    te_label, te_fam = counts(test)
    return {
        'train_label_counts': tr_label,
        'train_family_counts': tr_fam,
        'test_label_counts': te_label,
        'test_family_counts': te_fam,
        'train_total': len(train),
        'test_total': len(test),
    }


def _class_weights(samples: List[Dict]) -> Dict[str, float]:
    """
    Compute balanced class weights:
        w_c = n_total / (n_classes * n_c)
    Used for weighted-loss training. Does NOT balance the dataset;
    only changes the training objective.
    """
    n = len(samples)
    n_benign  = sum(1 for s in samples if s['label'] == 0)
    n_malware = sum(1 for s in samples if s['label'] == 1)
    n_classes = 2
    if n_benign == 0 or n_malware == 0:
        return {'benign': 1.0, 'malware': 1.0}
    w_benign  = n / (n_classes * n_benign)
    w_malware = n / (n_classes * n_malware)
    return {
        'benign':  round(w_benign,  4),
        'malware': round(w_malware, 4),
    }


# ── Stratified k-fold ─────────────────────────────────────────────────────────

def stratified_kfold_indices(
    samples: List[Dict],
    k: int = 5,
    seed: int = 42,
) -> List[Dict]:
    """
    Generate stratified k-fold indices (into the `samples` list).
    Preserves class proportions within each fold.
    Returns a list of dicts: [{fold, train_indices, val_indices}, ...]

    We implement this manually rather than importing sklearn so that
    the split logic has no dependency on sklearn being available at
    inference/extraction time.
    """
    import random as _random
    rng = _random.Random(seed)

    # Separate by class
    benign_idx  = [i for i, s in enumerate(samples) if s['label'] == 0]
    malware_idx = [i for i, s in enumerate(samples) if s['label'] == 1]

    rng.shuffle(benign_idx)
    rng.shuffle(malware_idx)

    # Partition each class into k roughly equal chunks
    def chunk(lst, n):
        size = len(lst) // n
        rem  = len(lst) % n
        chunks, start = [], 0
        for i in range(n):
            end = start + size + (1 if i < rem else 0)
            chunks.append(lst[start:end])
            start = end
        return chunks

    benign_chunks  = chunk(benign_idx,  k)
    malware_chunks = chunk(malware_idx, k)

    folds = []
    for fold_idx in range(k):
        val_indices = benign_chunks[fold_idx] + malware_chunks[fold_idx]
        train_indices = []
        for j in range(k):
            if j != fold_idx:
                train_indices.extend(benign_chunks[j])
                train_indices.extend(malware_chunks[j])
        folds.append({
            'fold': fold_idx,
            'train_indices': sorted(train_indices),
            'val_indices': sorted(val_indices),
            'val_benign_count':  len(benign_chunks[fold_idx]),
            'val_malware_count': len(malware_chunks[fold_idx]),
        })

    return folds


# ── Top-level split generators ────────────────────────────────────────────────

def generate_primary_split(
    dataset_root: Path,
    output_path: Path,
    seed: int = 42,
    kfold_k: int = 5,
) -> Dict:
    """
    Generate the primary split file (all valid PE samples, both architectures).
    Official train/test boundary preserved.
    """
    logger.info('Generating PRIMARY split (all architectures)...')
    train, test, dedup_removed, stats = build_sample_list(
        dataset_root, arch_filter=None, log_prefix='[primary] '
    )

    folds = stratified_kfold_indices(train, k=kfold_k, seed=seed)
    class_weights = _class_weights(train)

    split_doc = {
        'metadata': {
            'split_type':    'primary',
            'description':   (
                'Full dataset split. All valid PE samples, both x86 and x64. '
                'Official train/test boundary from the original dataset preserved. '
                'SHA-256 duplicates removed within each pool.'
            ),
            'created':        datetime.now(timezone.utc).isoformat(),
            'seed':           seed,
            'dataset_root':   str(dataset_root),
            'dedup_removed':  dedup_removed,
            'arch_filter':    None,
            'arch_note': (
                'No architecture filter applied. Dataset contains a known '
                'provenance/architecture confound: malware is predominantly x86 '
                '(99.97%), benign is ~53% x64. See CHANGELOG.md and the PE '
                'metadata baseline results for full discussion.'
            ),
            'class_weights':  class_weights,
            'kfold_k':        kfold_k,
            'stats':          stats,
        },
        'train':  train,
        'test':   test,
        'kfold':  {
            'k':     kfold_k,
            'seed':  seed,
            'note':  (
                'Stratified k-fold on the training pool only. '
                'Test samples are NEVER used inside any fold. '
                'val_indices reference positions in the train list.'
            ),
            'folds': folds,
        },
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(split_doc, f, indent=2)

    logger.info(f'Primary split written to {output_path}')
    logger.info(f'  Train: {len(train)}  Test: {len(test)}')
    logger.info(f'  Class weights: {class_weights}')
    return split_doc


def generate_x86_split(
    dataset_root: Path,
    output_path: Path,
    seed: int = 42,
    kfold_k: int = 5,
) -> Dict:
    """
    Generate the x86-architecture-controlled split file.
    Restricts to x86 PE samples only. Same official train/test boundary.
    Used for Supplementary Experiments D & E.

    IMPORTANT: This controls the CPU-architecture confound ONLY.
    Other provenance differences (compilation era, linker version,
    software ecosystem) may remain. This is documented in the metadata.
    """
    logger.info('Generating X86-CONTROLLED split...')
    train, test, dedup_removed, stats = build_sample_list(
        dataset_root, arch_filter='x86', log_prefix='[x86] '
    )

    folds = stratified_kfold_indices(train, k=kfold_k, seed=seed)
    class_weights = _class_weights(train)

    split_doc = {
        'metadata': {
            'split_type':    'x86_controlled',
            'description':   (
                'x86-architecture-controlled robustness probe. '
                'Restricted to valid x86 (32-bit) PE samples only. '
                'Removes the CPU-architecture shortcut identified in Phase 0.5. '
                'Used for Supplementary Experiments D and E ONLY. '
                'Does NOT replace the primary benchmark.'
            ),
            'created':        datetime.now(timezone.utc).isoformat(),
            'seed':           seed,
            'dataset_root':   str(dataset_root),
            'dedup_removed':  dedup_removed,
            'arch_filter':    'x86',
            'arch_note': (
                'Filtering to x86 controls the CPU-architecture shortcut only. '
                'Other provenance confounds may remain: compilation era '
                '(malware ~2011-2013 vs benign vintage unknown), linker version, '
                'software ecosystem. Class imbalance is approximately 20:1 '
                'malware:benign in this subset — significantly worse than the '
                'primary benchmark (9:1). Class-weighted loss is REQUIRED. '
                'Do not claim this experiment removes all dataset confounding.'
            ),
            'class_weights':  class_weights,
            'kfold_k':        kfold_k,
            'stats':          stats,
            'imbalance_warning': (
                'x86 benign train: ~306 samples, x86 malware train: ~6278 samples. '
                'Minority-class (benign) metric variance will be high. '
                'Report per-class precision/recall/F1 and ROC-AUC. '
                'Do NOT use accuracy as the primary metric.'
            ),
        },
        'train':  train,
        'test':   test,
        'kfold':  {
            'k':     kfold_k,
            'seed':  seed,
            'note':  (
                'Stratified k-fold on the x86 training pool only. '
                'Test samples are NEVER used inside any fold.'
            ),
            'folds': folds,
        },
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(split_doc, f, indent=2)

    logger.info(f'x86 split written to {output_path}')
    logger.info(f'  Train: {len(train)}  Test: {len(test)}')
    logger.info(f'  Class weights: {class_weights}')
    return split_doc
