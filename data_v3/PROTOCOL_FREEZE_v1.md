# GraphShield Training Protocol — Freeze v1

> **FROZEN.** Do not modify after the first training run is started.
> Git hash (running trainer): `0b832cb` (from `40f3962` + fast eval / `batch_size=8, grad_accum=4, epochs=20, patience=6`, Fold 0 = Canonical reuse)
> Seed: `42` | Extractor setting: `CFGFast(normalize=True)`
> Frozen at: 2026-11-27 (re-pinned after `normalize=True` parity fix & `ANGR_CRASH` logging on 2026-11-28)

---

## 1. Dataset Manifest

| File | SHA-256 / location |
|---|---|
| `dataset_manifest.csv` | `data_v3/manifests/dataset_manifest.csv` |
| `pe_audit_cache.json` | `data_v3/manifests/pe_audit_cache.json` |
| `sealed_test_cohort.csv` | `data_v3/manifests/sealed_test_cohort.csv` |
| `benign_x86_extraction_outcomes.csv` | `data_v3/manifests/benign_x86_extraction_outcomes.csv` |

**Manifest totals (9,284 rows):** 5,000 benign · 4,284 malware · 173 families (case-normalised; ZeroAccess/Zeroaccess counted once).

**CFGs extracted (`cfgs_pcc/`):** 6,262 total — 3,475 benign · 2,787 malware.

---

## 2. Architecture Field Fix (Amendment 1)

The original `stage1_pilot_builder.py:73` mapped `machine != 0x8664 → x86`, mislabelling ARM64/Thumb2 bins.

**Corrected mapping (from `pe_audit_cache.json`, PE Machine header):**

| Machine code | Architecture value |
|---|---|
| `0x14c` | `x86` |
| `0x8664` | `x64` |
| anything else | `ABSTAIN_UNSUPPORTED_ARCH` |

Applied to 5,296 rows that have raw files on disk. The remaining 3,988 rows (CFGs already extracted) are left untouched — angr loaded them, so their arch is confirmed by extraction.

**Post-fix distribution (extracted rows, 6,262):**

| arch | benign | malware |
|---|---|---|
| x86 | 906 | 2,398 |
| x64 | 2,569 | 359 |
| ABSTAIN_UNSUPPORTED_ARCH | 0 | 30 |

> [!NOTE]
> 30 `ABSTAIN_UNSUPPORTED_ARCH` malware CFGs are extracted (angr succeeded on them). They are excluded from the headline arch-stratified experiment. Include them only in the full-corpus ablation.

**Arch-only baseline on extracted rows:** 4,967 / 6,262 = **79.3% accuracy** (rule: x86 → malware, else → benign).

**P(malware | arch) on extracted rows:**
- P(malware | x86) = 2,398 / 3,304 = **72.6%**
- P(malware | x64) = 359 / 2,928 = **12.3%**

---

## 3. Extraction Cap History (Amendment 2)

| Batch | Files | Per-file timeout | Log |
|---|---|---|---|
| Original 5,838 CFGs (pre-2026-11-27) | 5,838 | **120 s** | `extraction_v3_progress_shard_{0,1,2,3}.csv` — `"Exceeded 120s timeout"` |
| Benign x86 new batch (2026-11-27) | 515 attempted; 424 SUCCESS | **60 s** | `benign_x86_extraction_outcomes.csv` |

> [!WARNING]
> The 60 s cap on the new batch is stricter than the 120 s cap on existing CFGs. This creates a **cap mismatch**: the 424 new benign x86 CFGs are drawn from a tighter size distribution than the malware CFGs. The 57 new timeouts are logged as `ABSTAIN: TIMEOUT` and must appear in the coverage table. Do **not** retry at 120 s — 60 s is the production cap.

---

## 4. Eligibility Criteria

A sample is **train-eligible** if **all** of the following hold:

1. `architecture ∈ {x86, x64}` (no `ABSTAIN_UNSUPPORTED_ARCH`)
2. `is_packed_guess == False` as measured from PE entropy scan — **not** hardcoded (Option A: abstain on packed)
3. CFG has `num_nodes > 0` (zero-node graphs are ABSTAIN: ZERO_NODE)
4. `label_confidence >= 0.85`
5. `file_size <= 10 MB` (or `file_size == 0` only for legacy, which is excluded from headline)
6. Not in sealed set (`sealed_test_cohort.csv`)
7. Not in pilot set (`source == 'pilot'`)
8. **Not legacy corpus** (headline experiment only — see §6)

---

## 5. Sealed Test Set

### 5a. Sealed benign (unchanged)

100 benign in `sealed_test_cohort.csv`. Of these:
- 89 CFGs present in `cfgs_pcc/`
- 11 absent (2 packed → ABSTAIN, 9 timed out → ABSTAIN)
- **86 evaluable** (non-packed, CFG present, non-zero-node)
- Rule-of-three FPR upper bound: n=86 → **~3.5%**

Sealed benign must be **group-disjoint** from training: remove any training sample from a `ProductName|OriginalFilename` group that appears in the sealed set.

### 5b. Sealed malware — REDRAWN (`sealed_malware_redraw.csv`)

**All 51 current sealed malware in `sealed_test_cohort.csv` are legacy corpus** (Winwebsec/Zbot/Mediyes/Locker/Zeroaccess). Legacy is excluded from the headline experiment, so those 51 samples are not valid blind OOD tests.

**Redraw procedure (`scripts/redraw_sealed_malware.py`, seed=42):**

Selected **9 whole non-legacy x86 families** with zero x64 rows in `dataset_manifest.csv`, zero substring collisions, and `>= 5` eligible (`is_packed_guess=False`, `conf>=0.85`, `<=10 MB`, `N>0`, non-pilot) samples, keeping all top-6 families (`GuLoader`, `BuerLoader`, `Emotet`, `Conti`, `PotaoExpress`, `TrickBot`) intact for CV:

| Family | n (eligible unpacked x86, N>0) | Sampled into sealed |
|---|---|---|
| Sality | 18 | 5 |
| WMIGhost | 16 | 5 |
| BlackCat | 14 | 5 |
| AveMaria | 13 | 5 |
| Win32.Fareit | 9 | 5 |
| Trojan.Sinowal | 8 | 5 |
| Dyre | 7 | 5 |
| All.ElectroRAT | 6 | 5 |
| VolatileCedar.Explosion | 6 | 5 |

- Output: `data_v3/manifests/sealed_malware_redraw.csv` (**45 samples**, `seed=42`).
- All remaining samples of these 9 families are **excluded from train/val/test** so sealed evaluation tests unseen-family generalization.
- Remaining non-legacy x86 unpacked malware pool for CV: **656 samples** across **83 families**.

> [!IMPORTANT]
> Never tune threshold or temperature on the sealed set. Use it only for a final smoke test. Report sealed FPR with rule-of-three bounds.

---

## 6. Legacy Corpus Handling

**912 legacy samples are excluded from the headline experiment.** Reasons:

1. `is_packed_guess = False` is hardcoded, not measured — Option A cannot be applied.
2. `file_size = 0` — no header/size baselines; size-only baseline degrades to coin flip for these rows.
3. Five-family monoculture (Winwebsec 250, Zbot 250, Mediyes 250, Locker 199, Zeroaccess 53).
4. CFGs extracted by a different pipeline version — potential fingerprint (`is_legacy` readable from graph statistics).
5. All 51 sealed malware are legacy → sealed evaluation is not blind for the GNN after legacy removal.

**Use legacy as an ablation arm only:** report headline metrics with and without legacy in separate tables.

---

## 7. Group ID and Split Assignment

**Group ID** = `ProductName|OriginalFilename` (from PE headers, benign only; malware uses `family` as group).

- 365 benign groups appear in both x86 and x64 (cross-arch twins).
- Sealed benign has group IDs — any training sample from a matching group must be excluded.
- Use `StratifiedGroupKFold` with group = group_id; ensure no group straddles train/val/test/sealed.

**x64 benign subsampling recipe:**
- Keep ~440 non-System/Native x64 benign (by source/ProductName)
- Keep ~400 stratified System/Native x64 benign (stratified by OriginalFilename group + node count bin)
- Remaining ~1,600 x64 benign → FPR-only holdout (group-disjoint from train/test)

**CobaltStrike cap:** ≤ 100 samples in training (x64 malware); report non-CS TPR (n≈91) separately.

---

## 8. Cell Weights

Apply **arch × label** cell weights to flatten P(malware|arch) to 0.5 within each arch:

| arch | label | n (extracted) | weight |
|---|---|---|---|
| x86 | benign | 906 | 2,398 / 906 ≈ **2.65** |
| x86 | malware | 2,398 | 1.0 |
| x64 | benign | 2,569 | 1.0 |
| x64 | malware | 359 | 2,569 / 359 ≈ **7.16** |

> [!NOTE]
> Do **not** stack cell weights with global class weights — that double-counts. Set `class_weight=None` in the model and pass sample weights computed from the table above.

---

## 9. Option A: Packed Abstention

**Rule:** ABSTAIN on `is_packed_guess == True` as measured from PE section entropy (not hardcoded).

- ~40% of manifest malware is packed (1,693 / 4,284); abstention appears in the coverage table.
- Legacy corpus cannot participate in this rule (hardcoded False).
- Report coverage per class: what fraction ABSTAINs for packing, unsupported arch, timeout, zero-node.

**ABSTAIN reasons (add to `src/models/abstention.py` UI list):**
- `ABSTAIN: PACKED` — is_packed_guess == True
- `ABSTAIN: UNSUPPORTED_ARCH` — architecture not in {x86, x64}
- `ABSTAIN: TIMEOUT` — extraction exceeded 60 s cap
- `ABSTAIN: ANGR_CRASH` — `angr` CFGFast disassembly failure (e.g. `NoneType` in `_block_is_cxx_frame_handler3`); never evidence of benign
- `ABSTAIN: ZERO_NODE` — CFG has num_nodes == 0

---

## 10. Metrics

**Primary (headline, x86 non-legacy):**
- Per-arch OOF TPR @ FPR=0.1% and FPR=1%
- Family-cluster bootstrap CIs for top 5 non-legacy x86 families (10,000 resamples)
- Coverage per class (% that ABSTAIN for each reason)

**Secondary (x64):**
- Same metrics, labeled "secondary / limited (n≈202 malware, 0 sealed malware)"
- Do not claim cross-arch generalization

**All experiments:**
- PPV at 1% and 5% prevalence (Bayes from TPR/FPR)
- Sealed FPR with rule-of-three bounds (n=86 → ~3.5% upper)
- Per-family recall (top 10 families by n, non-legacy x86)

---

## 11. Baselines (run before or alongside GNN)

| Baseline | Features | Model |
|---|---|---|
| Arch-only floor | `architecture == x86` | Constant rule |
| Size-only per arch | `file_size, num_nodes, num_edges` | LightGBM / LogReg (per arch) |
| No-message-passing | Global mean+max pool of 44D node features | 2-layer MLP |
| Manifest + CFG summary | `file_size, N, E, sum(instr_counts), arch` | LightGBM / LogReg |

> [!NOTE]
> `file_size == 0` for all legacy rows — exclude legacy from size-only baseline or impute from CFG JSON byte size. Report separately.

---

## 12. WSL2 Setup

`.wslconfig` (at `C:\Users\SOORYA\.wslconfig`):
```ini
[wsl2]
memory=11GB
processors=8
```

> [!IMPORTANT]
> `memory=11GB` leaves ~4.4 GB for Windows. `memory=12GB` leaves only ~3.4 GB — do not use.

After editing: `wsl --shutdown` (verify no Docker/WSL work is running first), then `wsl -d Ubuntu-22.04`.

**Pipeline parity check (before featurizing in WSL2):**
Re-extract ~20 existing files in WSL2 and compare node/edge counts with stored CFGs.
angr=9.2.213, capstone=5.0.6 must match the Windows `.venv`.

**DataLoader:** `num_workers=0` for all DataLoaders (WSL2 spawn-based workers each copy the cache).

**Keep CFGs on WSL ext4** (`~/graphshield/`), not `/mnt/c` (9p bridge is slow for 27 GB).

---

## 13. Pre-Run Checklist

- [x] `sealed_malware_redraw.csv` committed with seed=42
- [ ] Group IDs assigned across both arches; group-disjoint split verified
- [x] `architecture` column recomputed from PE audit cache (`fix_manifest_architecture.py`)
- [ ] 30 extracted `ABSTAIN_UNSUPPORTED_ARCH` malware excluded from headline splits
- [ ] Cell weights computed and embedded in training script
- [ ] CobaltStrike capped at ≤100 in x64 training split
- [ ] Legacy entirely excluded from headline training splits
- [ ] `is_packed_guess` verified from PE entropy (not hardcoded) for all non-legacy rows
- [ ] Baselines run and results recorded before GNN training
- [ ] angr/capstone versions verified in WSL2
- [ ] Pipeline parity check completed (20-file re-extraction)
- [x] `git add` + `git commit` this file and updated manifest before `train_production_v3.py`
