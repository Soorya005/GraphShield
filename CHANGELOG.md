# CHANGELOG — GraphShield

All scoping decisions, exclusions, methodology deviations, and limitations are
recorded here. This document becomes the "Limitations" and "Methodology" sections
of the final research report.

---

## Dataset Provenance (§0.5.1)

**Dataset:** "Malware Detection PE-Based Analysis Using Deep Learning Algorithm Dataset"  
**Associated paper:** Pham Tuan et al. (2018)

### Malware samples
- Originate from **VirusShare** and the **Malicia project**
- Winwebsec, Zbot, Zeroaccess correspond to families associated with the Malicia dataset
- Locker and Mediyes originate from VirusShare

### Benign samples
- Originate from **legitimate software/application sources**, including CNET / Download.com
- These are general-purpose Windows application binaries, NOT Windows system files

### Distribution confound — MUST report as limitation
The benign and malware samples originate from **fundamentally different collection
channels, software vintages, and packaging ecosystems**:
- Malware: VirusShare hashes and Malicia crawl (typically 2011–2013 era)
- Benign: CNET/Download.com software packages (vintage unknown, likely different era)

A classifier may learn provenance/distribution signals (PE metadata, timestamp
distribution, linker version) rather than genuine malware semantics.

**Conclusion rule:** High benchmark performance must NOT be interpreted as
demonstrated real-world generalization. Results must be explicitly framed as
"benchmark discrimination performance" and the distribution confound reported
as a limitation.

---

## Duplicate Handling (§0.5.3 — actual scan results)

**Scan date:** 2026-09-18  
**Total files:** 9,970  
**Unique SHA-256 hashes:** 9,952  
**Duplicate groups:** 16  
**Total files involved in duplicates:** 34  

### Classification

| Category | Groups | Notes |
|---|---|---|
| Train-only | 10 | All benign — multi-name binaries (e.g. `gawk.exe`/`gawk-3.1.7.exe`, `gcc-ar.exe`/`x86_64-w64-mingw32-gcc-ar.exe`) |
| Test-only | 6 | All benign — multi-name binaries (e.g. `d2u.exe`/`dos2unix.exe`/`mac2unix.exe`, Octave suite) |
| **Train/test boundary** | **0** | **No cross-boundary duplicates found** |

### Decision
- **No train/test leakage from duplicates** — the official benchmark is clean
- The 10 train-only duplicate groups: deduplicate within training pool before creating validation folds (keep one representative per hash)
- The 6 test-only duplicate groups: deduplicate within test pool (keep one representative per hash) to avoid inflating test statistics
- The official benchmark ordering is preserved — no samples moved between splits
- Deduplication removes 18 files; 9,952 unique samples remain

### Train-only duplicate groups (all benign)
1. `gawk-3.1.7.exe` / `gawk.exe`
2. `gcc-ar.exe` / `x86_64-w64-mingw32-gcc-ar.exe`
3. `gcc-nm.exe` / `x86_64-w64-mingw32-gcc-nm.exe`
4. `gcc-ranlib.exe` / `x86_64-w64-mingw32-gcc-ranlib.exe`
5. `invproj.exe` / `proj.exe`
6. `LeagueClientUx.exe` / `LeagueClientUxRender.exe`
7. `mkoctfile-4.2.1.exe` / `mkoctfile.exe`
8. `pgawk-3.1.7.exe` / `pgawk.exe`
9. `pkg-config.exe` / `x86_64-w64-mingw32-pkg-config.exe`
10. `unzip.exe` / `zipinfo.exe`

### Test-only duplicate groups (all benign)
1. `d2u.exe` / `dos2unix.exe` / `mac2unix.exe`
2. `geod.exe` / `invgeod.exe`
3. `octave-4.2.1.exe` / `octave.exe`
4. `octave-cli-4.2.1.exe` / `octave-cli.exe`
5. `octave-config-4.2.1.exe` / `octave-config.exe`
6. `u2d.exe` / `unix2dos.exe` / `unix2mac.exe`

---

## Non-PE Files (§0.5.2 — actual scan results)

**Total non-MZ files:** 12 (all benign, 0 malware)

| File | Split | Format |
|---|---|---|
| `adaminstall.exe` | Benign test | Windows Cabinet (DCS\x01) |
| `aspnetca.exe` | Benign test | Windows Cabinet (DCS\x01) |
| `BootExpCfg.exe` | Benign test | Windows Cabinet (DCS\x01) |
| `evntwin.exe` | Benign test | Windows Cabinet (DCS\x01) |
| `ldifde.exe` | Benign test | Windows Cabinet (DCS\x01) |
| `LockAppHost.exe` | Benign test | Windows Cabinet (DCS\x01) |
| `LogCollector.exe` | Benign test | Windows Cabinet (DCS\x01) |
| `SettingSyncHost.exe` | Benign test | Windows Cabinet (DCS\x01) |
| `sysprep.exe` | Benign test | Windows Cabinet (DCS\x01) |
| `iissetup.exe` | Benign train | Windows Cabinet (DCS\x01) |

**Decision:** Flag as `skip_non_pe` in manifest. Do not silently drop. 10 from test, 2 from train.
These are 1.2% of benign samples (12/1000) — negligible but documented.

---

## File Size Distribution (§1.2)

**Actual scan results:**
- Min: 9,360 bytes (9.1 KB)
- Max: 4.92 MB
- Average: ~300 KB
- Files > 5 MB: **0** (none)

**Decision:** 5 MB cap is kept as a configurable safeguard but is inactive on this dataset.
Must be documented explicitly so a reader doesn't assume it excluded samples.

---

## Family Split Clarification (§0.5.4)

The official benchmark contains the **same malware families in both train and test**.
This means the official benchmark does NOT test family-holdout generalization.

**Primary benchmark:** Official Train → GraphSAGE → Official Test  
This is the main A-vs-B comparison table.

**Cross-Family Generalization Probe (supplementary, if implemented):**
- Train on 4 families, test on the 5th (unseen)
- Repeat for each family as held-out
- Results reported separately, NOT combined with primary benchmark table

If this probe is not implemented due to scope/time, its absence must be
documented as a limitation of the generalizability claim.

---

## Validation Methodology (§0.5.5)

- Model selection and hyperparameter tuning: **stratified k-fold (k=5) within official training pool only**
- Official test set: touched exactly **once**, after model finalization
- Test set must NOT be used for: SVD fitting, normalization, hyperparameter tuning, early stopping, threshold selection
- Because benign training pool = 700 samples only, minority-class metric variance across folds must be explicitly monitored

---

## PE Metadata Baseline (§0.5.2) — CRITICAL FINDING

**Run date:** 2026-09-18  
**Classifier:** coarse PE/header metadata only — NO CFG, NO instructions, NO API names  
**Split:** official train (6,974) / official test (2,976)

| Classifier | Accuracy | F1 (malware) | ROC-AUC |
|---|---|---|---|
| RandomForest (n=100) | **0.9973** | **0.9985** | **0.9996** |
| LogisticRegression | 0.9933 | 0.9963 | 0.9997 |

**Top discriminating features:**
1. `machine` (CPU architecture: x86 vs x64) — importance 0.14
2. `pe_timestamp` (compilation era) — importance 0.10
3. `has_section_.pdata` (x64 exception table, absent in x86) — importance 0.10

**CRITICAL FINDING:**  
The dataset is trivially separable by CPU architecture and compilation era alone.
Malware samples (VirusShare/Malicia, ~2011-2013) are predominantly x86 (32-bit).
Benign samples (CNET/Download.com) appear predominantly x64 (64-bit), from a
different software era. A classifier with ZERO code knowledge achieves 99.85% F1.

**Mandatory reporting rule:**  
- This baseline result MUST appear alongside all GNN results in the final report  
- All performance claims must be framed as "benchmark discrimination" not "learned malware semantics"  
- The A-vs-B comparison (raw vs compressed CFG) remains valid as a relative comparison  
- Do NOT claim real-world generalizability from this benchmark alone  

**Does this invalidate the experiment?** No — the A-vs-B comparison of graph reduction
impact is an internal comparison; both arms face the same shortcut equally.
But the HEADLINE claim must be scoped accordingly.

---

## x86-Architecture-Controlled Supplementary Experiment (Approved 2026-09-18)

**Status:** Approved — implementation in progress

### Experiments D & E
- **D**: x86-controlled Raw CFG + GraphSAGE
- **E**: x86-controlled Protected Chain-Compressed CFG + GraphSAGE

### Rationale
PE metadata baseline (RF) achieved 99.85% F1 / 0.9996 ROC-AUC using ONLY coarse
PE header fields, with `machine` (CPU architecture) as the top feature (importance 0.14).
Malware is 99.97% x86; benign is ~53% x64. Filtering to x86-only removes this
specific shortcut.

### Approved methodology
- Use only valid x86 PE samples (pefile `Machine == 0x014c`)
- Preserve official train/test boundary — no re-merging
- No random undersampling of malware to force balance
- Class-weighted loss (`w_c = n / (n_classes * n_c)`) — **required**, **documented**
- Stratified 5-fold CV within x86 train pool
- **Mandatory metrics**: benign precision/recall/F1, malware precision/recall/F1,
  macro-F1, ROC-AUC, confusion matrix, class counts alongside every result
- **Forbidden metric as primary**: accuracy (misleading at 20:1 imbalance)

### Confirmed counts (from generate_splits.py — actual output)
| | Benign | Malware | Ratio |
|---|---|---|---|
| x86 train | **302** | 6,278 | **20.8:1** |
| x86 test | **139** | 2,689 | **19.3:1** |

Note: counts differ slightly from feasibility estimate (306/143) because the
full pefile parse in splits.py found additional parse-error files excluded at
the scan stage (e.g. `pconfig.exe`, `wpmmapi.exe`, `fsynonym.exe` etc.)

Class weights (computed): benign=10.894, malware=0.5241

Primary split counts confirmed:
| | Benign | Malware | Ratio |
|---|---|---|---|
| primary train | 685 | 6,279 | 9.2:1 |
| primary test  | 277 | 2,691 | 9.7:1 |

Class weights (primary): benign=5.0832, malware=0.5545

### Known limitations of the x86-controlled experiment
1. Controls CPU-architecture confound only
2. Compilation era difference (malware ~2011-2013 vs benign vintage) may remain
3. Linker version, software ecosystem, section layout differences may remain
4. x86 benign test (n=143) is small — minority-class metric variance will be high
5. Class imbalance (20:1) is worse than primary benchmark (9:1)
6. Do NOT claim this removes all dataset confounding

### Relationship to primary benchmark
- Experiments D & E are **supplementary only**
- Primary benchmark (A, B, C) is unchanged and must be reported first
- Results from D & E are labeled "x86-Architecture-Controlled Robustness Probe"
- D & E results are NOT combined with primary A/B comparison table

---

## Phase 1 Pilot Extraction (Approved 2026-09-18)

**Status:** Completed. Full dataset extraction running.

### 1. Actual Measured Pilot Findings (100 samples)
* Overall success: 89/100 = 89%
* Benign success: 96%
* Malware success: 82%
* Timeout failures: 3
* Crash failures: 8 (TypeError: 'NoneType' object is not subscriptable in angr CFGFast)
* Benign median nodes: 2,581
* Malware median nodes: 4,950
* Benign median edges: 4,006
* Malware median edges: 5,955
* Benign median largest-component fraction: 0.98
* Malware median largest-component fraction: 0.94
* Benign median entry reachability: 0.46
* Malware median entry reachability: 0.22
* Regular self-loops: benign median 26, malware median 87
* Hooked self-loops: median 0 in both groups

### 2. Methodological Constraints & Interpretation
* **Entry-Point Reachability**: Only approximately 22% of discovered malware CFG nodes are reachable from the PE entry point at the median in the pilot. This is recorded purely as an observed structural characteristic. Hypotheses such as obfuscation, unpacking stubs, analysis artifacts, or unreachable/disconnected code remain unproven possibilities. No causal claims are made without evidence.
* **GNN Hardware Feasibility**: We make no premature claims that large graphs (e.g. 35k nodes) will "easily fit" into 16 GB RAM. The Phase 5 profiler will empirically determine memory feasibility.
* **6,000-Node Training Cap**: This cap will NOT be applied during extraction. All valid graphs, regardless of size, are extracted and retained. The >6,000 node statistics will be reported post-extraction to inform the Phase 5 scoping decision.

---

## Phase 1 Full Extraction Interruption & Recovery (Engineering Incident — 2026-09-19)

**Status:** Halted at sample 1,214 / 9,970. Recovery pipeline implemented and verified. Full extraction paused awaiting user approval.

### 1. Incident Description & Root Cause
* **Incident:** Batch extraction was launched on the full 9,970 sample dataset. At sample 1,214 (`VirusShare_1ee8b080edb9ecf17e0bf80e015290c8.exe`), the script crashed with `FileNotFoundError: [WinError 2] The system cannot find the file specified`.
* **Root Cause:** Windows Defender real-time protection detected malware binaries as `angr` opened and analyzed them, subsequently quarantining/deleting files from `C:\Users\SOORYA\Downloads\Dataset (1)\Dataset\Virus` during extraction. The file disappeared immediately before `path.stat().st_size` was called.
* **Impact on Source Dataset:** All 1,000 Benign source files remained intact. Only ~20 malware binaries remained in `Dataset/Virus`; the rest were quarantined. The original RAR archive (`C:\Users\SOORYA\Downloads\Dataset (1).rar`, 2.4 GB) is completely intact.

### 2. Verified Partial Extraction State (Before Halt)
* **Total processed in manifest:** 1,213 samples
* **Benign:** 1,000 attempted
  * 965 successful CFG extractions
  * 12 skipped (confirmed non-PE/MZ binaries)
  * 12 failures (angr exception)
  * 11 timeouts (>120s)
* **Malware:** 213 attempted
  * 194 successful CFG extractions
  * 15 failures (angr exception)
  * 4 timeouts (>120s)
* **Total valid CFGs on disk:** 1,172 (1,159 matching manifest success records, plus 13 post-timeout artifacts)
* **Manifest integrity:** 100% intact. All 1,213 records safely preserved in `data/processed/manifest.csv` and backed up to `data/processed/manifest.csv.bak`.

### 3. Pipeline Robustness & Recovery Implementation
* **Manifest-Driven Resume:** Extractor reads existing manifest. A sample is skipped if and only if it has a `status == 'success'` record AND its corresponding CFG file on disk exists, is non-empty, and parses as valid JSON with `nodes` and `edges`.
* **Safe Filesystem Handling:** All calls to `path.is_file()`, `path.stat()`, `sha256()`, and `is_pe()` are wrapped in `try/except (FileNotFoundError, PermissionError, OSError)`. If a file disappears or is locked, `status='failure'` is recorded with a descriptive reason and the batch continues without terminating.
* **Crash-Safe Atomic Manifest Writes:** Manifest updates use temporary files, flush, `os.fsync`, and atomic `os.replace`. Prevents malformed or truncated CSV rows on interruption. Safety backup `manifest.csv.bak` refreshed automatically.
* **Duplicate Prevention:** Manifest is indexed by `(filename, label)`. Retrying previous failures or processing existing items updates the row in-place rather than creating duplicate rows.
* **Explicit Retry Control:** Added `--retry-failed` (default: True) to retry previous timeouts and angr failures when files are restored, with `--no-retry-failed` option available.
* **Deterministic Ordering:** Files sorted by `(label, family, filename.lower())` ensuring reproducible traversal.
* **Dry-Run & Verification:** Added `--dry-run` and `--sample-limit` flags. Verified via automated test suite `tests/test_extractor_recovery.py` (5/5 tests passing).

---

## Experimental Invariants

For the A-vs-B comparison, the following must be identical:
- Samples, train/val/test assignment, feature extraction configuration
- SVD configuration (fitted on train only, never on val/test)
- Model architecture, hyperparameters, optimizer, LR schedule, epochs
- Random seeds, batch size, evaluation procedure

The ONLY intended difference: graph representation (raw CFG vs. chain-compressed CFG).

---

## Static Analysis Requirement

All malware analysis is **static only**. No binary execution, dynamic emulation,
or launching of malware samples. CFG extraction treats binaries as input data files.

---

## Reproducibility Record (template — filled per experiment)

| Field | Value |
|---|---|
| Dataset path | `C:\Users\SOORYA\Downloads\Dataset (1)\Dataset` |
| Dataset paper | Pham Tuan et al. (2018) |
| Random seed | TBD (will be fixed before training) |
| Split file | `data/splits/*.json` |
| Feature config | `config/features.yaml` (TBD) |
| Reduction config | `config/reduction.yaml` (TBD) |
| Model architecture | 2×SAGEConv(64), global mean+max pool, MLP head |
| angr version | 9.2.213 |
| NetworkX version | 3.6.1 |
| scikit-learn version | 1.9.1 |
| Python version | 3.11.9 (.venv) |
| OS | Windows |
| Hardware | 16 GB RAM, no dedicated GPU |

---

## Open Limitations (carry to final report)

1. **Distribution confound:** benign and malware samples from different sources/vintages
2. **No temporal metadata:** temporal split not possible; temporal generalization untested
3. **No family holdout in primary benchmark:** the same families appear in both train and test
4. **Class imbalance:** 1,000 benign vs 8,970 malware (9:1) — per-class metrics mandatory
5. **12 non-PE benign files excluded:** negligible count but asymmetric (all benign)
6. **Node cap (6,000):** if applied, must be checked for class/family imbalance in exclusions
7. **No real-world generalization test:** benchmark result ≠ real-world malware detector

---

## Uniform-Extraction & Calibration Progression (`v3` -> `v5.1.0` Deployed -> `v6.0.0` Pilot -> `v7` Prototypes)

Detailed provenance, cluster-bootstrap confidence intervals, and full disclosures are recorded in [`docs/RESULTS_DRAFT.md`](docs/RESULTS_DRAFT.md), [`docs/HANDOFF.md`](docs/HANDOFF.md), and [`docs/THESIS_OUTLINE.md`](docs/THESIS_OUTLINE.md).

- **`v3`–`v4` Uniform Extraction (`2026-12-11` to `2026-12-13`):** Eliminated the `v2` `CFGFast` extraction-regime confound (`normalize=False` malware vs `normalize=True` benign), expanded third-party and older-linker benign cohorts (`protocol_splits_v4.csv`), added `--cap-ms-os 280`, and verified Ground Rule 4 (no PE header/import/entropy/toolchain inputs enter the GNN).
- **`v5` & `v5.1.0` Deployed Production Bundle (`2026-12-14` to `2026-12-18`, `models_v5/`):** Trained 3-seed Fold-0 `ImprovedGraphShield` (`44`-dim structural + pickle-free `fitted_svd_32_v5_components.npz`, `3,380` uniform CFGs), calibrated per-arch 3-zone thresholds on cross-fitted OOF (`x86: [-1.3534, +3.3894]`; `x64: [-3.0552, +2.9423]` with `seed_spread < 2.5`), and hardened `src/web/` (SHA-256-only CFG cache, streaming upload size caps, `/api/explain` pre-screen gates). Remains the active deployed web bundle for external evaluations (`t1`–`t3`).
- **`v6.0.0` Pilot & `external_test_v6` (`2026-12-19`, `models_v6/` — not deployed):** Added matched `v6_cv` (`172` benign + `93` non-`CobaltStrike` `x64`/MinGW/Go/Rust malware; `3,784` uniform CFGs total) while quarantining `external_test_v6` (`n = 139`). Improved `x64` OOF AUC (`0.8770 -> 0.9004`), single-shot `external_test_v6` (`0.8994` `x64` AUC, `0/44` `x64` FPs, `0/77` missed malware), and `DikeDataset` (`4,062` scored: AUC `0.9931 -> 0.9961`, coverage `48.65% -> 74.99%`), but held out of deployment because `x64` coverage (`17.59%`) stayed below the `>= 40%` gate.
- **Month 2–3 / `v7` Offline Prototypes (`2026-12-20`, `v5.1.0` kept frozen):**
  - Opt-in static `upx -d` pipeline wiring (`unpack_upx: false` default) + Dike `PACKED` audit (`Candidate A exec_only` admits `2,941` non-exec-entropy PEs where `v6.0.0` Pilot catches `66/100` calibrated / `100/100` direct `p = 0.5`; `63/72` Dike UPX headers modified/un-unpackable).
  - Pure `Capstone` (`skipdata=True`) fast CFG extractor (`30/30` `angr` `> 3 MB` timeouts recovered in median `3.494s`; requires uniform `v7` re-extraction).
  - Pure-graph `91D` GBDT + 3-hop GNN hybrid (`v6` Fold-0 `x64` AUC `0.9111 -> 0.9200`, `x64` FPR `@0` `22.56% -> 17.44%`).
  - Local `.DLL` export-seeded specialist (`0.9992` CV AUC across `149` local DLLs, source confound disclosed) and zero-dependency ECMA-335 `.NET` CIL extractor (`151/154` Dike `.NET` extracted; `0.9588` CV AUC via pure-graph `RandomForest` vs `0.4711` GNN at `n = 15` malware).
