# GraphShield `v3` Data & Uniform Extraction Plan

**Status:** Evidence/design document; authorized retrieval was attempted, benign expansion split frozen, no scoring or training run yet · **Date:** 2026-12-04

> [!IMPORTANT]
> **`MV-v3` (benign-only expansion on top of the frozen `v2` cache) is withdrawn.**
> Forensics on the `4,124`-graph `v2` cache showed three mixed `CFGFast` extraction regimes strongly correlated with class label (`595/595` `normalize=False, resolve_indirect_jumps=False` graphs are malware, `459/459` `normalize=True, data_references=True` graphs are benign, and `3,069` are `normalize=True, data_references=False`, plus `1` unknown). Adding `norm=T, dr=T` benign binaries onto a `norm=F, rij=F`-skewed malware training set cannot resolve and would worsen train/serve extraction skew.

---

## 1. Single Shared Extraction Function & Manifest Logging

Both live serving ([src/web/bundle.py](file:///c:/Users/SOORYA/projects/major%20project/malware/src/web/bundle.py)) and all batch extraction scripts must call **one shared extraction function** (refactoring batch scripts onto `run_angr_subprocess()` / `extract_and_featurize()` in `bundle.py`).

### Pinned `v3` Extraction Settings *(Exact Match to Live `bundle.py` Today)*
- **Environment:** `angr == 9.2.213`, `capstone == 5.0.6` (no `angr` upgrade).
- **Project loader:** `angr.Project(file_path, auto_load_libs=False)`
- **`CFGFast` call:** `proj.analyses.CFGFast(normalize=True, data_references=True, resolve_indirect_jumps=True)` *(exact match to `bundle.py`'s `proj.analyses.CFGFast(normalize=True)` defaults today).*
- **Mandatory parity & safety guards:**
  - `is_hooked = bool(proj.is_hooked(n.addr))` (fixed in commit `ddc248c`).
  - `_safe_cxx_frame_handler3` monkeypatch (`ANGR_CRASH` fix for `x86` `NoneType` `byte_string`).
  - `timeout_s = 60` (`x86`) / `120` (`x64`), `memory_cap_mb = 4096`, `max_nodes_abstain = 150000`.
- **Static pre-filters (same order as `WebAnalysisPipeline`):** reject `TOO_LARGE (>15 MB)`, `INSTALLER`, `FROZEN_SCRIPT`, `DOTNET`, `MIXED_MODE_CLI`, `DLL` (`IMAGE_FILE_DLL`), `UNSUPPORTED_ARCH`, `PACKED` before launching `angr` so deployment scope matches training scope (zero `.dll` stubs in `v3`).

### Required Per-SHA Manifest Columns
Log for **every** `v3` graph in `protocol_splits_v3.csv` / `extraction_v3_uniform_log.csv`:
- `sha256`, `batch_id`, `extraction_date`
- `angr_version` (`9.2.213`), `capstone_version` (`5.0.6`)
- `normalize` (`True`), `data_references` (`True`), `resolve_indirect_jumps` (`True`)
- `timeout_s` (`60` or `120`), `status` (`SUCCESS` / `TIMEOUT` / `ANGR_CRASH` / pre-reject code), `num_nodes`, `num_edges`, `elapsed_s`.

---

## 2. Re-Extraction Cost for the `2,765` Benign Raw PEs on Disk

- **Already on `norm=T, dr=T`:** **`459`** benign (`111 x64`, `348 x86` from `2026-11-28`, `100%` parity-verified on `10/10` random samples in `parity_sample_30_v2.csv`).
- **Remaining benign raw PEs on disk (`100%` present):** **`2,765`** (`2,323 x64` + `441 x86` from `2026-10-30_31`, plus `1 x86` `unknown_2026-11-27`).
  - Note: excluding `IMAGE_FILE_DLL` `.dll` files upfront (to match the production `DLL` gate) removes `351` CV `x64` DLLs and `1,086` `holdout_x64` DLLs, leaving **`1,328` non-DLL benign EXEs** (`598` CV `x64` + `350` holdout `x64` + `~380` `x86`/sealed) if DLLs are excluded prior to `angr`, or **`2,765`** if all existing benign SHAs are re-extracted.
- **Runtime estimate (sequential WSL2 ext4, pinned `angr 9.2.213`):**
  - At `~5–8s` mean per `x64` binary and `~3–4s` per `x86` binary:
    - **All `2,765` benign:** **~4–6 CPU hours** sequentially (or **~1.5–2.5 hours** with 3–4 worker processes within WSL2 `11 GB` RAM).
    - **EXE-only subset (skipping `.dll`s):** **~2–3 CPU hours** sequentially.

---

## 3. Malware Retrieval Status and Safety *(Updated 2026-12-11)*

- With an authorized key (`ABUSECH_AUTH_KEY` via env from mode-`600` `~/.abusech_key`), [retrieve_and_extract_v3_malware.py](file:///c:/Users/SOORYA/projects/major%20project/malware/scripts/retrieve_and_extract_v3_malware.py) completed uniform WSL2 `ext4` retrieval/extraction across the `900` cached `v2` malware targets (`736` MalwareBazaar + `164` `theZoo`):
  - **Retrieved & SHA-256 verified:** **`895 / 900` (`99.4%`)** (`734` `MB_OK` + `1` reconciled pre-key orphan `eb3f700f...` [`6,382` nodes] + `160` `THEZOO_OK`; `5` unavailable: `1` `MB_file_not_found`, `4` `THEZOO_NOT_FOUND`). `0` `HTTP 403`/`429` errors across all `576` post-key requests logged in `malwarebazaar_request_attempts.csv`.
  - **Uniform `v3` CFGs extracted (`run_angr_subprocess`, `norm=T, dr=T`):** **`842 / 900` (`93.6%`) `SUCCESS`** (`187` `x64`, `655` `x86`; `689` MalwareBazaar + `153` `theZoo`), **`53` `TIMEOUT`**, **`5` `NOT_RETRIEVED`**, **`0` `ANGR_CRASH`**. All raw malware files and temp staging dirs deleted after extraction (`0` remaining).
  - **Family & toolchain coverage:** `95 / 101` families have `>= 1` CFG (`6` single-sample `theZoo` families had `0`: `AndroRat_6Dec2013`, `Cryptowall`, `MSIL.Tyupkin`, `Matsnu`, `Ransom.Petya`, `Win32.Hupigon`; `37/37` MalwareBazaar families present). Corrected `SUCCESS` toolchain tags (`n = 841` + `1` orphan): `msvc_rich=481`, `nsis_inno=198`, `gcc_mingw=73`, `non_rich_other=66`, `go_buildinfo=23` (`96` total `gcc_mingw` + `go_buildinfo`; `94` in CV `train/val/test`, **`>= 30` making Criterion 2 testable**).
- Combined [protocol_splits_v3.csv](file:///c:/Users/SOORYA/projects/major%20project/malware/data_v3/manifests/protocol_splits_v3.csv) (`2,760` rows, `SEED=42`): **`2,596` verified `1`-to-`1` uniform CFGs on WSL2 `ext4`** (`1,721` benign base + `33` non-MSVC benign expansion + `842` malware; `0` missing, `0` zero-node graphs), plus `159` `TIMEOUT`s and `5` `NOT_RETRIEVED`. **`v3` training has NOT started yet** (awaiting explicit user `"go"`).

---

## 4. `v3` Pre-Registered Pass/Fail Criteria (Preserved)

The criteria remain design targets, but the small, source-concentrated sample makes them descriptive until the acceptance requirements in Section 5 are met:
1. **Benign FPR Reduction:** record `v2`'s baseline FPR on `holdout_v3_toolchain` first; `v3` must achieve a vendor-clustered bootstrap **95% CI upper bound `< 25%`** (and `>= 25 pp` paired reduction; `ΔFPR` CI excluding `0` if baseline `< 50%`).
2. **Malware Recall Preservation (Criterion 2):** report raw-logit/probability distributions of all evaluated non-MSVC malware; if retrieved + evaluated Go/MinGW malware reaches **`n >= 30`**, TPR drop vs baseline must be `<= 5 pp` (note: **Criterion 2 becomes testable if retrieval/supplemental sourcing yields `n >= 30` unpacked Go/MinGW malware**; otherwise mark `Inconclusive (underpowered)`).
3. **Anti-Gaming / Regression Guard:** on matched uniform-extraction 5-fold OOF CV, overall OOF AUC drop and `MSVC` benign FPR increase must stay within `max(Phase 2 seed SD, 0.005)`.

---

## 5. Fallback `v3` Design: 153 theZoo CFGs + 305 Cached Malware Graphs

**Status: design and evidence review only. No `v3` training, new split rows, or MalwareBazaar retries are authorized by this document.** The fallback combines the 153 successful CFGs from the authorized theZoo retrieval with the 305 cached malware graphs previously identified as `normalize=True, data_references=False`. Before any future freeze, deduplicate by SHA-256; `458` is the nominal sum, not a guaranteed unique count.

### Composition and Per-SHA Extraction Disclosure

| Cohort | Available count | Extraction regime | Scope and caveat |
|---|---:|---|---|
| Newly retrieved theZoo | `153` CFG successes from `160` SHA-verified PEs; `7` timed out | `angr 9.2.213`, `capstone 5.0.6`, `normalize=True`, `data_references=True`, `resolve_indirect_jumps=True`, `auto_load_libs=False` | 65 families among 160 verified inputs; 63 among successful CFGs. All are theZoo-source samples. The seven timeouts have no graph. |
| Cached malware subset | `305` graphs | `normalize=True`, `data_references=False` | 13 families; 290 CV graphs (131 x64 across 7 families; 159 x86 across 11 families), 15 sealed, zero malware in the existing holdout. Settings beyond the known columns must remain unknown until verified per SHA. |

These are **not extraction-identical cohorts**: the `data_references` setting differs, and the prior parity check found minor differences for `2 / 14` sampled cached graphs. Keep both regimes explicit; do not describe the combined fallback as uniformly extracted or attribute observed effects to toolchain alone.

Before any split addition, create a per-SHA audit table containing at least: `sha256`, label, family, source, sample-era/source date, architecture, toolchain tag and tagger version, origin cohort, graph-file SHA-256, `angr_version`, `capstone_version`, `normalize`, `data_references`, `resolve_indirect_jumps`, `auto_load_libs`, timeout, extraction status, node/edge counts, and split. Record unknown values as unknown rather than copying settings from a neighboring batch. Verify the 153 theZoo SHA values against the cached 305 set, preserve all original cached SHAs and extraction provenance, and log any duplicate or excluded SHA with its reason. Report the 7 theZoo timeouts separately; do not encode them as zero-node graphs.

### Limits: Families, Architecture, and Source/Era Confounding

- The 305 cached graphs represent only **13 families** and **24 x64 non-CobaltStrike CV samples**. The previously matched v2 result on those 24 was **12.50% TPR (`3/24`)** and **0.8511 AUC**; this is descriptive and is not a powered generalization result.
- The new theZoo retrieval contains **16 successful x64 non-CobaltStrike CFGs**. It adds breadth but is still one source/collection regime and does not repair the missing modern-family or source coverage.
- If all 153 new CFGs are SHA-distinct from the 305 cached graphs, the nominal fallback is 458 malware graphs versus 1,721 successful benign graphs: **21.0% malware** among those 2,179 graphs, versus **33.5%** if all 900 planned malware graphs were available alongside the 1,787 benign EXEs. Deduplication, the 7 malware timeouts, the 66 benign base timeouts, the 16 unrecovered vendor-expansion timeouts, and retrieval failures therefore alter both class balance and source/family composition; this ratio is a planning estimate, not a frozen training count.
- The newly retrieved cohort has only **2 successful `gcc_mingw` samples and no Go-tagged samples**. The cached 305 subset must be retagged with the corrected parser and SHA-deduplicated before deciding whether Criterion 2 reaches its minimum. The old `n=9` was a historical usable non-overlapping count from the 54-file gate, not a verified current total.
- The old raw-tag artifact has 191 rows all marked `has_rich_header=False`; only 92 were readable and the corrected inspection found 32/92 Rich Headers. The other 99 are missing/unreadable and unknown. Never reuse the artifact's old `2/5/12`, `0/191`, `0/92`, or `89.5%-vs-0` claims as current evidence.
- Source and sample era are strongly associated with label in the frozen manifest. This is a plausible shortcut/confound, not evidence that a specific source feature is learned:

| Frozen-manifest source / era | Label | n | Interpretation |
|---|---:|---:|---|
| MalwareBazaar, 2020–2023 | malware | 266 | Malware only |
| MalwareBazaar, 2024–2026 | malware | 434 | Malware only |
| theZoo, broad 2013–2024 archive range | malware | 307 | Malware only |
| Legacy corpus, broad 2013–2024 range | malware | 1,002 | Malware only; source details are coarse |
| Microsoft Sysinternals, 2020–2024 | benign | 60 | Benign only |
| Windows Native, 2024 | benign | 2,495 | Benign only |
| Other / unspecified, 2024 | benign | 177 | Benign only; source detail is incomplete |

The table is aggregated from `dataset_manifest_frozen.csv` and describes **that manifest**, not unique model folds or the proposed fallback itself. The 153 new theZoo CFGs are an additional, source-concentrated retrieval cohort and must be listed separately rather than silently added to these counts. A source/era-aware holdout or matched analysis is needed to separate source/era effects from label and toolchain effects; absent that, conclusions are descriptive.

### Linker-Major and PE-Timestamp Diagnostic (Analysis Only)

These are static metadata, not model inputs. Linker-major counts use the corrected per-SHA extraction manifest for the 160 retrieved theZoo PEs and 179 retrieved MalwareBazaar PEs, and the frozen v3 benign protocol for its 1,860 EXEs.

| Linker major | Benign v3 EXEs | theZoo malware | MalwareBazaar malware |
|---:|---:|---:|---:|
| 0 | 0 | 0 | 1 |
| 2 | 62 | 6 | 20 |
| 3 | 20 | 0 | 4 |
| 5 | 2 | 3 | 0 |
| 6 | 4 | 30 | 41 |
| 7 | 0 | 10 | 3 |
| 8 | 4 | 15 | 4 |
| 9 | 3 | 14 | 29 |
| 10 | 6 | 56 | 10 |
| 11 | 0 | 12 | 1 |
| 12 | 7 | 1 | 1 |
| 14 | 1,752 | 13 | 64 |
| 32 | 0 | 0 | 1 |
| **Total** | **1,860** | **160** | **179** |

Linker 14.x appears in **1,752/1,860 benign (94.2%)**, **13/160 theZoo (8.1%)**, and **64/179 MalwareBazaar (35.8%)**. The remaining theZoo and benign versions are older majors; MalwareBazaar has 113 known older majors and two atypical values (0 and 32), so its 115 non-14 values should not all be labeled “older.”

| Label / source cohort | Samples | PE timestamp year available | Year summary |
|---|---:|---:|---|
| Benign, v3 protocol | 1,860 | 1,839 | Median 2026; range 1970–2106 |
| Malware, theZoo | 160 | 0 | Unavailable in the extraction manifest and cached PE audit |
| Malware, MalwareBazaar | 179 | 167 | Median 2020; range 1992–2026 |

The benign coverage combines the baseline audit (1,783/1,787 years; median 2026, range 1970–2106) with the 73-file expansion audit (56/73; median 2026, range 2008–2026). MalwareBazaar year counts are: 1992: 4; 2002: 2; 2007: 1; 2008: 1; 2009: 6; 2010: 2; 2013: 1; 2014: 1; 2015: 6; 2016: 12; 2017: 14; 2018: 1; 2019: 14; 2020: 27; 2021: 17; 2022: 17; 2023: 15; 2024: 6; 2025: 2; 2026: 18. Benign values beyond 2026 (through 2106) mean PE timestamps are not a reliable sample-era proxy without additional validation. In these selected cohorts, source is perfectly aligned with label (all benign rows are benign-source; both malware cohorts are malware-source); linker major is strongly associated but does not perfectly separate labels. Neither association shows what the model learned.

### Stale-Claim Cleanup Audit

| Old claim | Where it appears / status | Replacement wording |
|---|---|---|
| `0/191` or `0/92` Rich-positive | `.github/copilot-instructions.md`, `EXECUTION_ROADMAP.md`, this plan, and `docs/HANDOFF.md` mention the old value only as invalid/corrected | `32/92` readable malware samples (34.8%) were Rich-positive; the other `99/191` were missing/unreadable and are unknown, not negatives. |
| Malware toolchain counts `2/5/12` | `.github/copilot-instructions.md`, `EXECUTION_ROADMAP.md`, this plan, and `docs/HANDOFF.md` retire the buggy-tag outputs | Retire these as prevalence estimates; compute corrected tags per SHA with the fixed parser before any toolchain claim. |
| `89.5%-vs-0` | Marked invalid in `EXECUTION_ROADMAP.md` and this plan; the handoff also labels it retired | Do not compare it. Use the readable-sample denominator and explicitly report the 99 unknown files. |
| `n=9` / `n<30` for Criterion 2 | `n=9` is explicitly historical in `EXECUTION_ROADMAP.md`, `PHASE6_CANDIDATE_VENDORS_AND_V3_SCHEMA.md`, this plan, and the handoff; `n<30` is the minimum-evidence rule | The fallback has only 2 successful theZoo GCC/MinGW examples and no Go; the cached 305 are not retagged per SHA. Criterion 2 remains inconclusive until eligible, deduplicated split counts are verified. |
| “60–95% expected v2 FPR” | No active instance found in the repository Markdown search | Use the measured enlarged-holdout result: strict FPR `8/14 = 57.14%`, vendor-clustered 95% CI `[28.57%, 100.0%]`, descriptive only. |
| Ground Rule 4 justified by the old Rich comparison | `.github/copilot-instructions.md` retains the no-raw-PE-input rule; no active justification based on the invalid Rich comparison was found | Preserve the no-raw-PE-input rule as a leakage/governance constraint; do not justify it with the invalid Rich comparison. |

### Fallback SHA / Family Overlap and Counts-Only Allocation

- The 313 newly extracted malware CFG SHA-256 values all match filenames somewhere in the 4,124-file `stage2_cache_v2`. That is **not** the requested overlap against the specific 305-graph `normalize=True, data_references=False` subset. No per-SHA membership list for that subset was found, so its exact SHA intersection and family intersection with the 153 theZoo graphs remain unknown. Do not substitute the 4,124-graph cache result.
- Counts-only ceiling: 305 cached graphs (13 families; 290 CV-eligible, 15 sealed) plus 153 theZoo CFGs (63 success families) is at most 458 graph rows before SHA deduplication. The family union is bounded by 63–76, but the exact union is unknown. The CV-candidate ceiling is 443 (290 + 153) before SHA overlap, family-group assignment, and any eligibility exclusions; keep all 15 sealed graphs out of CV. No split rows are added by this plan.
- Linker-matched counts currently available for the fallback are only the theZoo-vs-benign comparison: 14.x has 13 malware vs 1,752 benign; known older majors have 147 malware vs 108 benign. Linker tags for the cached 305 are unresolved, so these are partial source strata, not final fallback evaluation strata. The new theZoo cohort has 16 successful x64 non-CobaltStrike CFGs and 2 GCC/MinGW successes, with no Go; the cached set has 24 x64 non-CobaltStrike CV samples, but its corrected per-SHA toolchain tags and exact overlap remain unresolved.

### Acceptance Design for Small n

1. **Criterion 1 — benign FPR:** It can estimate observed v2 FPR on unseen vendors and, only after a separately authorized future training run, paired v3 change. The expansion has 73 files from 40 vendors, but only 33 CFG successes; its 37-file holdout has 16 successes and 21 timeouts. The committed v2 score gives 14 predicted files, strict FPR `8/14 = 57.14%`, non-BENIGN `10/14 = 71.43%`, and vendor-clustered 95% CI `[28.57%, 100.0%]`. The prior 19-file/10-vendor baseline is superseded. The split preserves old assignments and is frozen before scoring. Report coverage, per-vendor n, strict FPR, non-BENIGN rate, and vendor-clustered uncertainty separately. The `150–250` usable-file goal remains unmet, and timeouts may select which vendors/toolchains enter graph-only evaluation.

   **Power check for the pre-registered `<25%` upper-bound goal:** With 14 independent scored files, a one-sided exact 95% binomial upper bound is below 25% only at `0/14` false positives (upper bound 19.3%). If the true FPR were 10%, the idealized IID chance of meeting that gate at `n=14` is only `0.9^14 = 22.9%` (48.8% at a true 5% FPR; 1.8% at 25%). Under the same optimistic IID exact-binomial calculation, about 45 scored files are needed for at least 80% power at a true 10% FPR (allowing at most 6 false positives); at a true 5% FPR, 23 files suffice (at most 2 false positives). These are optimistic sample-level calculations: vendor clustering, sparse vendor coverage, and timeouts reduce effective information. The observed `8/14` cannot meet the target and is descriptive, not evidence that v3 improves it.
2. **Criterion 2 — malware recall preservation:** It is testable only after the corrected per-SHA toolchain tags, SHA overlap check, and split eligibility are complete and there are at least 30 eligible Go/MinGW malware examples in the evaluation cohort. Current evidence does not establish that threshold (the new theZoo cohort has only 2 GCC/MinGW successes and no Go). Below 30, report recall/logit distributions as descriptive and mark Criterion 2 **inconclusive**; do not claim the compiler-shortcut inversion was ruled out.
3. **Anti-gaming/regression guard:** The source/era imbalance, small family count, mixed extraction settings, and x64 non-CS n=24 restrict interpretation. Any later result must disclose these limits and preserve the frozen legacy holdouts. No Criterion 1/2 threshold should be presented as confirmatory until the planned split, sample, and extraction audits pass.
