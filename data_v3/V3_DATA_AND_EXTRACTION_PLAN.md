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

## 3. Malware Retrieval Status and Safety

- The authorized retrieval run targeted 900 cached v2 malware entries. It SHA-verified 160 (17.8%), all from theZoo; 153 produced CFGs, 7 timed out, 4 theZoo files were unavailable, and 736 MalwareBazaar requests returned HTTP 403. The user-mandated 70% / zero-family stop gate fired: 38 families had no successful CFG. The run halted; no payloads were executed, no raw files remain in staging, and no split rows were added.
- The subsequent key diagnosis made exactly one `get_info` and one `get_file` request; both returned HTTP 403 with `unknown_auth_key`. Official docs confirm POST `https://mb-api.abuse.ch/api/v1/`, the `Auth-Key` header, and the request fields. Do not retry bulk API requests, switch credentials, use proxies, or use alternate retrieval methods unless separately authorized.
- Before any future retrieval, the user must obtain/activate a recognized key through the official abuse.ch account portal, replace the local key file while keeping mode `600`, and explicitly authorize another run. Keep all raw samples in WSL2 ext4, SHA-256 verify before extraction, never execute payloads, and retain only the permitted hashes/CFG artifacts after extraction.
- Toolchain tags are metadata for stratification/routing only, never model features. Use the corrected Rich Header parser; record tags and extraction outcomes per SHA before raw-file cleanup.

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
- The new theZoo retrieval contains **16 x64 SHA-verified inputs** (the exact successful x64 non-CS count must be recomputed from the per-SHA manifest before any evaluation). It adds breadth but is still one source/collection regime and does not repair the missing modern-family or source coverage.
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

### Acceptance Design for Small n

1. **Criterion 1 — benign FPR:** It can estimate observed v2 FPR on unseen vendors and, only after a separately authorized future training run, paired v3 change. The expansion now has 73 files from 40 vendors, but only 33 CFG successes; its 37-file holdout has 16 successes and 21 timeouts. The previous 19-file/10-vendor baseline (10 predictions, 4 strict malware verdicts, 6 non-BENIGN, 9 timeouts) describes only the initial cohort and is superseded for the enlarged split. The new split is frozen by the existing SEED rule; preserve the old 33 vendor/split/fold assignments and commit the 40 new rows before re-scoring v2. Even after scoring, the result is descriptive: report coverage, per-vendor n, strict FPR, non-BENIGN rate, and vendor-clustered uncertainty separately. The `150–250` usable-file goal remains unmet, and timeouts may select which vendors/toolchains enter graph-only evaluation.
2. **Criterion 2 — malware recall preservation:** It is testable only after the corrected per-SHA toolchain tags, SHA overlap check, and split eligibility are complete and there are at least 30 eligible Go/MinGW malware examples in the evaluation cohort. Current evidence does not establish that threshold (the new theZoo cohort has only 2 GCC/MinGW successes and no Go). Below 30, report recall/logit distributions as descriptive and mark Criterion 2 **inconclusive**; do not claim the compiler-shortcut inversion was ruled out.
3. **Anti-gaming/regression guard:** The source/era imbalance, small family count, mixed extraction settings, and x64 non-CS n=24 restrict interpretation. Any later result must disclose these limits and preserve the frozen legacy holdouts. No Criterion 1/2 threshold should be presented as confirmatory until the planned split, sample, and extraction audits pass.
