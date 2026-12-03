# GraphShield `v3` Data & Uniform Extraction Plan

**Status:** Draft (document only — **no downloads executed**) · **Date:** 2026-12-03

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

## 3. Retrieval Plan for the `878` Missing Malware Raw PEs (`879` Current Incl. `FancyBear`)

- **Current inventory (`900` cached malware in `stage2_cache_v2` splits):**
  - `21` raw malware currently readable on disk (`22` prior to Windows Defender quarantine of `FancyBear` `5130f600cd9a`).
  - **`878` baseline missing (`879` current):** **`726`** from **MalwareBazaar** (`185` direct + `533` Daily zips + `8` Datalake zips) and **`152`** from **theZoo Academic Archive** (e.g., `PotaoExpress=39`, `EarthKrahang=10`), across `train=541`, `val=150`, `test=146`, `sealed_malware=41`.
- **Safe Isolation Protocol (Strictly WSL2 `ext4` or Isolated VM — NEVER `/mnt/c`):**
  1. Never stage raw malware on `/mnt/c/...` (Windows Defender actively deletes/locks raw malware on DrvFS, causing mid-run `Not a valid binary file` failures).
  2. Retrieve strictly inside an **isolated Linux VM** (preferred: no host filesystem sharing, snapshot before/after, non-executable `chmod -R a-x`) or a dedicated WSL2 `ext4` staging directory (`/home/sungod/v3_quarantine_raw/`, `chmod 0700`, `a-x`). If using WSL2 rather than a separate VM, only add a narrow Defender exclusion if strictly scoped to the staging archive folder while encrypted, or keep all raw PEs strictly inside an offline/NAT-isolated analysis VM and copy only extracted `.json` CFGs back to the project workspace.
  3. Query MalwareBazaar by SHA-256 (`POST https://mb-api.abuse.ch/api/v1/` `query=get_file` with `Auth-Key`, or daily archive zips matching `download_log.csv` filenames) and clone/extract `ytisf/theZoo` encrypted zips (`infected`) inside the isolated VM/WSL2 `ext4` folder. Verify SHA-256 of every retrieved file before extraction.
  4. Immediately extract under the unified `norm=T, dr=T` setting (`bundle.py`), log per-SHA manifest rows, verify non-DLL/unpacked status, and discard/purge raw malware PEs cleanly after `.json`/Stage-1 `.npz` verification if disk hygiene requires.
- **Post-Retrieval Targets & Quality Checks:**
  - **Retrieval success target:** **`>= 70%`** of the `878` missing SHAs (**`>= 615`** retrieved cleanly; track missing/unavailable SHAs by family and source).
  - **Family-balance check:** after retrieval, audit per-family counts against the `v2` cache (`99` families) to verify no major family (`Emotet`, `GuLoader`, `TrickBot`, `IcedID`, `Ursnif`, `PotaoExpress`, `LockBit`, `Conti`, `BuerLoader`, `CobaltStrike`) collapses disproportionately due to retrieval failures or `PACKED`/`INSTALLER`/`TIMEOUT` exclusions.
  - **Toolchain tagging:** compute `StaticPEInspector._inspect_toolchain()` (`toolchain_tag`: Rich MSVC vs Go vs GCC/MinGW vs NSIS/Inno vs `non_rich_other`, `linker_ver`) for **all** retrieved malware PEs before extraction/cleanup (strictly INFO & routing/stratification only, never model features per Ground Rule 4).
- **What Is Needed From the User Before Starting Retrieval:**
  1. **MalwareBazaar `Auth-Key`** (abuse.ch API key; set as env var inside the isolated VM/WSL2 session, never committed).
  2. **Choice of isolation environment:** dedicated **isolated Linux VM** (recommended) vs WSL2 `ext4`-only staging (`~/v3_quarantine_raw/`, noting host AV policy).
  3. **Optional supplemental malware sourcing** (only if retrieved `norm=T, dr=T` malware count drops noticeably after excluding `PACKED` / `INSTALLER` / `TIMEOUT` samples that previously slipped into `norm=F, rij=F` cache).

---

## 4. `v3` Pre-Registered Pass/Fail Criteria (Preserved)

All `v3` pre-registered criteria in `graphshield_execution_roadmap.md` remain active:
1. **Benign FPR Reduction:** record `v2`'s baseline FPR on `holdout_v3_toolchain` first; `v3` must achieve a vendor-clustered bootstrap **95% CI upper bound `< 25%`** (and `>= 25 pp` paired reduction; `ΔFPR` CI excluding `0` if baseline `< 50%`).
2. **Malware Recall Preservation (Criterion 2):** report raw-logit/probability distributions of all evaluated non-MSVC malware; if retrieved + evaluated Go/MinGW malware reaches **`n >= 30`**, TPR drop vs baseline must be `<= 5 pp` (note: **Criterion 2 becomes testable if retrieval/supplemental sourcing yields `n >= 30` unpacked Go/MinGW malware**; otherwise mark `Inconclusive (underpowered)`).
3. **Anti-Gaming / Regression Guard:** on matched uniform-extraction 5-fold OOF CV, overall OOF AUC drop and `MSVC` benign FPR increase must stay within `max(Phase 2 seed SD, 0.005)`.

---

## 5. Fallback Option (Without Malware Retrieval): `norm=T`-Consistent Subset

If the `878` missing malware PEs are **not** retrieved, the only extraction-consistent fallback without mixing `normalize=False` malware is training exclusively on `norm=T` graphs (`2026-10-30_31 norm=T,dr=F` + `2026-11-28 norm=T,dr=T`, ideally re-extracting the `2,765` benign to `norm=T,dr=T` while noting `305` `norm=T,dr=F` malware have `2/14` minor parity diffs vs `dr=T`).

**Known Limits of This Fallback:**
- **Severe malware sample & family collapse:** drops from `900` malware (`99` families) to **`305` malware across only `13` families** (`290` in CV: `131 x64` across `7` families, `159 x86` across `11` families; `15` `sealed_malware`; `0` holdout malware).
- **Loses major malware families:** `Emotet`, `GuLoader`, `TrickBot`, `IcedID`, `Ursnif`, `LockBit`, `PotaoExpress`, `RedLine`, `Remcos`, `SmokeLoader`, `Lokibot`, `Raccoon`, `Vidar`, `Njrat`, etc. are all absent (`100%` were in `2026-10-31_night`).
- **`x64 non-CS` sample poverty:** drops to **`n = 24` malware** in CV (`v2` matched-batch evaluation on those `24` scored **`12.50%` TPR (`3/24`)** and **`0.8511` AUC**), leaving `v3` severely underpowered on non-CobaltStrike `x64` malware.
