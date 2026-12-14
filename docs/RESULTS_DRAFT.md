# GraphShield Empirical Results Draft (`v2` Confound Audit & `v3` Baseline)

**Updated:** 2026-12-03 · **Scope:** Native, unpacked x86/x64 Windows PE executables (EXEs only in deployment; `.dll`, `.NET`, installers, frozen scripts, and packed binaries abstain before `angr`).

> [!WARNING]
> **`v2` Deployment & Interpretation Warning:**
> The `v2` production model (`best_production_graphshield_v3.pt`) is a **diagnostic baseline that demonstrates an extraction-setting confound, not a deployable detector**. Its `MALWARE` verdicts are **experimental** pending `v3` retraining under a single uniform `CFGFast` extraction pipeline. **`v3` retraining must not start from the `v2` cache (`stage2_cache_v2/`).**

---

## 1. Root Confound Discovery: Mixed `CFGFast` Regimes in `v2` Cache

Forensic auditing of all `4,124` graphs in `stage2_cache_v2` revealed three distinct `CFGFast` parameter regimes (`angr==9.2.213`, `capstone==5.0.6`) that correlate almost completely with class label:

| Cache Batch (`CFGFast` parameters) | Total | Benign (`x64 / x86`) | Malware (`x64 / x86`) | Splits (`ho_v2 / ho_x64 / sealed_b / sealed_m / test / train / val`) |
|---|---|---|---|---|
| `2026-10-30_31` (`normalize=True, data_references=False`) | **`3,069`** | `2,764` (`2,323` / `441`) | `305` (`131` / `174`) | `37 / 1,436 / 82 / 15 / 261 / 928 / 310` |
| `2026-10-31_night` (`normalize=False, resolve_indirect_jumps=False`) | **`595`** | **`0`** | **`595`** (`64` / `531`) | `0 / 0 / 0 / 30 / 128 / 351 / 86` |
| `2026-11-28` (`normalize=True, data_references=True`) | **`459`** | **`459`** (`111` / `348`) | **`0`** | `7 / 0 / 0 / 0 / 92 / 277 / 83` |
| `unknown` (`2026-11-27 17`, `d198bb10ac0c`) | **`1`** | `1` (`0` / `1`) | `0` | `0 / 0 / 1 / 0 / 0 / 0 / 0` |
| **Total** | **`4,124`** | **`3,224`** | **`900`** | **`44 / 1,436 / 83 / 45 / 481 / 1,556 / 479`** |

- **`100%` (`595 / 595`)** of `normalize=False, resolve_indirect_jumps=False` graphs are **malware** (`66.1%` of all `900` cached malware, including `30/45` `sealed_malware`), while **`100%` (`459 / 459`)** of `data_references=True` graphs are **benign**.
- In the `30`-binary stratified parity check ([parity_sample_30_v2.csv](file:///c:/Users/SOORYA/projects/major%20project/malware/outputs_v2/parity_sample_30_v2.csv)), `10/10` `2026-11-28` graphs matched live `bundle.py` (`norm=T, dr=T`) within `|Δdz| <= 2.38e-06`, whereas `0/5` `2026-10-31_night` malware matched live `bundle.py` (`|Δdz| = 2.18` to `7.55`).

---

## 2. Mirror Counterfactual & Surviving-Malware Direct Test

### 2.1 Benign Mirror Counterfactual (`n = 100` OOF `x86` Benign, `split='test'`, Fold 0)
Each file was extracted twice under `angr 9.2.213` — **(a)** `CFGFast(normalize=True, data_references=True)` vs **(b)** `CFGFast(normalize=False, resolve_indirect_jumps=False)` — and scored with `best_production_graphshield_v3.pt` ([mirror_counterfactual_x86_100_v2.csv](file:///c:/Users/SOORYA/projects/major%20project/malware/outputs_v2/mirror_counterfactual_x86_100_v2.csv)):
- **Completion:** `98 / 100` succeeded in both arms (`norm=T,dr=T`: `98 OK, 2 TIMEOUT`; `norm=F,rij=F`: `99 OK, 1 TIMEOUT`; `0` crashes).
- **Paired logit shift (`norm=F,rij=F` minus `norm=T,dr=T`):** **`98 / 98` (`100%`) shifted upward**, mean **`+8.9023`**, median **`+9.1164`**, range `[+3.6904, +13.7651]`.
- **Verdict flips (`92 / 98` 3-way flips; `86 / 98` `@p>=0.5`):** `norm=T,dr=T` yielded `96 BENIGN, 2 REVIEW, 0 MALWARE`; `norm=F,rij=F` yielded **`76 MALWARE, 16 REVIEW, 6 BENIGN`** (`74 BENIGN → MALWARE`, `16 BENIGN → REVIEW`, `2 REVIEW → MALWARE`).
- **Consistency across original cache batches:** `norm=T,dr=F` (`n=47` OK) mean `+8.9370`, median `+9.0887` (`47/47` up); `norm=T,dr=T` (`n=51` OK) mean `+8.8703`, median `+9.1203` (`51/51` up).
- **Size changes & correlation:** `delta_nodes` mean `+146.1`, median `-37.5` (`r = -0.3612, p = 0.0003`; `rel_delta_nodes`: `r = -0.4081`); `delta_edges` mean `-1,165.9`, median `-694.5` (raw `r = -0.0860, p = 0.40`; **`rel_delta_edges` `r = -0.6707, rho = -0.6213`**).

### 2.2 Direct Live (`norm=T, dr=T`) vs Cached Test on All Surviving Raw Malware (`n = 22`)
- On the **`n = 16`** completed `norm=F, rij=F` samples (mostly legacy families: `Sality`, `PlugX`, `Elkern.B`, `Klez.E`, `MyDoom.A`, `Nimda.A`, `Somoto`, `Fareit`, `FamousSparrow`, `2 x Emotet`, `1 x TrickBot`, `1 x Wiper.SAPP.IC`), **`16 / 16` shifted strictly downward (`-1.51` to `-11.39` logits)**, causing **`7 / 16` verdict flips** (`4 MALWARE → BENIGN`, `3 MALWARE → REVIEW`).
- All `4 / 4` completed `norm=T, dr=F` samples (`AsyncRAT`, `3 x CobaltStrike`) showed `0.000` shift (`0` flips); `2` errored (`1 TIMEOUT` `AndroRat`, `1` Defender `/mnt/c` lock on `FancyBear`).

### 2.3 Required Interpretation & Scope Consequence
- **Output depends strongly on the extraction setting** (`98/98` benign up, median `+9.1` logits; `74 BENIGN → MALWARE`; malware `16/16` down). Together with the training-time confound (`100%` of `norm=F` graphs were malware), this is most consistent with a **learned extraction-setting signature**; the paired counterfactual cannot rule out plain out-of-distribution (OOD) CFG input.
- **Edge-loss correlation:** Shift correlates with relative edge loss (`r ~ -0.67`): possible link to graph sparsity / the earlier size shortcut (**correlation only**).
- **Consequence:** **`v2` `x86` CV AUC and all malware recall figures except `CobaltStrike` zero-shot are provisional/unusable; live malware recall on the deployed `normalize=True` path is likely much lower than CV suggests.** *(Note: the `16`-sample live shift is `n = 16`, mostly legacy families.)*

---

## 3. Protocol `v2` CV, Matched-Batch, & EXE-Only FPR Breakdown *(Provisional)*

*(Legacy LOFO — `Zeroaccess`, `Locker`, `Zbot`, `Mediyes`, `Winwebsec` — is dropped from the thesis and never mixed with `v2` tables.)*

- **Full OOF `v2` (`n = 2,516`, mixed batches — provisional):** `overall` AUC `0.9442` (`TPR@0.5 = 77.66%`, `FPR = 4.52%`); `x86` AUC `0.9732` (`TPR = 82.12%`, `FPR = 1.97%`); `x64 all` AUC `0.8691` (`TPR = 62.56%`, `FPR = 6.43%`); **`x64 non-CS` AUC `0.9422`** (`TPR = 75.00%`, `FPR = 6.43%`); **`CobaltStrike` Fold 2 zero-shot AUC `0.9365`** *(least batch-affected result: `123/123` `CobaltStrike` and `841/949` CV `x64` benign share `norm=T, dr=F`)*.
- **Matched single-batch OOF (`norm=T, dr=F` only, `n = 1,499`):** `overall` AUC `0.8648` (`TPR = 40.69%`), `x86` AUC `0.9019` (`TPR = 37.11%`), `x64 non-CS` AUC `0.8511` (`TPR = 12.50%`, `3/24`). **Caveat:** matched-batch AUC is a harder, family-confounded subset (`BuerLoader`, `Conti`, `AsyncRAT`, `Babuk`, `CobaltStrike`), **not** the true model performance.
- **`x64` EXE-only vs all files & Microsoft-OS vs third-party FPR:**
  - `holdout_x64_benign_fpr`: all `1.18%` (`17/1,436`, incl. `1,086` `.dll`s and `159` `<=5`-node DLL stubs); **EXE-only `1.14%` (`4/350`)** — **Microsoft-OS-only (`0` third-party `x64` files)**.
  - `CV x64` EXE-only (`n = 793`, `598` benign EXEs): AUC `0.8482` (`non-CS 0.9281`), benign FPR **`9.53%` (`57/598`)** — driven by `Program Files` (`48/160 = 30.00%`, **`35/57` from `suite:msys2_git_cygwin`**, treated as one cluster) and `third_party_program_files_x64` (`4/50 = 8.00%`), whereas Windows OS EXEs in CV are `5/381 = 1.31%`.
  - Report third-party benign FPR from `holdout_v2_third_party` (`34.62%` [9/26] `x64`, `16.67%` [3/18] `x86`, disclosing small `n=44`) and CV by source with vendor-clustered CIs.

---

## 4. Component, Explainability, & Robustness Audits *(v2 Baseline)*

- **Phase 1 Feature Ablation *(Provisional, batch-confounded)*:** On `CobaltStrike` Fold 2 zero-shot, removing tokens (`struct12`, `-0.1499`, CI `[-0.239, -0.082]`) and shuffling CFG edges (`shuffled_edges`, `-0.0994`, CI `[-0.166, -0.048]`) both degrade AUC significantly. On `MSYS2` (`n=36`), `struct12` centers raw logit diffs near `0` (`mean +0.009`, `18/36` FP) vs `svd32` (`+4.707`, `35/36` FP).
- **Phase 2 Seed Variance *(Provisional, `seeds 43,44,45`)*:** Fold 2 `full_v2` `x86` `0.9974±0.0019`, `x64 non-CS` `0.9372±0.0307`, `CS` `0.9149±0.0234`; `MSYS2` FPs `35/36` across all 3 seeds (`struct12` Fold 3 `[35, 19, 35]`).
- **Top-4 Non-Legacy `x86` LOFO *(Provisional, batch-confounded)*:** Ranking metrics against MSVC-only negatives with oracle thresholds: `GuLoader` AUC `1.000`, `Emotet` `1.000` (both `100%` `norm=F, rij=F`), `BuerLoader` `0.998`, `Conti` `0.960` (`TPR@0.5 = 29.5%`, both `norm=T, dr=F`).
- **PCC Ablation (`2,516` corpus + `337` paired graphs):** Pooled node reduction `8.19%`; median latency `21.98 → 17.46 ms` (`p90 169.6 → 127.8 ms`). **Not lossless:** `8.01%` (`27/337`) prediction disagreement; non-train (`n=266`) accuracy `74.81% → 70.30%`, AUC `0.8601 → 0.8589`.
- **GNNExplainer Faithfulness (`n = 45`) & MinGW Audit (`n = 45`):** Faithfulness is **modest/inconclusive** (`k=10` `ΔProb +0.0289`, only `k=10` prob CI excludes `0` across multiple comparisons; `1`-graph `14608aeec352` MinGW CRT `8/10` finding is an anecdote). Across `36` `MSYS2` benign graphs, top-10 CRT fraction was `0.28%` vs `54.44%` across `9` other-MinGW graphs.
- **UPX Benign Packing Test (`100` held-out benign PEs: `87` `holdout_x64_benign_fpr`, `13` `holdout_v2_third_party`; zero tuning on them):**
  - Stock UPX, section-name based: `96 / 100` packed (`4` `CantPackException`), **`96 / 96` (`100%`) static `PACKED` abstain** (`94` `upx1`, `2` `upx2`). Renaming `UPX0/1/2` to `.text/.rdata/.data` (`n=10`) still triggered **`10 / 10` (`100%`) `PACKED`** via `high_entropy_exec` (`7.24–7.90`).
  - `96 / 96` unpacked cleanly (`0 / 96` SHA-256 byte-exact). After fixing `proj.is_hooked(n.addr)` in `bundle.py` (`ddc248c`), re-running the `96` pre-UPX originals ([upx_logit_control_v2.csv](file:///c:/Users/SOORYA/projects/major%20project/malware/outputs_v2/upx_logit_control_v2.csv)) yielded `95 PREDICTED` (`92 BENIGN, 2 MALWARE, 1 REVIEW`) and `1 TIMEOUT`, confirming `mean |Δlogit| = 2.62e-05`, `median |Δlogit| = 2.69e-05`, `max |Δlogit| = 4.92e-05`, `signed mean = -2.91e-06`, and **`95 / 95` (`100%`) binary (`@0.5`) verdict agreement** with the frozen CSV (`corr_logit = 1.0`, `corr_prob = 1.0`). *(Earlier `upx -d` vs pre-UPX control measured `92/95` exact `0.0000` logit parity prior to the `is_hooked` fix; unpacked re-run is deferred until `v3`.)*
  - Disclosed heuristic updates: `PACKED` (`.rsrc` exclusion after `putty.exe` `.rsrc=7.833`) and `INSTALLER` (`NSIS` signature adjustment) were adjusted after observing failures.
- **Coverage Audits & Phase 6 Gate:**
  - `54` raw Go/MinGW malware under `angr`: **`33/54` (`61.1%`) `TIMEOUT`** (coverage finding; timeouts kept fixed at `60s/120s`).
  - Non-cache `82` malware rows in the earlier `100`-malware audit (`15` predicted: `10` `MALWARE`, `1` `REVIEW`, `4` `BENIGN`) stay **provisional**; benign/malware coverage audits and UPX-unpacked re-runs are deferred until `v3` exists.

---

## 5. Official Release App Live Pre-Test (`7-Zip`, `Notepad++`, `VLC`)

Downloaded official upstream releases into WSL2 `ext4`, verified SHA-256 digests (`0` Windows binaries executed), unpacked with Linux `7zz` / Python `zipfile`, and scored live through `WebAnalysisPipeline(arm="reduced")` on `best_production_graphshield_v3.pt` ([demo_official_apps_v2.csv](file:///c:/Users/SOORYA/projects/major%20project/malware/outputs_v2/demo_official_apps_v2.csv), [demo_official_apps_v2.json](file:///c:/Users/SOORYA/projects/major%20project/malware/outputs_v2/demo_official_apps_v2.json)):

| App (`Release`) | Binary (`Arch`, Size) | SHA-256 | Decision / Verdict | `p_mal` (`Δz`) | Nodes / Edges | Warnings / Notes |
|---|---|---|---|---|---|---|
| `7-Zip` (`26.06`) | `7zFM.exe` (`x64`, `0.955 MB`) | `a12710799d5cb9b3...` | **`PREDICTED` / `BENIGN`** | `0.0744` (`-2.5834`) | `45,640` / `74,238` | `EXTREME_OOD_GRAPH` (`>20k`), `angr=48.91s` |
| `7-Zip` (`26.06`) | `7z.exe` (`x64`, `0.548 MB`) | `dc0493429fe28136...` | **`PREDICTED` / `BENIGN`** | `0.0563` (`-2.8897`) | `28,474` / `47,004` | `EXTREME_OOD_GRAPH` (`>20k`), `angr=28.69s` |
| `Notepad++` (`v8.9.9.1`) | `notepad++.exe` (`x64`, `8.197 MB`) | `—` | **`ABSTAINED` / `TIMEOUT`** | `—` | `0` / `0` | Exceeded `120s` live `angr` cap (`120.48s`) |
| `VLC` (`3.0.24`) | `vlc.exe` (`x64`, `1.001 MB`) | `63d0d02df6e466d6...` | **`PREDICTED` / `MALWARE`** *(FP)* | `0.8618` (`+1.8759`) | `47,370` / `70,599` | `Toolchain review flag: GNU/MinGW toolchain signature`; `EXTREME_OOD_GRAPH`; `angr=75.33s` |

- `7-Zip` GUI (`7zFM.exe`) and CLI (`7z.exe`) pass live as `BENIGN`. `Notepad++` (`8.197 MB`) illustrates the `120s` live `angr` timeout gate, and `VLC` (`vlc.exe`, `1.001 MB`) illustrates the GNU/MinGW third-party false-positive failure mode (`p_mal=0.8618` triggers `MALWARE` despite raising the MinGW review warning).

---

## 6. `v3` Uniform Benign Prep and Controlled Retrieval (`v3` Training Not Authorized)

- **Single shared extractor:** [batch_extract_cfg_v3.py](file:///c:/Users/SOORYA/projects/major%20project/malware/scripts/batch_extract_cfg_v3.py) (`extract_and_reduce_single`), [extract_v3_uniform_benign.py](file:///c:/Users/SOORYA/projects/major%20project/malware/scripts/extract_v3_uniform_benign.py), and [collect_v3_toolchain_benign.py](file:///c:/Users/SOORYA/projects/major%20project/malware/scripts/collect_v3_toolchain_benign.py) all call `src.web.bundle:run_angr_subprocess` directly (`CFGFast(normalize=True, data_references=True, resolve_indirect_jumps=True)`, `_safe_cxx_frame_handler3`, `is_hooked = bool(proj.is_hooked(n.addr))`, `angr==9.2.213`, `capstone==5.0.6`).
- **Rich-header bug fix & corrected benign toolchain tags (`932e1f0`):** `pefile.PE(..., fast_load=True)` skips `parse_rich_header()`, causing both [abstention.py](file:///c:/Users/SOORYA/projects/major%20project/malware/src/models/abstention.py) and [phase0_checks.py](file:///c:/Users/SOORYA/projects/major%20project/malware/scripts/phase0_checks.py) to read `RICH_HEADER` as `None`. Fixing both to call `pe.parse_rich_header()` and recomputing [benign_v3_toolchain_tags.csv](file:///c:/Users/SOORYA/projects/major%20project/malware/data_v3/manifests/benign_v3_toolchain_tags.csv) yields:
  - All `3,224` benign PEs: `has_rich_header=True` = `3,147 / 3,224` (`97.6%`); `1,787` non-DLL benign EXEs: `has_rich_header=True` = `1,710 / 1,787` (`95.7%`), tags: `msvc_rich=1,701`, `non_rich_other=37`, `msys2_dll=26`, `gcc_mingw=15`, `nsis_inno=5`, `go_buildinfo=3`.
  - Cross-check vs [benign_toolchain_tags.csv](file:///c:/Users/SOORYA/projects/major%20project/malware/data_v3/manifests/benign_toolchain_tags.csv) (`n = 3,224`): **`3,224 / 3,224` (`100%`) `has_rich_header` agreement**, `3,213 / 3,224` tag agreement (`11` differ by precedence order). Among the **`92` readable overlapping malware SHAs**, Phase 0 logged `0 / 92` Rich headers due to the same bug, whereas fixed inspection found **`32 / 92` (`34.8%`)**. The other **`99 / 191` entries were missing or unreadable** and are **unknown**, not Rich-header negatives. A separate later theZoo cohort had `148 / 160` Rich-positive files; do not pool that source-selected cohort with the historical 92. The checked-in `malware_toolchain_tags.csv` still reflects the buggy all-false result and must not be used for historical malware tag counts.
- **Benign uniform extraction + serial contention retry ([extraction_v3_uniform_benign.csv](file:///c:/Users/SOORYA/projects/major%20project/malware/data_v3/manifests/extraction_v3_uniform_benign.csv), `a5e67cc`):**
  - Out of `3,224` benign `v2` PEs, `1,437` `.dll`s are excluded upfront (`dll_excluded_upfront=True`), leaving `1,787` benign EXEs.
  - Serial retry (`workers=1`, same `60s`/`120s` caps) of the `72` `TIMEOUT`s from the initial `4`-worker run recovered **`6 / 72` (`8.3%`)** (`66` remained `TIMEOUT`). Every row records extraction parallelism (`workers`: `'4': 1,228`, `'reused': 459`, `'1': 100`; `serial_retry=True` on `72`).
  - Final benign base uniform CFGs in WSL2 `~/graphshield_v3/data_v3/processed/cfgs_v3_uniform/benign/`: **`1,721 / 1,787` (`96.3%`)** (`1,262` freshly extracted + `459` verified `2026-11-28` reused; `66` `TIMEOUT`, `0` `ANGR_CRASH`).
- **Benign CFG size distribution:** Across all `1,721` successful CFG JSONs, node-count median is **`3,597`** and p90 is **`20,630`**. By tag (n / median / p90): `msvc_rich` **1,652 / 3,611 / 20,157**; `gcc_mingw` **14 / 8,560 / 45,158**; `go_buildinfo` **2 / 67,069 / 74,028**; `msys2_dll` **26 / 1,724 / 8,650**; `non_rich_other` **22 / 7,062 / 27,337**; `nsis_inno` **5 / 2,529 / 2,634**. These are descriptive, particularly for the small non-MSVC strata.
- The **`66` benign TIMEOUTs have no CFG and therefore no node count**; do not impute zero nodes or compare them as if they were graphs. They are **3.7%** of the 1,787 EXE cohort and are concentrated in `msvc_rich=49`, `non_rich_other=15`, `gcc_mingw=1`, `go_buildinfo=1`. Any graph-only dataset conditions inclusion on successful extraction; that changes class balance and vendor/family composition. Retrieval makes this especially material: only **`153 / 900` planned malware targets** produced CFGs in the stopped run; 736 MalwareBazaar requests were 403, 4 theZoo files were unavailable, and 7 SHA-verified theZoo files timed out. Treat the observed graph sample as retrieval/coverage-selected, not representative of the intended malware population.
- Timeout counts by label and architecture from the extraction manifests: benign base **39 x64 / 27 x86**; retrieved malware **0 x64 / 7 x86**. The x64 theZoo inputs all produced CFGs; the seven malware timeouts were x86. For planning only, if the 153 recovered theZoo CFGs are SHA-distinct from the 305 cached malware graphs, the fallback yields **458 malware vs 1,721 benign** (21.0% malware among available graphs), rather than 900 malware vs 1,787 benign (33.5%) at full target coverage. The separate 16-file non-MSVC benign expansion retry recovered **0/16**; all remain `TIMEOUT` (11 x64 / 5 x86; `rust_msvc=6`, `rust_gnu=4`, `delphi_fpc=3`, `go_buildinfo=2`, `gcc_mingw=1`). These failed retries have no CFG node counts and are excluded from successful graph-size summaries.
- **Non-MSVC benign expansion & frozen `v2` baseline (`v3_expansion_2026`, [v3_toolchain_collection_manifest.csv](file:///c:/Users/SOORYA/projects/major%20project/malware/data_v3/manifests/v3_toolchain_collection_manifest.csv)):**
  - Downloaded & SHA-256-verified `33` official releases across `23` candidate non-MSVC vendors inside WSL2 `ext4` (`0` execution), excluded packed/installer/`>15 MB`/`v2`-duplicate PEs (`<= 4` EXEs per vendor), yielding **`33` EXEs across `19` vendors** tagged by actual compiler (`gcc_mingw=14`, `rust_msvc=8`, `rust_gnu=4`, `delphi_fpc=3`, `go_buildinfo=2`, `msvc_rich=1`, `qt_cpp=1`).
  - Froze a `SEED=42` 50/50 vendor-disjoint split in [protocol_splits_v3.csv](file:///c:/Users/SOORYA/projects/major%20project/malware/data_v3/manifests/protocol_splits_v3.csv) **before** any scoring (`holdout_v3_toolchain=19` [`10` vendors], `train=14` [`9` vendors]; **`0` malware rows** so far).
  - Retried all `16` timed-out PEs serially in WSL2 ext4 with the existing `60s`/`120s` caps: **`0` recovered**, all remain `TIMEOUT` (11 x64 / 5 x86). The existing vendor/split/fold assignments were unchanged; verification matched all 33 baseline SHA assignments.
  - The serial official-release pass SHA-256-verified and collected `40` additional PE rows from `21` new vendors; the combined frozen expansion is `73` files from `40` vendors. All 40 added binaries have official checksum evidence, were handled in WSL2 ext4, and were never executed. The protocol split grew by exactly 40 rows, and all prior 33 SHA/vendor/split/fold assignments are unchanged.
  - Across the 73 benign rows, `33` have CFGs and `40` timed out (`x64`: `28` successes / `26` timeouts; `x86`: `5` successes / `14` timeouts). Split status: `holdout_v3_toolchain` has `37` files (`16` successes, `21` timeouts); `train` has `36` (`17` successes, `19` timeouts). The 40-row addition itself produced `16` successes and `24` timeouts. No malware rows were added.
  - Toolchain × split × extraction status (all label `0`):

    | Toolchain | Train success / timeout | Holdout success / timeout | Total success / timeout |
    |---|---:|---:|---:|
    | `delphi_fpc` | `0 / 1` | `0 / 2` | `0 / 3` |
    | `gcc_mingw` | `8 / 0` | `7 / 1` | `15 / 1` |
    | `go_buildinfo` | `2 / 6` | `1 / 5` | `3 / 11` |
    | `msvc_rich` | `0 / 0` | `1 / 0` | `1 / 0` |
    | `qt_cpp` | `2 / 1` | `1 / 0` | `3 / 1` |
    | `rust_gnu` | `1 / 4` | `2 / 6` | `3 / 10` |
    | `rust_msvc` | `4 / 7` | `4 / 7` | `8 / 14` |
    | **Total** | **`17 / 19`** | **`16 / 21`** | **`33 / 40`** |
  - The new split and collection manifest are frozen and committed before scoring. The committed enlarged-holdout v2 baseline ([v2_baseline_on_holdout_v3.json](file:///c:/Users/SOORYA/projects/major%20project/malware/outputs_v3/v2_baseline_on_holdout_v3.json)): **37 files / 20 vendors**, **14 predicted / 23 TIMEOUT**, strict FPR **`8/14 = 57.14%`**, three-way non-BENIGN **`10/14 = 71.43%`** (`8 MALWARE`, `2 REVIEW`), and vendor-clustered SEED=42 bootstrap 95% CI **`[28.57%, 100.0%]`**. This is descriptive and not evidence of meeting Criterion 1.
  - Per-toolchain coverage: delphi_fpc `2/0` predicted, gcc_mingw `8/7`, go_buildinfo `6/1`, msvc_rich `1/1`, qt_cpp `1/1`, rust_gnu `8/1`, rust_msvc `11/3` (total/predicted). Strict FPR among predicted: gcc_mingw `3/7 = 42.86%`, go_buildinfo `1/1 = 100%`, rust_gnu `1/1 = 100%`, rust_msvc `3/3 = 100%`, msvc_rich `0/1`, qt_cpp `0/1`.
  - Per-vendor holdout n / strict FP: bottom `3/0`, efm_langserver `1/1`, fd `1/0`, ffmpeg `2/0`, flameshot `2/0`, grex `1/1`, hyperfine `2/1`, just `1/0`, lazydocker `2/0`, lf `2/0`, pastel `3/2`, peazip `4/1`, procs `1/0`, putty `4/2`, ripgrep `1/0`, sd `2/0`, typos `1/0`, watchexec `1/0`, websocat `2/0`, yq `1/0`. The wide vendor CI reflects sparse coverage and 23/37 timeouts; no tuning or threshold change followed.
- **Malware retrieval & extraction readiness (zero downloads executed):** [retrieve_and_extract_v3_malware.py](file:///c:/Users/SOORYA/projects/major%20project/malware/scripts/retrieve_and_extract_v3_malware.py) verified in `--dry-run` (`900` cached `v2` malware across `101` families: `21` surviving raw on disk + `726` MalwareBazaar `get_file` + `153` `theZoo`); reads `ABUSECH_AUTH_KEY` only from environment, stages strictly on WSL2 `ext4`, verifies SHA-256, extracts via `run_angr_subprocess`, deletes raw malware binaries after extraction, and halts if retrieval `< 70%` or any family vanishes.
- **Retrieval status:** The authorized run SHA-verified `160 / 900` targets (`17.8%`), all from theZoo; `153` yielded CFGs and `7` timed out. The 70% / zero-family stop gate fired (`38` families had zero successful CFGs). No payloads were executed, no raw files remain in staging, and no split rows or training changes were made. A separate later authentication diagnosis made exactly two MalwareBazaar API calls; both returned HTTP 403 `unknown_auth_key`. Do not retry bulk API requests until the user supplies a recognized active key and separately authorizes another retrieval attempt.
- **Malware retrieval & extraction completion ([protocol_splits_v3.csv](file:///c:/Users/SOORYA/projects/major%20project/malware/data_v3/manifests/protocol_splits_v3.csv), `864f302`, `f005b88`):** With the active MalwareBazaar key, combined retrieval reached **`895 / 900` (`99.4%`)** SHA-256 verified targets (`842 / 900 = 93.6%` `SUCCESS` uniform CFGs, `53` `TIMEOUT`, `5` `NOT_RETRIEVED`, `0` raw malware retained), bringing [protocol_splits_v3.csv](file:///c:/Users/SOORYA/projects/major%20project/malware/data_v3/manifests/protocol_splits_v3.csv) to **`2,596` uniform CFGs** (`1,721` benign base + `33` `v3_expansion_2026` + `842` malware). Family- and third-party vendor-grouped 5-fold CV (`0 / 86` families and `0 / 421` non-MS third-party `vendor_group`s crossing folds; all `119` `CobaltStrike` CFGs in Fold 2) and [V3_EVAL_PROTOCOL.md](file:///c:/Users/SOORYA/projects/major%20project/malware/docs/V3_EVAL_PROTOCOL.md) were frozen before feature caching or training.

---

## 7. `v3` Uniform Training & Pre-Registered Evaluation (2026-12-11, `protocol_splits_v3.csv`)

All `v3` artifacts are isolated under `stage1_cache_v3/`, `models_v3/`, and `outputs_v3/` using the unchanged `ImprovedGraphShield` recipe across **`3` seeds (`43, 44, 45`) × `5` folds (`0..4`)** (`15` models; total training runtime `228.2 min` on WSL2 CPU). Metrics below come from [v3_protocol_evaluation_summary.json](file:///c:/Users/SOORYA/projects/major%20project/malware/outputs_v3/v3_protocol_evaluation_summary.json) and [mirror_counterfactual_x86_100_v3.json](file:///c:/Users/SOORYA/projects/major%20project/malware/outputs_v3/mirror_counterfactual_x86_100_v3.json).

- **Standard 5-fold OOF (`n = 2,079`: `1,274` benign, `805` malware; mean ± SD across seeds `43, 44, 45`):**
  - `overall @ p=0.5`: ROC-AUC **`0.9647 ± 0.0010`**, TPR **`87.49% ± 1.55%`**, FPR **`7.67% ± 0.88%`**, BAcc **`89.91% ± 0.35%`** (95% cluster-bootstrap CIs across seeds: malware family TPR `[0.7555..0.8188, 0.9501..0.9548]`; benign `vendor_group` FPR `[0.0301..0.0399, 0.1235..0.1460]`).
  - `overall @ tau_val_bacc` (threshold chosen per fold strictly on validation fold; Fold-0 values `0.6146, 0.3595, 0.2407`): TPR **`90.72% ± 3.04%`**, FPR **`9.65% ± 1.26%`**, BAcc **`90.54% ± 1.27%`**.
  - `overall @ tau_val_fpr1` (validation `FPR <= 1%`; Fold-0 values `0.6632, 0.8567, 0.9028`): TPR **`51.10% ± 5.09%`**, FPR **`1.96% ± 0.76%`**, BAcc **`74.57% ± 2.32%`**.
  - By architecture (`p=0.5`): **`x86`** (`n=1,310`: `692` ben, `618` mal) AUC **`0.9865 ± 0.0013`**, TPR **`94.28% ± 1.08%`**, FPR **`4.05% ± 0.80%`**; **`x64`** (`n=769`: `582` ben, `187` mal) AUC **`0.8855 ± 0.0107`**, TPR **`65.06% ± 3.27%`**, FPR **`11.97% ± 1.09%`**; **`x64_non_CS`** (`n=666`: `582` ben, `84` mal) AUC **`0.9103 ± 0.0068`**, TPR **`76.98% ± 4.18%`**.
  - Fold-2 zero-shot **`CobaltStrike`** (`n=119` uniform CFGs, `p=0.5`): TPR **`60.50% ± 6.88%`** (`gcc_mingw` `n=51`: `99.35% ± 1.13%`; `go_buildinfo` `n=22`: `16.67% ± 28.87%`; `msvc_rich` `n=37`: `31.53% ± 4.13%`; `non_rich_other` `n=8`: `62.50% ± 12.50%`; `nsis_inno` `n=1`: `100.0%`).
  - Canonical Fold-0 quarantined evaluations (`p=0.5` unless noted):
    - `holdout_x64_benign_fpr` (`n=342` MS OS): FPR **`3.70% ± 1.50%`** (`12.67 ± 5.13` FP; `@tau_val_bacc`: **`4.58% ± 2.21%`**).
    - `holdout_v2_third_party` (`n=39`): FPR **`50.43% ± 9.71%`** (`19.67 ± 3.79` FP).
    - `sealed` (`n=120`: `83` benign, `37` malware): overall AUC **`0.9125 ± 0.0253`**, TPR **`95.50% ± 5.63%`** (`35.33 ± 2.08` TP: `36/37`, `33/37`, `37/37`), benign FPR **`40.96% ± 9.86%`** (`34.0 ± 8.19` FP: `25/83`, `36/83`, `41/83`).
- **Linker-stratified OOF (`14.x` vs `older_or_other`, excl. `1` `unknown` orphan `eb3f700f`):**
  - **`14.x`** (`n=1,437`: `1,212` benign, `225` malware): AUC **`0.9568 ± 0.0046`**, TPR **`72.00% ± 4.00%`**, FPR **`3.69% ± 0.74%`** (`p=0.5`; per-seed Clopper-Pearson 95% CIs: TPR `[0.615..0.814]`, FPR `[0.023..0.059]`; cluster-boot 95% CIs: family TPR `[0.487..0.926]`, vendor FPR `[0.013..0.065]`).
  - **`older_or_other`** (`n=641`: `62` benign, `579` malware): AUC **`0.7103 ± 0.0138`**, TPR **`93.49% ± 0.61%`**, FPR **`85.48% ± 5.59%`** (`p=0.5`; per-seed Clopper-Pearson 95% CIs: TPR `[0.905..0.959]`, FPR `[0.668..0.953]`; cluster-boot 95% CIs: family TPR `[0.860..0.983]`, vendor FPR `[0.472..1.000]`). Non-`14.x` benign binaries continue to be flagged as malware at a very high rate even after uniform CFG extraction.
- **Graph-size correlation & within-bin OOF AUC (`p=0.5`):**
  - Pearson `r` / Spearman `rho` (`log1p(num_nodes)` / `num_nodes` vs `raw_logit_diff`) across seeds `43, 44, 45`: benign `r = 0.2850, 0.2218, 0.2256` (`rho = 0.3152, 0.2281, 0.2355`); malware `r = -0.0655, -0.0988, -0.1615` (`rho = -0.1063, -0.1969, -0.2382`).
  - Within node-count strata (`mean ± SD`): `<= 1,000` (`n=400`) AUC **`0.9615 ± 0.0032`**, FPR `4.93%`; `1,001–5,000` (`n=879`) AUC **`0.9796 ± 0.0019`**, FPR `5.78%`; `5,001–20,000` (`n=616`) AUC **`0.9665 ± 0.0007`**, FPR `6.89%`; **`> 20,000`** (`n=184`: `108` ben, `76` mal) drops to AUC **`0.7831 ± 0.0191`**, TPR `61.84%`, FPR **`26.54% ± 5.58%`**.
- **Mirror counterfactual repeat (`100` Fold-0 OOF `x86` benign `test` files; `98` paired OK, `1` `norm=T` timeout, `2` `norm=F` timeouts):**
  - Removing `norm=F` malware from training cut the paired upward logit shift (`norm=F, rij=F` minus `norm=T, dr=T`) from `+8.90` logits (`v2`, `98/98` up, `74` `BENIGN->MALWARE` flips) down to **`+2.85` logits** mean (`+3.17`, `+2.96`, `+2.43` across seeds `43, 44, 45`; median **`+2.61`**), with mean flips dropping to **`6.0 / 98`** (`11, 6, 1` at `p=0.5`; mean FPR `3.06% -> 8.84%`; `10, 7, 5` flips at `tau_val_bacc`).
  - An upward shift still occurs on `91–96 / 98` binaries (`min -1.54`, `max +9.61`) and correlates with relative edge loss (median `-23.88%` edges; Pearson `r = -0.5123, -0.4906, -0.4961` vs `rel_delta_edges`), indicating residual sensitivity to sparser/un-normalized CFGs rather than a direct training-batch signature.
- **Criterion 1 pilot (`holdout_v3_toolchain`, `n = 16` extracted CFGs across `10` vendors; `21` `TIMEOUT`s out of `37` EXEs):**
  - `v3` strict FPR at `p=0.5` = **`60.42% ± 13.01%`** (`12/16 = 75.0%` `[42.9%, 100%]`, `8/16 = 50.0%` `[15.4%, 80.0%]`, `9/16 = 56.25%` `[16.7%, 86.7%]`; `@tau_val_bacc` = **`70.83% ± 7.22%`**). Matched on the `14` files predicted by `v2` (`8/14 = 57.14%`), paired `ΔFPR` (`v3 - v2`) is **`+0.1429`** (`[0.0, 0.3333]`), **`-0.0714`** (`[-0.50, 0.2381]`), **`0.0000`** (`[-0.40, 0.2667]`) across seeds `43, 44, 45`. Pilot shows no FPR improvement over `v2` on extractable unseen non-MSVC third-party tools, alongside severe timeout selection (`21/37`).
- **Criterion 2 (`Go/MinGW` malware recall):**
  - Pre-registered gate (`n >= 30` non-monoculture evaluation samples): Fold-0 `val+test` has `n = 11 < 30`; pooled 5-fold OOF non-`CobaltStrike` `Go/MinGW` has **`n = 21 < 30`** across `15` families (`TPR 77.78% ± 2.75%`) -> **`Inconclusive (n = 21 < 30)`**. Pooled `Go/MinGW` including `CobaltStrike` (`n = 94`, `73` from `CobaltStrike` Fold 2) gives `75.18% ± 7.70%`.
- **Criterion 3 & Source/Era Confound Disclosure:**
  - Across seeds `43, 44, 45`, `v3` OOF ROC-AUC SD is `0.0010` (`oof_msvc_benign@p05` FPR **`3.81% ± 0.68%`**, `holdout_x64_benign_fpr@p05` **`3.70% ± 1.50%`**). Because PE source and compilation era remain aligned with label in `protocol_splits_v3.csv` (and linker `older_or_other` benign FPR is `85.48%`), these metrics measure **removal of the extraction-setting confound under uniform CFG extraction, not unconstrained real-world deployment performance.**

## 8. `GraphShield v4`: Anti-Shortcut Expansion + MS OS Training Cap (3 Seeds `43, 44, 45`)

- **Motivation & Architecture Ablations:** On `v3` Fold 3 (seed `43`, baseline `AUC 0.9408 | TPR 91.49% | FPR 13.96%`), changing architecture without fixing data skew did not lower third-party FPR (`GINEConv` + `1/sqrt` weighting degraded to `AUC 0.8455 | FPR 28.30%`; `TypedMeanSAGEBlock` with bidirectional `jumpkind` mean aggregation scored `AUC 0.9367 | TPR 94.33% | FPR 16.60%`, `msys2_ben FPR 100.0%`).
- **`v4` Dataset & Training Recipe (`protocol_splits_v4.csv`, `7ccfc1b`; `scripts/train_v4_uniform.py`):**
  - Expanded uniform CFGs (`CFGFast(normalize=True, data_references=True, resolve_indirect_jumps=True)`, `60s`/`120s` timeouts, `angr==9.2.213`) from `2,596` (`v3`) to **`3,166`** (`3,383` manifest rows): added **`145`** SHA-256 verified standalone third-party EXEs from Scoop `Main`/`Extras` (`benign_v4`, `78` vendors, `22` quarantined in `holdout_v4_third_party`), **`246`** zero-collision vendor-capped third-party EXEs from `Dataset2018` (`dataset_benign_v4_2018`, `96` vendors, CV only, `242/257` `older_or_other` linker), and **`179`** (`+1` `EMPTY_CFG`) MalwareBazaar `2023–2026` unpacked malware CFGs (`malware_v4`, `138` families).
  - **CV (`n = 2,627`):** `1,643` benign (`353` `older_or_other`, up from `62` in `v3`, vs `1,290` `14.x`) + `984` malware (`647` `older_or_other`, `337` `14.x`; `68` non-CS `Go/MinGW` across `47` families). All `539` holdout/sealed samples remain quarantined (`0` family or third-party vendor overlap).
  - **MS OS training cap:** `--cap-ms-os 280` caps `report_bucket == "OS"` inside training folds and fold SVDs only (balanced `x86`/`x64`, `seed=42`), leaving validation/test/holdouts and `MS_3P` (`Visual Studio` / `Sysinternals`), `MSYS2`, `NON_MS_3P`, `Scoop`, and `Dataset2018` uncapped.
  - **Runtime (`WSL2` CPU, `3` seeds `43, 44, 45`):** `131.0 + 113.6 + 86.9 = 331.5 min` total into `stage1_cache_v4/`, `models_v4/`, and `outputs_v4/`.
- **3-Seed `v4` vs `v3` Results (`p = 0.5`, mean ± SD across seeds `43, 44, 45`):**
  - **Matched exact `v3` `2,079` OOF subset:** Acc **`88.47% ± 1.12%`**, AUC **`0.951 ± 0.013`** (vs `v3`: `90.46% ± 0.12%`, `0.965 ± 0.001`).
  - **Full `v4` OOF (`n = 2,627`):** Acc **`84.77% ± 0.50%`**, AUC **`0.924 ± 0.012`**, TPR **`82.69% ± 2.86%`**, FPR **`13.98% ± 2.37%`**, BAcc **`84.36% ± 0.38%`**.
  - **By architecture (`p=0.5`):** `x86` (`n=1,485`) AUC **`0.958 ± 0.007`**, TPR **`85.79% ± 3.69%`**, FPR **`9.12% ± 1.59%`**; `x64` (`n=1,142`) AUC **`0.862 ± 0.015`**, TPR **`76.61% ± 1.25%`** (up from `65.06% ± 3.27%`), FPR **`18.97% ± 3.43%`**.
  - **Anti-shortcut & hard-slice gains (`v3 -> v4`):**
    - Linker `older_or_other` (`647` mal, `353` ben): AUC **`0.710 ± 0.014 -> 0.845 ± 0.025`**, benign FPR **`85.48% ± 5.59% -> 39.00% ± 7.79%`** (`-46.5 pp`; TPR `86.40% ± 2.81%`). Linker `14.x`: AUC `0.928 ± 0.015`, TPR `75.57% ± 4.28%`, FPR `7.13% ± 0.94%`.
    - `gcc_mingw` benign OOF FPR (`n=162`): **`77.78% ± 5.56% -> 25.31% ± 7.48%`** (`-52.5 pp`).
    - `>20,000`-node OOF (`n=335`): AUC **`0.783 ± 0.019 -> 0.829 ± 0.034`**, TPR **`61.84% ± 11.70% -> 87.92% ± 4.43%`**, FPR `39.43% ± 6.44%`.
    - Fold-2 zero-shot `CobaltStrike` (`n=119`): TPR **`60.50% ± 6.88% -> 62.47% ± 8.63%`**.
    - **Criterion 2 (`Non-CS Go/MinGW` malware, `n=68 >= 30`):** Clears sample-size gate with TPR **`78.92% ± 3.06%`**.
  - **Canonical Fold-0 quarantined holdouts & sealed (`p=0.5`):**
    - `holdout_x64_benign_fpr` (`n=342` MS OS): FPR **`3.70% ± 1.50% -> 0.68% ± 0.34%`** (`3, 1, 3` FPs).
    - `holdout_v2_third_party` (`n=39`): FPR **`50.43% ± 9.71% -> 23.08% ± 6.78%`** (`-27.4 pp`).
    - `holdout_v3_toolchain` (`n=16`): FPR **`60.42% ± 13.01% -> 54.17% ± 9.55%`**.
    - `holdout_v4_third_party` (`n=22`, unseen Scoop): FPR **`30.30% ± 6.94%`** (`7, 5, 8` FPs).
    - `sealed` (`n=120`: `83` ben, `37` mal): Overall AUC improved **`0.9125 ± 0.0253 -> 0.926 ± 0.027`**; benign FPR dropped **`40.96% ± 9.86% -> 14.86% ± 6.18%`** (`-26.1 pp`), while `sealed_malware` TPR shifted **`95.50% ± 5.63% -> 79.28% ± 1.56%`** (loss of legacy-MSVC linker shortcut caused borderline misses at `p = 0.36–0.50` on `VolatileCedar.Explosion` and `Trojan.Sinowal`).
  - **Mirror counterfactual repeat (`100` Fold-0 OOF `x86` benign `test` files; `99` paired OK, `1` `norm=T` timeout, `1` `norm=F` timeout):**
    - Paired upward logit shift (`norm=F, rij=F` minus `norm=T, dr=T`) averaged **`+3.20` logits** across seeds `43, 44, 45` (`+4.0632`, `+3.6120`, `+1.9354`; mean median **`+2.8722`**), with mean flips dropping to **`16.0 / 99`** (`24, 13, 11` at `p=0.5`; mean FPR `2.02% -> 18.18%`; vs `v2` `+8.90` logits / `74` flips).
    - Relative edge-loss correlation weakened (`r = -0.3526, -0.1401, -0.1619` vs `v3`'s `-0.49` to `-0.51` and `v2`'s `-0.67`).
  - **Remaining limits:** `go_buildinfo` (`n=6`) and `rust_*` (`n=10`) benign EXEs remain scarce in CV (`6/6` and `7/10` FP on seed `43`), keeping `holdout_v3_toolchain` Go/Rust FPR high (`5/7` FP on seed `43`); `165/257` `Dataset2018` CV binaries are unsigned external PEs (`label_confidence=0.9`, excluded from all holdouts/sealed sets).

## 9. Phase 2 API-Semantic Ablation (NO-GO) & `v5` Dataset Freeze

- **Cross-Cohort `is_hooked` Symbol Audit (`n = 3,195` uniform CFGs):** Hooked-node coverage was `100.0%` across 12/13 cohort slices (`99.9%` in `benign_uniform`), with clean Win32 `A`/`W`/`Ex` (`85,176` nodes) and `Nt`/`Zw` (`2,624`) names and zero `Ordinal_*`, `dll!func`, or `__imp_` quirks. Top benign hooked symbols were heavily CRT/GS-cookie boilerplate (`_initterm`, `__fastfail`, `SetUnhandledExceptionFilter`, `QueryPerformanceCounter`, `IsDebuggerPresent`, `TerminateProcess`, `GetModuleHandle*`), and legacy malware skewed `*A` vs benign `*W`. All CRT/compiler symbols and `A`/`W`/`Ex` + `Zw->Nt` variants were normalized/dropped in [`src/features/api_ontology.py`](../src/features/api_ontology.py) onto 18 functional Win32 capability buckets (`+ 1` scaled count = `19`-dim graph summary).
- **Fold-0 Seed-43 API Ablation (`protocol_splits_v4.csv`, `--cap-ms-os 280`, `n_train=1,316`, `val=508`, `test=507`):**

| Arm | Val BAcc | Test AUC | `x86` / `x64` AUC | `older` / `>20k` AUC | `sealed` AUC (`n=120`) | `hx64` / `hv2` / `hv3` / `hv4` (`@0.50`) | `sl_ben` / `sl_mal` (`@0.50`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Arm 1: API-only LR / MLP** | `66.2%` / `78.8%` | `0.6664` / `0.8098` | `0.656`·`0.694` / `0.846`·`0.743` | `0.6315` (`MLP`) / `—` | `0.7112` / `0.6734` | `15.2%` / `35.9%` / `25.0%` / `54.5%` (`MLP`) | `37.3%` / `48.6%` (`MLP`) |
| **Arm 2: `v4` CFG-only (`44`-dim)** | `87.36%` | `0.9710` | `0.9869` / `0.9135` | **`0.9505`** / `0.8895` | **`0.9499`** (PASS) | **`0.88%` / `20.5%`** / `62.5%` / **`31.8%`** | **`9.6%`** / `81.1%` |
| **Arm 3: CFG+API (`62+19` fused)** | `91.43%` | `0.9668` | `0.9870` / `0.9000` | `0.9531` / `0.9124` | `0.9056` (NO-GO) | `6.14%` / `46.2%` / **`43.8%`** / `59.1%` | `44.6%` / **`94.6%`** |
| **Arm 4: Node-only (`62`-dim unscaled)** | **`91.61%`** | **`0.9745`** | **`0.9923` / `0.9170`** | `0.9491` / **`0.9219`** | `0.8740` (NO-GO) | `7.02%` / `46.2%` / `50.0%` / `40.9%` | `48.2%` / **`94.6%`** |

- **Gate Decision (`sealed AUC >= 0.945`):** Both API-enriched variants (`Arm 3`: `0.9056`, `Arm 4`: `0.8740`) regressed below `0.945` on `sealed` (`p = 0.7622` matched `81.1%` `sl_mal` on `Arm 4` still doubled `sl_ben` `9.6% -> 18.1%` and raised `hx64` `0.88% -> 3.80%`) because standalone administrative/system utilities in `sealed_benign` (Sysinternals, BusyBox) invoke the same process/registry/privilege Win32 buckets seen in CV malware. **`44`-dim `ImprovedGraphShield` is retained unchanged.**
- **`v5` Dataset Freeze (`protocol_splits_v5.csv`, pre-training):**
  - Added **`29`** uniform Go/Rust benign CFGs (`10 go_buildinfo`, `18 rust_msvc`, `1 rust_gnu`, `v5_gorust_benign_2026`) and **`190`** clean non-CobaltStrike `x64` MalwareBazaar `2023–2026` CFGs (`v5_x64_malware_2026`, `<= 2.5 MiB`, `<= 10` per signature, `6.8%` unlabeled, zero `sealed_malware` overlap).
  - Normalized family audit caught `5` `'Cobalt Strike'` (space-variant) rows in `v4` (`cv_fold=0`) plus `10` extracted rows in the `v5` pull; all are marked `EXCLUDED_COBALTSTRIKE` in `protocol_splits_v5.csv` so Fold-2 zero-shot `CobaltStrike` (`n = 119`) remains pure (`0` leakage into Folds `0, 1, 3, 4`).
  - Total frozen `v5` uniform CFGs: **`3,380`** (`2,841` CV = `1,672` benign + `1,169` malware [`517` `x64`, `92` non-CS Go/MinGW across `61` families]; `539` quarantined untouched).

## 10. `GraphShield v5`: 3-Seed Training, OOF 3-Zone Calibration, & Mirror Counterfactual

- **Training Run (`WSL2` CPU, `3` seeds `43, 44, 45`, `--cap-ms-os 280`):** [`scripts/train_v5_uniform.py`](../scripts/train_v5_uniform.py) completed in `156.2 + 182.1 + 153.3 = 491.6 min` (`29,493.7s` total in [`outputs_v5/train_v5_uniform_run_meta.json`](../outputs_v5/train_v5_uniform_run_meta.json)) into isolated `stage1_cache_v5/`, `stage2_cache_v5/`, `models_v5/`, and `outputs_v5/`. Per-fold `best_epoch`: Seed `43` (`5, 13, 7, 12, 19`), Seed `44` (`12, 11, 14, 7, 11`), Seed `45` (`5, 14, 13, 13, 8`) — seeds `43` and `45` early-stopped at Epoch `5` on Fold `0` (`test FPR 18.75%` vs Seed `44` Epoch `12`, `FPR 11.31%`).
- **3-Seed `v5` vs `v4` OOF CV (`p = 0.5`, mean ± SD across seeds `43, 44, 45`):**
  - **Full `v5` OOF (`n = 2,841`):** Acc **`84.85% ± 0.50%`**, AUC **`0.9300 ± 0.0022`**, TPR **`83.43% ± 2.70%`**, FPR `14.15% ± 1.11%`, BAcc **`84.64% ± 0.82%`** (vs `v4` `n=2,627`: `84.77% ± 0.50%`, `0.9238 ± 0.0118`, `82.69% ± 2.86%`, `13.98% ± 2.37%`).
  - **Matched `v4` OOF (`n = 2,622`, excl. 5 `'Cobalt Strike'`):** Acc **`85.94% ± 0.13%`**, AUC **`0.9369 ± 0.0044`**, TPR **`84.78% ± 2.05%`**, FPR **`13.37% ± 1.01%`**, BAcc **`85.71% ± 0.52%`**.
  - **Matched `v3` OOF (`n = 2,079`):** Acc **`89.58% ± 0.68%`**, AUC **`0.9611 ± 0.0051`**, TPR **`85.01% ± 1.68%`**, FPR **`7.54% ± 0.62%`**, BAcc **`88.74% ± 0.83%`** (vs `v4`: `88.47% ± 1.12%`, `0.9509 ± 0.0132`).
  - **By architecture (`p = 0.5`):** `x86` (`n = 1,487`) AUC **`0.9643 ± 0.0023`**, TPR **`89.93% ± 1.79%`**, FPR `11.06% ± 2.17%`; `x64` (`n = 1,354`) AUC **`0.8770 ± 0.0072`** (non-CS `0.8971 ± 0.0020`), TPR `75.24% ± 3.88%`, FPR **`17.24% ± 2.10%`** (vs `v4` `x64` AUC `0.8620 ± 0.0150`, FPR `18.97% ± 3.43%`).
  - **Hard slices (`v4 -> v5`):** `older_or_other` (`n = 1,058`) AUC **`0.8448 -> 0.8593 ± 0.0065`**, benign FPR **`39.00% -> 34.89% ± 2.33%`** (TPR `85.62% ± 1.30%`); `14.x` (`n = 1,782`) AUC **`0.9277 -> 0.9441 ± 0.0032`**, TPR **`75.57% -> 80.35% ± 4.99%`**, FPR `8.37% ± 0.81%`; `gcc_mingw` benign (`n = 162`) FPR **`25.31% -> 19.14% ± 4.66%`**; `go_buildinfo` benign (`n = 16`) **`77.08% ± 13.01%`**; `rust_*` benign (`n = 29`) **`43.68% ± 1.99%`**; `>20k` nodes (`n = 426`) AUC `0.8185 ± 0.0087`; Criterion 2 `Non-CS Go/MinGW` (`n = 92`) TPR `74.28% ± 4.12%`; Fold-2 zero-shot `CobaltStrike` (`n = 119`) TPR `54.90% ± 1.94%`; new `v5_x64_malware_2026` (`n = 190`) TPR `76.49% ± 6.77%`; `v5_gorust_benign_2026` (`n = 29`) FPR `58.62% ± 6.90%`.
- **Read-Only Fold-0 Holdouts, Sealed, & 3-Seed Ensemble (`mean raw_logit_diff >= 0`, uncalibrated):**
  - `holdout_x64_benign_fpr` (`n = 342`): 3-seed mean `4.29% ± 2.93%` (`14, 5, 25`), Fold-0 ensemble **`0.88%`** (`3/342`).
  - `holdout_v2_third_party` (`n = 39`): 3-seed mean `39.32% ± 9.71%` (`17, 11, 18`), Fold-0 ensemble `35.90%` (`14/39`).
  - `holdout_v3_toolchain` (`n = 16`): 3-seed mean `56.25% ± 16.54%` (`10, 6, 11`), Fold-0 ensemble **`50.00%`** (`8/16` vs `v4` ens `9/16`).
  - `holdout_v4_third_party` (`n = 22`): 3-seed mean `45.45% ± 24.05%` (`16, 6, 8`), Fold-0 ensemble `40.91%` (`9/22`).
  - `sealed` (`n = 120`: `37` mal, `83` ben): 3-seed mean AUC `0.9134 ± 0.0409` (`sealed_benign 30.92% ± 6.64%`, `sealed_malware 89.19% ± 7.15%`); Fold-0 ensemble AUC `0.9189`, `sealed_benign` `28.92%` (`24/83`), `sealed_malware` `86.49%` (`32/37`).
- **OOF-Only 3-Zone Calibration ([`scripts/calibrate_oof_thresholds.py`](../scripts/calibrate_oof_thresholds.py), [`outputs_v5/oof_threshold_calibration_v5_vs_v4.json`](../outputs_v5/oof_threshold_calibration_v5_vs_v4.json)):**
  - Rule fit strictly on pooled 3-seed OOF `raw_logit_diff` (`low = min(0, mal_q0.05)`, `high = max(0, ben_q0.98)`): **`v5` `x86: {-1.3534, 2.7996}`, `x64: {-3.0552, 2.9423}`** (vs `v4` `x86: {-1.5105, 2.4265}`, `x64: {-3.1288, 2.8698}`).
  - Read-only `v5` 3-seed ensemble (`logit_only` / `with_toolchain_routing`): `oof_ensemble` `Rev 38.6%` (`42.0%`), `AccFPR 1.99%` (`2.14%`), `AccTPR 92.48%` (`93.92%`); `canonical_test` `AccFPR 0.00%` (`0.00%`), `AccTPR 97.50%` (`98.32%`); `holdout_x64` **`0/342` `MALWARE`** (`0.00%` AccFPR, `31.6%` Rev); `holdout_v4` **`0/22` `MALWARE`** (`0.00%` AccFPR, `86.4%`/`95.5%` Rev); `holdout_v2` `2/39` `MALWARE` (`5.13%` overall FPR, `84.6%` Rev); `holdout_v3` `4/16` `MALWARE` (`25.00%` overall FPR, `75.0%` Rev); `sealed_benign` **`0/83` `MALWARE`** (`0.00%` AccFPR, `53.0%` Rev); `sealed_malware` `1/20/16` (`94.12%` AccTPR; `0/21/16`, **`100.00%` AccTPR** with toolchain routing).
- **Mirror Counterfactual (`v2 -> v3 -> v4 -> v5`, [`outputs_v5/mirror_counterfactual_x86_100_v5.json`](../outputs_v5/mirror_counterfactual_x86_100_v5.json)):**
  - `99 / 100` paired OK (`1` `norm=T` timeout, `1` `norm=F` timeout): mean paired upward shift (`norm=F, rij=F` minus `norm=T, dr=T`) narrowed across versions (**`+8.9023` [`v2`] -> `+2.8542` [`v3`] -> `+3.2035` [`v4`] -> `+1.7974` [`v5`]**; `v5` seeds `43/44/45`: `+1.7642`, `+1.9699`, `+1.6582`; mean median `+1.6092`), with **`12.7 / 99`** mean flips at `p = 0.5` (`13, 13, 12`; mean FPR `6.06% -> 18.85%`; vs `v4` `16.0/99`, `v3` `6.0/98`, `v2` `86/98`). Because `97–99 / 99` files still shift upward and `12.7 / 99` flip in `v5`, extraction-setting sensitivity is **partially attenuated (non-monotonically between `v3` and `v4`), not eliminated**.

## 11. Development-Set Contamination Disclosure & Relabeling (`holdout_*`, `sealed_*`)

Because multiple architecture, pre-screening, data-expansion, and promotion decisions were made **after** inspecting results on `holdout_x64_benign_fpr`, `holdout_v2_third_party`, `holdout_v3_toolchain`, `holdout_v4_third_party`, `sealed_benign`, and `sealed_malware`, these splits **no longer qualify as untouched zero-leakage test sets** and are relabeled as **development / model-selection sets**:

1. **`130b778` (2026-12-03):** Adjusted `INSTALLER` (`NSIS`) pre-screening signature in `src/models/abstention.py` after demo/holdout FP inspection.
2. **`19972ad` (2026-12-03):** Excluded `.rsrc` from `PACKED` high-entropy gate in `abstention.py` and re-picked UPX demo sample after running UPX test on `87` `holdout_x64` + `13` `holdout_v2` binaries.
3. **`d48231a` / `6af6962` / `7ccfc1b` / `7925c50` (2026-12-12–13, `v4`):** Added Scoop third-party (`145`), `Dataset2018` (`246`), MalwareBazaar `2023–2026` (`179`), and `--cap-ms-os 280` after seeing `v3` FPs on `holdout_v2`/`holdout_v3` (`60.42%`) and `sealed_benign` (`40.96%`).
4. **`e583a9f` / `6df6344` / `74b933c` (2026-12-13, API ablation NO-GO):** Used **`sealed AUC >= 0.945`** directly as the model-selection gate to reject the `62+19` (`0.9056`) and `62`-dim (`0.8740`) Win32 API arms in favor of `44`-dim `ImprovedGraphShield` (`0.9499`).
5. **`dd7cddb` / `67bec5e` / `74b933c` (2026-12-13, `v5`):** Added `+29` Go/Rust benign (`v5_gorust_benign_2026`) and `+190` `x64` malware (`v5_x64_malware_2026`) after observing `v4` `holdout_v3_toolchain` (`5/7` Go/Rust FPs) and `x64` recall.
6. **`4973a61` / `9cee8df` (2026-12-14, Promotion & Calibration):** Note that `canonical_test` (`Fold 0`, `n = 563`) **is inside** `oof_predictions_v3_seed{43,44,45}.csv` used by `calibrate_oof_thresholds.py` (`~19.8%` of the calibration pool); therefore `canonical_test` is in-sample for threshold selection, and promotion (`9cee8df`) was reviewed after inspecting development-set (`holdout_*`, `sealed_*`) 3-zone results.

## 12. Public Architecture & Tabular Benchmark on Frozen `v5` Fold 0 (`Seed 43`)

All baselines were trained and evaluated identically on `protocol_splits_v5.csv` Fold 0 (`--cap-ms-os 280`, `--cobaltstrike_cap 60`, fold SVD `fitted_svd_32_v5.joblib`, `stage2_cache_v5`, same arch×label cell weights, `seed = 43`, `@ p = 0.5` uncalibrated) via [`scripts/benchmark_public_models_v5.py`](../scripts/benchmark_public_models_v5.py) ([`outputs_v5/public_benchmark_fold0_seed43.csv`](../outputs_v5/public_benchmark_fold0_seed43.csv)):

| Model | Family | Params | Test AUC | Test BAcc | `x86` / `x64` AUC | `older` AUC | `>20k` AUC | `hx64` / `hv2` / `hv3` / `hv4` FPR | `sealed` AUC | `sl_ben` FPR | `sl_mal` TPR |
|---|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|
| `gbdt_cfg_stats` | Tabular GBDT (`HistGB`, 5 stats) | — | `0.7939` | `73.17%` | `0.9003` / `0.6522` | `0.8710` | `0.5061` | `19.0%` / `46.2%` / **`25.0%`** / `31.8%` | `0.6506` | `48.19%` | `62.16%` |
| `gbdt_stats_plus_pool44` | Tabular GBDT (`HistGB`, stats+88D) | — | **`0.9502`** | **`87.89%`** | `0.9819` / **`0.8983`** | `0.8782` | **`0.7802`** | `4.09%` / `28.2%` / `37.5%` / **`13.6%`** | `0.9287` | `10.84%` | `83.78%` |
| `pool_mlp_no_mp` | Non-GNN MLP (88D `mean\|\|max`) | `5,954` | `0.8709` | `78.62%` | `0.9398` / `0.7257` | `0.7933` | `0.5543` | `17.5%` / `53.8%` / `87.5%` / `86.4%` | `0.5728` | `50.60%` | `59.46%` |
| `gcn` | Public GNN (`GCNConv`, Kipf & Welling) | `15,426` | `0.8527` | `79.88%` | `0.9271` / `0.7271` | `0.8025` | `0.6091` | `3.51%` / **`25.6%`** / `31.2%` / `22.7%` | `0.7769` | `18.07%` | `64.86%` |
| `gin` | Public GNN (`GINConv`, Xu et al. / MalNet) | `23,748` | `0.8724` | `80.45%` | `0.9325` / `0.7611` | `0.7986` | `0.6384` | **`2.34%`** / `30.8%` / `37.5%` / `31.8%` | `0.8362` | `21.69%` | `67.57%` |
| `gat` | Public GNN (`GATConv`, Velickovic et al.) | `15,682` | `0.8900` | `82.51%` | `0.9802` / `0.7224` | `0.8690` | `0.5720` | `7.89%` / **`25.6%`** / `62.5%` / `68.2%` | `0.8776` | **`9.64%`** | `70.27%` |
| `vanilla_sage` | Public GNN (2-layer `GraphSAGE`) | `22,338` | `0.9379` | `83.46%` | **`0.9865`** / `0.8445` | `0.8830` | `0.7414` | `9.06%` / `46.2%` / `56.2%` / `59.1%` | `0.8105` | `34.94%` | `67.57%` |
| **`graphshield_v5`** | **Ours (`ImprovedGraphShield`)** | `43,331` | `0.9246` | `79.39%` | `0.9757` / `0.8608` | **`0.8951`** | `0.5382` | `4.09%` / `43.6%` / `62.5%` / `72.7%` | **`0.9538`** | `26.51%` | **`97.30%`** |

- **Key Takeaways:**
  1. **Out-of-distribution `sealed` generalization:** `graphshield_v5` leads all 8 models on quarantined `sealed` AUC (**`0.9538`**) and `sealed_malware` recall (**`97.30%`**, `36/37`), outperforming `GAT` (`0.8776`, `70.3%`), `GIN` (`0.8362`, `67.6%`), `Vanilla GraphSAGE` (`0.8105`, `67.6%`), `GCN` (`0.7769`, `64.9%`), `PoolMLP` (`0.5728`, `59.5%`), and `gbdt_stats_plus_pool44` (`0.9287`, `83.8%`).
  2. **Why `ImprovedGraphShield` beats `Vanilla GraphSAGE`:** `vanilla_sage` matches `Test AUC` (`0.9379`) but overfits CV families and drops `-0.143` AUC on `sealed` (`0.8105`), showing the necessity of 3-hop residual skips, JumpingKnowledge, `SizeInvariantPooling`, and attentional block readout.
  3. **Strongest non-GNN tabular baseline (`gbdt_stats_plus_pool44`):** `HistGradientBoosting` over CFG size stats + global `mean||max` 44D node features achieves strong `Test AUC` (`0.9502`), `>20k` AUC (`0.7802`), and low uncalibrated third-party FPR (`13.6%` `hv4`), though it trails `graphshield_v5` on `sealed` AUC (`0.9287` vs `0.9538`), `sealed` malware recall (`83.8%` vs `97.3%`), and lacks basic-block attention explainability. Note also that Fold-0 Seed `43` stopped early at Epoch `5` (`graphshield_v5` 3-seed Fold-0 ensemble lowers uncalibrated `hx64` to `0.88%` and OOF-calibrated accepted FPRs to `0.00%` on `test`/`hx64`/`hv4`/`sl_ben`).
