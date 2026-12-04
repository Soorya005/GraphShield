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
- **Pending:** v3 training remains forbidden. Resolve the MalwareBazaar key through the official abuse.ch account portal, then wait for separate authorization before any further retrieval. The fallback design is documented in [V3_DATA_AND_EXTRACTION_PLAN.md](file:///c:/Users/SOORYA/projects/major%20project/malware/data_v3/V3_DATA_AND_EXTRACTION_PLAN.md).
