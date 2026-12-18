# GraphShield Thesis Outline & Empirical Evidence Index

**Scope:** Static detection of native, unpacked `x86`/`x64` Windows PE executables (`.exe` only at inference time; `.dll`, `.NET`/CLI, installers, frozen scripts, and packed binaries abstain before `angr`). Ground Rule 4 prohibits using PE header, import, entropy, or toolchain-tag features as GNN model inputs (`ImprovedGraphShield`, `44`-dim structural + hashed token SVD node features).

---

## Chapter Structure & Results Tables

### Chapter 1: Introduction, Problem Statement & Abstention-First System Scope
- **Focus:** Limitations of brittle byte signatures and raw static heuristics; motivation for Control-Flow Graph (CFG) classification via GraphSAGE (`ImprovedGraphShield`); 3-zone risk-controlled deployment (`BENIGN`, `REVIEW`, `MALWARE`) plus deterministic pre-screen and extraction-failure abstention (`ABSTAINED`); threat model and strict separation between pre-screen gating/routing and GNN graph features (Ground Rule 4).

**Table 1 — Pipeline Cohort & Triage Scope Across Internal, Public, and `v6` Datasets**

| Cohort | Source File(s) | `n` (Staged / Evaluated -> Scored Graphs) | Abstention / Dropout Composition | 95% CI | Limits & Bias |
|---|---|---:|---|---|---|
| `protocol_splits_v5.csv` (frozen CV + holdouts) | [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L206-L209), [HANDOFF.md](HANDOFF.md#L6) | `3,380` uniform CFGs (`2,841` CV + `539` holdout/sealed) | Pre-filtered to native extractable `x86`/`x64` EXEs (`491.6 min` CPU training for `v5`) | Cluster-bootstrap CIs reported in Ch. 4–5 | Retrieval- and timeout-selected; non-`CobaltStrike` `x64` & non-MSVC benign remain scarce |
| `DikeDataset` PE cohort (public external) | [RESULTS_PUBLIC_EVAL_V5.md](RESULTS_PUBLIC_EVAL_V5.md#L7-L41) | `9,952` PEs (`982` ben, `8,970` mal) -> `4,062` scored (`776` ben, `3,286` mal) | `5,890` (`59.2%`) abstained: benign `21.0%`, malware `63.4%` (`PACKED 4,368`, `DLL 913`, `ZERO_NODES 202`, `TIMEOUT 162`) | Coverage `[24.2%, 25.9%]` (`v5.0.0`); `[MISSING CI]` on `v5.1.0` per-gate counts | Malware is `99.97%` `x86` (`8,967/8,970`; `0` `x64` scored); benign skewed to `older_or_other` linker (`95.7%`) |
| `v6` Benign Uniform Collection (`v6_benign_eval_v5_1`) | [v6_benign_eval_v5_1.json](../outputs_v5/v6_benign_eval_v5_1.json), [v6_benign_collection_summary.json](../outputs_v5/v6_benign_collection_summary.json) | `532` EXEs (`388` vendors) -> `235` `SUCCESS` -> **`234`** scored (`1` `ZERO_NODES`) | `296` `TIMEOUT` (`55.6%`), `1` `ANGR_CRASH` (`0.2%`) | Vendor-clustered 95% CIs on scored verdicts in Ch. 6 | Extreme size bias: `219/235` (`93.2%`) `SUCCESS` `<= 3 MB`, vs `235/296` (`79.4%`) `TIMEOUT`s `> 3 MB`; benign-only (no `v6` malware) |

---

### Chapter 2: System Architecture, Feature Extraction Parity, and Architectural Ablations
- **Focus:** Deterministic `CFGFast(normalize=True, data_references=True, resolve_indirect_jumps=True)` in `angr==9.2.213` / `capstone==5.0.6` (`60s` subprocess / `120s` pipeline cap), `_safe_cxx_frame_handler3` + `is_hooked` parity, Pseudo-Clique Compression (PCC), `44`-dim features (`12` structural + `32`-dim pickle-free SVD `fitted_svd_32_v5_components.npz`), 3-seed Fold-0 `ImprovedGraphShield` ensemble + `TemperatureScaler`, and negative architectural/feature ablations (`PCC`, `GINEConv`, `TypedMeanSAGEBlock`, `API-semantic fusion`).

**Table 2 — Extraction Parity, PCC Reduction, and Model/Feature Ablations**

| Experiment / Audit | Source File(s) | `n` | Key Metric(s) | 95% CI | Limits |
|---|---|---:|---|---|---|
| Live-vs-cached logit parity (`v2` baseline vs `v5.1.0`) | [parity_sample_30_v2.csv](../outputs_v2/parity_sample_30_v2.csv), [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L24), [HANDOFF.md](HANDOFF.md#L7) | `30` (`v2`) / `4` (`v5.1.0` `x86`+`x64`) | `v2` matched `10/10` (`2026-11-28`) within `\|Δdz\| <= 2.38e-06` (`0/5` batch-mismatched); `v5.1.0` matched `4/4` `stage2_cache_v5` | Exact deterministic parity (`[N/A]`) | Small sample (`n=4` for `v5.1.0` WSL2 parity check) |
| PCC graph reduction ablation (`v2` baseline) | [pcc_ablation_v2_report.json](../outputs_v2/pcc_ablation_v2_report.json), [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L67) | `2,516` corpus / `337` paired / `266` non-train | `-8.19%` pooled nodes; median inference `21.98 -> 17.46 ms`; `8.01%` (`27/337`) flip disagreement; non-train AUC `0.8601 -> 0.8589`, Acc `74.81% -> 70.30%` | `[MISSING CI]` | **Measured only on `v2` weights (`MISSING: v5 PCC ablation`)** |
| Architecture swaps without data rebalance (`v3` Fold 3, Seed 43) | [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L166) | `1` fold (`v3` Fold 3) | Baseline `AUC 0.9408 / FPR 13.96%` vs `GINEConv` `0.8455 / 28.30%` vs `TypedMeanSAGEBlock` `0.9367 / 16.60%` (`MSYS2 FPR 100%`) | `[MISSING CI]` (single seed/fold) | Single seed (`43`), single fold (`3`), pre-`v4` data |
| API-semantic ablation (`v4` Fold 0, Seed 43) | [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L196-L205) | `train=1,316`, `val=508`, `test=507`, `sealed=120` | `Arm 2 (44-dim CFG)` **`sealed AUC 0.9499` PASS** vs `Arm 3 (CFG+API)` `0.9056` NO-GO vs `Arm 4 (node-only)` `0.8740` NO-GO vs `Arm 1 (API-MLP)` `0.6734` | `[MISSING CI]` | Single seed (`43`), Fold 0 only; rejected because admin/OS benign tools share Win32 API buckets with malware |

---

### Chapter 3: Forensic Discovery of the `CFGFast` Extraction Confound & Mirror Counterfactuals
- **Focus:** How forensic audit of `stage2_cache_v2` (`4,124` graphs) uncovered 3 disjoint `CFGFast` parameter regimes aligned `100%` with malware (`595/595` `normalize=False, resolve_indirect_jumps=False`) vs benign (`459/459` `data_references=True`), direct surviving-malware test (`n=16`), and the `100`-file `x86` benign mirror counterfactual tracking residual CFG-sparsity sensitivity from `v2` through `v5`.

**Table 3 — `x86` Benign Mirror Counterfactual (`norm=F, rij=F` minus `norm=T, dr=T`) & Surviving Malware Audit**

| Model / Experiment | Source File(s) | `n` (Paired OK) | Mean / Median Paired `Δdelta_z` | Verdict Flips (`@p=0.5` or 3-way) | Edge-Loss Correlation | 95% CI & Limits |
|---|---|---:|---|---|---|---|
| `v2` Surviving raw malware (live vs cached `norm=F`) | [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L38-L40) | `16` completed (`2` errored, `4` control) | `16/16` down (`-1.51` to `-11.39` logits) | `7/16` (`4` `MALWARE->BENIGN`, `3` `MALWARE->REVIEW`) | — | `[MISSING CI]`; small legacy-family sample (`n=16`) |
| `v2` Mirror Counterfactual (`x86` benign `test`) | [mirror_counterfactual_x86_100_v2.csv](../outputs_v2/mirror_counterfactual_x86_100_v2.csv), [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L30-L37) | `98 / 100` | Mean `+8.9023`, med `+9.1164` (`98/98` up) | `92/98` 3-way (`74` `BENIGN->MALWARE`, `86/98` `@p=0.5`) | `rel_delta_edges` `r = -0.6707` | `[MISSING CI]`; cannot separate learned batch signature from plain OOD CFG input alone |
| `v3` Mirror Counterfactual (`3` seeds `43,44,45`) | [mirror_counterfactual_x86_100_v3.json](../outputs_v3/mirror_counterfactual_x86_100_v3.json), [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L154-L156) | `98 / 100` | Mean **`+2.85`** (`+3.17/+2.96/+2.43`), med `+2.61` | Mean `6.0/98` `@p=0.5` (`11, 6, 1`) | `r = -0.4906` to `-0.5123` | `[MISSING CI]`; residual sparsity shift on `91–96/98` even without `norm=F` training data |
| `v4` Mirror Counterfactual (`3` seeds `43,44,45`) | [mirror_counterfactual_x86_100_v4.json](../outputs_v4/mirror_counterfactual_x86_100_v4.json), [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L188-L190) | `99 / 100` | Mean **`+3.20`** (`+4.06/+3.61/+1.94`), mean med `+2.8722` | Mean `16.0/99` `@p=0.5` (`24, 13, 11`) | `r = -0.1401` to `-0.3526` | `[MISSING CI]`; weaker edge correlation than `v3` |
| `v5` Mirror Counterfactual | [mirror_counterfactual_x86_100_v5.json](../outputs_v5/mirror_counterfactual_x86_100_v5.json), [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L211-L273) | `<= 100` paired | Exact numeric readout in `outputs_v5/mirror_counterfactual_x86_100_v5.json` (`[VERIFY EXACT FIGURES]`) | See source file | See source file | `[MISSING CI / READOUT IN JSON]` — verify exact numbers from JSON before final chapter table lock |

---

### Chapter 4: Uniform-Extraction Iterative Progression (`v3` -> `v4` -> `v5`) & Shortcut Mitigation
- **Focus:** Eliminating the extraction confound in `v3` (`protocol_splits_v3.csv`, `2,596` CFGs); expanding third-party/`older_or_other` benign PEs via Scoop + `Dataset2018` + `--cap-ms-os 280` in `v4` (`3,166` CFGs); fixing space-variant `'Cobalt Strike'` leakage and adding `29` Go/Rust benign + `190` non-CS `x64` malware in `v5` (`3,380` CFGs). Includes why **benign-only expansion (`MV-v3`) is withdrawn** (worsens source/era confound).

**Table 4 — 3-Seed 5-Fold OOF & Development Holdout Progression (`p = 0.5`, Mean ± SD Across Seeds `43, 44, 45`)**

| Cohort / Slice | Source File(s) | `v3` (`n`) | `v4` (`n`) | `v5` (`n`) | 95% CI & Limits |
|---|---|---|---|---|---|
| Full OOF (`overall` AUC / TPR / FPR) | [v3_protocol_evaluation_summary.json](../outputs_v3/v3_protocol_evaluation_summary.json), [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L138-L219) | `0.9647±0.0010` / `87.49%` / `7.67%` (`2,079`) | `0.924±0.012` / `82.69%` / `13.98%` (`2,627`) | **`0.9300±0.0022`** / `83.43%` / `14.15%` (`2,841`) | `v3` cluster CIs reported in `v3_protocol_evaluation_summary.json`; `[MISSING SEED-POOLED CLUSTER CI]` at `p=0.5` for `v4`/`v5` (calibration CIs in Ch. 5) |
| Matched `v3` OOF subset | [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L173-L217) | `0.965±0.001` (`2,079`) | `0.951±0.013` (`2,079`) | `0.9611±0.0051` (`2,079`) | Source/era still correlates with label (`MSVC 14.x` vs older malware) |
| `x86` vs `x64` OOF (AUC / TPR / FPR) | [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L142-L218) | `x86` `0.9865`; `x64` `0.8855` (`1,310` / `769`) | `x86` `0.958`; `x64` `0.862` (`1,485` / `1,142`) | `x86` `0.9643`; `x64` **`0.8770±0.0072`** (`1,487` / `1,354`) | `x64` AUC still trails `x86` by `~0.087`; wide `x64` CIs in Ch. 5 |
| `older_or_other` linker benign FPR / AUC | [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L150-L219) | `85.48%` FPR / `0.7103` AUC (`641`: `62` ben) | `39.00%` FPR / `0.845` AUC (`1,000`: `353` ben) | **`34.89%`** FPR / `0.8593` AUC (`1,058`) | Still `~4.2x` `14.x` FPR (`8.37%`); `165/257` `Dataset2018` PEs unsigned (`conf=0.9`) |
| `gcc_mingw` benign OOF FPR (`n=162` in `v4/v5`) | [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L178-L219) | `gcc_mingw` scarce (`n=14`) | `25.31%±7.48%` (`162`) | **`19.14%±4.66%`** (`162`) | `go_buildinfo` (`77.08%`, `n=16`) & `rust_*` (`43.68%`, `n=29`) remain high-FPR |
| Fold-2 Zero-Shot `CobaltStrike` (`TPR`) | [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L143-L219) | `60.50%±6.88%` (`119`) | `62.47%±8.63%` (`119`) | `54.90%±1.94%` (`119`) | Single-family fold; weak on `go_buildinfo` & `msvc_rich` variants |
| Quarantined Dev Holdouts (`sealed`, `hx64`, `hv2`, `hv3`, `hv4`) | [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L144-L219) | `sealed AUC 0.9125`; `hv3 FPR 60.42%` | `sealed 0.926` (`ben 14.86%`, `mal 79.28%`); `hv3 54.17%`; `hv4 30.30%` | See `oof_operating_point_sweep_v5.json` for 3-zone (`v5.0.0`/`v5.1.0`) | **Not blind tests:** `holdout_*` & `sealed_*` (incl. `holdout_v3_toolchain`, `n=16`) were scored repeatedly across versions |

---

### Chapter 5: Cross-Fitted 3-Zone Calibration, Seed Disagreement & Toolchain Routing (`v5.0.0` -> `v5.1.0`)
- **Focus:** Pre-registered cross-fitted OOF operating-point selection (`accepted FPR <= 2.0%`, `accepted TPR >= 95.0%`, max OOF coverage per arch); why `v5.0.0` fails targets under cross-fitting; seed-spread gating (`seed_spread < 2.5` on `x64`); symmetric vs. asymmetric `REVIEW_TOOLCHAIN_TAGS` routing (`a` vs `c`); and rescoring `v4` OOF + holdouts.

**Table 5 — Cross-Fitted OOF Calibration, Spread Gating & Routing Policy Comparison**

| Policy / Variant | Source File(s) | `n` | Accepted Coverage | Accepted FPR [95% Vendor Cluster CI] | Accepted TPR [95% Family Cluster CI] | Outcome / Limits |
|---|---|---:|---:|---|---|---|
| `v5.0.0` Baseline (`x86` `[-1.3534,+2.7996]`, `x64` `[-3.0552,+2.9423]`) | [OOF_OPERATING_POINT_SWEEP_V5.md](OOF_OPERATING_POINT_SWEEP_V5.md#L42-L67), [read_only_followup_v5.json](../outputs_v5/read_only_followup_v5.json) | `2,841` (`1,487 x86`, `1,354 x64`) | `58.25%` (`x86 74.78%`, `x64 40.10%`) | `2.43%` (`x86 2.15%`, `x64 2.98% [1.09%, 5.28%]`) | `93.36%` (`x86 95.88%`, `x64 87.36% [77.43%, 97.59%]`) | **Fails `2%/95%` targets** under 5-fold cross-fitting (`>2%` FPR on both arches, `<95%` TPR on `x64`) |
| Cross-fitted no-spread `x64` winner (`[-5.7218, +4.3907]`) | [OOF_OPERATING_POINT_SWEEP_V5.md](OOF_OPERATING_POINT_SWEEP_V5.md#L45-L67) | `1,354` (`x64`) | `8.49%` | `1.85%` (`[MISSING CI]` in sweep table) | `95.08%` (`[MISSING CI]`) | **Constraints not met at useful coverage** (`8.49%`; `hx64` collapses `68.4% -> 0.0%`) |
| **Deployed `v5.1.0`** (`x86` `[-1.3534,+3.3894]`; `x64` `[-3.0552,+2.9423]`, `spread < 2.5`, rule `(a)`) | [HANDOFF.md](HANDOFF.md#L13-L14), [decision2_and_4a_v5.json](../outputs_v5/decision2_and_4a_v5.json) | `2,841` | `47.10%` (`x86` **`72.02%`**, `x64` **`20.46%`**) | `1.24%` (`x86 1.58% [0.64%, 3.02%]`, `x64 1.63% [0.00%, 4.45%]`) | `95.81%` (`x86 95.48% [90.00%, 98.07%]`, `x64 95.70% [89.33%, 100.0%]`) | `x86` meets target; **`x64` constraints not met at useful coverage** (`20.46%` cov, upper FPR CI `4.45%` `> 2%`) |
| Symmetric routing alternative **(c)** (`any -> REVIEW` at `v5.1.0`) | [OOF_OPERATING_POINT_SWEEP_V5.md](OOF_OPERATING_POINT_SWEEP_V5.md#L74-L76), [decision2_and_4a_v5.json](../outputs_v5/decision2_and_4a_v5.json) | `2,841` (`gcc_mingw` `162/120`, `msys2_dll` `29/0`, `go` `16/45`) | `46.29%` (`-0.81 pp`) | `1.24%` (`0` change) | `95.59%` (`-0.22 pp`) | Documented symmetric alternative (not deployed; prevents asymmetric handling of future `gcc_mingw`/`go_buildinfo` malware) |
| `v5.1.0` Rescore on `v4` OOF & `hv3` (report-only) | [rescore_v4_holdouts_and_dike_toolchain_v5.json](../outputs_v5/rescore_v4_holdouts_and_dike_toolchain_v5.json), [HANDOFF.md](HANDOFF.md#L10), [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L229) | `2,627` (`v4 OOF`), `16` (`hv3`) | `v4`: `54.09% -> 45.79%`; `v4 hv3`: `31.25% -> 12.50%` | `v4`: `1.46% -> 0.90%`; `v4 hv3`: `80.0% -> 50.0%` | `v4`: `89.90% -> 88.39%` (`v5 hv3` `100%` AccFPR at `18.75%` cov) | **`v5.1.0` thresholds do not meet `95%` TPR target on `v4` OOF (`88.39%`)** (`[MISSING CI]` in rescore) |

---

### Chapter 6: External Evaluation (`DikeDataset` & `v6` Benign Collection) and Coverage Selection Bias
- **Focus:** Full external evaluation on `DikeDataset` (`9,952` PEs -> `4,062` scored graphs) exposing strong covariate shift vs. `v5` OOF (`95.7%` vs `21.8%` `older_or_other`, `46.5%` vs `9.7%` `gcc_mingw`, `delta_z` median `-2.3651` vs `-3.9972`) and toolchain-stratified AUCs; single-shot `v5.1.0` scoring of all `235` `v6` benign uniform CFGs (`234` scored; `external_test_v6` reported separately) and timeout coverage analysis across all `532` staged EXEs (`<= 3 MB` bias).

**Table 6 — External Evaluation (`DikeDataset` Strata & `v6` Benign `v5.1.0` Single-Shot Verdicts + Timeouts)**

| Cohort / Stratum | Source File(s) | `n` (Clusters) | Verdict Counts / Metric | Key Rate (`[95% CI]`) & Median `delta_z` | Limits & Power Disclosure |
|---|---|---:|---|---|---|
| `DikeDataset` Overall (`v5.0.0` / `v5.1.0`) | [RESULTS_PUBLIC_EVAL_V5.md](RESULTS_PUBLIC_EVAL_V5.md#L44-L69), [read_only_followup_v5.json](../outputs_v5/read_only_followup_v5.json) | `4,062` scored (`776` ben, `3,286` mal) | Graph AUC `0.9927 [0.9898, 0.9952]`; `v5.1.0` Scored Cov `48.65%` (Total `19.86%`) | `v5.1.0`: AccFPR `0.57% [0.00%, 1.86%]`, AccTPR `99.94% [99.73%, 100.0%]` (`leakfree` `0.75% [0.00%, 2.38%]`) | Strong covariate shift vs OOF; `0` `x64` malware scored; **family overlap unresolved** |
| `Dike` Toolchain Strata (`msvc_rich` / `gcc_mingw` / `other`) | [rescore_v4_holdouts_and_dike_toolchain_v5.json](../outputs_v5/rescore_v4_holdouts_and_dike_toolchain_v5.json), [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L232), [HANDOFF.md](HANDOFF.md#L17) | `1,751` (`393/1,358`) / `365` (`361/4`) / `1,946` (`22/1,924`) | `msvc_rich` AUC **`0.9760`** (`x86` `0.9587`); `gcc_mingw` `0.9952`; `other` `0.9912` | `[0.9676, 0.9839]` / `[0.9855, 1.0000]` / `[0.9756, 0.9995]` | **`msvc_rich` (`0.9760`) is the only adequately powered stratum**; `gcc_mingw` (`4` mal) & `other` (`22` ben) are underpowered; family overlap unresolved |
| `v6` Benign All Scored (`v5.1.0`) & `v6_cv_only` | [v6_benign_eval_v5_1.json](../outputs_v5/v6_benign_eval_v5_1.json), [v6_benign_predictions_v5_1.csv](../outputs_v5/v6_benign_predictions_v5_1.csv) | `234` (`154`) / `172` (`110`) | All: `2` `BENIGN`, `229` `REVIEW`, `3` `MALWARE` (`v6_cv`: `2/167/3`) | All overall FPR `1.28% [0.00%, 3.00%]`, `REVIEW` `97.86% [95.82%, 99.56%]`, accepted FPR `60.0%` (`3/5`); med `delta_z -0.3275` (`v6_cv -0.4195`) | Zero `v6` malware; `97.9%` routed to `REVIEW`; successes `93.2% <= 3 MB` |
| `external_test_v6` Benign (`v5.1.0`, separated) | [v6_benign_eval_v5_1.json](../outputs_v5/v6_benign_eval_v5_1.json) | `62` (`44` clusters; `44 x64`, `18 x86`) | `0` `BENIGN` / `62` `REVIEW` / `0` `MALWARE` | Overall FPR `0.00% [0.00%, 0.00%]`, `REVIEW` `100.0% [100.0%, 100.0%]` (`0` accepted); med `delta_z +0.0625` (`x64 -0.1679`, `x86 +0.3247`) | All `62` withheld in `REVIEW`; untouched for `v6` training evaluation pending malware counterpart |
| `v6` Benign by Arch / Linker / Top Toolchains | [v6_benign_eval_v5_1.json](../outputs_v5/v6_benign_eval_v5_1.json) | `x64 168`, `x86 66`; `14.x 122`, `older 112`; `msvc_rich 116`, `gcc_mingw 74` | `x64 0/167/1`, `x86 2/62/2`; `14.x 0/121/1`, `older 2/108/2`; `msvc_rich 1/112/3`, `gcc_mingw 0/74/0` | Overall FPR: `x64 0.60% [0.00%, 1.92%]`, `x86 3.03% [0.00%, 7.90%]`; `14.x 0.82% [0.00%, 2.75%]`, `older 1.79% [0.00%, 4.76%]`; `msvc_rich 2.59% [0.00%, 5.88%]` | Prescreen routing pushes all `74 gcc_mingw`, `5 msys2_dll`, `5 go_buildinfo` to `REVIEW`; `go_buildinfo` (`+1.6005`) & `rust_msvc` (`+0.2831`) have positive median `delta_z` |
| `v6` Extraction Timeouts (`532` staged EXEs) | [v6_benign_eval_v5_1.json](../outputs_v5/v6_benign_eval_v5_1.json) | `532` (`235` OK, `296` `TIMEOUT`, `1` crash) | By size: `<=1MB 8.1%`, `1-3MB 54.2%`, `3-5MB 85.7%`, `5-10MB 95.6%`, `>10MB 93.9%` TO | By arch/linker: `x64 53.2%`, `x86 60.7%`, `14.x 53.6%`, `older 57.6%`; by toolchain: `rust_gnu 94.1%`, `go 93.9%`, `delphi 91.4%`, `rust_msvc 85.3%`, `msvc_rich 26.9%` | **Coverage cliff above `3 MB`** (`<=3 MB` `78.2%` OK vs `>3 MB` `93.3%` `TIMEOUT`); Go/Rust/Delphi mostly lost before GNN scoring |

---

### Chapter 7: Pre-Screen Gate Audits (`PACKED`, Explainability, Security Hardening) & Future `v6` Plan
- **Focus:** `Dike` `PACKED` precision audit showing `52/100` normal-`.text` / normal-import false-packed triggers (`.data`/`.rdata` entropy only); non-Dike validation of `Candidate A (exec_only)` as a **validated candidate, adjusted after observing Dike, not deployed** (plus its 3 explicit limits); `v2` explainer faithfulness & web-service security hardening; and why `v6` benign-only training is withdrawn pending matched non-`CobaltStrike` `x64` + `MinGW`/`Go`/`Rust` malware.

**Table 7 — Pre-Screen `PACKED` Audit, Undeployed Candidate Validation & Explainer Status**

| Audit / Candidate Check | Source File(s) | `n` | Result | 95% CI | Limits & Deployment Status |
|---|---|---:|---|---|---|
| `Dike` `PACKED` gate composition & random precision audit | [read_only_followup_v5.json](../outputs_v5/read_only_followup_v5.json), [dike_packed_gate_audit_100.json](../outputs_v5/dike_packed_gate_audit_100.json) | `4,370` `PACKED` / `100` random audit / `10` manual | `4,293/4,368` (`98.3%`) malware were entropy-only; **`52/100`** had normal `.text` `<7.0` + normal imports; `10/10` manual had EP in `.text` (`6.07–6.38`), `40–101` imports, high `.rdata`/`.data` | `[MISSING CI]` (`100`-sample binomial CI not computed) | Exploratory audit only; **did NOT tune on Dike** |
| Non-Dike **`PACKED` `Candidate A (exec_only)`** validation | [packed_gate_validation_v5.json](../outputs_v5/packed_gate_validation_v5.json), [V3_EVAL_PROTOCOL.md §6](V3_EVAL_PROTOCOL.md#6-candidate-packed-pre-screen-gate-validation-criteria-validation-only-no-deployment), [OOF_OPERATING_POINT_SWEEP_V5.md §8](OOF_OPERATING_POINT_SWEEP_V5.md) | `96` UPX + `10` renamed + `13` known packers + v5 CV/holdouts | Passes all 4 criteria: `96/96` UPX, `10/10` renamed UPX, `13/13` known-packer sections, benign `PACKED` `-1 -> 0` (holdout) & `14 -> 9` (unsplit); `7` newly admitted: `4` ben `REVIEW`, `1` ben `TIMEOUT`, `1` mal `REVIEW`, `1` mal `TIMEOUT` (`0` FP) | `[N/A]` (small `n=7` admitted) | **Label: `"validated candidate, adjusted after observing Dike, not deployed"`**. 3 limits: (1) only `7` newly admitted files, (2) no malware test set with payload in non-exec sections, (3) `13/13` known-packer check is not an independent test |
| UPX round-trip & benign packing test (`v2` baseline) | [upx_benign_test_v2_report.json](../outputs_v2/upx_benign_test_v2_report.json), [upx_logit_control_v2_report.json](../outputs_v2/upx_logit_control_v2_report.json), [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L69-L72) | `96` packed / `10` renamed / `95` pre-UPX control | `96/96` (`100%`) static `PACKED`; `10/10` renamed `PACKED`; pre-UPX parity `max \|Δlogit\| = 4.92e-05` after `is_hooked` fix | Exact / deterministic | `upx -d` unpacked re-run not yet repeated on `v5` |
| GNNExplainer perturbation faithfulness (`v2` baseline) | [explainer_faithfulness_v2_report.json](../outputs_v2/explainer_faithfulness_v2_report.json), [RESULTS_DRAFT.md](RESULTS_DRAFT.md#L68) | `45` (`+ 36` `MSYS2` vs `9` MinGW CRT check) | `k=10` `ΔProb +0.0289` (modest/inconclusive); `MSYS2` CRT top-10 `0.28%` vs `54.44%` other-MinGW | Only `k=10` prob CI excludes `0` across comparisons | **Measured on `v2` weights (`[MISSING: v5 explainer faithfulness]`)** |

---

## Needed Figures Registry

| Figure | Story / What It Shows | Source Data File(s) | Status |
|---|---|---|---|
| **Fig. 1: Mirror Counterfactual (`x86` Benign `n = 100`)** | Paired logit shift (`Δdelta_z`) distributions and `BENIGN / REVIEW / MALWARE` flip bars across `v2` (`+8.90`, `74` flips), `v3` (`+2.85`), `v4` (`+3.20`), and `v5`, proving removal of the `CFGFast` extraction signature vs. residual sparsity sensitivity | `outputs_v2/mirror_counterfactual_x86_100_v2.csv`, `outputs_v3/mirror_counterfactual_x86_100_v3.json`, `outputs_v4/mirror_counterfactual_x86_100_v4.json`, `outputs_v5/mirror_counterfactual_x86_100_v5.json` | `[DATA READY, PLOT NEEDED]` |
| **Fig. 2: Linker Strata & Toolchain Confound** | Grouped bar/interval plot comparing `14.x` vs. `older_or_other` benign FPR & ROC-AUC across `v3` (`85.5%`), `v4` (`39.0%`), `v5` (`34.9%`), `Dike` (`95.7%` older linker, `msvc_rich` AUC `0.9760`), and `v6` benign (`1.79%` `MALWARE`, `96.4%` `REVIEW` on `older_or_other`) | `docs/RESULTS_DRAFT.md`, `outputs_v5/read_only_followup_v5.json`, `outputs_v5/rescore_v4_holdouts_and_dike_toolchain_v5.json`, `outputs_v5/v6_benign_eval_v5_1.json` | `[DATA READY, PLOT NEEDED]` |
| **Fig. 3: Coverage, Timeout Cliff & Abstention Funnel** | Multi-panel chart: (a) `DikeDataset` (`9,952`) static pre-screen funnel (`59.2%` abstained -> `4,062` scored -> `v5.1.0` accepted), and (b) `v6` benign (`532` EXEs) extraction success vs. `TIMEOUT` rate by binary size (`<=3 MB` `78.2%` OK vs `>3 MB` `93.3%` `TIMEOUT`) and compiler (`Go/Rust/Delphi` `85–94%` vs `msvc_rich` `26.9%`) | `docs/RESULTS_PUBLIC_EVAL_V5.md`, `outputs_v5/read_only_followup_v5.json`, `outputs_v5/v6_benign_eval_v5_1.json` | `[DATA READY, PLOT NEEDED]` |
| **Fig. 4: Cross-Fitted 3-Zone Sweep & `x64` Seed-Spread Tradeoff** | Coverage vs. accepted FPR/TPR curves from the 208-point OOF grid and seed-disagreement sweep showing why `v5.0.0` misses (`2.15%`/`2.98%` FPR) and why `x64` hits only `20.46%` coverage even with `seed_spread < 2.5` | `outputs_v5/oof_operating_point_sweep_v5.csv`, `outputs_v5/seed_disagreement_sweep_v5.csv`, `docs/OOF_OPERATING_POINT_SWEEP_V5.md` | `[DATA READY, PLOT NEEDED]` |
| **Fig. 5: Covariate Shift (`delta_z` Densities)** | Overlapping `delta_z` violin/KDE curves for `v5` OOF benign (`-3.997` median, IQR `3.425`), `Dike` benign (`-2.365`, IQR `1.483`), and `v6` benign (`-0.328`, IQR `2.032`), explaining why `REVIEW` absorbs `75.5%` (`Dike`) and `97.9%` (`v6`) of benign tools | `outputs_v5/read_only_followup_v5.json`, `outputs_v5/v6_benign_predictions_v5_1.csv`, `outputs_v5/v6_benign_eval_v5_1.json` | `[DATA READY, PLOT NEEDED]` |

---

## Required Disclosures Checklist

Every thesis draft and defense presentation **must** explicitly state all items below:

- [ ] **Uniform-extraction confound disclosure:** `v2` (`best_production_graphshield_v3.pt`) trained on `normalize=False` (`100%` malware) vs. `normalize=True` benign batches; all `v2` `x86` CV and non-`CobaltStrike` malware metrics are diagnostic only, not valid deployment estimates.
- [ ] **MV-v3 / `v6` benign-only training withdrawal:** Just as `MV-v3` was withdrawn, **benign-only `v6` training is explicitly withdrawn**; adding `v6` third-party/`older_or_other` benign binaries without matched non-`CobaltStrike` `x64` and `MinGW`/`Go`/`Rust` malware deepens the source/era confound (`165/257` `Dataset2018` CV binaries are also unsigned `conf=0.9`).
- [ ] **Holdout & sealed non-blindness:** `holdout_x64_benign_fpr`, `holdout_v2_third_party`, `holdout_v3_toolchain` (`n = 16`, `21/37` timeouts), `holdout_v4_third_party`, and `sealed` (`n = 120`) were scored across multiple model iterations (`v2`–`v5`) and must be reported as **development / model-selection sets**, never as blind test sets. `external_test_v6` (`63` benign CFGs frozen pre-scoring, `0/62/0` under `v5.1.0`) remains untouched for training, but lacks an external `v6` malware counterpart.
- [ ] **`v5.0.0`, `x64`, and `v4`-OOF target failures:** Prior `v5.0.0` thresholds fail the `accepted FPR <= 2%` and `TPR >= 95%` targets under 5-fold cross-fitting (`x86` `2.15%` FPR, `x64` `2.98%` FPR / `87.36%` TPR). Even `v5.1.0` (`x64` `seed_spread < 2.5`) achieves `x64` constraints only at unusable coverage (`20.46%` with wide cluster CIs `[0.00%, 4.45%]` FPR, `[89.33%, 100.0%]` TPR) and **does not meet targets on `v4` OOF (`88.39%` accepted TPR)**.
- [ ] **`DikeDataset` population shift & stratum limits:** `Dike` benign differs strongly from `v5` OOF (`95.7%` vs `21.8%` `older_or_other` linker; `46.5%` vs `9.7%` `gcc_mingw`; median `delta_z -2.37` vs `-4.00`); `msvc_rich` (`AUC 0.9760`) is the **only adequately powered toolchain stratum** (`gcc_mingw` has `4` malware, `other` has `22` benign); and **`Dike` family overlap with CV/between benign & malware is unresolved** (no family labels in `Dike` metadata). `Dike` scored `0` `x64` malware (`3` raw `x64` abstained).
- [ ] **`PACKED` candidate non-deployment & 3 limits:** `Candidate A (exec_only)` is strictly a **validated candidate, adjusted after observing Dike, not deployed**. Any discussion must cite its three explicit limits: (1) only `7` newly admitted non-Dike files, (2) no independent test set of malware carrying payloads in non-executable sections, and (3) the `13/13` known-packer check is not an independent evaluation.
- [ ] **Coverage & `<= 3 MB` extraction bias:** Keeping `CFGFast` timeouts fixed at `60s/120s` induces severe size and compiler selection bias: across `532` `v6` benign EXEs, `219/235` (`93.2%`) `SUCCESS` CFGs came from `<= 3 MB` binaries while `93.3%` of `> 3 MB` EXEs timed out (`Go`/`Rust`/`Delphi` timeout rate `85%–94%`).
- [ ] **Heuristic & routing provenance:** `.rsrc` entropy exclusion (`v2`), `NSIS` marker refinement (`v2`), `gcc_mingw`/`msys2_dll`/`go_buildinfo` `BENIGN -> REVIEW` rule `(a)` (`v4`/`v5`), and `PACKED Candidate A` were all informed by error audits and must be disclosed with their exact freeze/pre-registration timelines.

---

## Missing Results Registry

Every missing or stale artifact below must either be generated before final submission or explicitly marked as out-of-scope / future work:

| ID | Missing Result / Artifact | Current Gap | Blocked By / Prerequisite |
|---|---|---|---|
| **M1** | Untouched `external_test_v6` malware evaluation & `v6` matched non-`CobaltStrike` `x64` + `MinGW`/`Go`/`Rust` training | Only `235` `v6` benign CFGs (`62` scored in `external_test_v6`) exist; zero `v6` malware collected or trained (`v6` benign-only training withdrawn) | Requires new active `ABUSECH_AUTH_KEY` and explicit user authorization (`"go"`) to retrieve matched malware + train `v6` |
| **M2** | Independent test set of malware with high-entropy payloads in non-executable sections + larger newly admitted `PACKED` evaluation | Needed before `PACKED Candidate A (exec_only)` can be considered for deployment (`n=7` newly admitted on non-Dike sets; `13/13` not independent) | Curated, independently collected PE malware cohort verified to place encrypted/compressed payloads in `.rdata`/`.data`/`.rsrc` |
| **M3** | `v5` GNNExplainer perturbation faithfulness & `v5` PCC ablation re-run | Currently only measured on the confound-affected `v2` checkpoint (`outputs_v2/explainer_faithfulness_v2_report.json`, `pcc_ablation_v2_report.json`) | Offline script re-run on `models_v5/` & `protocol_splits_v5.csv` (no new data required) |
| **M4** | Exact `v5` Mirror Counterfactual table readout & seed-pooled CIs for `v4`/`v5` OOF (`p=0.5`) and `v4` `v5.1.0` rescore | `outputs_v5/mirror_counterfactual_x86_100_v5.json` exists on disk; exact `p=0.5` cluster CIs for `v4`/`v5` OOF and `rescore_v4_holdouts` are unprinted/uncomputed | Read `outputs_v5/mirror_counterfactual_x86_100_v5.json` / compute bootstrap CIs from saved OOF CSVs |
| **M5** | Publication plots for **Figures 1–5** | JSON/CSV metrics are frozen in `outputs_v2..v5/`, but vector/high-DPI thesis figures are not yet generated | Approval to write a plotting script outputting PNG/SVG figures to `outputs_v5/figures/` |
| **M6** | Live UPX `upx -d` unpacked parity re-run on `v5.1.0` (`n=95` control) | Verified on `v2` after `is_hooked` fix (`max \|Δlogit\| = 4.92e-05`), deferred for `v3`/`v5` | Run `v5.1.0` bundle over the `96` held-out UPX/pre-UPX pairs |
