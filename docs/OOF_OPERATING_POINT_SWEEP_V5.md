# GraphShield `v5` Step 0 Diagnostics & Step 1 Cross-Fitted OOF Operating-Point Sweep

**Protocol:** [V3_EVAL_PROTOCOL.md §4](V3_EVAL_PROTOCOL.md#4-operating-point-selection-rule-3-zone-triage-sweep) (committed prior to Step 1 in `993e4bb`).  
**Artifacts:** [oof_operating_point_sweep_v5.json](../outputs_v5/oof_operating_point_sweep_v5.json), [oof_operating_point_sweep_v5.csv](../outputs_v5/oof_operating_point_sweep_v5.csv).  
**Read-only lock:** Training scripts, model weights, and `src/web/bundle.py` thresholds were not modified.

---

## 1. Step 0 Diagnostics: Why Accepted Coverage Is Low

### 1.1 Internal `v5` OOF (`n = 2,841`: `1,487` `x86`, `1,354` `x64`) at Current Thresholds
Current `v5` thresholds (`x86: [-1.3534, +2.7996]`, `x64: [-3.0552, +2.9423]`):

| Slice | `n` | `BENIGN` / `REVIEW` / `MALWARE` | `REVIEW` Cause: Borderline Logit | `REVIEW` Cause: `REVIEW_TOOLCHAIN_TAGS` |
|---|---:|---|---:|---:|
| `x86` benign | 835 | `689 / 132 / 14` | 110 | 22 (`gcc_mingw: 22`) |
| `x86` malware | 652 | `16 / 239 / 397` | 232 | 7 (`gcc_mingw: 6`, `go_buildinfo: 1`) |
| `x64` benign | 837 | `361 / 467 / 9` | 404 | 63 (`gcc_mingw: 61`, `msys2_dll: 2`) |
| `x64` malware | 517 | `19 / 354 / 144` | 352 | 2 (`gcc_mingw: 2`) |

- **Primary `REVIEW` driver in OOF:** `x64` borderline logits (`756 / 1,192 = 63.4%` of all OOF `REVIEW` rows). `x64` benign `mean_dz` median is `-3.0900` (`q98 = +2.4986`), while `x64` malware `mean_dz` median is `+1.9959` (`q05 = -2.4648`, `q75 = +3.0851`).
- **`REVIEW_TOOLCHAIN_TAGS` overrides:** `94 / 1,192` (`7.9%`) of OOF `REVIEW` rows (`85` benign, `9` malware).

### 1.2 DikeDataset (`n = 9,952`: `982` benign, `8,970` malware) at Current Thresholds
- **Pre-screen `ABSTAINED` (`5,890 / 9,952 = 59.2%`):**
  - Malware (`5,684 / 8,970 = 63.4%`): `PACKED: 4,368`, `DLL: 913`, `ZERO_NODES: 202`, `TIMEOUT: 162`, `DOTNET: 18`, `FROZEN_SCRIPT: 12`, `INSTALLER: 9`.
  - Benign (`206 / 982 = 21.0%`): `DOTNET: 133`, `UNSUPPORTED_FORMAT: 20`, `TIMEOUT: 20`, `INSTALLER: 15`, `DLL: 12`, `MIXED_MODE_CLI: 3`, `PACKED: 2`, `ANGR_CRASH: 1`.
- **Scored-graph `REVIEW` (`1,577 / 4,062 = 38.8%`):**
  - `x86` benign (`n = 277`): `135 / 141 / 1` (`88` borderline, `53` `gcc_mingw` overrides).
  - `x86` malware (`n = 3,286`): `1 / 991 / 2,294` (`991` borderline, `0` toolchain overrides).
  - `x64` benign (`n = 499`): `54 / 445 / 0` (`372` borderline, `73` `gcc_mingw` overrides).
  - `x64` malware (`n = 0` scored; all `3` abstained).

---

## 2. Step 1 Cross-Fitted OOF Operating-Point Sweep

Swept `mal_fnr in {0.005..0.25}` × `ben_fpr in {0.005..0.15}` (16 × 13 = 208 points per architecture/mode) via 5-fold cross-fitted OOF (`fit on fold != k`, evaluate held-out `fold == k`), maximizing OOF coverage per architecture subject to `accepted FPR <= 2.0%` and `accepted TPR >= 95.0%`.

### 2.1 Cross-Fitted OOF Baseline vs. Selected Operating Point

| Mode | Arch | Baseline (`mal_fnr=0.05, ben_fpr=0.02`) | Selected Cross-Fitted Winner | Full-OOF Locked `(low, high)` |
|---|---|---|---|---|
| `with_toolchain_routing` | `x86` | Cov `74.78%`, AccFPR **`2.15%` (>2%)**, AccTPR `95.88%` | `(0.05, 0.015)`: Cov **`72.02%`**, AccFPR **`1.58%`**, AccTPR **`95.48%`** | `(-1.3534, +3.3894)` |
| `with_toolchain_routing` | `x64` | Cov `40.10%`, AccFPR **`2.98%` (>2%)**, AccTPR **`87.36%` (<95%)** | `(0.008, 0.005)`: Cov **`8.49%`**, AccFPR **`1.85%`**, AccTPR **`95.08%`** | `(-5.7218, +4.3907)` |
| `logit_only` | `x86` | Cov `76.66%`, AccFPR **`2.08%` (>2%)**, AccTPR **`94.29%` (<95%)** | `(0.04, 0.015)`: Cov **`72.76%`**, AccFPR **`1.56%`**, AccTPR **`95.23%`** | `(-1.7551, +3.3894)` |
| `logit_only` | `x64` | Cov `45.27%`, AccFPR **`2.55%` (>2%)**, AccTPR **`83.98%` (<95%)** | `(0.008, 0.005)`: Cov **`9.38%`**, AccFPR **`1.52%`**, AccTPR **`95.08%`** | `(-5.7218, +4.3907)` |

**Key finding:** Threshold tuning alone **cannot increase coverage** under the `accepted FPR <= 2.0%` and `accepted TPR >= 95.0%` constraints. The current `v5` baseline (`mal_fnr=0.05, ben_fpr=0.02`) already slightly exceeds `2.0%` accepted FPR under 5-fold cross-fitting (`2.15%` on `x86`, `2.98%` on `x64`), so meeting the constraints **tightens** the `REVIEW` band (`x86` `high: 2.80 -> 3.39`, `x64: [-3.06, +2.94] -> [-5.72, +4.39]`) and **reduces** coverage (`x86: 74.8% -> 72.0%`, `x64: 40.1% -> 8.5%`).

---

## 3. Single-Shot Holdout & DikeDataset Report (`with_toolchain_routing`)

*(Reported once for the locked OOF-selected thresholds `x86: [-1.3534, +3.3894]`, `x64: [-5.7218, +4.3907]` vs. baseline `v5`; never used to choose thresholds.)*

| Cohort (`n`) | Baseline Cov (Total) | Baseline AccFPR / AccTPR | OOF-Selected Cov (Total) | OOF-Selected AccFPR / AccTPR |
|---|---:|---|---:|---|
| `oof_ensemble` (2,841) | `58.0%` (`58.0%`) | `2.14%` / `93.92%` | `39.9%` (`39.9%`) | `1.26%` / `96.17%` |
| `canonical_test` (563) | `53.8%` (`53.8%`) | `0.00%` / `98.32%` | `43.0%` (`43.0%`) | `0.00%` / `98.21%` |
| `holdout_x64_benign_fpr` (342) | `68.4%` (`68.4%`) | `0.00%` / — | `0.0%` (`0.0%`) | — / — |
| `holdout_v2_third_party` (39) | `15.4%` (`15.4%`) | `33.33%` / — | `15.4%` (`15.4%`) | `33.33%` / — |
| `holdout_v3_toolchain` (16) | `25.0%` (`25.0%`) | `100.0%` / — | `0.0%` (`0.0%`) | — / — |
| `holdout_v4_third_party` (22) | `4.5%` (`4.5%`) | `0.00%` / — | `4.5%` (`4.5%`) | `0.00%` / — |
| `sealed_all` (120) | `45.8%` (`45.8%`) | `0.00%` / `100.0%` | `42.5%` (`42.5%`) | `0.00%` / `100.0%` |
| `dike_full` (4,062 / 9,952) | `61.2%` (`25.0%`) | `0.53%` / `99.96%` | `47.7%` (`19.5%`) | `0.74%` / `99.94%` |
| `dike_leakfree` (3,429 / 8,692) | `64.0%` (`25.3%`) | `0.68%` / `100.0%` | `50.0%` (`19.7%`) | `1.02%` / `100.0%` |

---

## 4. `v5.1.0` Calibration Note & Next Steps

1. **Deployed `v5.1.0` thresholds (`src/web/bundle.py`, `config/webapp_config.json`):** `x86: [-1.3534, +3.3894]` and `x64: [-3.0552, +2.9423]` with **`seed_spread < 2.5`** come strictly from 5-fold cross-fitted OOF, with **wide `x64` cluster-bootstrap CIs** (`FPR [0.00%, 4.45%]`, `TPR [89.33%, 100.0%]` at `20.46%` coverage) and a lower-confidence UI warning on `x64` scans.
2. **Routing policy (`REVIEW_TOOLCHAIN_TAGS`, OOF-only `n = 2,841`, [decision2_and_4a_v5.json](../outputs_v5/decision2_and_4a_v5.json)):** **Rule `(a)` (`benign_to_review`) is retained in deployment** (`gcc_mingw` `162` benign / `120` malware in OOF; `msys2_dll` `29/0`; `go_buildinfo` `16/45`). At `v5.1.0` (`x86` `high = +3.3894`, `x64` `spread < 2.5`):
   - **(a) Deployed (`BENIGN -> REVIEW` only):** Cov **`47.10%`**, AccFPR **`1.24%`**, AccTPR **`95.81%`**.
   - **(c) Documented symmetric alternative (`any verdict -> REVIEW`):** Cov **`46.29%`** (`-0.81 pp`), AccFPR **`1.24%`**, AccTPR **`95.59%`** (`-0.22 pp`) — prevents asymmetric routing if future external malware uses `gcc_mingw`/`go_buildinfo` (`holdout_v3_toolchain` & Dike benign are unchanged relative to `(a)` since those artifacts have `y=0`, only `MALWARE` overrides on tagged malware shift to `REVIEW`).
   - *(Ref)* **(b) `MALWARE -> REVIEW` only:** Cov `47.69%`, AccFPR `1.20%`, AccTPR `93.85%`.
3. **Dike strata & `PACKED` audit ([dike_packed_gate_audit_100.json](../outputs_v5/dike_packed_gate_audit_100.json)):** Within Dike scored graphs (`n = 4,062`), ROC-AUC is `0.9938` (`[0.9917, 0.9958]`) on `older_or_other` (`743` ben, `3,286` mal; `14.x` has `33` ben, `0` mal), and `0.9910–0.9988` across all 4 node-count bins. Of `100` random entropy-only `PACKED` malware samples, `52` have normal `.text` (`< 7.0`), EP in `.text`, and normal imports (high-entropy `.data`/`.rdata` only), vs. `23` truly packed-looking.
4. **Data plan:** See [V6_DATA_PLAN.md](V6_DATA_PLAN.md) for `x64`, `older_or_other`, `MinGW`/`Rust`/`Go`, and untouched `external_test_v6` collection.

---

## 5. Follow-Up Read-Only Analyses ([read_only_followup_v5.json](../outputs_v5/read_only_followup_v5.json))

### 5.1 Step 0 Completion (Dike Abstentions, Covariate Shift, Benign `REVIEW`)
- **`PACKED` abstentions (`n = 4,370`):** Benign `2` (`2` entropy-only `max_section_entropy>=7.5`); Malware `4,368` (**`72`** UPX section names [`71` `upx1`, `1` `upx2`], **`4,293`** [`98.3%`] entropy-only triggers [`2,939` `max_section_entropy>=7.5` + `1,354` `high_entropy_exec`], **`3`** `themida`).
- **`DLL` abstentions (`n = 925`):** Benign `12` (`12` `x86`; `7` linker `14.x`, `5` linker `9.x`); Malware `913` (`910` `x86`, `3` `x64`; **`913 / 913` `older_or_other`** [`912` linker `8.x`, `1` linker `11.x`]).
- **Dike benign (`982` all / `776` scored) vs. OOF benign (`1,672`) covariate shift:**
  - Arch: Dike scored `499 x64 / 277 x86` (`64.3% x64`) vs. OOF `837 x64 / 835 x86` (`50.1% x64`).
  - Linker major: Dike `95.1%` (`934/982`, scored `95.7%`) `older_or_other` (led by `2.x: 384`, `12.x: 194`, `11.x: 117`) vs. OOF `78.2%` `14.x` (`1,307/1,672`).
  - Toolchain tag (scored): Dike `msvc_rich 393 (50.6%)`, `gcc_mingw 361 (46.5%)`, `non_rich_other 22` vs. OOF `msvc_rich 1,388 (83.0%)`, `gcc_mingw 162 (9.7%)`, `msys2_dll 29`, `rust_msvc 26`, `delphi_fpc 16`, `go_buildinfo 16`.
  - Nodes (scored): Dike median `2,076.5` (`p90 = 14,083.5`) vs. OOF median `3,616.0` (`p90 = 22,021.2`).
  - `delta_z` (scored): Dike median `-2.3651` (`IQR = 1.4831`, `[-3.0636, -1.5805]`) vs. OOF median `-3.9972` (`IQR = 3.4245`, `[-5.2759, -1.8514]`). **Indicates strong covariate shift.**
- **Dike `586` benign `REVIEW`:** `460` threshold-driven (`88` `x86`, `372` `x64`) + `126` `gcc_mingw` routing overrides (`53` `x86`, `73` `x64`).

### 5.2 Seed-Disagreement Acceptance (Cross-Fitted OOF, Vendor-Clustered 95% CIs)
- Cross-fitted OOF selection ([seed_disagreement_sweep_v5.csv](../outputs_v5/seed_disagreement_sweep_v5.csv)):
  - `x86`: `(0.05, 0.015, spread < 999.0)` -> Cov `72.02%`, AccFPR `1.58%` (`[0.64%, 3.02%]`), AccTPR `95.48%` (`[90.00%, 98.07%]`).
  - `x64`: `(0.05, 0.02, spread < 2.5)` -> Cov `20.46%`, AccFPR `1.63%` (`[0.00%, 4.45%]`), AccTPR `95.70%` (`[89.33%, 100.0%]`).
- Single-shot with cluster 95% CIs (`canonical_test`: Cov `44.94%`, AccFPR `0.00% [0.00%, 0.00%]`, AccTPR `98.21% [53.80%, 100.0%]`; `sealed_all`: Cov `42.50%`, AccFPR `0.00% [0.00%, 0.00%]`, AccTPR `100.0% [100.0%, 100.0%]`; `dike_full`: Scored Cov `48.65%` / Total `19.86%`, AccFPR `0.57% [0.00%, 1.86%]`, AccTPR `99.94% [99.73%, 100.0%]`; `dike_leakfree`: Scored Cov `50.98%` / Total `20.11%`, AccFPR `0.75% [0.00%, 2.38%]`, AccTPR `100.0% [100.0%, 100.0%]`).

### 5.3 Routing Rule Check (`BENIGN -> REVIEW` vs. `MALWARE -> REVIEW` on `gcc_mingw`/`msys2_dll`/`go_buildinfo`)
- `oof_ensemble` (`n = 2,841`): Cov `58.04% -> 59.73%`, AccFPR `2.14% -> 1.73%`, AccTPR `93.92% -> 91.88%`.
- `holdout_v3_toolchain` (`n = 16`): Cov `25.0% -> 0.0%`, overall FPR `25.0% (4/16) -> 0.0% (0/16)`.
- `dike_full` (`4,062 / 9,952`): Scored Cov `61.18% -> 64.28%` (Total `24.97% -> 26.24%`, `+126` benign recovered), AccFPR `0.53% -> 0.32%`, AccTPR `99.96% -> 99.96%`.

### 5.4 `x64` Counts & CIs
- OOF counts: `x86` `835` benign / `652` malware (`16` `CobaltStrike`); `x64` `837` benign / `517` malware (`103` `CobaltStrike`).
- `x64` cross-fitted baseline `(0.05, 0.02)`: Cov `40.10%`, AccFPR `2.98% [1.09%, 5.28%]`, AccTPR `87.36% [77.43%, 97.59%]`.
- `x64` cross-fitted strict `(0.008, 0.005)`: Cov `8.49%`, AccFPR `1.85% [0.00%, 6.38%]`, AccTPR `95.08% [89.65%, 100.0%]`.
- **Conclusion:** **`x64` constraints not met at useful coverage.**

---

## 6. `v5.1.0` Spread Gate Rescore on `v4` & `holdout_v2/3/4` *(Report Only)*

Artifact: [`outputs_v5/rescore_v4_holdouts_and_dike_toolchain_v5.json`](../outputs_v5/rescore_v4_holdouts_and_dike_toolchain_v5.json) (routing `(a)` active).

| Dataset / Cohort (`n`) | `v5.0.0` Cov | `v5.0.0` AccFPR / AccTPR | `v5.1.0` Cov | `v5.1.0` AccFPR / AccTPR | Notes |
|---|---:|---|---:|---|---|
| `v4_oof` (`2,627`: `1,643` ben, `984` mal) | `54.09%` | `1.46%` (`15/1,025`) / `89.90%` (`356/396`) | `45.79%` | `0.90%` (`8/893`) / `88.39%` (`274/310`) | `x86` Cov `68.96%->65.05%`, FPR `1.00%->0.57%`; `x64` Cov `34.76%->20.75%`, FPR `2.47%->2.05%` |
| `v4_holdout_v2_third_party` (`39` ben) | `41.03%` | `18.75%` (`3/16`) / — | `38.46%` | `20.00%` (`3/15`) / — | `x64` Cov `29.17%->25.00%` |
| `v4_holdout_v3_toolchain` (`16` ben) | `31.25%` | `80.00%` (`4/5`) / — | `12.50%` | `50.00%` (`1/2`) / — | `x64` spread gate withheld `3/4` FPs to `REVIEW` |
| `v4_holdout_v4_third_party` (`22` ben) | `27.27%` | `16.67%` (`1/6`) / — | `27.27%` | `16.67%` (`1/6`) / — | Unchanged |
| `v5_holdout_v2_third_party` (`39` ben) | `15.38%` | `33.33%` (`2/6`) / — | `15.38%` | `33.33%` (`2/6`) / — | `x64` Cov `0.0%->0.0%` |
| `v5_holdout_v3_toolchain` (`16` ben) | `25.00%` | `100.0%` (`4/4`) / — | `18.75%` | `100.0%` (`3/3`) / — | `x64` spread gate withheld `1/4` FPs (`4->3`) |
| `v5_holdout_v4_third_party` (`22` ben) | `4.55%` | `0.00%` (`0/1`) / — | `4.55%` | `0.00%` (`0/1`) / — | Unchanged |

---

## 7. DikeDataset Toolchain-Stratified ROC-AUC *(Scored Graphs, Read-Only)*

Artifact: [`outputs_v5/rescore_v4_holdouts_and_dike_toolchain_v5.json`](../outputs_v5/rescore_v4_holdouts_and_dike_toolchain_v5.json) (`2,000`-resample stratified bootstrap 95% CIs on `delta_z`).

| Stratum | `scored_all` `n` (`ben` / `mal`) | `scored_all` AUC `[95% CI]` (`x86`-only AUC) | `scored_leakfree` `n` (`ben` / `mal`) | `scored_leakfree` AUC `[95% CI]` |
|---|---:|---|---:|---|
| `msvc_rich` | `1,751` (`393` / `1,358`) | **`0.9760`** `[0.9676, 0.9839]` (`0.9587`, `182`/`1,358`) | `1,439` (`270` / `1,169`) | `0.9904` `[0.9842, 0.9951]` |
| `gcc_mingw` | `365` (`361` / `4`) | `0.9952` `[0.9855, 1.0000]` *(underpowered: `n_mal = 4`)* | `261` (`258` / `3`) | `0.9974` `[0.9897, 1.0000]` |
| `other` (`non_rich_other`) | `1,946` (`22` / `1,924`) | `0.9912` `[0.9756, 0.9995]` *(imbalanced: `n_ben = 22`)* | `1,729` (`6` / `1,723`) | `0.9770` `[0.9304, 1.0000]` (`x86` `n_ben=1`: `0.8630`) |
| `ALL` | `4,062` (`776` / `3,286`) | `0.9931` `[0.9904, 0.9953]` (`0.9844`, `277`/`3,286`) | `3,429` (`534` / `2,895`) | `0.9968` `[0.9943, 0.9985]` |

---

## 8. Non-Dike `PACKED` Gate Validation & 10-Sample Over-Trigger Inspection *(validated candidate, adjusted after observing Dike, not deployed)*

- **Protocol & Disclosure:** Pre-registered in [V3_EVAL_PROTOCOL.md §6](V3_EVAL_PROTOCOL.md#6-candidate-packed-pre-screen-gate-validation-criteria-validated-candidate-adjusted-after-observing-dike-not-deployed) (`6ec671c`) before execution. Candidate narrowing (`Candidate A exec_only`: keep `packer_section` markers and `high_entropy_exec >= 7.2`, remove the non-executable `max_sec_entropy >= 7.5` catch-all) is a **validated candidate, adjusted after observing Dike, not deployed**: investigation followed observing DikeDataset (`52/100` entropy-only `PACKED` malware triggered on `.data`/`.rdata` while `.text < 7.0`, EP in `.text`, and normal imports). Validation ran **strictly on non-Dike sets** (`src/models/abstention.py` remains unchanged).
- **Non-Dike Validation Results ([packed_gate_validation_v5.json](../outputs_v5/packed_gate_validation_v5.json)):**
  - **UPX benign benchmark (`96 / 100` packed):** Baseline `96/96`, Candidate A (`exec_only`) **`96/96` (`100%`)**, Candidate B (`exec_or_secondary`) `96/96` (`0` misses).
  - **UPX section-rename adversarial set (`n = 10`, `UPX0/1/2 -> .text/.rdata/.data`):** Baseline `10/10`, Candidate A **`10/10` (`100%`)**, Candidate B `10/10` (`high_entropy_exec` `7.24–7.90`).
  - **Known-packer retention & raw PEs (`5,134` PEs on disk across `data_v3/raw/`):** All **`13/13`** known-packer-section PEs (`unsplit malware`) remained `PACKED`. Benign false-`PACKED` dropped **`1 -> 0`** in `v5_holdouts_and_sealed` (`holdout_x64_benign_fpr`, `n = 477 ben / 4 mal`; `c7500509...`, `max_non_rsrc = 7.996`) and **`14 -> 9`** in `data_v3_raw_unsplit` (`3,213 ben / 113 mal`; `malware` dropped `31 -> 28`); `v5_cv` (`1,310 ben / 17 mal` on disk) had `0/1,327` `PACKED` in both arms. Candidate B retained the `holdout_x64` file (`1 -> 1`) and reduced unsplit benign `14 -> 10`.
  - **Live `v5.1.0` GNN outcomes on all `7` newly admitted Candidate A PEs (`0` false-`MALWARE`):**
    - `5` benign: `1` `TIMEOUT` (`1cca1a31...`, `x86`, `60s`) + **`4` `REVIEW` (`0` `MALWARE` FPs)** (`c7500509...` `x64` `delta_z=-0.756`, `4baf5fc8...` `x64` `-2.6668`, `7267a3ed...` `x64` `-2.6462`, `610a45e3...` `x86` `+0.0485`).
    - `2` unsplit malware: `1` `TIMEOUT` (`f9b12ae3...`, `x64` `Vidar`, `120s`) + **`1` `REVIEW`** (`834d1dbf...`, `x86` `Artemis`, `delta_z=+2.8229`, `prob=0.8607`).
  - **Pre-registered verdict & explicit limits:** **Validated candidate, adjusted after observing Dike, not deployed** (`Candidate A exec_only` meets the 4 non-Dike criteria on the tested artifacts, while deployed `src/models/abstention.py` stays unchanged). Key limits: **(1)** only **`7`** newly admitted files were uncovered across the `data_v3/raw/` scan, **(2)** there is **no test set of malware with payload in non-executable sections**, and **(3)** the `13/13` known-packer retention check is **not an independent test**.
- **Manual Inspection of `10` Dike Samples from the `52` Over-Trigger Group:** All `10/10` (`ac2cdf65`, `b979d5a8`, `33f57af6`, `7e2461ad`, `9ab43d2a`, `4f860771`, `7cceb92f`, `7570f7d6`, `c72fb178`, `05c582a2`) have EP cleanly in `.text` (`RX`, entropy `6.074–6.383`), `0` high-entropy executable sections, and `40–101` imported Win32 APIs (`2–5` DLLs: `KERNEL32`, `USER32`, `GDI32`, `WININET`, `WINMM`, `COMCTL32`, `SHLWAPI`, `MSVFW32`, `MSACM32`): `4` trigger solely on `.rdata` (`R`, `7.905–7.922`), `4` on `.data` (`RW`, `7.736–7.922`), and `2` on custom read-only data sections (`.odma`, `.Coni`, `R`, `7.993`).

