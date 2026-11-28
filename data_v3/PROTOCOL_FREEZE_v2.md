# GraphShield Training Protocol — Freeze v2

> **FROZEN (v2 Protocol Deviation from v1).** Do not modify after v2 training begins.
> Motivated by v1 OOF third-party FPR diagnostics (x64 third-party `12.2%`, x86 third-party `6.1%` vs OS `<0.9%`), **not** sealed test outcomes.
> Seed: `42` | Extractor setting: `CFGFast(normalize=True)` (`120 s` cap for `x64` & pre-v1 `5,838` corpus; `60 s` cap for `x86` re-extraction & v2 `x86`)
> Generator script: `scripts/build_protocol_splits_v2.py` -> `data_v3/manifests/protocol_splits_v2.csv`
> Frozen at: 2026-11-28

---

## 1. What Changed from v1 to v2

1. **v2 Third-Party Extraction (`benign_v2_extraction_outcomes.csv`):**
   - Attempted `459` diversity-capped unextracted third-party PEs (`431 x64` @ `120 s`, `28 x86` @ `60 s`; `<=2` per `ProductName|OriginalFilename`, `<=15` per suite, excluding `is_packed_guess=True` and all `sealed_test` groups/Sysinternals).
   - Outcomes: **`386` `x64` `SUCCESS`** (`45` `TIMEOUT`, `0` `ANGR_CRASH`) and **`3` `x86` `SUCCESS`** (`25` `TIMEOUT`, `0` `ANGR_CRASH`) = **`389` new CFGs** added to `data_v3/processed/cfgs_pcc/`.
2. **Bundle-Sibling & Twin Audit (`v2_bundle_sibling_audit.csv`):**
   - Raw PE byte strings (`"MSYS2 project"`, `"mingw-w64"`, `"mingw32"`, `"GCC: ("`, `"Git for Windows"`) and PE imports (`msys-2.0.dll`, `cygwin1.dll`, `libgcc_s_*`, `libstdc++-6.dll`, `libwinpthread-1.dll`) merged **`53` files (`40` groups)** — including `tcl`, `tk`, `tukaani_xz`, `openssl`, `gnu_fsf`, `p11-kit`, `brotli`, `libexpat`, `libpsl`, `libcares`, `libnettle`, `winpty`, etc. — into one toolchain suite **`suite:msys2_git_cygwin` (`374` total: `371 x64 + 3 x86`)**.
   - Blank-vendor & CV third-party fingerprint audit against the `8` holdout vendors found and moved **`16` hidden twins** out of CV: **`6` Valve/Steam** (`fossilize-replay*`, `gldriverquery*`, `vulkandriverquery*`), **`6` Innovative Connecting / OpenVPN** (`installtapx64`, `tap-windows`, `ipsec`, `ssr`, `ssrxray`, `xpntroj`), and **`4` Microsoft-built OpenJDK 17** (`jconsole`, `jmap`, `jshell`, `kinit`).
   - Confirmed **0** of the `99` raw binaries across the `8` holdout vendors (including `vendor:gnu <www.gnu.org>`) contain MSYS2/MinGW/GCC markers.
3. **Unchanged Anchors from v1:**
   - All **`732` `x64` OS benign** (`272` cross-arch protected + `460` sampled from `x64`-only OS) and **`1,436` `holdout_x64_benign_fpr`** stay 100% identical to v1.
   - All non-legacy malware (`660` `x86`, `195` `x64` incl. `107` CobaltStrike in Fold 2), `sealed_benign` (`83`), and `sealed_malware` (`45`) stay identical to v1.

---

## 2. Vendor-Disjoint Holdout (`holdout_v2_third_party`) & `unused_over_cap`

Using `SEED = 42` across the **`16` corrected high-confidence named non-Microsoft, non-MSYS2 vendors**, the permutation draws **8 vendors to Holdout** (`<=6` per vendor per arch, `x86` twins join Holdout, excess logged as `unused_over_cap`):

| Vendor (`vendor_group`) | Arch | Available | Holdout Kept (`<=6`) | `unused_over_cap` |
|---|---|---|---|---|
| `vendor:asus` | `x64` | 22 | **6** | 16 |
| `vendor:gnu <www.gnu.org>` | `x86` | 4 | **4** | 0 |
| `vendor:innovative connecting pte. lim` | `x64` / `x86` | 1 / 9 | **1 / 6** | 0 / 3 |
| `vendor:johannes passing` | `x86` | 1 | **1** | 0 |
| `vendor:openvpn` | `x64` / `x86` | 4 / 1 | **4 / 1** | 0 / 0 |
| `vendor:oracle_openjdk_java` | `x64` | 48 | **6** | 42 |
| `vendor:oracle_virtualbox` | `x64` | 3 | **3** | 0 |
| `vendor:valve_steam` | `x64` / `x86` | 11 / 11 | **6 / 6** | 5 / 5 |
| **Total Holdout (8 vendors)** | **`x64` / `x86`** | **89 / 26** | **`26` / `18` (`44`)** | **`63` / `8` (`71`)** |

- **MSYS2 Single CV Group (`suite:msys2_git_cygwin`):** From `374` total (`371 x64 + 3 x86`), **`36` `x64`** are sampled stratified by CFG node-count quartiles (`9` per quartile, `SEED=42`) and placed entirely into **Fold 3** (so all OOF MSYS2 evaluations come from models never trained on MSYS2). Remaining **`338`** are logged as `unused_over_cap` (`total unused_over_cap = 71 + 338 = 409`).
- **CV High-Confidence Named Non-MS Vendors (`8` vendors):** `vendor:overwolf`, `vendor:kaspersky`, `vendor:epic_games`, `vendor:posit_rstudio_r`, `vendor:google`, `vendor:riot_games`, `vendor:discord`, `vendor:hackerrank` (plus blank-vendor singletons staying in CV only).

---

## 3. CV Fold Assignment, Report Buckets & Cell Weights

- **Suite-level CV groups:** Microsoft third-party keeps product/suite-level groups (`suite:ms_visual_studio`, `suite:ms_office` incl. `ospprearm.exe`, `suite:ms_dotnet`, `suite:ms_edge`, `suite:comp:microsoft corporation`, plus existing staying `v1` `ProductName|OriginalFilename` groups) — **no single `vendor:microsoft` mega-group**. Staying `v1` samples keep their exact `v1` `cv_fold`; brand-new `v2` suites are balanced across folds by `SEED = 42`.
- **Mandatory Report Buckets (`report_bucket` column):** Report benign FPR **separately** across **`OS`**, **`MS_3P`** (Microsoft Program Files), **`MSYS2`** (Fold 3 unseen-bundle result only), and **`NON_MS_3P`** (with per-fold spread). Never pool them into one "third-party FPR".

| Fold | Total | `x86` ben (`OS` / `MS_3P` / `NON_MS_3P`) | `x86` mal | `x64` ben (`OS` / `MS_3P` / `MSYS2` / `NON_MS_3P`) | `x64` mal |
|---|---|---|---|---|---|
| **Fold 0** *(Canonical test)* | 481 | **142** (`108 / 28 / 6`) | 132 | **189** (`148 / 34 / 0 / 7`) | 18 |
| **Fold 1** *(Canonical val)* | 479 | **142** (`104 / 33 / 5`) | 132 | **185** (`147 / 31 / 0 / 7`) | 20 |
| **Fold 2** *(CS zero-shot test)* | 574 | **144** (`111 / 31 / 2`) | 132 | **185** (`151 / 25 / 0 / 9`) | 113 *(107 CS)* |
| **Fold 3** *(MSYS2 unseen test)* | 497 | **143** (`100 / 37 / 6`) | 132 | **205** (`140 / 22 / 36 / 7`) | 17 |
| **Fold 4** | 485 | **141** (`103 / 29 / 9`) | 132 | **185** (`146 / 21 / 0 / 18`) | 27 |
| **Total v2 CV** | **2,516** | **712** (`526 / 158 / 28`) | **660** | **949** (`732 / 133 / 36 / 48`) | **195** |

**Recomputed `arch × label` Cell Weights (`P(malware | arch) = 0.5`):**

| `arch` | `label=0` (benign) | `label=1` (malware) | `w_ben` | `w_mal` |
|---|---|---|---|---|
| `x86` | 712 | 660 | **0.9635** | **1.0394** |
| `x64` | 949 | 195 | **0.6027** | **2.9333** |

---

## 4. Operating Threshold & Evaluation Rules

1. **Per-Arch Validation Thresholds (not fixed `0.5`):**
   - Select operating thresholds (`tau_x86`, `tau_x64`, e.g., targeting `1%` validation FPR on benign validation logits/probabilities) **separately per architecture** from each fold's validation split, rather than relying on default `p >= 0.5` under strong `x64` cell weighting (`2.9333` vs `0.6027`).
   - **Fold 1 Exception:** Because Fold 2 serves as Fold 1's validation set and holds all `107` unseen CobaltStrike samples, **exclude CobaltStrike rows from Fold 1's validation set** when selecting operating thresholds and fitting/checking Fold 1 calibration.
2. **Baselines on Identical v2 Folds:**
   - Rerun `B1`–`B4` (`Manifest + CFG Summary` 4-fold & 3-fold, `No-Message-Passing MLP` 3-fold, `Size-only`) on identical `protocol_splits_v2.csv` folds and `arch`-balanced folds before comparing v2 GNN metrics.
3. **Holdout Scoring:**
   - Report per-vendor outcomes (`FP / n`), macro-average across vendors, and vendor-cluster bootstrap CIs — never claim `<1%` FPR from a `26`-sample / `5`-vendor (`x64`) or `18`-sample / `5`-vendor (`x86`) smoke holdout.

---

## 5. Mandatory Protocol Caveats

1. **Matched comparisons only (`v1` vs `v2`):** Direct `v1` vs `v2` metric comparisons must be computed strictly on **matched OOF samples** present in both splits (and within matched `report_bucket`s), since `v2` moved `44` samples into holdout and `409` into `unused_over_cap` while adding `120` retained `v2` samples (`36` MSYS2 + `84` non-MSYS2).
2. **Sealed test set is non-blind in v2:** `sealed_test` (`83` benign + `45` malware) was already evaluated and inspected in `v1`; any `v2` rescoring of `sealed_test` must be labeled as a **non-blind second look**, not independent generalization.
3. **Single-use fresh holdout:** `holdout_v2_third_party` (`44` samples across `8` vendors) is scored **once** by the frozen `v2` model and **never** used for threshold tuning, calibration, architecture choice, or early stopping.
4. **`x86` is mostly CV-only:** Because only `3` new `x86` third-party CFGs extracted cleanly (`25` `TIMEOUT` at `60 s`) and `x86` holdout has only `18` samples across `5` vendors (`4` of `5` shared from `v1`), `v2` third-party expansion and fresh holdout validation apply primarily to `x64` (`x86` remains predominantly CV-evaluated until additional third-party `x86` software is sourced).

---

## 6. Pre-Run Checklist (Before v2 Training)

- [x] `v2` benign extraction logged (`benign_v2_extraction_outcomes.csv`, `normalize=True`)
- [x] Bundle-sibling (`53` MSYS2/GCC) & holdout-twin (`16` Steam/VPN/OpenJDK) audits verified
- [x] `protocol_splits_v2.csv` generated with strict zero-leak assertions (`SEED=42`)
- [x] `PROTOCOL_FREEZE_v2.md` & `protocol_splits_v2.csv` committed prior to Stage 1/2 feature build & CV training
- [ ] Rebuild Stage 1 `.npz` caches for the `389` new CFGs & Stage 2 v2 SVDs (needs explicit user `"go"`)
- [ ] Run v2 baselines (`B1`–`B4`) + v2 5-fold CV (`~4.5 h`, needs explicit user `"go"`)
- [ ] Run v2 5-fold feature-group ablation (`~11 h`, alone on CPU, needs explicit user `"go"`)
