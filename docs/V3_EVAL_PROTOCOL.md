# GraphShield `v3` Pre-Registered Evaluation Protocol (`SEED = 42` Splits, `3` Seeds `43/44/45`)

**Status:** Frozen BEFORE any `v3` feature cache build or model training · **Date:** 2026-12-11  
**Dataset Manifest:** [protocol_splits_v3.csv](file:///c:/Users/SOORYA/projects/major%20project/malware/data_v3/manifests/protocol_splits_v3.csv) (`2,760` rows; `2,596` uniform `norm=True, data_references=True` CFGs on WSL2 `ext4`, `159` `TIMEOUT`, `5` `NOT_RETRIEVED`)

---

## 1. Protocol & Zero-Leakage Locks
- **Unchanged architecture & training recipe (`ImprovedGraphShield`):**
  - `in_channels=44` (`struct12` + `TruncatedSVD(32)` fit strictly per training fold on `<= 500` sampled nodes/graph), `hidden_channels=64`, `num_classes=2`, `num_layers=3`, `dropout=0.5`.
  - Optimizer `AdamW(lr=1e-3, weight_decay=1e-4)`, warmup (`min(3, epochs//5)`) + cosine decay (`eta_min=1e-5`), `epochs=20`, early-stopping `patience=6` on validation balanced accuracy, `batch_size=8`, `grad_accum=4`, `DropEdge p=0.10`, feature mask `p=0.05`, Gaussian noise `0.01` on `continuous_dim=12`, `cobaltstrike_cap=60` per training fold, dynamic `(arch x label)` inverse-frequency `cell_weights`, post-hoc `TemperatureScaler` fit strictly on validation logits.
- **Seeds:** Run **`3` independent training seeds (`43`, `44`, `45`)** across **all `5` CV folds (`0..4`)** (`15` fold models total). Report per-metric mean ± SD across seeds and pooled OOF CIs.
- **Strict holdout / quarantine rules:** Never inspect, tune hyperparameters, fit SVD, fit temperature scaling, or pick decision thresholds on `holdout_x64_benign_fpr`, `holdout_v2_third_party`, `holdout_v3_toolchain`, `sealed_benign`, or `sealed_malware`.
- **Group-disjoint 5-fold CV verified BEFORE training:**
  - **Malware (`805` CV CFGs, `86` families):** `0 / 86` families appear in `> 1` fold or `> 1` of `train`/`val`/`test`. All `119` uniform `CobaltStrike` CFGs (`+ 4` `TIMEOUT` = `123`) sit cleanly in **`cv_fold = 2`**, preserving exact `v2` Fold-2 zero-shot evaluation.
  - **Benign (`1,274` CV CFGs):** Consolidated the `4` multi-fold third-party vendors (`vendor:kaspersky`, `vendor:overwolf`, `vendor:epic_games`, `vendor:posit_rstudio_r`, `SEED=42`) so **`0` third-party `vendor_group`s and `0` `group_id`s** appear in `> 1` fold or `> 1` of `train`/`val`/`test`. `vendor:microsoft` (`268` CFGs across `123` Windows/VS `group_id` suites) remains component-grouped so OS binaries appear across folds (`0` `group_id` overlap, `0` CV/holdout `vendor_group` overlap).

---

## 2. Pre-Registered Evaluations & Metrics

1. **Standard OOF CV & Validation-Calibrated Threshold Metrics:**
   - Report ROC-AUC, TPR, FPR, and balanced accuracy overall, by `x86` / `x64` / `x64_non_CS`, and on `CobaltStrike` zero-shot (`Fold 2` OOF, `n = 119`).
   - Report operating-point TPR and FPR at **both** `p = 0.5` AND a **`tau_val` threshold selected strictly on validation folds (`va_fold`)** (maximizing balanced accuracy or achieving `val_FPR <= 1%`), never on `test` or holdouts.
2. **Linker-Stratified Breakdown (`14.x` vs `older_or_other`, excl. `1` `unknown` orphan CFG):**
   - Report `n_benign`, `n_malware`, ROC-AUC, TPR, and FPR with **95% CIs** (`Clopper-Pearson` / family-vendor cluster bootstrap) separately within Linker `14.x` (`benign CV = 1,217`, `malware CV = 225`) and `older_or_other` (`benign CV = 57`, `malware CV = 579`).
3. **Graph-Size Correlation & Within-Bin AUC:**
   - Report Pearson `r` and Spearman `rho` between `log1p(num_nodes)` / `num_nodes` and OOF malware scores (`delta_z`, `prob`) per class, plus **within-bin ROC-AUC** across node-count strata (`<= 1,000`, `1,001–5,000`, `5,001–20,000`, `> 20,000`).
4. **Mirror Counterfactual Repeat (`100` OOF `x86` Benign):**
   - Score paired `CFGFast(normalize=False, resolve_indirect_jumps=False)` vs `CFGFast(normalize=True, data_references=True)` CFGs on the `100` Fold-0 OOF `x86` `test` benign files using the trained `v3` Fold-0 model(s). Report mean/median paired `dlogit`, direction counts, and verdict flips vs `v2` (`+8.90` mean logit shift, `98/98` up).
5. **Criterion 1 (`holdout_v3_toolchain`, Pilot `n = 16` CFGs):**
   - **Explicitly labeled as a pilot (`16` extracted/scored CFGs across `37` holdout EXEs; `21` timed out).**
   - Report paired `ΔFPR` (`v3` minus `v2`, matched on predicted files against `v2`'s `8/14 = 57.14%` strict FPR baseline) with **vendor-clustered bootstrap 95% CIs**.
   - **Interpretation limits:** Can test whether uniform `v3` extraction + non-MSVC expansion reduces `v2` FPs on extractable unseen vendors; **cannot** rule out timeout-selection bias (`21/37` timeouts hide large static Rust/Go/Delphi binaries) or establish general non-MSVC `<25%` FPR at `n = 16`.
6. **Criterion 2 (Go/MinGW Malware Recall Preservation):**
   - **Pre-registered sample-size gate:** Report recall/probability distributions **without** a pass/fail efficacy claim unless evaluation folds reach **`n >= 30`** independent/non-monoculture samples; otherwise explicitly mark **`Inconclusive (underpowered)`**.
   - Fold-0 (`val + test`) contains **`n = 11 < 30`**. Pooled 5-fold OOF (`cv_fold 0..4`) contains `n = 94` (`71` `gcc_mingw` + `23` `go_buildinfo`), of which **`73 / 94` come from one family (`CobaltStrike` in Fold 2)** and only **`n = 21 < 30`** are non-`CobaltStrike` Go/MinGW across `12` families. Therefore **non-CobaltStrike Criterion 2 is pre-registered `"Inconclusive (n = 21 < 30)"`**; Fold-2 `CobaltStrike` (`n = 119`) is reported separately.
7. **Criterion 3 (Regression Guard on Uniform OOF):**
   - Check overall OOF AUC drop and `MSVC` benign FPR increase vs matched baseline stay within `max(seed SD, 0.005)`.

---

## 3. Source / Era Confound Disclosure
In [protocol_splits_v3.csv](file:///c:/Users/SOORYA/projects/major%20project/malware/data_v3/manifests/protocol_splits_v3.csv), **sample source and PE compilation era remain perfectly aligned with class label** (benign = Microsoft OS/VS + third-party official releases; malware = `MalwareBazaar` + `theZoo`). Consequently, all `v3` CV and holdout metrics measure **in-cohort shortcut/confound removal and comparative behavior under uniform CFG extraction — not unconstrained real-world deployment performance.**

---

## 4. Operating-Point Selection Rule (3-Zone Triage Sweep)
- **Zero-leakage threshold selection:** Per-architecture 3-zone thresholds `(low, high)` (`x86`, `x64`) are selected **strictly on cross-fitted 5-fold OOF CV predictions** (`outputs_v5/oof_predictions_v3_seed{43,44,45}.csv`; for each fold $k \in \{0..4\}$, `(low, high)` are fit on `fold != k` and evaluated on the held-out ensemble mean `mean_dz` of `fold == k`).
- **Selection objective and constraints (per architecture):** Maximize **cross-fitted OOF accepted coverage** (`(n_benign_verdict + n_malware_verdict) / n`) subject to:
  1. **Accepted FPR $\le 2.0\%$** (`FP_malware_zone / (FP_malware_zone + TN_benign_zone) <= 0.02`), and
  2. **Accepted TPR $\ge 95.0\%$** (`TP_malware_zone / (TP_malware_zone + FN_benign_zone) >= 0.95`).
- **Single-shot holdout reporting:** `canonical_test`, `holdout_x64_benign_fpr`, `holdout_v2_third_party`, `holdout_v3_toolchain`, `holdout_v4_third_party`, `sealed_benign`, `sealed_malware`, and `DikeDataset` (full and leak-free cohorts) are **reported once** for the locked OOF-selected operating point(s) and are **never** inspected or used to choose `(low, high)`.

---

## 5. Seed-Disagreement Acceptance Rule
- **Decision rule:** A scored sample is **accepted** (`BENIGN` or `MALWARE`) only when:
  1. Ensemble `mean_dz` is outside the per-architecture thresholds (`mean_dz < low` or `mean_dz >= high`, plus active `REVIEW_TOOLCHAIN_TAGS` routing), **AND**
  2. Cross-seed logit spread `seed_spread = max(dz_43, dz_44, dz_45) - min(dz_43, dz_44, dz_45)` satisfies `seed_spread < spread_cutoff`; otherwise the sample is routed to `REVIEW`.
- **Cross-fitted OOF selection:** `(mal_fnr, ben_fpr, spread_cutoff)` are selected **strictly on 5-fold cross-fitted OOF CV** per architecture (`x86`, `x64`), maximizing cross-fitted OOF accepted coverage subject to `accepted FPR <= 2.0%` and `accepted TPR >= 95.0%`.
- **Cluster CIs & single-shot holdouts:** Accepted FPR and TPR are reported with 1,000-resample cluster-bootstrap 95% CIs (benign clustered by `vendor_group` with all MSYS2 binaries consolidated into one cluster `suite:msys2_git_cygwin`; malware clustered by `family`). `DikeDataset`, `canonical_test`, and `sealed` are reported once and never used for selection.

---

## 6. Candidate `PACKED` Pre-Screen Gate Validation Criteria (`validated candidate, adjusted after observing Dike, not deployed`)
- **Status & disclosure:** The `Candidate A (exec_only)` narrowing in [`src/models/abstention.py`](../src/models/abstention.py) is a **validated candidate, adjusted after observing Dike, not deployed** (`src/models/abstention.py` remains unchanged, keeping `max_sec_entropy >= 7.5` active). Investigation followed observing DikeDataset (`outputs_v5/dike_packed_gate_audit_100.json`), where `52/100` audited entropy-only `PACKED` malware triggered solely via `max_sec_entropy >= 7.5` on non-executable sections (`.data`/`.rdata`/custom data sections) despite `.text` entropy `< 7.0`, entry point in `.text`, and normal imports.
- **Validation limits (must be stated alongside pass results):**
  1. Only **`7`** newly admitted raw `data_v3` files exited the baseline `PACKED` gate under `exec_only` (`5` benign [`4` `REVIEW`, `1` `TIMEOUT`] and `2` malware [`1` `REVIEW`, `1` `TIMEOUT`]).
  2. There is **no independent test set of malware with encrypted/compressed payloads in non-executable sections**.
  3. The known-packer retention check (`13/13` known-packer-section PEs on `data_v3/raw/malware`) is **not an independent test** because those binaries come from the existing development/raw pool rather than an unseen packer corpus.
- **Non-Dike validation cohorts:**
  1. `v5` CV (`data_v3/manifests/protocol_splits_v5.csv` CV binaries on disk),
  2. `v5` development holdouts & sealed (`holdout_x64_benign_fpr`, `holdout_v2_third_party`, `holdout_v3_toolchain`, `holdout_v4_third_party`, `sealed_benign`, `sealed_malware`),
  3. UPX-packed benign benchmark (`upx -9` on clean holdout benign PEs, cf. [`scripts/run_upx_benign_test_v2.py`](../scripts/run_upx_benign_test_v2.py)), and
  4. UPX section-rename adversarial benchmark (`UPX0`/`UPX1`/`UPX2` renamed to `.text`/`.rdata`/`.data`, cf. [`scripts/run_upx_section_rename_v2.py`](../scripts/run_upx_section_rename_v2.py)).
- **Pre-registered success criteria (evaluated strictly on the 4 non-Dike cohorts above):**
  1. **No loss of UPX detection:** `100%` `PACKED` detection retained on the UPX-packed benign benchmark (`0` newly missed packed PEs).
  2. **No loss on UPX section-rename set:** `100%` (`10/10`) `PACKED` detection retained when `UPX*` section names are overwritten.
  3. **No loss of known-packer detection:** Zero regression on any PE with known-packer section markers (`upx`, `aspack`, `mpress`, `.enigma`, `themida`, `.vmp`) or executable high entropy (`>= 7.2`).
  4. **Fewer false-`PACKED` benign abstentions:** Fewer benign PEs flagged `PACKED` (`new_benign_packed < old_benign_packed`, or `0` newly introduced false-`PACKED` benign abstentions across non-Dike cohorts), with full `v5.1.0` GNN predictions (`BENIGN` / `REVIEW` / `MALWARE`, `delta_z`, `seed_spread`) reported on every newly admitted binary.
