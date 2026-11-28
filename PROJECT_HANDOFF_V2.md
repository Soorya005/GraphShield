# GraphShield v3 -> v2 Expansion & Product Handoff Context
**Last Updated:** 2026-11-28 17:08 IST
**Workspace (Windows):** `c:\Users\SOORYA\projects\major project\malware`
**WSL2 Mirror (Ubuntu-22.04):** `~/graphshield_v3` (`/home/sungod/graphshield_v3`) using `./venv/bin/python` (`angr 9.2.213`)

---

## 1. Current Status When Pausing
- **Step (1) [DONE]:** All v1 post-CV diagnostics and requested checks are completed.
- **Step (2) [DONE in 42.6m]:** `run_v2_benign_extraction.py` completed all **`459`** diversity-capped third-party benign candidates (`431 x64` at `120s` timeout + `28 x86` at `60s` timeout) using `angr 9.2.213` + `CFGFast(normalize=True)` in WSL2:
  - **`x64`:** **`386` `SUCCESS`**, `45` `TIMEOUT` (`0` `ANGR_CRASH`) — covering **`242` distinct suites / `316` distinct `group_id`s** (plus `64` Microsoft VS/Office/.NET, `15` Oracle Java, `11` Git suite, Tukaani, GNU, Overwolf, Kaspersky, ASUS, Posit, Epic, OpenSSL, Discord, and ~240+ individual OSS/CLI `ben_exe` tools).
  - **`x86`:** **`3` `SUCCESS`** (`spyxx.exe` x2, `msvsmon.exe`), `25` `TIMEOUT` (`0` `ANGR_CRASH`) — confirming existing unextracted third-party `x86` pool on disk is effectively exhausted; unless additional third-party `x86` binaries are sourced on resume, the fresh v2 holdout will be `x64`-only (or mostly `x64`).
  - Candidate manifest: `data_v3/manifests/v2_extraction_candidates.csv`
  - Per-SHA outcome log: `data_v3/manifests/benign_v2_extraction_outcomes.csv`
  - Extracted CFGs written atomically to: `data_v3/processed/cfgs_pcc/<sha256>_cfg.json` (`389` new CFGs added; `protocol_splits_v1.csv` untouched).
- **Steps (3)–(5) & Product Integration [PENDING — resume from here]:** See Section 5 below.

---

## 2. Frozen Commits & Codebase State
- `288a006`: `scripts/redraw_sealed_malware.py`, `data_v3/manifests/sealed_malware_redraw.csv` (`45` samples = `9` unseen x86 families × `5`).
- `2e3d3a3`: `scripts/build_protocol_splits_v1.py`, `data_v3/manifests/protocol_splits_v1.csv`, `scripts/build_graph_features_v3.py`, `scripts/run_baselines_v1.py`, `scripts/batch_extract_cfg_v3.py` (`normalize=True`).
- `40f3962`: `src/models/abstention.py` (`UNSUPPORTED_ARCH`, `EXTRACTION_TIMEOUT`), `scripts/train_production_v3.py` (saves raw logits + val curves + per-fold CSVs).
- `0b832cb`: `src/models/abstention.py` (`ANGR_CRASH`), `scripts/train_production_v3.py` (`batch_size=8, grad_accum=4, epochs=20, patience=6, warmup_epochs=3, cobaltstrike_cap=60`, Fold 0 = Canonical reuse). Verified byte-identical to `~/graphshield_v3/scripts/train_production_v3.py`.
- `8c1352d`: `data_v3/PROTOCOL_FREEZE_v1.md` repinned to `0b832cb` and `normalize=True`.
- Earlier 63-file benign x86 rerun log: `data_v3/manifests/benign_x86_reext_63_outcomes.csv` (`53 ANGR_CRASH`, `4 TIMEOUT`, `6 SUCCESS` — left out of v1; `inject-helper32.exe` / WinSxS successes can optionally enter v2).

---

## 3. Summary of Verified v1 Results (Keep as Reported for v1)
- **Model & Data:** `ImprovedGraphShield` on `2,580` headline graphs (`x86: 738 ben / 660 mal`, `x64: 987 ben / 195 mal` incl. `107` CobaltStrike all in CV Fold 2). Note Fold 1's val set contains Fold 2 (all `107` CS), Fold 2's test is Fold 2 (CS zero-shot).
- **Per-fold x86 AUC / pAUC@5% / TPR@1% (`raw_logit_diff`):**
  - Fold 0: `0.993 / 0.963 / 0.924` (`B3 4f: 0.967, B4: 0.881`)
  - Fold 1: `0.922 / 0.792 / 0.530` (`B3 4f: 0.786, B4: 0.908`)
  - Fold 2: `0.994 / 0.954 / 0.788` (`B3 4f: 0.912, B4: 0.900`)
  - Fold 3: `0.974 / 0.865 / 0.720` (`B3 4f: 0.884, B4: 0.769`)
  - Fold 4: `1.000 / 0.995 / 0.985` (`B3 4f: 0.921, B4: 0.857`)
  - **Mean ± SD:** `AUC = 0.9763 ± 0.0322`, `pAUC@5% = 0.9139 ± 0.0834`, `TPR@1% = 0.7894 ± 0.1791`, `TPR@5% = 0.8742 ± 0.1478`.
- **Pooled x86 OOF (`n=1,398`):**
  - `GNN raw_logit_diff`: `AUC=0.9719 | pAUC@5%=0.9056 | TPR@1%=0.8015 | TPR@5%=0.8848` (`fold_rank AUC=0.9800`)
  - `B2 Size-only`: `AUC=0.8445` | `B3 Summary (4f)`: `AUC=0.8911` | `B3 (3f)`: `AUC=0.8686` | `B4 No-MP MLP`: `AUC=0.8632`
  - **Paired family-cluster bootstrap (10,000):** `Δ vs B3(4f) = +0.0807 [+0.0391, +0.1329]`; `Δ vs B4 = +0.1087 [+0.0652, +0.1550]`.
  - **Size-matched x86:** `<=424KB AUC=0.9711`, `<=241KB AUC=0.9599`, within-quartile mean `AUC=0.9591`.
  - **Batch FPR (benign x86):** October `0.0332` (`13/391`) vs WSL2 `0.0115` (`4/347`).
- **x64 Non-CS OOF (`n=1,075: 987 ben, 88 mal`):**
  - `GNN raw_logit`: `AUC=0.9567` (mean±SD `0.9602 ± 0.0289`), `pAUC@5%=0.8791`, `TPR@1%=0.7614`.
  - `B3(4f) AUC=0.8763`, `B3(3f) AUC=0.8061`, `B4(No-MP) AUC=0.6728`.
  - Paired cluster bootstrap: `Δ vs B3(4f) = +0.0804 [+0.0140, +0.1508]`; `Δ vs B4 = +0.2839 [+0.1657, +0.3830]`.
- **CobaltStrike Zero-Shot (Fold 2, `107` CS vs `197` benign, `260` clusters with `TLSH<=100` for CS):**
  - `GNN AUC=0.8957 [0.8306, 0.9413]` (`TPR@1%=0.3645, TPR@5%=0.6542`) vs `B3(4f) AUC=0.6084` (`Δ=+0.2873 [+0.1852, +0.3777]`), `B4 AUC=0.7901` (`Δ=+0.1057 [+0.0214, +0.1783]`).
- **Core v1 Limitation — Benign Source / Third-Party FPR Gap (Motivates v2):**
  - Windows OS benign (`Native/Sys32 + WinSxS + SysWOW64`): **`<0.9%` FPR** (`4/526 = 0.76%` x86; `6/732 = 0.82%` x64; `13/1,436 = 0.91%` x64 Holdout).
  - Pooled third-party OOF benign: **x86 `13/212 = 6.1%`** (`third_party_program_files` bucket `9/57 = 15.8%`), **x64 `31/255 = 12.2%`** (`third_party_program_files` bucket `21/115 = 18.3%`). Spread across 13 x86 / 25 x64 `group_id`s (including `11/11` Git suite tools, `3/3` VirtualBox, Kaspersky, dev/CLI utilities), zero Sysinternals in training.
- **Sealed Smoke Test (`outputs/canonical_sealed_predictions_v3.csv`):**
  - Benign (`n=83`): `17/83 = 20.48%` FP at `p>=0.5` (`5/60 = 8.3%` x86; `12/23 = 52.2%` x64 all Sysinternals). At OOF 1%-FPR thresholds: sealed x86 FPR drops to `4/60 = 6.67%` (`TPR=0.6000`), sealed x64 FPR drops from `12/23 (52.2%)` to **`3/23 (13.0%)`** (`raw_logit` sealed x86 AUC = **`0.9448`**).
  - Malware (`n=45`, `9` families × `5`): `28/45 = 62.2%` (`5` families at `1.0`: Dyre, Sality, VolatileCedar, WMIGhost, Win32.Fareit; `3` at `0.2`: All.ElectroRAT, AveMaria, BlackCat [`116K-297K` nodes OOD]; `1` at `0.0`: Trojan.Sinowal [5 near-identical `2,262-2,282`-node builds]).
- **Key Saved Artifacts:**
  - Models: `models/production_v3_best.pt`, `models/oof_fold_{0..4}.pt` (canonical = fold 0)
  - Reports & predictions: `outputs/production_v3_evaluation_report.json`, `outputs/oof_gnn_vs_baselines_v1.csv`, `outputs/canonical_sealed_predictions_v3.csv`, `outputs/baselines_v1_report.json`.

---

## 4. Critical Rules & Constraints Agreed with Claude
1. **Never run two heavy CPU jobs at once** (one WSL2 training/extraction job at a time).
2. **Always warn the user in advance before starting a multi-hour job** (`v2` CV ~4.5h, `5-fold ablation` ~11h).
3. **Strict leakage rules for v2 splits:**
   - Keep **every group and vendor present in `sealed_test`** (especially Microsoft Sysinternals!) **completely out of training** — do NOT add Sysinternals to training.
   - Use **vendor/suite-level groups** (not just `ProductName|OriginalFilename`) when drawing the **fresh v2 third-party holdout** (~100-150 files, mostly `x64` given only ~28 eligible `x86` on disk unless user sources more `x86` third-party apps), so suites like Git/Java/Visual Studio/Office/Kaspersky don't split across train and holdout.
   - Keep **v1 sealed results as reported** (now non-blind first-look); evaluate **v2 generalization** on the **fresh never-touched v2 third-party holdout**.
   - **Commit `PROTOCOL_FREEZE_v2.md` and `protocol_splits_v2.csv` BEFORE starting v2 CV training.**

---

## 5. Exact Next Steps When Resuming
1. **Verify Step (2) artifacts (already completed & logged):** `data_v3/manifests/benign_v2_extraction_outcomes.csv` (`389 SUCCESS`: `386 x64`, `3 x86`, `70 TIMEOUT`).
2. **Step (3) — Draw v2 holdout & freeze v2 protocol (fast, <1 min):**
   - Inspect vendor/suite grouping across all extracted third-party benign CFGs (`v1` + new `v2` successes; optionally check the `6` earlier x86 successes).
   - Check if user sourced additional third-party `x86` benign binaries, otherwise note the fresh holdout is mostly `x64`.
   - Write `scripts/build_protocol_splits_v2.py` -> outputs `data_v3/manifests/protocol_splits_v2.csv` with a fresh ~100-150 sample **vendor-disjoint** third-party holdout (`holdout_v2_third_party_benign`), updated `x64`/`x86` cell weights, and `StratifiedGroupKFold(n_splits=5)` on the v2 headline pool. Show **v2 group/vendor counts + cell weights** to user & Claude **before** training.
   - Commit `PROTOCOL_FREEZE_v2.md` and `protocol_splits_v2.csv` to git before launching CV.
3. **Step (4) — v2 Stage1/Stage2 rebuild + v2 CV (`~4.5h`) + Baselines (`B1–B4` on identical v2 folds):**
   - Ask user before launching the ~4.5h v2 CV job. Run on WSL2 `~/graphshield_v3` after syncing updated manifests/scripts and building Stage 1 `.npz` for the new v2 CFGs.
   - Compare v2 OOF third-party FPR, fresh holdout third-party FPR, and v2 GNN vs B3/B4 against v1.
4. **Step (5) — 5-fold Feature-Group Ablation on v2 (`~11h`):**
   - Retrain 5-fold (or folds 1 & 3 if time-constrained, never fold 0 only) comparing: (a) full (`12 struct + 32 SVD + edges`), (b) structural-12 only, (c) token-SVD-32 only, (d) shuffled edges.
5. **Product Integration (Full-Fledged Tool):**
   - Update `config/webapp_config.json` and `src/web/pipeline.py` (currently still pointing to old Phase 5 `outputs/local_run_phase5/...` 44-dim models!) to load the **v2 production checkpoint(s) / 5-fold ensemble**, `TemperatureScaler`, v2 Stage1/Stage2 SVD transform, `normalize=True` + 60s/120s subprocess extraction timeout, and full `AbstentionReason` UI/API support (`DOTNET`, `UNSUPPORTED_ARCH`, `EXTRACTION_TIMEOUT`, `ANGR_CRASH`), plus architecture-calibrated thresholds / gray-zone review band, `GraphShieldExplainer` UI updates, and end-to-end API smoke tests.
