# GraphShield — 2–3 Month Execution Roadmap (`v2` → `v3` & Live Demo)

**Updated:** 2026-12-02 · **Scope:** 100% own model (**GraphShield**) in deployed product; native, unpacked x86/x64 PE binaries only.

---

## Ground Rules (Non-Negotiable)

1. **One heavy CPU job at a time.** Always estimate runtime and wait for `"go"` before launching training/extraction.
2. **Protocol freeze first.** Log and commit any split/manifest change *before* the training run that uses it.
3. **Single-use holdouts.** Never tune on `holdout_x64_benign_fpr`, `holdout_v2_third_party`, or `sealed_*`.
4. **Zero raw-PE model features.** Rich Header, imports, and section entropy stay **INFO & routing/abstain only**, never model inputs. This is a parity and confounding safeguard: raw-feature availability is incomplete and source/compiler-correlated with label; observed Rich Header prevalence is not a license to use it as a predictor.
5. **No CFG-changing `angr` knobs without retraining.** Speed/coverage improvements come from pre-rejects, SHA-256 caching, and crash guards — not changing `CFGFast(normalize=True)`.

---

## Current Baseline (Verified as of 2026-12-02, Commit `3e53e7a`)

| Milestone | Status | Verified Result |
|---|---|---|
| Protocol v2 5-Fold CV (`2,516` graphs) | ✅ Done | x86 AUC **0.9879**, x64 non-CS AUC **0.9535**, CS Fold 2 zero-shot AUC **0.9365** |
| Phase 0 Light Checks | ✅ Corrected | Q1 lowest `hooked_frac` has elevated FPR even excl. Go/GNU/NSIS (**3.70%** vs **0.99%** Q3). The old `0/191` Rich Header result was a parser bug: only `92/191` malware files were readable; corrected inspection found `32/92` (`34.8%`) Rich-positive. The other `99` are missing/unreadable and unknown, not negatives. |
| Phase 1 Feature Ablation (`struct12`, `svd32`, `shuffled_edges`, `topo9`) | ✅ Done | Paired cluster CIs confirm tokens + real CFG edges are both required for CS zero-shot (`-0.1499` w/o tokens, `-0.0994` w/ shuffled edges); `struct12` keeps MSYS2 centered at logit `~0` (`+0.01`) vs `svd32` (`+4.71`) |
| Phase 2 Seed Variance (`seeds 43,44,45` on `full` F2/F3 + `struct12` F3) | ✅ Done | `full_v2` Fold 2: x86 `0.9974±0.0019`, x64 non-CS `0.9372±0.0307`, CS `0.9149±0.0234`; `full_v2` Fold 3 MSYS2 `35/36` all 3 seeds; `struct12` Fold 3 MSYS2 `[35, 19, 35]` |
| Phase 3 UI Bundle & `extract_and_featurize()` | ✅ Unit-tested | `v2.0.0` bundle wired in `pipeline.py` & `bundle.py` (`3/3` tests passing); pre-rejects (`INSTALLER`, `FROZEN_SCRIPT`, `TOO_LARGE`), SHA-256 cache, `ANGR_CRASH` byte_string guard verified |
| Week 1.3 Live Coverage Audit (`100` ben + `100` mal) | ✅ Done | Benign: `85` predicted (`82` BENIGN, `2` REVIEW, `1` MALWARE = `1.2%` FPR), `0` `ANGR_CRASH`, `9` `INSTALLER`, `3` `TIMEOUT`, `1` `TOO_LARGE`, `1` `PACKED`, `1` `UNSUPPORTED_ARCH`. Malware: `26` predicted (`20` MALWARE, `2` REVIEW, `4` BENIGN), `31` `INSTALLER`, `18` `PACKED`, `12` `TOO_LARGE`, `7` `FROZEN_SCRIPT`, `2` `TIMEOUT`, `2` AV-locked, `1` `ANGR_CRASH`, `1` `UNSUPPORTED_ARCH` |
| Weeks 2–3 PCC Ablation (`2,516` corpus + `337` pairs) | ✅ Done | Pooled node reduction **`8.19%`**; median latency `21.98→17.46 ms` (`p90 169.6→127.8 ms`). **Not lossless:** `8.01%` (`27/337`) disagreement, non-train Acc `-4.51 pp` (`74.8%→70.3%`, clean subset `n=120` AUC `0.904→0.899`) |
| Weeks 2–3 Explainer Faithfulness (`n=45`) | ✅ Done | Per-graph paired `k=10` ΔProb **`+0.0289 [+0.0070, +0.0559]`** (`ΔLogit +0.443 [-0.013, +0.929]`); MinGW CRT blocks `8/10` (`80%`) vs `19.2%` baseline in `14608aeec352` |
| Weeks 2–3 Top-4 Non-Legacy x86 LOFO | ✅ Done | `GuLoader` AUC `1.000`, `Emotet` `1.000`, `BuerLoader` `0.998`, `Conti` `0.960` (`TPR@0.5 = 29.5%`) |
| Phase 6 Zero-Download Gate (`54` Go/MinGW raw malware) | ✅ Historical gate; reassess | **`33/54` (`61.1%`) `TIMEOUT`**, `11` `SUCCESS`, and `9` usable non-overlapping in that original gate. This is not the current Criterion 2 denominator: the later theZoo retrieval yielded 153 CFGs, including only 2 successful GCC/MinGW and no Go samples. Recompute unique eligible malware by SHA, toolchain, family, and split; Criterion 2 remains inconclusive unless eligible Go/MinGW n reaches 30. |
| VT Triage (`38` FPs in `v2_fp_vt_export.csv`) | ⏳ Pending | Needs VirusTotal lookup (separate caveat only; do not relabel metrics) |

---

## Week 1: Finish Core Validation & Harden Demo UX

### 0. Protocol Lineage Note (Thesis Clarity)
- **Legacy LOFO decision (2026-12-03):** Legacy LOFO (`Zeroaccess`, `Locker`, `Zbot`, `Mediyes`, `Winwebsec`) is **dropped from the thesis**. Archive legacy `data/` (`47.68 GB`) + v1 `stage2_cache` (`11 GB`) to external storage before deletion.

### 1.1 Finish Phase 2 & VT Triage
- [x] Summarize `outputs_phase2_seed_variance/` mean ± SD across seeds once `task-4970` finishes.
- [ ] Complete VirusTotal lookup on the 38 FPs in `outputs_v2/v2_fp_vt_export.csv` (`clean` / `riskware` / `malicious`), logged as a caveat only.

### 1.2 UI Pre-Rejects, Safety & Staged UX (No Retraining)
Update `src/models/abstention.py`, `src/web/bundle.py`, `src/web/pipeline.py`, and `src/web/static/js/app.js`:
- [x] **Reject BEFORE `angr`:** `INSTALLER`, `FROZEN_SCRIPT`, `TOO_LARGE` (`> 15 MB`), plus `DOTNET`, `MIXED_MODE_CLI`, `DLL`, `UNSUPPORTED_ARCH`, `PACKED`.
- [x] **Safety & Caching:** Filename sanitization (`sanitize_filename()`), non-execution, SHA-256 caching (`_result_cache`), and `OSError` AV-lock handling.
- [x] **Staged UX & Clarity:** 4-stage progress indicator, INFO chips, plain-English `why_no_verdict`, and PUA/dual-use scope note.
- [x] **Pin & Verify `ANGR_CRASH` Guard:** `_block_is_cxx_frame_handler3` guarded in pinned `angr 9.2.213`; verified bit-identical CFGs on `calc.exe` `(301, 382)` and recovered `SysWOW64/takeown.exe` (`4,211` nodes).

### 1.3 Live Coverage Audit (~100 Benign + Matching Malware Breakdown)
- [ ] Boot `uvicorn` on Windows/WSL2 and run `tests/test_webapp_api.py`.
- [x] Run `100`-benign + `100`-malware audit (`outputs_v2/coverage_audit_v2.{csv,json}`). State plainly that **packing yields `ABSTAIN` (trivial evasion of static CFG recovery, not detection)**.
- [ ] Pre-test likely demo picks (`calc.exe`, `notepad.exe`, `7-Zip`, `Notepad++`, `VLC`, `PuTTY`, Go CLI, PyInstaller tool, NSIS/Inno installer) and prepare recorded backup.

---

## Weeks 2–3: Required Thesis Experiments & Disk Cleanup *(Serial CPU Queue)*

Because Ground Rule 1 allows only **one heavy CPU job at a time**, spread these serial jobs across Weeks 2–3:

1. **Coverage Audit (`~100` benign + `~100` malware, est. `~15–30 min`):** Static PE gates are instant; `angr` runs only on native non-rejected samples (or uses manifest outcomes for malware).
2. **PCC Ablation (est. `~1.5–4 h`):** Compare node reduction %, accuracy/AUC delta, and latency vs unreduced CFGs (shrink subset if x64 exceeds `~4 h` rather than blocking the queue).
3. **Explainer Faithfulness (est. `~30–60 min`):** Remove top-`k` GNNExplainer blocks vs **10–20 random-`k` draws per graph** across 50–100 graphs and compare mean ± SD score drops; prepare 2–3 case studies mapped to hooked APIs.
4. **UPX-Packed Benign Test (`~100` held-out files, est. `~20–45 min`):** Verify packer abstention coverage (`PACKED`) and behavior if unpacked vs packed.
5. **Optional Thesis Comparators:** LOFO on top 3–5 non-legacy x86 families; optional external EMBER2024 LightGBM benchmark in WSL2 (report-only, clearly labeled external).
6. **Reclaim Disk Space (~80–100 GB, AFTER reproducibility gate):**
   - First verify via checksum / dry-run that `stage1_cache` (`5.9 GB`) + `data_v3/manifests/` regenerate identical `v2` tensors/predictions.
   - **Legacy LOFO decision:** If the thesis includes legacy LOFO (`Mediyes`, `Zeroaccess`), **archive** legacy `data/` (`47.7 GB`) + v1 `stage2_cache` (`11 GB`) externally before deleting; otherwise drop legacy LOFO from the thesis and delete cleanly. Keep `stage1_cache` + `data_v3/manifests/`.
   - Run `wsl --shutdown` and `Optimize-VHD` / `diskpart compact vdisk` on WSL2's `ext4.vhdx` so Windows reclaims freed GB on `C:`.

---

## Weeks 3–6: Phase 6 — `v3` Toolchain-Diverse Data Expansion

### Minimum Viable `v3` (`MV-v3`) & Statistical Power Honesty
- **MV-v3 = Benign-only toolchain expansion** (`150–250` non-MSVC benign across `40–60` vendors). New x64 malware (`+150–250` files) is stretch/optional so schedule or safety slips never block the thesis.
- **Rich Header fallout:** the stale `malware_toolchain_tags.csv` has 191 rows all marked Rich-negative because `pefile.PE(..., fast_load=True)` did not parse the Rich Header. The corrected historical comparison is **32/92 readable files (34.8%) Rich-positive**; **99/191 were missing/unreadable**. Treat `0/191`, `0/92`, `89.5%-vs-0`, and the old `2/5/12` malware tag counts as invalid outputs of the buggy tagger, not as evidence. The 19/855 raw-survivor count is a different historical coverage denominator.
- **Logical wrinkle with `MV-v3` (stated up front):** the old `19` of `855` surviving-raw count and its `gcc_mingw=2`, `nsis_inno=5`, `other_no_rich=12`, `go=0` breakdown came from the buggy tag artifact and must not be used as corrected toolchain prevalence. The later authorized theZoo retrieval produced `153` CFGs from `160` SHA-verified PEs (`65` source families; `63` among CFG successes), with `2` successful `gcc_mingw` and no Go-tagged successes. The cohorts are source-selected and require SHA-level deduplication and corrected tags before acceptance decisions.
  - **First (zero-download check):** Attempt `angr` extraction on those `54` raw `go`/`gcc_mingw` malware files, verify **both-direction non-overlap** (absent from both `stage1_cache` AND `v2` train/val splits in `protocol_splits_v2.csv`), and assign usable non-overlapping ones strictly as **eval-only** in `protocol_splits_v3.csv` *before* training.
  - If evaluated non-MSVC (`MinGW`/`Go`) malware still has **`n < 30`**, **`MV-v3` cannot rule out compiler-shortcut inversion** — mark Criterion 2 **Inconclusive (underpowered)** and explicitly restrict the thesis claim to *"FPR on unseen non-MSVC benign vendors dropped (inversion untested)"*, unless the stretch malware collection supplies `≥ 30–50` unpacked Go/MinGW samples.

### Gate Check First *(Done — Recorded 2026-12-03)*
- [x] Original gate extraction of the 54 local Go/MinGW candidates (`60s/120s`): **`33/54` timed out**, `11` succeeded, `6` pre-abstained, `4` AV/missing. The threshold remains fixed; do not raise timeouts. Its `n=9` non-overlap is historical, not the current acceptance denominator.
- [x] **Decision:** Criterion 2 is **inconclusive** on current evidence. The theZoo cohort has only 2 GCC/MinGW successes and no Go; corrected per-SHA tags, cached-graph overlap checks, and evaluation split eligibility must be recomputed before stating the current n.

### Collection Targets (Realistic for Part-Time CPU)
- [ ] **Non-MSVC Benign (`150–250` usable files across `40–60` independent vendors/bundles, `≤ 4` per bundle):** the frozen collection remains 33 files from 19 vendors. All 16 initial timeouts were retried serially in WSL2 ext4 at the original `60s`/`120s` caps; **0 recovered**, so all 16 remain `TIMEOUT` (11 x64 / 5 x86). A first add-on attempt SHA-256-verified 43 official assets and found 37 valid PEs from 20 new vendors, but the 40-vendor guard stopped before manifest/split writes or scoring. The proposed chezmoi PE exceeded the size cap; yq/fzf are already frozen, so an official, digest-backed bottom CLI was added as the next new-vendor candidate. Prioritize files under 5 MB, never execute binaries, and preserve existing assignments.
  - Cover **Go**, **Rust** (`gnu` + `msvc`), **MinGW/GCC**, **Delphi**, **Qt**, and **extracted** NSIS/Inno application payloads (never raw installer stubs or packed files).
  - Official releases only, SHA-256 verified, installers extracted inside WSL2 and never executed.
  - Split **by vendor** (`SEED`-controlled): **50% training / 50% fresh single-use holdout** (`holdout_v3_toolchain`, `~75–125` benign from `~20–30` vendors — wide CIs, avoid overclaiming). Add unused MSYS2 files to training (capped).
- [ ] *(Stretch, Needed if Existing Non-MSVC Malware `n < 30`)* **New x64 & Non-MSVC Malware (`+150–250` usable files from `40+` unseen families, `≤ 6` per family):**
  - Include `≥ 30–50` unpacked Go/MinGW malware + diverse x64 families (`~250–350` total non-CS x64 across `70+` families; download `~2×` raw in isolated WSL2/VM via MalwareBazaar API).

### Freeze, Retrain & Pre-Registered Pass/Fail Criteria
- [ ] Extract CFGs with exact `CFGFast(normalize=True)` (`60s` x86 / `120s` x64) → PCC compress → Stage 1 `.npz`.
- [ ] Commit `protocol_splits_v3.csv` + seed **before** training.
- [ ] **Old holdout lock:** Leave `holdout_x64_benign_fpr` and `holdout_v2_third_party` **strictly untouched** (single-use preserved); evaluate `v3` vs `v2` regression on **matched 5-fold OOF CV** and fresh `holdout_v3_toolchain` only.
- [ ] Retrain exact unchanged GraphSAGE recipe on `v3`; produce a **per-toolchain × per-label matrix** (`MSVC`, `MinGW`, `Go`, `Rust`, `Delphi`) on matched OOF + `holdout_v3_toolchain`.
- [ ] Check whether **`hooked_frac` Q1 FPR elevation (`3.70%` vs `0.99%` in `v2`)** persists on `holdout_v3_toolchain` (tests whether Q1 was a toolchain artifact or structural).
- [ ] **Pre-Registered Pass/Fail Criteria for `v3` (Vendor-Clustered Bootstrap):**
  1. **Benign FPR Reduction:** The initial 19-file `holdout_v3_toolchain` run predicted 10 files: **4/10 strict malware verdicts (40% FPR among predictions)** and **6/10 non-BENIGN outcomes (60%, including REVIEW)**; 9/19 abstained/time-out. This is not an expected `60–95%` FPR and cannot support a stable vendor-clustered estimate. The 16 serial timeout retries recovered none. Add new vendors without changing existing frozen assignments, commit the split update before scoring, then re-score v2 and report per-vendor n, coverage, strict FPR, and vendor-clustered intervals. Treat the current tiny-sample figure as descriptive; retain the pre-registered `<25%` CI-upper-bound goal only for an adequately covered holdout.
  2. **Anti-Gaming / Regression Guard:** On matched 5-fold OOF CV, overall OOF AUC drop and `MSVC` benign FPR increase must stay within **`max(Phase 2 seed SD, 0.005)`** (0.5 pp floor so tight x86 AUC SD does not trigger false fails).
  3. **Malware Recall Preservation:** Report the raw-logit/probability distribution of all evaluated non-MSVC malware; if non-MSVC (`MinGW`/`Go`) malware test count **`n ≥ 30`**, TPR drop vs `v2` must be **`≤ 5` percentage points**; if **`n < 30`**, mark **Inconclusive (underpowered)** and withhold any shortcut-inversion claim.

---

## Weeks 7–8: Single Architecture Experiment (Last, Gated on Seed Variance)

- [ ] **Typed Edges (`Ijk_Call`, `Ijk_Ret`, `Ijk_Boring`, fall-through):**
  - Motivation: Phase 1 ablation showed real CFG edges significantly improve CobaltStrike zero-shot (`-0.0994` AUC when shuffled).
  - Derive edge types strictly from the CFG JSON (`jumpkind`, already extracted — zero raw-PE missing-data leak).
  - **Acceptance Gate:** Because 3-seed Phase 2 SD is only a rough, noisy yardstick, require typed edges to satisfy **both**: (a) paired cluster-bootstrap 95% CI `> 0`, **and** (b) consistent AUC/pAUC@5% improvement exceeding Phase 2 seed SD across **≥ 4 of 5 CV folds**.
- [ ] **Explicitly skipped:** Focal loss, label smoothing, mixup, `hidden=128`, `4–5` layers, virtual node, and any raw PE header/import/entropy features.

---

## Weeks 9–12: Final Report, Demo Lock & Backup

- [ ] Swap `v3` bundle into `config/webapp_config.json` (version `v3.0.0`, updated OOF per-arch thresholds).
- [ ] Finalize thesis/report covering all required disclosures:
  - Dataset provenance, exclusions, and extraction caps per batch.
  - `CFGFast(normalize=True)` + `ANGR_CRASH` cost, no `.NET`/`DLL`/script-wrapper coverage, packed abstain coverage (stating plainly that packing yields `ABSTAIN`, a trivial evasion of native static CFG analysis).
  - Toolchain/era shortcut finding (GNU/Go `35/35` flagged in `v2`, newer MSVC linker drift), per-toolchain × per-label table, **`hooked_frac` Q1 FPR (3.70% vs 0.99%) explicitly documented as an open issue**, and `v3` pass/fail results.
  - Small-n holdout CIs (avoiding strong claims from any single narrow slice), `sealed_*` disclosed as non-blind, split latency (`~8 ms` GNN vs `angr` seconds), Phase 2 seed SD, and external comparator labeling if EMBER was run.
- [ ] **Demo Kit Ready:** 5–6 prepared files with cached CFGs (including abstention + `REVIEW` + `MALWARE` + `BENIGN` + GNNExplainer examples), 1–2 small live native `.exe`s tested beforehand, and a **recorded screen backup** in case of live timeout.
