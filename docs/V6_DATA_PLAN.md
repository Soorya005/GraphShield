# GraphShield `v6` Data Expansion & Untouched External Test Plan (`v6` Training Paused)

> [!IMPORTANT]
> **Training Policy (`MV-v3` Rule) & Key/Download Lock:**
> - **No `v6` training yet.** **Benign-only expansion is withdrawn for the same reason as MV-v3** ([`.github/copilot-instructions.md`](../.github/copilot-instructions.md#L70-L71)): adding benign-only third-party, older-linker, or toolchain binaries without matched malware deepens class×source/compiler/era confounding rather than improving genuine malware separation.
> - **Matched malware prerequisite:** `v6` retraining requires matched **non-`CobaltStrike` `x64` malware** AND **matched `MinGW`/`Go`/`Rust` malware** alongside the `v6` benign cohorts. **Do not request or download any malware without explicit user "go" and a newly supplied API key** (the old WSL2 `.abusech_key*` files are deleted).
> - **Completed `v6` benign staging & size bias ([v6_benign_manifest.csv](../data_v3/manifests/v6_benign_manifest.csv)):** `532` SHA-256 verified EXEs (`388` vendors) yielded `235` uniform CFGs (`172` `v6_cv`, `63` `external_test_v6`; `168` `x64`, `113` `older_or_other`, `79` MinGW/MSYS2, `16` Rust, `5` Go) and `296` `TIMEOUT`s (`219/235` successes `<= 3 MB`, vs `235/296` timeouts `> 3 MB`). Future toolchain benign pulls must prioritize `<= 3 MB` binaries rather than raising `60s`/`120s` timeouts.
> - **Completed `v6` malware Batches 1–2 ([v6_malware_manifest.csv](../data_v3/manifests/v6_malware_manifest.csv), [v6_malware_collection_summary.json](../outputs_v5/v6_malware_collection_summary.json)):** `1,513` MalwareBazaar downloads (`2023–2026` Batch 1 + `2020–2026` Batch 2, WSL2 `ext4` only, `0` leftover raw files, `~/.abusech_key` deleted) yielded **`170` uniform CFGs** across **`35` unseen non-`v5` families** (`max 10/family`, `disjointness_verified=True`): **`93` `v6_cv`**, **`77` `external_test_v6`** (untouched); **`155` `x64` / `15` `x86`**; `msvc_rich=70`, `gcc_mingw=38`, `go_buildinfo=27`, `non_rich_other=14`, `delphi_fpc=10`, `rust_msvc=9`, `rust_gnu=1`, `qt_cpp=1` (`93` `older_or_other` / `77` `14.x`).
> - **`v6.0.0` Pilot Training Amendment (2026-12-19, pre-training):** On explicit user authorization (`"do v6"`), `v6` retraining proceeds using the matched **`v6_cv` cohort (`172` benign + `93` non-`CobaltStrike` `x64`/`MinGW`/`Go`/`Rust` malware = `265` rows)** merged into `protocol_splits_v5.csv` as [`protocol_splits_v6.csv`](../data_v3/manifests/protocol_splits_v6.csv), while disclosing three limits: (1) `35` unseen malware families (`< 60` original target) and `170` malware CFGs (`< 400`), (2) `2020–2026` malware window in Batch 2, and (3) `external_test_v6` (`62` non-empty benign [`1` `0`-node CFG marked `EMPTY_CFG`] + `77` malware = `139` CFGs) remains strictly quarantined and scored **once** only after `v6` weights and cross-fitted OOF thresholds are locked.

**Purpose:** Fix the two primary generalization gaps exposed by the `v5` cross-fitted OOF audit and DikeDataset evaluation:
1. **`x64` discrimination & coverage:** `x64` OOF ROC-AUC (`0.893` vs `0.971` for `x86`) fails the `accepted FPR <= 2%` and `accepted TPR >= 95%` targets at useful coverage (`8.5%` without spread gating, `20.5%` with `seed_spread < 2.5` and wide cluster CIs).
2. **Benign covariate shift (older linkers & non-MSVC toolchains):** `v5` OOF benign is `78.2%` MSVC `14.x` and `83.0%` `msvc_rich`, whereas external benign software (e.g. DikeDataset) is heavily `older_or_other` linker (`95.7%`) and `gcc_mingw` (`46.5%`), and `v5` CV still has only `16` Go and `29` Rust benign EXEs.

---

## 1. Target Collection Cohorts & Counts

All binaries must be **native unpacked Windows x86/x64 EXEs** (`<= 15 MB`), never executed, SHA-256 verified, and extracted strictly on WSL2 `ext4` using the uniform `angr==9.2.213` / `capstone==5.0.6` `CFGFast` pipeline.

| Cohort | Target Uniform CFGs | Source & Curation Criteria | Diversity Cap |
|---|---:|---|---|
| **`x64` third-party benign** | **`+250`–`+350`** | Official vendor releases, Scoop `Main`/`Extras`, Winget, verified OSS releases (native C/C++ `x64` EXEs; exclude MS OS/VS, `.NET`, DLLs, installers) | `<= 4` EXEs per `vendor_group`, `>= 80` vendors |
| **`older_or_other` linker benign** | **`+300`** | Official pre-VS2015 MSVC (`linker 8.x–12.x`, VS2005–2013) & signed/checksum-verified historical releases (no unverified random scrapes unless explicitly tagged) | `<= 4` EXEs per `vendor_group`, `>= 100` vendors |
| **`MinGW` / `Rust` / `Go` benign** | **`+320`** (`+120` MinGW/MSYS2, `+100` Rust, `+100` Go) | GitHub Releases (with SHA-256 checksums) & MSYS2 packages; prioritize `< 5 MB` / modular CLI binaries so `60s`/`120s` `angr` timeouts do not bias coverage | `<= 3` EXEs per `vendor_group`, `>= 100` vendors (MSYS2 kept as 1 cluster) |
| **Non-`CobaltStrike` `x64` & `MinGW`/`Go`/`Rust` malware** | **`+400`–`+500` `x64` + matched `MinGW`/`Go`/`Rust`** | MalwareBazaar `2023–2026` unpacked native `x64` and `MinGW`/`Go`/`Rust` EXEs (excluding `CobaltStrike` / `'Cobalt Strike'` and all `v5` CV/holdout SHAs; strictly blocked until user supplies new key + `"go"`) | `<= 10` EXEs per `family`, `>= 60` families |

---

## 2. Untouched External Test Isolation (`external_test_v6`) — FROZEN RULES

Because `holdout_*` and `sealed_*` in `data_v3` were used during `v3–v5` development and model selection ([RESULTS_DRAFT.md §11](RESULTS_DRAFT.md#11-development-set-contamination-disclosure--relabeling-holdout_-sealed_)), they remain **development sets**. To establish a true zero-leakage benchmark, the assignment rule below is **frozen prior to any `v6` download or CFG extraction**:

1. **Pre-extraction cluster-keyed deterministic assignment:**
   - **Benign cluster key:** Normalize third-party vendor as `vendor_group` (e.g., `vendor:scoop_<app>`). All MSYS2/Cygwin binaries are grouped as one cluster `suite:msys2_git_cygwin` and **pinned to `v6_cv`** so one multi-binary suite cannot skew the `external_test_v6` cluster balance. Every eligible new third-party `vendor_group` is excluded from `v6` if it appears anywhere in `protocol_splits_v5.csv` (`cv`, `holdout_*`, `sealed_*`) or shares a PE SHA-256 with `data_v3`.
   - **Malware cluster key:** Normalize family (`str.strip().lower()`, excluding `'cobaltstrike'` / `'cobalt strike'`). Every eligible new family is excluded if it appears in `protocol_splits_v5.csv` or shares a PE SHA-256 with `data_v3`.
   - **Assignment hash function (deterministic, incremental-safe, 30% test share):** Compute `u = int(hashlib.sha256(f"v6_ext_v1|{class_name}|{cluster_key}".encode("utf-8")).hexdigest()[:16], 16) / float(2**64)`. Assign:
     - `u < 0.30` $\rightarrow$ **`external_test_v6`**
     - `u >= 0.30` $\rightarrow$ **`v6_cv`**
     This rule freezes every vendor/family split **before** binary inspection, `angr` CFG extraction, SVD fitting, or scoring, and remains invariant as benign and malware cohorts are collected separately.
   - **Diversity & balance caps:** Enforce `<= 4` EXEs per benign `vendor_group` (`<= 3` for Go/Rust/MinGW vendors) and `<= 10` EXEs per malware `family`, with `>= 80` benign vendors and `>= 60` malware families before training.
2. **Hard disjointness assertions:** Verify `0` SHA-256, `0` third-party `vendor_group` (`suite:msys2_git_cygwin` counted as one cluster), and `0` malware `family` overlap between `external_test_v6` and `v6_cv`, as well as `0` overlap against `v5` (`cv`, `holdout_*`, `sealed_*`).
3. **Quarantine & single-shot rule:** Commit the frozen `external_test_v6` manifest SHA-256s prior to training. **Never** inspect errors, tune `StaticPEInspector` gates, run feature ablations, or choose `(low, high, spread_cutoff)` on `external_test_v6`. Score it **exactly once** after the `v6` weights and cross-fitted OOF operating point are locked.

---

## 3. Evaluation Protocol

- **Feature & extraction parity:** Preserve `angr==9.2.213`, `capstone==5.0.6`, `CFGFast(normalize=True, data_references=True, resolve_indirect_jumps=True)`, `60s`/`120s` timeouts, PCC reduction, and Ground Rule 4 (header, import, entropy, and toolchain metadata never enter model features or logits).
- **Training & CV:** 3 seeds (`43, 44, 45`) × 5-fold group-disjoint CV (with fold-only SVD and `CobaltStrike` isolated to Fold 2 zero-shot).
- **Operating-point selection:** Select `(low, high, spread_cutoff)` **strictly on 5-fold cross-fitted OOF** maximizing coverage per architecture (`x86`, `x64`) subject to `accepted FPR <= 2.0%` and `accepted TPR >= 95.0%`. Both `x86` and `x64` must satisfy the constraints at useful coverage (`>= 40%` on `x64`) before `v6` promotion.
- **Reporting:** Report point estimates and 1,000-resample cluster-bootstrap 95% CIs (benign by `vendor_group`, MSYS2 as 1 cluster; malware by `family`) overall, per arch (`x86`, `x64`), by linker (`14.x` vs `older_or_other`), by toolchain, and within node-count strata.
- **Non-Dike `PACKED` gate check (pre-registered separately):** On non-Dike data (`v5` CV + development holdouts + UPX test), evaluate whether restricting entropy-only `PACKED` triggers to executable sections (or requiring secondary packing evidence like `ep_outside_text` / `tiny_imports`) reduces benign/malware over-triggering without leaking truly packed binaries.
