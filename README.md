# GraphShield: Control-Flow Graph Malware Detection, Multi-Track Specialists & Calibrated Abstention

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![PyTorch](https://img.shields.io/badge/PyTorch-2.1+-ee4c2c.svg)](https://pytorch.org/)
[![PyTorch Geometric](https://img.shields.io/badge/PyG-2.4+-3C2179.svg)](https://pyg.org/)
[![angr 9.2.213](https://img.shields.io/badge/angr-9.2.213-6f42c1.svg)](https://angr.io/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

GraphShield is an end-to-end **static** malware-analysis research project for Windows Portable Executables (PEs). It builds Control-Flow Graphs (CFGs) without executing samples, reduces them with Pseudo-Complete Component (PCC) compression, extracts pure-graph node features, and classifies binaries with GraphSAGE-family GNNs and pure-graph GBDT/RF hybrids. A calibrated 3-zone triage layer (`BENIGN` / `REVIEW` / `MALWARE`) abstains or routes uncertain inputs to review instead of forcing a binary verdict.

> **Current deployment status (2026-12-21):**
> - The **live web application** (`config/webapp_config.json`, `models_v5/`) runs the frozen **`v5.1.0`** 3-seed native-PE ensemble (`src/web/`).
> - **v6.0.0** (native 3-hop GNN + 91D GBDT hybrid) and **v7 / v7.1** multi-track research prototypes (fast Capstone CFG, `.DLL`, `.NET` CIL) are trained and evaluated offline under `models_v6/`, `models_v7_proto/`, and `outputs_v6/`. They are **not yet wired into the web pipeline**.
> - **v7.1 `.NET` CIL specialist** is the latest trained model: blind 2026-fold ROC-AUC improved from `0.6327` (`v7.0`) to **`0.9893`** (`v7.1`).

---

## Model Status at a Glance

| Track | Model / Artifact | Status | Headline result |
|---|---|---|---|
| **Native PE (x86/x64 EXE)** — deployed | `v5.1.0` — 3-seed Fold-0 `ImprovedGraphShield` + `TemperatureScaler`, 44-dim CFG features (12 structural + 32 SVD), `models_v5/` | **Deployed in web app** | Cross-fitted OOF 3-zone: `x86` 72.02% cov / 1.58% AccFPR / 95.48% AccTPR; `x64` 20.46% cov / 1.63% AccFPR / 95.70% AccTPR (wide CIs) |
| **Native PE — pilot** | `v6.0.0` — 3-hop GNN + 91D pure-graph GBDT hybrid, `models_v6/` | Pilot, not deployed (`x64` coverage below 40% gate) | 5-fold OOF hybrid AUC **0.9412** (`x86` 0.9659 / `x64` 0.9066); Dike AUC 0.9961, 74.99% cov |
| **`.NET` CIL** | `v7.1` specialist (`dotnet_gnn_3hop` + `rf_91d` + `reg_gbdt_91d` hybrid), `models_v7_proto/dotnet_v7_1/` | Prototype, not deployed | 5-fold CV AUC **0.9803**; sealed blind 2026 test AUC **0.9893**, BAcc 94.19%, 78.57% cov, 0.0% AccFPR; re-used 66-sample `.NET` draw AUC **0.6327 → 0.9895**; 75 third-party benign FPR `@0` **4.0%** (`v7.0`: 0.0%) |
| **`.DLL`** | `v7` Capstone export-seeded specialist (`rf_91d` tree ensemble), `models_v7_proto/dll_v7/` | Prototype, `x86`-only gate required | 5-fold CV AUC **0.9681** (x86-only **0.9629**); blind Dike DLL malware **820/820 x86 (100% TPR)**, `x64` DLLs must go to `REVIEW` |
| **Fast CFG extraction** | `v7` static `Capstone` (`skipdata=True`) extractor, `src/cfg/capstone_cfg.py` | Prototype (needs uniform v7 re-extraction) | Recovers **30/30** `angr` timeouts in median **3.49 s** (max 5.98 s) |

---

## Latest Evaluation Results

### 1. `.NET` CIL Specialist — `v7.1` (latest model)

Trained on `n = 577` CIL CFGs (`294` benign / `283` malware) from Dike, Windows `.NET` Framework, MalwareBazaar `v7`, and `hf26_train`; footprint **916.7 KB**, **0.39 ms/graph** CPU tree inference.

| Evaluation | Model | ROC-AUC | BAcc `@0` | 3-zone coverage | 3-zone AccFPR | 3-zone AccTPR |
|---|---|---:|---:|---:|---:|---:|
| 5-fold group-disjoint CV (`n = 577`) | `hybrid` (GNN + trees) | **0.9803** | 93.33% | 85.44% | 1.22% | 96.37% |
| 5-fold group-disjoint CV (`n = 577`) | `tree_ens_91d` | 0.9732 | 91.78% | 79.38% | — | — |
| **Sealed `hf26_blind_test`** (`n = 56`: 13 ben / 43 mal, single-shot) | `hybrid` | **0.9893** | **94.19%** | **78.57%** | **0.0%** | **96.88%** |
| Sealed `hf26_blind_test` | `tree_ens_91d` | 0.9803 | 90.34% | 76.79% | 0.0% | 96.97% |

**Verified `v7.1` external evaluations (2026-12-21; [`dotnet_v7_1_external_eval.json`](outputs_v6/dotnet_v7_1_external_eval.json)):**

| Evaluation set | Status | Model | ROC-AUC (95% CI) | BAcc `@0` | FPR `@0` / TPR `@0` | 3-zone verdicts |
|---|---|---|---:|---:|---:|---|
| Sealed `hf26_blind_test` (`n = 56`: 13 ben / 43 mal) | **Untouched single-shot blind** | `hybrid` | **0.9893** [0.9642, 1.0000] | **94.19%** [89.53, 98.84] | **0.0%** (0/13) / **88.37%** (38/43) | ben: `12 BENIGN / 1 REVIEW / 0 MALWARE`; mal: `31 MALWARE / 11 REVIEW / 1 BENIGN`; cov 78.57%, AccFPR 0.0%, AccTPR 96.88% |
| Re-used blind-310 `.NET` subset (`n = 66`: 51 ben / 15 mal) | Re-used development set (scored by `v7.0` in §23; failure motivated `v7.1`) | `hybrid` | **0.9895** [0.9647, 1.0000] | **93.33%** [83.33, 100.0] | **0.0%** (0/51) / **86.67%** (13/15) | ben: `47 BENIGN / 4 REVIEW / 0 MALWARE`; mal: `12 MALWARE / 1 REVIEW / 2 BENIGN`; cov 92.42%, AccFPR 0.0%, AccTPR 85.71% |
| Re-used 75 third-party benign `.NET` (Git 42 / ASUS 28 / Common Files 5) | Re-used external benign set (already scored by `v7.0` in §22) | `hybrid` | n/a (benign-only) | n/a | **FPR `@0` 4.0%** (3/75; Wilson 95% [1.37%, 11.11%]) | `56 BENIGN / 19 REVIEW / 0 MALWARE` (median `dz -2.4338`, max `+0.8312`) |

On the same re-used 66-sample set, `v7.0` scored **AUC 0.6327**, BAcc `53.33%`, TPR `@0` `6.67%` (`1/15`), so `v7.1` lifts AUC by `+0.3568` and catches `12/15` malware outright. On the 75 third-party benign set, `v7.1` regresses vs. `v7.0` (`0.0%` FPR `@0`; `74 BENIGN / 1 REVIEW / 0 MALWARE`): 3/75 now exceed `dz = 0` under the `v7.1` hybrid, and `tree_ens_91d` 3-zone yields `43 BENIGN / 31 REVIEW / 1 MALWARE`. Bootstrap 95% CIs use 1,000 stratified resamples (seed 43); `hf26_blind_test` has only `n_ben = 13`. Full per-sample scores and raw GNN margins are in `outputs_v6/dotnet_v7_1_{hf26_blind,blind310,external_benign}_predictions.csv`.

> **Caveats:** `hf26_train` and `hf26_blind_test` are SHA-256 disjoint but come from the same TU Delft repository family; `n_ben = 13` in the blind test. The earlier `v7.0` model scored only `0.6327` AUC (`1/15` TPR) on the 66-sample 2026 `.NET` draw (`51` benign / `15` malware) — that failure triggered the `v7.1` retrain; re-scoring that same set with `v7.1` is disclosed above as a re-used development set, not a blind test.

### 2. `.DLL` Capstone Specialist — `v7`

| Evaluation | Model | Result |
|---|---|---|
| 5-fold group-disjoint CV (`n = 299`: 129 ben / 170 mal, uniform export-seeded `Capstone`) | `rf_91d` | AUC **0.9681**, BAcc 91.04%, 67.22% 3-zone cov (`1.02%` AccFPR / `96.12%` AccTPR) |
| x86-only slice (`n = 210`: 40 ben / 170 mal) | `rf_91d` | AUC **0.9629**, BAcc 90.22% (`12.50%` FPR / `92.94%` TPR `@0`) |
| Blind unseen Dike `.DLL` malware (`n = 823`: 820 x86 / 3 x64) | `tree_ens_91d` | **820/820 x86 caught (100% TPR)**; `0/3` x64 caught |

> **Deployment gate:** benign DLLs in the corpus are mostly `x64` (`89/129`) while all `170` malware DLLs are `x86`. **Any `dll_v7` routing must be restricted to `x86`; `x64` DLLs should return `REVIEW`** until `x64` malware DLLs are collected. Model footprint: `444.1 KB`, `0.61 ms/graph`.

> **Benign DLL holdout diagnosis (2026-12-21):** Of the 12 held-out Dike benign `.DLL` rows filtered out of the `n = 835` unseen manifest, all 12 are **resource-only DLLs** (only `.rsrc` / `.rdata` sections; `AddressOfEntryPoint = 0`, no exports, no `.text`/code sections). They legitimately produce a 0-node CFG, so no graph model can score them; benign DLL false-positive rate remains unmeasured because the holdout contains no code-bearing benign DLLs.

### 3. Native PE — `v6.0.0` Pilot & Pure-Graph Hybrid

Trained on `protocol_splits_v6.csv` (`3,784` frozen uniform CFGs; `3,106` CV: `v6` 3-hop GNN + 91D GBDT hybrid; `external_test_v6` untouched).

| Evaluation | `v6` GNN | GBDT 91D | **Hybrid** |
|---|---:|---:|---:|
| 5-fold OOF AUC (`n = 3,106`) | 0.9376 | 0.9177 | **0.9412** |
| `x86` / `x64` OOF AUC | 0.9657 / 0.9004 | 0.9459 / 0.8808 | **0.9659 / 0.9066** |
| `x86` 3-zone cross-fit cov / AccFPR / AccTPR | 72.80% / 2.26% / 94.76% | — | **74.55% / 2.10% / 94.10%** |
| `x64` 3-zone cross-fit cov / AccFPR / AccTPR | 20.54% | — | **38.13% / 3.49% / 86.40%** |

- **`v6.0.0` remains undeployed:** `x64` coverage (`38.13%`) still misses the `>= 40%` promotion gate.
- **Single-shot `external_test_v6`** (`n = 139`: 62 ben / 77 mal): AUC `0.8747` overall, `0.8994` x64; **0/44** benign FPs; **0/75** malware missed as `BENIGN` (`22 MALWARE`, `53 REVIEW`).
- **DikeDataset (`4,062` scored CFGs):** `v5.1.0` AUC `0.9931`, coverage `48.65%`, direct `p=0.5` benign FPR `10.05%` → **`v6.0.0` AUC `0.9961`**, coverage **`74.99%`**, direct FPR `6.57%`.

### 4. Deployed `v5.1.0` Native Bundle

`protocol_splits_v5.csv`: `3,380` frozen uniform CFGs (`2,841` CV = `1,672` benign / `1,169` malware; `539` quarantined):

- **3-seed OOF mean ± SD (`p = 0.5`, `n = 2,841`):** Accuracy `84.85% ± 0.50%`, ROC-AUC `0.9300 ± 0.0022`, TPR `83.43% ± 2.70%`, FPR `14.15% ± 1.11%`, BAcc `84.64% ± 0.82%`. `x86` AUC `0.9643 ± 0.0023`; `x64` AUC `0.8770 ± 0.0072`.
- **Cross-fitted 3-zone operating point:** `x86` `72.02%` coverage / `1.58%` AccFPR (`[0.64%, 3.02%]`) / `95.48%` AccTPR (`[90.00%, 98.07%]`); `x64` with `seed_spread < 2.5`: `20.46%` coverage / `1.63%` AccFPR / `95.70%` AccTPR — **constraints are not met for `x64` at useful coverage and CIs are wide**.
- **Deployed thresholds:** `x86: [-1.3534, +3.3894]`; `x64: [-3.0552, +2.9423]` with `seed_spread < 2.5`. Toolchain routing sends `gcc_mingw` / `msys2_dll` / `go_buildinfo` benign verdicts to `REVIEW`.
- **PCC ablation (`n = 56` paired):** median inference latency `55.64 → 34.54 ms` (`-37.9%`), AUC `0.9860 → 0.9911`, `10.71%` 3-way verdict disagreement.
- **Live `upx -d` parity (`n = 92` verified pairs):** `corr(Δz) = 0.9601`, `91/92` (`98.9%`) binary `p = 0.5` decision match.

### 5. Blind External 2026 Benchmark — TU Delft `Thcrull/win-exe-malware-analysis`

Evaluated strictly in WSL2 `ext4` (`0` execution, `0` leftover raw files, SHA-256 disjoint from `v5`/`v6`/`v7`/Dike). Native `.exe` subset (`n = 55`: 53 unseen 2026 malware, 2 unseen x64 benign):

| Model | AUC | Direct `p=0.5` TPR | x86 / x64 TPR | Benign FPs | Calibrated 3-zone coverage |
|---|---:|---:|---:|---:|---:|
| `v5.1.0` (deployed) | 0.9906 | 75.47% (40/53) | 67.65% / 89.47% (`17/19`) | 0/2 | 9.09% |
| `v6.0.0` Pilot | 1.0000 | **81.13% (43/53)** | **76.47%** / **89.47%** (`17/19`) | 0/2 | 10.91% |

> **Key finding:** both models rank unseen 2026 `x64` malware strongly (`17/19` at `p = 0.5`, 0 missed as `BENIGN`), but **`~89–91%` of native malware land in `REVIEW`** under strict calibrated cutoffs. The `.NET` draw from the same benchmark (`n = 66`) exposed the `v7.0` `.NET` gap (`AUC 0.6327`, `1/15` TPR), which motivated the `v7.1` retrain above.

### 6. Fast `Capstone` CFG Extractor — `v7`

- Recovers **30/30 (`100%`)** `angr CFGFast` `v6_cv` timeouts in median **3.494 s** (max 5.975 s); e.g., 12.1 MB Go `tldr.exe` in 5.70 s (352,746 raw nodes).
- Requires **uniform full-corpus `v7` re-extraction**; never mix with `angr`-trained `v5`/`v6` inputs.

### 7. `v7` Data Collection

- **MalwareBazaar multi-track:** `200` `.NET` CIL (32 families), `80` `x86` `.DLL` (19 families), `51` native Capstone (`47 x64 / 4 x86`, 10 families) — **331 new CFGs**, `0` overlap, `0` executed, `0` leftover raw files.
- **TU Delft `HF26` harvest:** **526 new CFGs** (`377` native Capstone incl. `193` new `x64` malware → `395` non-CS `x64` total; `149` `.NET` CIL; frozen `70/30` `hf26_v1` split).

---

## System Architecture

### Deployed Web Pipeline (`v5.1.0`, native PE EXE only)

```mermaid
flowchart TD
    A[Target File Upload / Demo Sample] --> B[Static PE Pre-Screen<br/>pefile + heuristics]
    B -->|Non-PE / source / truncated| C[ABSTAIN: UNSUPPORTED_FORMAT]
    B -->|Managed .NET CIL| D[ABSTAIN: MANAGED_DOTNET]
    B -->|DLL / installer / frozen script / packed| E[ABSTAIN: DLL / INSTALLER / PACKED]
    B -->|Native PE x86/x64 EXE| F[CFG Acquisition]
    F -->|cached NPZ| G[Load Cached Graph]
    F -->|unseen binary| H[asynchronous angr CFGFast subprocess<br/>60 s x86 / 120 s x64 timeout]
    H -->|timeout / crash| I[ABSTAIN: EXTRACTION_TIMEOUT / ANGR_CRASH]
    H -->|success| J[PCC Graph Reduction]
    G --> K[44-dim Node Features<br/>12 structural + 32 SVD tokens]
    J --> K
    K --> L[Structural Graph Screener<br/>&gt;20k nodes = EXTREME_OOD_GRAPH warning]
    L --> M[3-Seed ImprovedGraphShield Ensemble<br/>+ per-seed TemperatureScaler]
    M --> N[3-Zone Calibrated Triage<br/>x86 / x64 thresholds + x64 seed-spread gate]
    N -->|delta_z &lt; low| O[BENIGN]
    N -->|low &le; delta_z &lt; high, or toolchain route| P[REVIEW]
    N -->|delta_z &ge; high| Q[MALWARE]
```

- **Static only** — uploaded binaries are never executed.
- **Explainability:** `/api/explain` exposes GNNExplainer-style attribution; `/api/block/{scan_id}/{node_id}` lazily returns per-block disassembly/attention.
- **UI modes:** `calibrated` (default, 3-zone) and `direct` (raw `p >= 0.50` binary verdict, UI toggle only).

### `v7` Multi-Track Research Architecture (offline prototypes, not yet routed in web)

```mermaid
flowchart LR
    A[PE Input] --> B{Static Format Gate}
    B -->|Native EXE x86/x64| C1[Fast Capstone CFG<br/>src/cfg/capstone_cfg.py]
    B -->|.NET CIL| C2[Pure-Python ECMA-335 CIL CFG<br/>src/cfg/dotnet_cil.py]
    B -->|.DLL x86| C3[Export-Seeded Capstone CFG<br/>src/cfg/dll_extractor.py]
    B -->|UPX| C4[Opt-in static upx -d<br/>unpack_upx=false by default]
    C1 --> D[Pure-graph Features<br/>44D GNN / 91D tree features]
    C2 --> D
    C3 --> D
    C4 --> D
    D --> E1[v5.1.0 / v6 Pilot<br/>Native ensemble]
    D --> E2[v7.1 .NET Hybrid<br/>GNN + 91D trees]
    D --> E3[v7 .DLL tree ensemble<br/>x86 only]
    E1 --> F[3-Zone Triage &amp; Abstention]
    E2 --> F
    E3 --> F
```

**Ground Rule 4:** model inputs are strictly graph topology/features — no PE headers, imports, section entropy, or toolchain metadata. Pure-graph 91D tree features = `[log1p(nodes), log1p(edges), edge/node ratio]` + `88D` mean/max-pooled node features.

---

## Quickstart

### 1. Environment (Python 3.10)

```bash
git clone https://github.com/Soorya005/GraphShield.git
cd GraphShield

python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
# source .venv/bin/activate

pip install -r requirements.txt
```

> Keep `angr==9.2.213` and `capstone==5.0.6` pinned — extraction parity depends on it. For WSL2 evaluation setup (ext4-only sample staging, never execute samples), see [`docs/SETUP_AND_RUN.md`](docs/SETUP_AND_RUN.md).

### 2. Launch the Web Application

```bash
python -m uvicorn src.web.app:app --host 127.0.0.1 --port 8000
```

Open **`http://127.0.0.1:8000`**. Health check: `curl http://127.0.0.1:8000/api/health`.

### 3. Run Tests

```bash
python -m pytest -q
# or a single API test file:
python tests/test_webapp_api.py
```

### 4. REST Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Service status, loaded arms, thresholds |
| `GET` | `/api/config` | Model, inference, screening config & notices |
| `GET` | `/api/samples` | Available local demo binaries |
| `POST` | `/api/analyze` | Analyze upload or `sample_id` (`arm`, `mode=calibrated\|direct`) |
| `POST` | `/api/explain` | GNNExplainer attribution for upload or `sample_id` |
| `GET` | `/api/block/{scan_id}/{node_id}` | Lazy per-block disassembly & attention |

---

## Repository Structure

```
GraphShield/
├── config/webapp_config.json        # Deployed v5.1.0 bundle paths, thresholds, screening rules
├── src/
│   ├── cfg/                         # CFG acquisition: angr CFGFast, capstone_cfg.py (v7),
│   │                                #   dll_extractor.py, dotnet_cil.py, PCC reducer, validators
│   ├── features/                    # 44-dim node features: structural, text/token SVD, API ontology
│   ├── data/                        # PyG GraphDataset, stochastic graph augmentations
│   ├── models/                      # GraphSAGE, ImprovedGraphShield, abstention, GNNExplainer, UPX helper
│   ├── utils/                       # Split utilities
│   └── web/                         # FastAPI app, WebAnalysisPipeline, bundle.py, cfg_viz.py, static UI
├── models_v5/                       # DEPLOYED v5.1.0 3-seed checkpoints + temperature scalers + SVD
├── models_v6/, outputs_v6/          # v6.0.0 Pilot (native hybrid) artifacts
├── models_v7_proto/                 # v7/v7.1 prototypes: dotnet_v7_1/, dll_v7/, dotnet_v7/, dll/
├── outputs_v5/, outputs_v5_public_eval/, outputs_v6/   # OOF predictions, eval JSONs, figures
├── data_v3/manifests/               # Frozen protocol splits & collection manifests
├── scripts/                         # Training, extraction, collection, evaluation runners
├── docs/                            # RESULTS_DRAFT.md, HANDOFF.md, protocols, setup guide
├── tests/                           # Unit, integration, parity & adversarial tests
├── requirements.txt
└── CHANGELOG.md
```

### Key `v7` Scripts

| Script | Role |
|---|---|
| `scripts/collect_v7_malware.py` | Multi-track `.NET` / `.DLL` / native collection |
| `scripts/harvest_hf_thcrull_v7.py` | TU Delft `HF26` harvest (`hf26_v1` frozen split) |
| `scripts/benchmark_capstone_cfg_v7.py` | Fast `Capstone` timeout-recovery benchmark |
| `scripts/train_dotnet_specialist_v7.py` | `.NET` specialist (`v7.0`) |
| `scripts/train_dotnet_v7_1.py` | **`.NET v7.1` specialist** (latest model) |
| `scripts/train_dll_specialist_v7.py` | `.DLL` Capstone specialist |
| `scripts/eval_external_hf_thcrull.py` | Blind TU Delft external benchmark |
| `scripts/eval_external_specialists_v7.py` | Blind `.DLL` / third-party `.NET` tests |
| `scripts/eval_dotnet_v7_1_external_extra.py` | `v7.1` re-scoring of re-used `.NET` sets + bootstrap CIs (`outputs_v6/dotnet_v7_1_external_eval.json`) |

---

## Limitations & Responsible Use

- **Not an antivirus product.** GraphShield is a research prototype; verdicts are assistive signals for analysts and must not be the sole basis for security decisions.
- **Deployed scope is narrow.** The web app handles native x86/x64 `.exe` only; `.NET`, `.DLL`, installers, packed binaries, frozen scripts, and timeouts abstain. The `v7.1` `.NET`, `v7` `.DLL`, and `v6` native models are offline prototypes and not routed in the live web pipeline.
- **Calibration limits.** `v5.1.0` `x64` accepted coverage is only `20.46%` with wide cluster CIs; on unseen 2026 native malware, `~89–91%` fall into `REVIEW`. `v6` `x64` coverage (`38.13%`) still misses the `>= 40%` promotion gate.
- **Small-sample caveats.** `hf26_blind_test` has `n_ben = 13` and shares the TU Delft source family with `hf26_train`. Blind Dike `.DLL` malware had no benign controls (the 12 filtered benign DLLs are resource-only and yield no code CFG), and `x64` DLLs are unvalidated → gate `x64` to `REVIEW`. The `v7.1` 66-sample `.NET` draw and 75-benign `.NET` set are re-used evaluations, not untouched blind tests; on the latter `v7.1` has `4.0%` FPR `@0` vs. `v7.0` `0.0%`.
- **Confounds & non-blind sets.** Benign malware source/era and compiler toolchain remain partially aligned with labels; `holdout_*` / `sealed_*` splits have been rescored across model versions and are **not blind test sets**. Public benchmark numbers are benchmark discrimination, not proof of real-world generalization.
- **Extraction coverage bias.** `angr` timeouts disproportionately affect large third-party apps; `Capstone` fast extraction is the planned `v7` remedy but requires uniform corpus re-extraction.
- **Sample handling.** Never execute downloaded samples; stage them only in WSL2 `ext4` (`/home/...`), verify SHA-256, delete raw malware after extraction, and never store samples in git/cloud sync.

---

## License

This project is licensed under the MIT License.
