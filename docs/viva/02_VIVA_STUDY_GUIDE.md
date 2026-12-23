# GraphShield — Complete Viva Study Guide

> Read this once slowly. Everything here is grounded in the repo. Numbers are from
> `docs/RESULTS_DRAFT.md`, `docs/HANDOFF.md`, `docs/THESIS_OUTLINE.md`, and the JSON/CSV
> artifacts under `outputs_v5/` and `outputs_v6/`.

---

## 1. The problem in plain English

Malware analysts need to decide whether a Windows `.exe` is malicious **without running it**
(running malware is dangerous and easy to evade with anti-VM tricks). Classic antivirus uses byte
signatures and hashes — fast but trivially defeated by small changes. Static heuristics (imports,
entropy, sections) are easy to fake.

**Key idea:** malware still has to *do something* — it has loops, branches, function calls. Those
are visible in the program's **Control-Flow Graph (CFG)**: nodes are basic blocks (straight-line
instruction sequences), edges are jumps/branches. The *shape* of that graph is a behavioural
fingerprint that survives many byte-level changes.

GraphShield classifies that graph with a small Graph Neural Network (GNN) and, crucially,
**abstains or asks for human review** instead of pretending to be certain.

**One-sentence thesis:** *A lightweight, pure-graph CFG classifier with calibrated 3-zone
abstention can detect unseen Windows malware on CPU while honestly quantifying when it does not
know.*

---

## 2. System architecture (the 6 stages)

```
Uploaded PE
   │
   ▼
[1] Static PE pre-screen (pefile + heuristics)   ← NOT a model input
   │   non-PE / .NET / DLL / installer / frozen script / packed -> ABSTAIN
   ▼
[2] CFG extraction: angr CFGFast
   │   normalize=True, data_references=True, resolve_indirect_jumps=True
   │   x86 timeout 60 s, x64 timeout 120 s (subprocess)
   │   timeout/crash -> ABSTAIN
   ▼
[3] PCC graph reduction (src/cfg/reducer.py)
   │   merges pseudo-complete components to shrink the graph
   ▼
[4] Node features (44 dims per node)
   │   12 structural/topological + 32 SVD of instruction-token features
   ▼
[5] ImprovedGraphShield GNN (src/models/improved_graphsage.py)
   │   3-seed ensemble (43,44,45) + per-seed TemperatureScaler
   ▼
[6] 3-zone calibrated triage
       delta_z = logit_malware - logit_benign
       BENIGN | REVIEW | MALWARE  (plus toolchain routing to REVIEW)
```

### Why each stage exists
- **Pre-screen** stops the GNN from scoring inputs it was never trained on (e.g., a `.NET` file
  whose angr CFG is just a 2-node stub jumping to `_CorExeMain`). It is also where the **abstention**
  policy lives (`src/models/abstention.py`).
- **angr CFGFast** is a real disassembler-based CFG builder. It is deterministic when the knobs and
  versions are fixed (`angr==9.2.213`, `capstone==5.0.6`). This determinism matters: a parity audit
  showed live extraction matches cached graphs to ~2.6e-5 logits.
- **PCC reduction** shrinks large CFGs and cuts inference time. It is *lossy* — we measured that
  honestly.
- **44-dim features** are computed only from the graph + instruction tokens; no PE metadata.
- **ImprovedGraphShield** is deliberately tiny: 43,331 parameters (<175 KB per checkpoint), CPU
  inference ~30 ms.
- **3-zone triage** turns raw logits into a risk-controlled decision: confident benign, confident
  malware, or "a human should look at this".

---

## 3. CFG extraction, PCC reduction, and the confound story

### What is a CFG?
- **Node** = basic block (sequence of instructions with one entry and one exit).
- **Edge** = control-flow jump (fall-through, conditional branch, call/return edges as CFGFast emits).
- Malware families differ in graph structure: packing/unpacking loops, C2 polling loops, encryption
  rounds, etc.

### angr CFGFast settings (frozen — Ground Rule 5)
`CFGFast(normalize=True, data_references=True, resolve_indirect_jumps=True)`, 60 s x86 / 120 s x64
timeouts. Do **not** change these in the deployed bundle.

### PCC (Pseudo-Complete Component) reduction
PCC contracts groups of nodes into components when the subgraph is "almost complete", reducing node
and edge count. Measured effects:
- v5 PCC ablation (`n=56` paired): median inference **55.64 → 34.54 ms (-37.9%)**, AUC
  **0.9860 → 0.9911**.
- On `v5_cv`: **-8.72% nodes**, **-5.67% edges**; on `v6`: latency 57.0 → 32.5 ms.
- It is lossy: **10.71%** 3-way verdict disagreement on the paired subset. That is the tradeoff.

### The v2 extraction confound (a great viva story)
While auditing `stage2_cache_v2` (4,124 graphs), the team found three extraction-parameter regimes
that lined up almost perfectly with the label:
- 595 malware graphs used `normalize=False, resolve_indirect_jumps=False`
- benign graphs used `normalize=True` or `data_references=True`

So the model could have learned the *extraction setting* instead of malware. Evidence:
- Re-extracting 100 benign x86 files with the malware setting shifted mean logit margin by
  **+8.90**, flipping **74 BENIGN → MALWARE** (98/100 changed, 98/98 up).
- 16/16 surviving malware shifted down when extracted the deployed way.

**Consequence:** all v2 metrics are diagnostic only; v3 was retrained from scratch with one uniform
extraction pipeline. This forensic audit is one of the strongest parts of the thesis — mention it.

---

## 4. Features (44 dimensions, pure graph)

Per node:
- **12 structural/topological features** — degree, in/out degree, local graph statistics, etc.
  (see `src/features/structural_features.py`).
- **32 SVD features** — instruction-token features (mnemonics/operands hashed) compressed with a
  fitted SVD to 32 dims (`fitted_svd_32_v5_components.npz`; pickle-free for safety). Fit only on
  training folds to avoid leakage.

For the v6/v7 tree models there is also a **91D pure-graph vector**:
`[log1p(nodes), log1p(edges), edge/node ratio] + 88D mean/max-pooled node features`. Still no PE
metadata (Ground Rule 4).

**Ground Rule 4** is non-negotiable: headers, imports, entropy, Rich Header, toolchain tags never
enter the model. They are INFO/routing/abstention only. This prevents "shortcut learning" where the
model just detects the compiler or packer rather than malicious behaviour.

---

## 5. The model: ImprovedGraphShield

File: `src/models/improved_graphsage.py`

1. **Input projection:** `Linear(44 → 64) → LayerNorm → ReLU`
2. **Backbone:** 3 × `ResidualSAGEBlock`
   - `SAGEConv(64,64, aggr=mean) → GraphNorm → ReLU + skip connection`
   - Residual + GraphNorm stabilise training on graphs of very different sizes.
3. **Readout (3 heads concatenated, 192 dims):**
   - **Attentional pooling** — learns which basic blocks matter (malicious logic vs compiler boilerplate)
   - **Mean pooling**
   - **Size-invariant max pooling** — max activation scaled by `1/sqrt(ln(N+e))` to kill the
     graph-size shortcut (originally `r = -0.56`: model used graph size as a proxy).
4. **Classifier:** `LayerNorm(192) → Linear(64) → ReLU → Dropout(0.5) → Linear(64→2)`

Training details (`scripts/train_graphshield_improved.py`):
- 3 seeds (43, 44, 45) × 5-fold group-disjoint CV
- augmentations: DropEdge, node-feature jitter/masking (`src/data/augmentations.py`)
- gradient accumulation/clipping, CosineAnnealing schedule
- `TemperatureScaler` per seed for calibrated probabilities
- **Ensemble:** mean of per-seed `delta_z`; `seed_spread` = disagreement across seeds used as an
  extra uncertainty gate on x64.

Why these choices (the improvement analysis in `reports/GRAPHSHIELD_IMPROVEMENT_ANALYSIS.md`):
- baseline suffered from signal dilution on large graphs, graph-size shortcut, class imbalance,
  threshold deflation on unseen families.
- Residual + GraphNorm + attentional readout + size-invariant pooling + augmentations addressed
  them. Example from `reports/EMPIRICAL_BENCHMARK_REPORT.md`: LOFO Fold 4 (Mediyes) recall went from
  0.35%/12.83% (seeds 1337/42) to **67.89–69.63%** with seed variance collapsing from σ=33.73% to
  1.23%; Fold 1 (Zeroaccess) 62.26% → 100%; size-shortcut correlation `r=-0.4869 → +0.0391 (p=0.58)`.

---

## 6. Calibration and the 3-zone decision

### Raw score
`delta_z = z_malware - z_benign` (raw logit margin). Positive → leans malware.

### Three zones (v5.1.0, deployed)
| Zone | Rule |
|---|---|
| BENIGN | `delta_z < low` |
| REVIEW | `low <= delta_z < high` |
| MALWARE | `delta_z >= high` |

- x86: `low = -1.3534`, `high = +3.3894`
- x64: `low = -3.0552`, `high = +2.9423`, **and** `seed_spread < 2.5` required for an accepted
  verdict (otherwise REVIEW)
- **Toolchain routing:** if the pre-screen sees `gcc_mingw` / `msys2_dll` / `go_buildinfo` and the
  model says BENIGN, it is sent to REVIEW (these benign toolchains resemble malware in graph shape).
- **Direct mode** (UI toggle only): `delta_z >= 0` → MALWARE else BENIGN. Not used by API default.

### How thresholds were chosen (important methodology answer)
- Selected **strictly on 5-fold cross-fitted OOF predictions**, maximising coverage per architecture
  subject to **accepted FPR ≤ 2%** and **accepted TPR ≥ 95%**.
- Accepted metrics are computed only on samples that receive a non-REVIEW verdict; REVIEW is
  treated as "not decided", so coverage is reported separately. That's why a model can have 1.5%
  accepted FPR at 72% coverage and still be honest.
- v5.0.0 thresholds failed these targets under cross-fitting (x86 2.15% FPR, x64 2.98% FPR /
  87.36% TPR) → v5.1.0 re-selected thresholds and added the x64 spread gate.

### Why REVIEW is so common (the user's "less REVIEW" question)
Strict calibration under uncertainty sends anything between the cutoffs to REVIEW. On the blind
2026 TU Delft native set (n=55), ~89–91% of malware went to REVIEW under these cutoffs. That is the
safe-but-not-decisive tradeoff. Reducing REVIEW without losing FPR requires better data/models
(x64 coverage, toolchain balance), not just looser thresholds.

---

## 7. Data: cohorts, splits, and the version progression

### Frozen v5 dataset (`protocol_splits_v5.csv`)
- 3,380 uniform CFGs total
- 2,841 CV = 1,672 benign (835 x86 / 837 x64) + 1,169 malware (652 x86 / 517 x64; includes 119
  CobaltStrike, 103 x64 / 16 x86)
- 539 quarantined (holdouts + sealed + toolchain holdout)

### v6 dataset (`protocol_splits_v6.csv`)
- 3,784 uniform CFGs: 3,106 CV, 539 dev holdouts/sealed, 139 quarantined `external_test_v6`
  (62 benign + 77 malware; true single-shot set), plus `v6_cv` 172 benign + 93 non-CobaltStrike
  malware.

### v7 data
- MalwareBazaar multi-track: 200 .NET CIL, 80 x86 .DLL, 51 native Capstone (331 new CFGs).
- TU Delft HF26 harvest: 526 new CFGs (377 native incl. 193 new x64 malware → 395 non-CS x64 total;
  149 .NET CIL; frozen 70/30 `hf26_v1` split).
- .NET v7.1 training n=577 (294 ben / 283 mal); .DLL n=299 (129 ben / 170 mal).

### Version progression (memorise the arc)
| Version | Key change | Result |
|---|---|---|
| v2 | mixed extraction settings (confound) | invalid; diagnostic only |
| v3 | uniform extraction, 2,596 CFGs | AUC 0.9647 but older-linker benign FPR 85.5% |
| v4 | + third-party/older benign, 3,166 CFGs | AUC 0.924; older-linker FPR 39.0% |
| v5 | + Go/Rust benign, non-CS x64 malware, fixed CobaltStrike leak, 3,380 CFGs | OOF AUC 0.9300±0.0022; **v5.1.0 deployed** |
| v6.0.0 Pilot | 3-hop GNN + 91D GBDT hybrid, 3,784 CFGs | OOF AUC 0.9412; x64 AUC 0.9066; x64 cov 38.13% (below 40% gate) |
| v7/v7.1 | Capstone extractor, .DLL and .NET specialists | fast extraction + strong specialist AUCs; offline prototypes |

### Why v6 is not deployed
Promotion gate: x64 accepted coverage must be ≥40% under cross-fitted OOF at FPR ≤2%/TPR ≥95%.
v6 hybrid reaches 38.13% — close but below. So v5.1.0 stays deployed while v6/v7 remain research.

### External evaluations
- **DikeDataset** (public): 9,952 PEs → 4,062 scored graphs. v5.1.0 AUC 0.9931, coverage 48.65%,
  direct FPR 10.05%; v6 AUC 0.9961, coverage 74.99%, direct FPR 6.57%. Population shift: benign is
  95.7% older_or_other vs 21.8% in OOF; 0 x64 malware. Only `msvc_rich` stratum is adequately
  powered (AUC 0.9760).
- **TU Delft blind 2026 native (n=55)**: v5.1.0 AUC 0.9906, TPR@0.5 75.47%, 0/2 benign FP, calibrated
  coverage 9.09%; v6 AUC 1.0000, TPR 81.13%, coverage 10.91%.
- **v6 benign collection (n=234 scored)**: 2 BENIGN / 229 REVIEW / 3 MALWARE; 0 accepted on
  `external_test_v6` (all 62 REVIEW). Timeout cliff: 93.3% of >3 MB benign EXEs time out.

---

## 8. Metrics: what to say when asked

- **ROC-AUC**: ranking quality across all thresholds (threshold-free).
- **Balanced Accuracy (BAcc)**: (TPR + TNR)/2 — fair under class imbalance.
- **Accepted coverage**: fraction of samples that get BENIGN or MALWARE (not REVIEW/ABSTAIN).
- **Accepted FPR / TPR**: error rates measured only on accepted (non-REVIEW) samples. Always report
  coverage alongside them — 0% FPR at 5% coverage is useless.
- **Cluster-bootstrap 95% CIs**: resample benign by `vendor_group` and malware by `family`, because
  samples from the same vendor/family are not independent. 1,000 resamples, seed 43.
- **seed_spread**: max-min of per-seed `delta_z`; disagreement is uncertainty.
- **Single-shot protocol**: freeze weights/thresholds, then score a held-out set exactly once.
- **p=0.5 direct metric**: `delta_z >= 0` binary decision, reported alongside the 3-zone result.

---

## 9. Web application (`src/web/`)

- FastAPI + uvicorn, static HTML/CSS/JS front end (`src/web/static/`).
- Run: `python -m uvicorn src.web.app:app --host 127.0.0.1 --port 8000` → http://127.0.0.1:8000
- Endpoints:
  - `GET /api/health` — status, loaded arms, thresholds
  - `GET /api/config` — model/inference/screening config + notices
  - `GET /api/samples` — local demo binaries
  - `POST /api/analyze` — upload or `sample_id`, `arm`, `mode=calibrated|direct`
  - `POST /api/explain` — GNNExplainer attribution
  - `GET /api/block/{scan_id}/{node_id}` — lazy per-block disassembly/attention
- `src/web/pipeline.py`: pre-screen → cached/live CFG → PCC + SVD → GNN → triage.
- `src/web/bundle.py`: loads the 3-seed ensemble, temperature scalers, SVD components, thresholds,
  toolchain routing.
- `src/web/specialists.py`: offline v7 specialist wrappers (not routed in deployed pipeline).
- Security/safety: static only, no execution, upload cap 50 MB, raw PE cap 15 MB, memory cap,
  subprocess timeout, pickle-free SVD loading.
- Demo samples in `manual_testing/`: benign x86/x64 score BENIGN; malware samples score MALWARE or
  REVIEW (see `manual_testing/MANIFEST.md`).

---

## 10. v6 and v7 prototypes in one minute

- **v6.0.0 hybrid:** 3-hop GNN + 91D pure-graph GBDT (439.5 KB, 0.0115 ms/graph, fits in ~1 s).
  OOF AUC 0.9376 → 0.9412; x64 AUC 0.9004 → 0.9066; x64 cross-fit coverage 20.54% → 38.13%.
  Still misses the 40% gate; not deployed.
- **Capstone CFG extractor (`src/cfg/capstone_cfg.py`)**: fast static disassembler, recovers
  30/30 angr timeouts in median 3.49 s (max 5.98 s). Requires uniform full-corpus v7 re-extraction;
  never mix with angr-trained inputs.
- **.NET CIL specialist (`src/cfg/dotnet_cil.py`, `models_v7_proto/dotnet_v7_1/`)**: pure-Python
  ECMA-335 CIL CFG extractor; hybrid GNN + trees; 5-fold CV AUC 0.9803; sealed blind hf26 n=56 AUC
  0.9893, BAcc 94.19%, coverage 78.57%, AccFPR 0.0%, AccTPR 96.88%; 916.7 KB, 0.39 ms/graph.
  Caveat: n_ben=13 in blind; re-used 66-sample set and 75-benign set disclosed.
- **.DLL specialist (`src/cfg/dll_extractor.py`, `models_v7_proto/dll_v7/`)**: export-seeded
  Capstone CFG; `rf_91d`; CV AUC 0.9681 (x86-only 0.9629); blind Dike DLLs 820/820 x86 caught,
  0/3 x64 → **x86 only, x64 DLLs go to REVIEW**; 444.1 KB, 0.61 ms/graph.

---

## 11. Limitations and required disclosures (HIGH-YIELD FOR VIVA)

1. **Not an antivirus** — research prototype, assistive signal only.
2. **Narrow deployed scope** — native unpacked x86/x64 EXE only; everything else abstains.
3. **x64 weakness** — deployed x64 coverage 20.46% with wide CIs; v6 38.13% below 40% gate.
4. **REVIEW-heavy** — strict calibration sends most uncertain/unseen-2026 malware to REVIEW.
5. **Confounds** — source/era/toolchain correlate with labels; benign-only expansion was withdrawn
   because it worsened the confound (MV-v3 rule).
6. **Non-blind dev sets** — `holdout_*` and `sealed_*` were scored repeatedly; never call them blind.
   `external_test_v6` was scored once and is the real single-shot set.
7. **Small samples** — hf26 blind n=56 (13 benign); .DLL benign holdout had only resource-only DLLs
   (0-node CFG, no code); 66-sample .NET draw and 75-benign set are re-used.
8. **Timeout bias** — >3 MB binaries and Go/Rust/Delphi time out at 85–94%; Capstone is the remedy
   but requires uniform re-extraction.
9. **PCC is lossy** — 10.71% 3-way disagreement, measured tradeoff.
10. **v7 not wired** — v7.1 .NET, v7 .DLL, v6 hybrid are offline prototypes.
11. **PACKED gate** — Candidate A (exec_only) validated but adjusted after observing Dike, not
    deployed; only 7 newly admitted files.
12. **GNNExplainer** — faithfulness is modest/positive (Δ≈0.03–0.06), not strong causal proof.

---

## 12. Future work (what you say at the end)

- Collect matched non-CobaltStrike x64 and MinGW/Go/Rust malware + matched benign to fix x64 and
  toolchain imbalance (blocked on new MalwareBazaar key + explicit "go").
- Uniform v7 Capstone re-extraction of the full corpus → fast, timeout-free training data.
- Wire v6 hybrid / v7.1 .NET / v7 .DLL into the web pipeline with per-track format gating and
  calibrated thresholds (this also cuts REVIEW via correct specialist routing).
- Collect x64 `.DLL` malware and code-bearing benign DLLs.
- Larger non-TU-Delft blind 2026 test set.
- Real-time/streaming extraction and ONNX/quantised deployment for laptops.
- Improve explainability (better faithfulness protocol).

---

## 13. Mini glossary

| Term | Meaning |
|---|---|
| CFG | Control-Flow Graph: nodes = basic blocks, edges = jumps/branches |
| Basic block | Straight-line instruction sequence with one entry/exit |
| PCC | Pseudo-Complete Component compression (graph reduction) |
| SVD | Singular Value Decomposition; compresses instruction-token features to 32 dims |
| GraphSAGE | Graph sample-and-aggregate GNN; message passing over neighbours |
| GraphNorm | Normalisation per graph, stabilises variable-size graphs |
| Residual / skip | `out = f(x) + x`; helps deep GNN training |
| delta_z | `logit_malware - logit_benign`; the model's raw margin |
| TemperatureScaler | Post-hoc calibration scaling logits by learned temperature |
| 3-zone triage | BENIGN / REVIEW / MALWARE based on delta_z cutoffs |
| Abstention | Formal "cannot judge" output for unsupported/invalid inputs |
| OOF | Out-of-fold predictions from cross-validation |
| Coverage | Fraction of samples receiving a non-REVIEW verdict |
| AccFPR / AccTPR | FPR / TPR measured only on accepted (non-REVIEW) samples |
| GNNExplainer | Attribution method highlighting important edges/features |
| LOFO | Leave-one-family-out evaluation (unseen-family generalisation) |
| Confound | Spurious correlation (e.g., extraction setting or compiler) aligned with labels |
| Capstone | Lightweight disassembly framework used by the v7 fast extractor |
| CIL | Common Intermediate Language (.NET bytecode) |
| angr CFGFast | Static CFG recovery engine used for v5/v6 |
