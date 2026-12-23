# GraphShield — One-Page Cheat Sheet

## What is it?
Static **Control-Flow Graph (CFG)** malware detector for **native x86/x64 Windows PE `.exe`** files.
No execution. Pure-graph features only. Lightweight GraphSAGE ensemble. Calibrated **3-zone** output:
`BENIGN` / `REVIEW` / `MALWARE` + `ABSTAIN` for unsupported inputs.

## Pipeline (memorise the 6 boxes)
```
PE file
  -> 1. Static PE pre-screen (pefile): .NET / DLL / installer / packed / non-PE -> ABSTAIN
  -> 2. angr CFGFast (x86 60s, x64 120s timeout; fixed knobs)
  -> 3. PCC graph reduction (merge pseudo-complete components)
  -> 4. 44-dim node features = 12 structural + 32 SVD instruction-token features
  -> 5. ImprovedGraphShield: 3 residual SAGE blocks (GraphNorm, skip), hidden=64
        readout = attention + mean + size-invariant max -> MLP head
        ensemble of 3 seeds (43,44,45) + TemperatureScaler
  -> 6. 3-zone triage on delta_z = logit_malware - logit_benign
```

## The 3-zone rule (deployed v5.1.0)
- `delta_z < low` -> **BENIGN**
- `low <= delta_z < high` -> **REVIEW**
- `delta_z >= high` -> **MALWARE**
- `x86`: `low = -1.3534`, `high = +3.3894`
- `x64`: `low = -3.0552`, `high = +2.9423`, plus `seed_spread < 2.5`
- Toolchain routing: `gcc_mingw`, `msys2_dll`, `go_buildinfo` benign verdicts -> **REVIEW**
- Direct mode (UI toggle): `delta_z >= 0` -> MALWARE, else BENIGN (no REVIEW)

## Ground Rule 4 (say this if asked about leakage)
PE headers, imports, entropy, Rich Header, toolchain tags are **never model inputs**.
They are used only for pre-screen gating, routing, or abstention. The model sees graph structure only.

## Key numbers (v5.1.0, deployed)
- Model: **43,331 params**, <175 KB weights per checkpoint; ~30 ms median CPU inference
- Dataset: `protocol_splits_v5.csv` = 3,380 uniform CFGs; 2,841 CV (1,672 benign / 1,169 malware)
- 3-seed OOF (`p=0.5`): Acc **84.85% ± 0.50%**, ROC-AUC **0.9300 ± 0.0022**, BAcc 84.64% ± 0.82%
- `x86` AUC 0.9643; `x64` AUC 0.8770 (x64 is the hard part)
- Cross-fitted 3-zone: `x86` cov **72.02%**, AccFPR **1.58%**, AccTPR **95.48%**
- `x64` with spread gate: cov **20.46%**, AccFPR 1.63%, AccTPR 95.70% (wide CIs, misses >=40% gate)
- DikeDataset (4,062 scored): AUC **0.9931**, coverage 48.65% (v5.1.0)
- PCC reduction: median latency **55.64 -> 34.54 ms (-37.9%)**, AUC 0.9860 -> 0.9911 (n=56 paired)
- GNNExplainer faithfulness: v5 k=10 Δ=+0.0324 (n=51), v6 k=20 Δ=+0.0624 (n=57)

## v6 / v7 (offline prototypes, NOT deployed in web)
| Model | What | Headline |
|---|---|---|
| **v6.0.0 Pilot** | 3-hop GNN + 91D pure-graph GBDT hybrid; 3,784 CFGs | 5-fold OOF AUC **0.9412**; Dike AUC 0.9961, cov 74.99%; x64 cov 38.13% (just under 40% gate) |
| **v7 Capstone CFG** | Fast static extractor | Recovers 30/30 angr timeouts, median **3.49 s** (max 5.98 s) |
| **v7.1 .NET CIL** | GNN + 91D trees hybrid, 577 CIL CFGs, 916.7 KB, 0.39 ms/graph | 5-fold CV AUC 0.9803; sealed hf26 blind AUC **0.9893**, cov 78.57%, AccFPR 0.0%, AccTPR 96.88% |
| **v7 .DLL** | `rf_91d` tree ensemble, 444 KB, 0.61 ms/graph | CV AUC 0.9681; blind Dike 820/820 x86 caught, 0/3 x64 -> x86 only |

## Evolution story (the "why" of the thesis)
1. **v2** — Found a fatal **extraction confound**: 595 malware graphs used `normalize=False` while benign used `normalize=True`. Proved with a 100-file mirror counterfactual (+8.90 logit shift). v2 results are diagnostic only.
2. **v3** — Uniform extraction. AUC 0.9647, but high benign FPR on older linkers (`older_or_other` 85.5%).
3. **v4** — Added third-party/older benign. AUC 0.924, older-linker FPR down to 39%.
4. **v5 / v5.1.0** — Added Go/Rust benign and non-CobaltStrike x64 malware; fixed `'Cobalt Strike'` space-variant leakage; cross-fitted calibration -> deployed v5.1.0.
5. **v6** — Pure-graph hybrid (GNN + 91D GBDT) improves x64 AUC 0.877 -> 0.900 and coverage 20.5% -> 38.1%, still under 40% promotion gate.
6. **v7 / v7.1** — Multi-track: fast Capstone CFG, `.NET` CIL specialist, `.DLL` specialist. Trained and evaluated offline; not yet wired into web.

## Top limitations (state these before the examiner does)
- Not an antivirus; research prototype; verdicts are assistive.
- Deployed scope is narrow: native unpacked x86/x64 `.exe` only. `.NET`, `.DLL`, installers, packed, timeouts abstain.
- **x64 coverage is weak** (20.46% deployed, 38.13% v6) and `x64` CIs are wide.
- **~89–91%** of unseen 2026 native malware fall into **REVIEW** under strict calibrated cutoffs (blind TU Delft n=55). High REVIEW = safe but not decisive.
- Data confounds: source/era/toolchain partially correlated with label; `holdout_*` / `sealed_*` were reused and are **not blind tests**; `external_test_v6` (n=139) is the one true single-shot set.
- `hf26_blind_test` has only n_ben=13; `.NET` 66-sample draw and 75-benign set are re-used.
- `.DLL` x64 malware unvalidated -> x64 DLLs routed to REVIEW.
- Extraction timeouts are size-biased: 93.3% of >3 MB benign EXEs time out; Go/Rust/Delphi 85–94% timeout.
- PCC is lossy: 10.71% 3-way verdict disagreement on n=56 paired.
- `v7` prototypes are not yet integrated into the live web pipeline.

## If you blank out, remember these 5 words
**Static → CFG → Reduce → GraphSAGE → 3-zone.**
