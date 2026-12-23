# GraphShield — Slide Deck Outline (14 Slides)

Use with [`slides.html`](slides.html) (open in browser, ← → or click to navigate). Speaker notes are
below each slide. Keep slides visual; say the details.

---

### Slide 1 — Title
**GraphShield: Static CFG Malware Detection with Calibrated Abstention**
Subtitle: Lightweight GraphSAGE ensemble · PCC graph reduction · 3-zone triage
Team names · Guide · Institution · Date
*Notes:* Smile, state the one-line pitch, move on.

### Slide 2 — The Problem
- Signature antivirus: fast, easily evaded.
- Dynamic sandboxes: slow, unsafe, anti-VM evasion.
- Static heuristics: imports/entropy easy to fake.
- **Goal:** detect malware from *program structure*, on a normal laptop, and know when to abstain.
*Notes:* Emphasise "without executing the file".

### Slide 3 — Why Control-Flow Graphs?
- Nodes = basic blocks; edges = jumps/branches.
- Captures actual program logic (loops, branches, call flow).
- Survives byte-level changes better than hashes/strings.
- **Ground Rule 4:** model sees graph only — no headers/imports/entropy/toolchain.
*Notes:* Show a small CFG picture; explain basic block.

### Slide 4 — System Architecture
The 6-stage diagram: Pre-screen → angr CFGFast → PCC → 44-D features → 3-seed ImprovedGraphShield
→ 3-zone triage.
- `BENIGN` / `REVIEW` / `MALWARE` + `ABSTAIN`.
*Notes:* Mention 60s/120s timeouts and abstain on timeout/.NET/DLL/packed.

### Slide 5 — Extraction & Graph Reduction
- angr CFGFast pinned settings (`normalize`, `data_references`, `resolve_indirect_jumps`).
- PCC reduction: **-37.9% latency** (55.6 → 34.5 ms), AUC 0.9860 → 0.9911 (n=56 paired).
- Lossy tradeoff: 10.71% 3-way verdict disagreement.
- v7 Capstone extractor: 30/30 timeout recovery, median **3.49 s**.
*Notes:* This is the "graph reduction works" evidence.

### Slide 6 — Features
- 44-D per node = **12 structural + 32 SVD** instruction-token features.
- SVD fitted per training fold, pickle-free `.npz`.
- v6/v7 tree vector = 91-D pure-graph (`log1p(nodes)`, `log1p(edges)`, ratio + 88-D pooled).
- No PE metadata as model input.
*Notes:* Explain why SVD compresses sparse token features.

### Slide 7 — Model: ImprovedGraphShield
- Input 44→64 → 3 × ResidualSAGEBlock (GraphNorm + skip) → 3-head readout
  (attention + mean + size-invariant max) → MLP head.
- **43,331 parameters**, <175 KB, ~30 ms CPU/graph.
- Size-invariant pooling removed graph-size shortcut: `r = -0.4869 → +0.0391 (p=0.58)`.
*Notes:* Mention LOFO gains: Mediyes recall 0.35%/12.8% → ~68–70%; Zeroaccess → 100%.

### Slide 8 — Training & Calibration
- 3 seeds (43,44,45) × 5-fold group-disjoint CV, DropEdge + feature jitter, CosineAnnealing.
- TemperatureScaler per seed; ensemble mean `delta_z`; x64 `seed_spread < 2.5` gate.
- 3-zone thresholds selected on OOF only: accepted FPR ≤2%, TPR ≥95%, max coverage.
- x86 `[-1.3534, +3.3894]`; x64 `[-3.0552, +2.9423]`; toolchain routing → REVIEW.
*Notes:* Define `delta_z = z_mal − z_ben`; accepted metrics only on decided samples.

### Slide 9 — Dataset & Protocol
- v5 frozen: **3,380 CFGs**, 2,841 CV (1,672 ben / 1,169 mal), 539 quarantined.
- v6 frozen: 3,784 CFGs, 3,106 CV, `external_test_v6` (139) single-shot.
- Cluster-bootstrap CIs (vendor/family), 1,000 resamples.
- Holdouts/sealed are development sets, **not blind**.
*Notes:* Emphasise pre-registration and single-shot rule.

### Slide 10 — Key Results
| Evaluation | Result |
|---|---|
| v5.1.0 3-seed OOF | AUC **0.9300 ± 0.0022**, Acc 84.85% ± 0.50% |
| x86 3-zone | cov **72.02%**, AccFPR 1.58%, AccTPR 95.48% |
| x64 3-zone | cov **20.46%**, AccFPR 1.63%, AccTPR 95.70% (wide CIs) |
| DikeDataset | AUC **0.9931**, cov 48.65% (v5.1.0) |
| Blind TU Delft 2026 native (n=55) | v5.1.0 AUC 0.9906; v6 AUC 1.0000; most mal → REVIEW |
*Notes:* Coverage and error always together; don't hide REVIEW.

### Slide 11 — The Confound Story (why the thesis is rigorous)
- v2: 595 malware graphs `normalize=False` vs benign `normalize=True` → model learned extraction.
- Mirror counterfactual (100 benign): **+8.90** logit shift, 74 BENIGN→MALWARE.
- v3 retrained uniformly; v4 added older/third-party benign; v5 added Go/Rust + non-CS x64 malware.
- Residual shift shrank across v3→v5 (+2.85 → +1.80).
*Notes:* This is the strongest "we did real science" slide.

### Slide 12 — v6 & v7 Roadmap (offline)
- **v6.0.0 hybrid:** 3-hop GNN + 91-D GBDT → OOF AUC **0.9412**, x64 cov **38.13%** (<40% gate → not deployed).
- **Capstone CFG:** median 3.49 s timeout recovery.
- **.NET v7.1:** CV 0.9803; blind hf26 AUC **0.9893**, cov 78.57%, 0% AccFPR; 917 KB.
- **.DLL v7:** CV AUC **0.9681**, x86-only (820/820 x86 caught, 0/3 x64 → x64 REVIEW).
*Notes:* Frozen deployed v5.1.0; promotion gates respected.

### Slide 13 — Limitations & Future Work
- Not an antivirus; narrow deployed scope (native x86/x64 EXE).
- x64 weak; REVIEW-heavy (~89–91% unseen 2026 mal in REVIEW).
- Confounds: source/era/toolchain; non-blind reused sets; small blind samples.
- Timeout bias >3 MB (93.3%); PCC lossy; v7 not wired.
- **Next:** matched x64/MinGW/Go/Rust data, uniform Capstone re-extraction, wire specialists,
  x64 DLL data, larger non-TU-Delft blind test.
*Notes:* Say limitations before examiners ask; shows maturity.

### Slide 14 — Demo & Thank You
- Live demo: BENIGN, MALWARE, REVIEW, abstain.
- Model 43k params · <1 MB · CPU ~30 ms/graph.
- Thank you + questions.
*Notes:* Switch to browser; follow the demo runbook in `05`.
