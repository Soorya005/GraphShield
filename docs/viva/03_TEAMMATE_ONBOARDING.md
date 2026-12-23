# Teammate Onboarding (Zero to Demo in 30 Minutes)

> For teammates who have not worked on the project. You do **not** need to understand every
> equation to defend your part. You need: the big picture, your section, the demo, and the
> limitations. Read this, run the demo once, then read your assigned section of
> `02_VIVA_STUDY_GUIDE.md`.

---

## 1. What are we building? (simple version)

Imagine you get a suspicious `.exe`. You don't want to run it (dangerous). So you open it with a
tool that draws its **flowchart** — boxes are "basic blocks" of instructions, arrows are jumps. That
drawing is a **Control-Flow Graph (CFG)**.

Malware has characteristic flowcharts (loops, branches, weird call patterns). We turn the flowchart
into numbers and feed it to a small **Graph Neural Network** that outputs "looks like malware" or
"looks benign". Because no detector is always right, we add three zones:

- **BENIGN** — confident it's clean
- **REVIEW** — uncertain, send to a human analyst
- **MALWARE** — confident it's malicious

Plus **ABSTAIN** when the file is something we don't support (e.g., `.NET`, `.DLL`, packed, timeout).

**Name:** GraphShield. **Type:** static (never runs the file), graph-based, CPU-friendly,
research prototype — not an antivirus.

---

## 2. The pipeline in one picture

```
.exe -> PE pre-screen -> angr CFG -> PCC reduce -> 44 features -> GraphSAGE -> BENIGN/REVIEW/MALWARE
         (reject .NET,   (build graph)  (shrink)    (per node)     (3 seeds)     (3-zone calibrated)
          DLL, packed...)
```

Key fact: **the model only sees the graph** (12 structural + 32 SVD features per node). It never
sees file headers, imports, entropy, or compiler tags. Those are only used before/after the model
for gating and routing. (This is "Ground Rule 4".)

---

## 3. What each number means (don't get lost)

| Number | Meaning |
|---|---|
| **0.9300** | v5.1.0 ROC-AUC on 5-fold OOF (0.5 = random, 1.0 = perfect) |
| **84.85%** | accuracy at direct threshold p=0.5 |
| **0.9931** | ROC-AUC on DikeDataset external evaluation |
| **72.02% / 20.46%** | accepted coverage for x86 / x64 under 3-zone |
| **1.58% / 1.63%** | accepted false-positive rate for x86 / x64 |
| **95.48% / 95.70%** | accepted true-positive rate for x86 / x64 |
| **43,331** | model parameters (~175 KB per checkpoint) |
| **30 ms** | CPU inference per graph (after extraction) |
| **~3.5 s** | Capstone extraction time for previously timed-out binaries |
| **60 s / 120 s** | angr timeout for x86 / x64 |

**Remember:** coverage and error rate always go together. 1% FPR at 20% coverage is not the same as
1% FPR at 90% coverage.

---

## 4. The demo in 5 steps (do this once before the viva)

Open a terminal in the project folder:

```powershell
# 1. Activate the environment
.venv\Scripts\Activate.ps1

# 2. Start the web app
python -m uvicorn src.web.app:app --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000** in your browser.

3. Click a demo sample (or drag a file from `manual_testing/`):
   - `manual_testing/benign/benign_win_x86_1_7ea7a99d.exe` → should show **BENIGN**
   - `manual_testing/malware/malware_fareit_x86_a474534b.bin` → should show **MALWARE**
   - `manual_testing/malware/review_hantaner_x86_ef1503f0.bin` → should show **REVIEW**
4. Point out on screen: verdict, `delta_z`, probabilities, the graph visualization, the review
   reason / warnings, and the **Direct Model** toggle (direct mode uses `delta_z >= 0`, no REVIEW).
5. Explain: "REVIEW is intentional — the model abstains when it is not confident."

**Expected scan time:** ~5–12 seconds per sample on first run (live angr extraction); cached
samples are fast. If the page is blank, wait a few seconds and refresh.

**If something fails:**
- Check the server terminal for errors.
- `curl http://127.0.0.1:8000/api/health` to confirm it is alive.
- Use `manual_testing/` samples, not random files — unsupported formats will correctly show
  `ABSTAIN` (e.g., `.NET` shows `MANAGED_DOTNET`). That is a feature, not a bug — you can demo it.

---

## 5. Who explains what (4-person split)

### Teammate A — Problem, pipeline, extraction, reduction
You explain:
- Why malware detection is hard and why CFG/static analysis is a good idea.
- The 6 pipeline stages, especially pre-screen/abstention and PCC graph reduction.
- The v2 extraction confound story and why v3 was retrained (big credibility point).
- Why PCC is lossy and how we measured it (55.6 → 34.5 ms, 10.7% verdict disagreement).

Practice answer: *"We extract a Control-Flow Graph with angr using fixed settings, reduce it with
PCC, and abstain when the file is unsupported — like .NET or a timeout — because scoring a 2-node
stub would be meaningless."*

### Teammate B — Features, model, training, calibration
You explain:
- The 44 features (12 structural + 32 SVD), Ground Rule 4.
- `ImprovedGraphShield`: residual SAGE blocks + GraphNorm, attentional/mean/size-invariant max
  pooling, 43k params.
- Why size-invariant pooling matters (graph-size shortcut r=-0.56 → 0.039).
- Training: 3 seeds × 5 folds, augmentations, TemperatureScaler, ensemble.
- `delta_z`, 3-zone thresholds, accepted FPR/TPR, coverage, seed-spread gate.

Practice answer: *"The model is deliberately small — 43k parameters. We use three residual GraphSAGE
blocks with GraphNorm and a three-head readout, and we calibrate the ensemble with temperature
scaling and cross-fitted thresholds so we can report FPR and TPR only on samples we actually
accept."*

### Teammate C — Data, experiments, results, confounds
You explain:
- The dataset splits (v5: 3,380 CFGs, 2,841 CV; v6: 3,784 with 139 single-shot external test).
- Version story v2 → v3 → v4 → v5 → v6 → v7.
- Key results table (v5.1.0 OOF, Dike, blind 2026, v6, v7.1 .NET, v7 .DLL).
- Honest limitations: non-blind holdouts, small n, covariate shift, timeout bias.

Practice answer: *"Our main internal number is 0.93 OOF ROC-AUC, but we care more about the
honest evaluation: on external Dike we get 0.993 AUC, and on the blind 2026 set v6 ranks well
(AUC 1.0) yet most malware lands in REVIEW under strict calibration — so we report coverage
separately instead of hiding it."*

### Teammate D — Web app, prototypes, limitations, future work
You explain:
- The FastAPI demo, endpoints, static-only safety, abstention flow.
- v6 hybrid, v7 Capstone extractor, v7.1 .NET specialist, v7 .DLL specialist (offline, not wired).
- Why they are not deployed yet (x64 coverage gate 38.13% < 40%; needs uniform re-extraction).
- Future work and the honest caveats.

Practice answer: *"The live app runs the frozen v5.1.0 bundle. We built v6 and v7 offline: the v6
hybrid reaches 0.94 AUC and 38% x64 coverage, just below our 40% promotion gate, and the v7.1 .NET
specialist gets 0.989 blind AUC. They are not wired in yet because we keep the deployed bundle
frozen and versioned."*

---

## 6. Rules for answering any question

1. **Use the structure:** direct answer → one number/example → one limitation.
2. **Never say "100% accurate" or "works on all malware".**
3. **If you don't know:** *"I don't have that number memorised, but the artifact is in
   outputs_v6/… and the headline is …"* — better than guessing.
4. **Defend the honesty, not the hype:** examiners love that we found our own confound and fixed it.
5. **Keep the scope clear:** native unpacked x86/x64 EXE for deployed; .NET/DLL are prototypes.

---

## 7. Quick file map (where to look if asked "show me")

| Topic | File |
|---|---|
| Web app | `src/web/app.py`, `src/web/pipeline.py`, `src/web/bundle.py` |
| Pre-screen / abstention | `src/models/abstention.py` |
| CFG extraction | `src/cfg/extractor.py`, `src/cfg/capstone_cfg.py`, `src/cfg/dotnet_cil.py`, `src/cfg/dll_extractor.py` |
| Graph reduction | `src/cfg/reducer.py` |
| Features | `src/features/structural_features.py`, `src/features/text_features.py`, `src/features/fit_svd.py` |
| Model | `src/models/improved_graphsage.py` |
| Training | `scripts/train_graphshield_improved.py`, `scripts/train_production_best_model.py` |
| Config/thresholds | `config/webapp_config.json` |
| Results summary | `README.md`, `docs/RESULTS_DRAFT.md`, `docs/HANDOFF.md` |
| Thesis outline/evidence | `docs/THESIS_OUTLINE.md` |
| Figures | `outputs_v5/figures/fig1..fig6.png` |
| Demo samples | `manual_testing/` |
