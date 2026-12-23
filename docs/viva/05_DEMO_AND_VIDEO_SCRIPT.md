# Demo Runbook + Video Recording Scripts

Two things in this file:
1. **Live demo** — exact commands and what to click/show.
2. **Video scripts** — ready-to-read narration for recording short learning videos (phone/OBS/PowerPoint).
   You can record these yourself in ~30 minutes. Teammates can watch them to learn the project.

---

## Part 1 — Live Demo Runbook (5 minutes)

### Before the viva (do once)
```powershell
cd "C:\Users\SOORYA\projects\major project\malware"
.venv\Scripts\Activate.ps1
python -m uvicorn src.web.app:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000` and check `http://127.0.0.1:8000/api/health` returns OK.
Test one benign and one malware sample. Keep the terminal visible in case of errors.

### Demo samples and expected verdicts (`manual_testing/MANIFEST.md`)
| File | Expected | Notes |
|---|---|---|
| `manual_testing/benign/benign_win_x86_1_7ea7a99d.exe` | **BENIGN** | Δz ≈ -4.70 |
| `manual_testing/benign/benign_win_x64_1_8611fe60.exe` | **BENIGN** | x64, Δz ≈ -4.53 |
| `manual_testing/malware/malware_fareit_x86_a474534b.bin` | **MALWARE** | Δz ≈ +4.37 |
| `manual_testing/malware/malware_sality_x86_21f1b991.bin` | **MALWARE** | Δz ≈ +4.65 |
| `manual_testing/malware/review_hantaner_x86_ef1503f0.bin` | **REVIEW** | Δz ≈ +1.45 (between cutoffs) |
| `manual_testing/malware/review_mirai_x64_ea04ba91.bin` | **REVIEW** | x64, Δz ≈ -0.52 |

Optional: upload a non-PE or a `.NET` file to show **ABSTAIN** with a clear reason — this
demonstrates abstention is a feature.

### What to show and say (in order)
1. **Home page** — "This is the FastAPI web demo for the deployed v5.1.0 bundle."
2. **Upload benign sample** — wait ~5–12 s. Point out: verdict `BENIGN`, `delta_z`, probabilities,
   CFG visualization, node/edge counts, confidence.
3. **Upload malware sample** — verdict `MALWARE`, `delta_z` positive, graph visualization.
4. **Upload the REVIEW sample** — "Notice it says REVIEW, not BENIGN or MALWARE. The score sits
   between the calibrated thresholds. This is the abstention/3-zone design: uncertain cases go to a
   human instead of being forced into a wrong verdict."
5. **Explain button** — show GNNExplainer attribution / per-block attention (if available in UI).
6. **Direct mode toggle** — "The UI also has a direct binary mode (`delta_z >= 0`) for comparison;
   the API default is calibrated 3-zone."
7. **Close** — "The model is 43k parameters, runs on CPU in ~30 ms after extraction. v6 and v7
   prototypes improve x64 and add .NET/.DLL specialists but are not wired in yet."

### Common demo failures
- **Server not starting:** wrong venv or port busy. Try `--port 8001`.
- **Scan takes long:** live angr extraction on unseen sample; wait up to 120 s. Use cached samples.
- **ABSTAIN on a valid exe:** could be `.NET`/DLL/packed or timeout — read the reason shown; that's
  expected behavior.
- **Blank page:** hard refresh (Ctrl+F5); check browser console and server terminal.

---

## Part 2 — Video Series for Learning (5 short videos, ~15 min total)

Record with **OBS Studio** (free), **Windows Game Bar (Win+G)**, or PowerPoint/Canva screen
recording. Show `docs/viva/slides.html` in a browser (arrow keys navigate) while narrating, then cut
to the live demo. Speak slowly; 120–150 words per minute.

### Video 1 — "GraphShield in 3 minutes" (big picture)
**Show:** slides 1–4 of `slides.html`.
**Narration:**
> "GraphShield is a static malware detector for Windows executable files. We never run the file.
> Instead, we extract its Control-Flow Graph — a flowchart where nodes are blocks of instructions
> and edges are jumps. Malware has characteristic flowchart shapes, so a small Graph Neural Network
> can classify the graph. The model is tiny: about 43 thousand parameters, under 175 kilobytes, and
> runs on CPU in about 30 milliseconds per graph. The key design choice is that it doesn't force a
> yes/no answer. It outputs BENIGN, REVIEW, or MALWARE using calibrated thresholds, and it formally
> abstains on inputs it wasn't trained for, like .NET files, DLLs, packed files, or timeouts. The
> deployed v5.1.0 model gets 0.93 ROC-AUC on cross-validation and 0.993 AUC on the public DikeDataset.
> That's the project in three minutes."

### Video 2 — "Pipeline, extraction and graph reduction" (3 min)
**Show:** slide 5–6 + architecture diagram in README.
**Narration:**
> "The pipeline has six stages. First, a PE pre-screen using pefile rejects unsupported inputs — .NET,
> DLLs, installers, packed files — with an explicit abstention reason. Second, angr CFGFast extracts
> the CFG with fixed settings and fixed timeouts, 60 seconds for x86 and 120 for x64. Third, PCC
> graph reduction merges near-complete components, cutting inference latency by about 38 percent —
> from 55 to 34 milliseconds — with almost no AUC change; it is lossy, with about 11 percent verdict
> disagreement, which we report. Fourth, every node gets 44 features: 12 structural and 32 SVD
> features from instruction tokens. Fifth, the ImprovedGraphShield GNN classifies the graph using a
> 3-seed ensemble with temperature scaling. Sixth, a calibrated three-zone triage maps delta-z —
> the malware-minus-benign logit margin — to BENIGN, REVIEW, or MALWARE. A crucial rule is Ground
> Rule 4: the model never sees PE headers, imports, entropy, or compiler tags. Those are only used
> for pre-screening and routing."

### Video 3 — "Model, features and calibration" (3 min)
**Show:** slides 7–9.
**Narration:**
> "The model is ImprovedGraphShield. It projects 44 features to 64 dimensions, then passes them
> through three residual GraphSAGE blocks with GraphNorm and skip connections. The readout combines
> three pooling heads: attention, mean, and a size-invariant max pool. That last one removes a
> graph-size shortcut we discovered, where the model correlated with file size at minus 0.49; after
> the fix it was statistically zero. The classifier head is a small MLP. We train three seeds across
> five group-disjoint folds with DropEdge and feature jitter augmentations, then calibrate each seed
> with a temperature scaler. The final score delta-z is the average margin across seeds. Thresholds
> are chosen only on out-of-fold predictions, maximising coverage subject to accepted FPR at most
> 2 percent and accepted TPR at least 95 percent. On x64 we also require seed agreement below 2.5.
> On x86 that gives 72 percent coverage at 1.6 percent FPR; on x64 only 20.5 percent coverage — that
> is the main limitation and the motivation for v6 and v7."

### Video 4 — "Results, confounds and honesty" (3 min)
**Show:** slides 10–12 + `outputs_v5/figures/fig1..fig6.png`.
**Narration:**
> "The most important story in this thesis is the v2 extraction confound. We discovered that 595
> malware graphs were extracted with different angr settings from the benign graphs, so the model
> could have learned the extraction setting instead of malware. A mirror counterfactual — 100 benign
> files re-extracted with the malware setting — shifted scores by plus 8.9 logits and flipped 74 of
> them to MALWARE. We retrained v3 from scratch with uniform extraction, then iterated v4 and v5 to
> add older-linker benign software and non-CobaltStrike x64 malware. The deployed v5.1.0 gets 0.93
> OOF AUC, 0.993 on DikeDataset, and 0.9906 on a blind 2026 TU Delft native set — but on that blind
> set about 90 percent of malware lands in REVIEW because our calibrated cutoffs are strict. We
> report that openly. We also disclose that holdout and sealed sets were reused and are not blind,
> that external_test_v6 is our true single-shot set, and that x64 coverage and toolchain confounds
> remain limitations. Version 6, our hybrid GNN plus 91-dimensional GBDT, reaches 0.9412 AUC and
> 38.1 percent x64 coverage — just under our 40 percent promotion gate — so it is not deployed.
> Version 7 adds a fast Capstone extractor, a .NET CIL specialist with 0.989 blind AUC, and an
> x86-only DLL specialist."

### Video 5 — "Live demo" (2 min)
**Show:** the running web app.
**Narration:**
> "Here's the live demo. I start the FastAPI app locally. I upload a benign sample — the pipeline
> extracts the CFG, reduces it, runs the 3-seed GNN, and returns BENIGN with a negative delta-z and
> the graph visualization. Now a malware sample — it returns MALWARE with a positive margin. And
> here's a REVIEW case: the score falls between the calibrated thresholds, so the system asks for
> human review rather than guessing. The Direct Model toggle shows the binary delta-z at zero
> decision for comparison. Everything is static — files are never executed. The model runs on CPU
> in about 30 milliseconds after extraction, and the whole thing is a research prototype, not an
> antivirus."

### Recording tips
- 1080p, 30 fps; hide notifications (Focus Assist / Do Not Disturb).
- Do one test recording of 30 s to check mic volume.
- If you fumble, pause and restart the sentence — easier to cut.
- Keep the video short; one idea per video.
- Add captions or a one-line title card using your editor.
- Share the videos with teammates the day before the mock viva.

---

## Part 3 — 8-Minute Viva Presentation Script (if you present live)

1. **Hook (30 s):** "We detect Windows malware without running it, by looking at the shape of its
   control-flow graph, and we abstain when unsure."
2. **Problem (45 s):** signatures/heuristics fail; CFG is behavioural; GraphShield is lightweight.
3. **Pipeline (1.5 min):** six stages + Ground Rule 4 + abstention.
4. **Model (1 min):** residual GraphSAGE, 3-head readout, size-invariant pooling, 3 seeds,
   calibration, 43k params.
5. **Evidence (1.5 min):** OOF 0.93, Dike 0.993, blind 2026 0.99, coverage/REVIEW tradeoff.
6. **Confound story (1 min):** v2 extraction confound → uniform v3 → v4/v5 improvements.
7. **v6/v7 roadmap (1 min):** hybrid 0.9412 / 38% x64, Capstone 3.5 s, .NET 0.989, DLL x86-only.
8. **Limitations + future work (1 min):** x64, REVIEW, confounds, non-blind sets, matched data plan.
9. **Demo (1–2 min):** benign, malware, review sample.
