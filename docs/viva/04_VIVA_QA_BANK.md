# GraphShield — Viva Question & Answer Bank

> Practise **out loud**. Cover the answer, say it in your own words, then check.
> Answers are short on purpose — in a viva you give the headline first, then details if asked.

---

## Top 15 most likely questions

**Q1. What is your project in one sentence?**
A static, graph-based malware detector for native Windows x86/x64 PEs that classifies Control-Flow
Graphs with a lightweight GraphSAGE ensemble and uses calibrated 3-zone abstention (BENIGN / REVIEW
/ MALWARE) instead of forcing binary verdicts.

**Q2. Why Control-Flow Graphs instead of bytes/imports?**
Byte signatures and imports are easy to change or fake; CFG structure reflects actual program
behaviour (loops, branches, call flow) and survives many mutations. It is also pure graph structure,
so we avoid shortcut features like compiler or section entropy.

**Q3. Why not just use an antivirus / dynamic sandbox?**
Antivirus is signature-based and opaque; dynamic sandboxes are slow, need execution (unsafe), and
are evaded by anti-VM checks. We do static analysis only — safer and faster on a normal CPU.

**Q4. What is the pipeline?**
Pre-screen (abstain on .NET/DLL/packed/non-PE) → angr CFGFast (60 s/120 s timeouts) → PCC graph
reduction → 44-dim node features (12 structural + 32 SVD) → 3-seed ImprovedGraphShield ensemble +
temperature scaling → 3-zone triage on `delta_z`.

**Q5. What is `delta_z` and how do the 3 zones work?**
`delta_z = logit_malware − logit_benign`. Below `low` = BENIGN, between `low` and `high` = REVIEW,
above `high` = MALWARE. Deployed thresholds: x86 `[-1.3534, +3.3894]`, x64 `[-3.0552, +2.9423]`
with `seed_spread < 2.5` required; toolchain-routed benigns go to REVIEW.

**Q6. How good is the deployed model?**
v5.1.0: 3-seed OOF ROC-AUC 0.9300 ± 0.0022, accuracy 84.85% ± 0.50%, BAcc 84.64%. Cross-fitted
3-zone: x86 72.02% coverage / 1.58% AccFPR / 95.48% AccTPR; x64 20.46% coverage / 1.63% AccFPR /
95.70% AccTPR (wide CIs). DikeDataset AUC 0.9931.

**Q7. Why is the model lightweight enough for a laptop?**
43,331 parameters, <175 KB per checkpoint, ~30 ms CPU inference per graph; the v6 GBDT add-on is
~440 KB and 0.0115 ms/graph. The slow part is CFG extraction, which is why v7 uses a Capstone
extractor (median 3.49 s vs angr timeouts).

**Q8. Does graph reduction (PCC) work?**
Yes: -37.9% median inference latency (55.64 → 34.54 ms) with AUC unchanged/slightly better
(0.9860 → 0.9911) on n=56 paired; -8.72% nodes on v5_cv. It is lossy: 10.71% 3-way verdict
disagreement, which we report honestly.

**Q9. Why is REVIEW so high / how do you reduce it?**
REVIEW is the safe middle zone: anything between cutoffs is uncertain. On the blind 2026 native set
~89–91% of malware went to REVIEW under strict calibration. You can reduce REVIEW by loosening
thresholds (but FPR rises) or by improving the model/data (x64 coverage, matched toolchains,
specialist routing). We chose honesty over forcing verdicts.

**Q10. What was the biggest problem you found?**
The v2 extraction confound: 595 malware CFGs used `normalize=False` while benign used
`normalize=True`, so the model could learn the extraction setting. We proved it with a 100-file
mirror counterfactual (+8.90 mean logit shift, 74 BENIGN→MALWARE) and retrained v3 from scratch
with uniform extraction.

**Q11. What is Ground Rule 4?**
No raw-PE features as model inputs — headers, imports, entropy, Rich Header, toolchain tags are
INFO/routing/abstention only. The model only sees graph structure/features, preventing shortcut
learning.

**Q12. What is the difference between v5, v6, v7?**
v5.1.0 is the deployed native-PE ensemble. v6.0.0 is an offline hybrid (3-hop GNN + 91D pure-graph
GBDT) with better x64 AUC/coverage (38.13%, below the 40% gate). v7/v7.1 are offline specialists:
fast Capstone extractor, .NET CIL (blind AUC 0.9893), .DLL x86-only (CV AUC 0.9681).

**Q13. Why are v6 and v7 not deployed?**
v6 misses the pre-registered promotion gate: x64 cross-fit coverage 38.13% < 40%. v7 needs uniform
full-corpus re-extraction and pipeline routing. We keep the deployed bundle frozen and versioned
rather than silently changing it.

**Q14. What are the main limitations?**
Not an antivirus; narrow deployed scope (native unpacked x86/x64 EXE only); x64 weak; REVIEW-heavy;
data source/era/toolchain confounds; reused holdouts are not blind; small blind samples (hf26
n_ben=13); >3 MB timeout bias; PCC lossy; v7 not wired.

**Q15. What would you do next?**
Collect matched non-CobaltStrike x64 and MinGW/Go/Rust malware + matched benign; uniform Capstone
v7 re-extraction; wire v6/v7 specialists with format gating; collect x64 DLL malware; larger
non-TU-Delft blind test; ONNX/quantised deployment.

---

## A. Basics & motivation

**A1. What does "static analysis" mean?**
Analysing a file without executing it. We only parse and disassemble the PE, never run the sample.

**A2. What is a PE?**
Portable Executable — the Windows binary format for `.exe`/`.dll`. We only support native
(unmanaged) x86/x64 EXEs in the deployed pipeline.

**A3. What is a basic block?**
A straight-line sequence of instructions with a single entry and single exit; nodes of the CFG.

**A4. What is a Control-Flow Graph?**
A directed graph where nodes are basic blocks and edges are possible control transfers (jumps,
branches, calls/returns).

**A5. What malware families are in the data?**
Multiple Windows families across versions, e.g. CobaltStrike (kept as a zero-shot family in Fold 2),
Sality, Fareit, Mirai, Zeroaccess, Mediyes, etc., plus many MalwareBazaar families. Data spans
v5/v6/v7 manifests.

**A6. Why is CFG a good signal for malware?**
Malicious behaviour requires loops/branches/communication logic; structural patterns persist under
byte-level obfuscation better than hashes/strings.

**A7. Why not images of binaries (like Malware-as-Image)?**
Images are high-dimensional, easy to perturb, and lack behavioural structure. CFG captures program
logic directly and is smaller.

**A8. What is the threat model / scope?**
Static detection of native unpacked x86/x64 PE EXEs; not packed binaries, not .NET, not DLLs in the
deployed path. Verdicts are assistive, not sole security decisions.

**A9. Why "GraphShield"?**
It shields binaries by classifying their control-flow graph structure, with abstention as a shield
against overconfident wrong verdicts.

**A10. What does the project add over a standard GNN classifier?**
Forensic confound discovery and uniform extraction, calibrated 3-zone abstention with cross-fitted
thresholds and cluster CIs, graph-size shortcut mitigation, seed-spread uncertainty gating, and
multi-track v7 prototypes (Capstone/.NET/.DLL).

---

## B. Extraction, PCC, features

**B1. Why angr?**
It is a mature static binary analysis framework that builds CFGFast with configurable normalization
and indirect-jump resolution; we pin `angr==9.2.213` and `capstone==5.0.6` for determinism.

**B2. What CFGFast settings are used?**
`normalize=True, data_references=True, resolve_indirect_jumps=True`, x86 timeout 60 s, x64 120 s,
run in a memory-capped subprocess. Frozen (Ground Rule 5).

**B3. What happens on timeout or crash?**
The pipeline abstains with `EXTRACTION_TIMEOUT` / `ANGR_CRASH`, rather than feeding an incomplete
graph to the model.

**B4. What is PCC reduction?**
Pseudo-Complete Component compression: groups of nodes that form near-complete subgraphs are merged,
shrinking nodes/edges while preserving overall structure.

**B5. Why reduce graphs at all?**
Large graphs are slow and dilute signals; PCC cuts latency ~38% and slightly improves AUC on our
paired test.

**B6. Is PCC lossless?**
No. We measured 10.71% 3-way verdict disagreement on the paired subset; it is a speed/accuracy
tradeoff, and we disclose it.

**B7. What are the 44 node features?**
12 structural/topological features (degree etc.) + 32 SVD components of hashed instruction-token
features (text/mnemonic/operand information compressed via SVD fitted on training folds).

**B8. Why SVD instead of raw tokens?**
Raw token vocabulary is huge and sparse; SVD gives a compact, dense 32-dim representation and is
saved pickle-free (`.npz`) for safe loading.

**B9. Where is the SVD fitted?**
Per fold on training data only (fold-only SVD) to avoid leakage; `fitted_svd_32_v5_components.npz`
is the deployed artifact.

**B10. What is the 91D tree feature vector?**
`[log1p(nodes), log1p(edges), edge/node ratio]` + 88D mean/max-pooled node features — pure graph,
used by v6/v7 tree models.

**B11. What is the v7 Capstone extractor?**
`src/cfg/capstone_cfg.py` — a fast static CFG builder using Capstone with `skipdata=True`. It
recovered 30/30 angr timeouts, median 3.49 s, max 5.98 s. It must be trained uniformly with v7
data, never mixed with angr graphs.

**B12. How do you extract .NET and .DLL CFGs?**
`.NET`: pure-Python ECMA-335 CIL CFG (`src/cfg/dotnet_cil.py`). `.DLL`: export-seeded Capstone CFG
(`src/cfg/dll_extractor.py`), x86-only.

---

## C. Model & training

**C1. What is GraphSAGE?**
A GNN layer that aggregates features from a node's neighbours (mean aggregation here) and combines
them with the node's own features to update its embedding.

**C2. Describe ImprovedGraphShield.**
Input projection 44→64 with LayerNorm/ReLU; 3 residual SAGE blocks with GraphNorm and skip
connections; 3-head readout (attention + mean + size-invariant max) = 192 dims; classifier
LayerNorm → Linear(64) → ReLU → Dropout(0.5) → Linear(2). 43,331 parameters.

**C3. Why GraphNorm?**
Graphs vary hugely in size; per-graph normalization stabilises activations and training across
small and large CFGs.

**C4. Why residual connections?**
They ease optimisation of stacked message-passing layers and preserve node signal across hops.

**C5. Why attentional readout?**
It learns to weight security-relevant basic blocks (e.g., malicious loops) more than compiler
boilerplate when forming the graph embedding.

**C6. What is size-invariant max pooling and why?**
Max-pooled activations grow with graph size; we scale by `1/sqrt(ln(N+e))` to remove the graph-size
shortcut. The correlation with graph size dropped from r=-0.4869 (significant) to +0.0391 (p=0.58).

**C7. Why 3 seeds?**
Variance reduction and uncertainty estimation: we average per-seed `delta_z` and use the spread
across seeds as an extra x64 gate (`seed_spread < 2.5`).

**C8. What augmentations are used?**
DropEdge (randomly drop edges), node-feature masking and jitter during training
(`src/data/augmentations.py`).

**C9. What is TemperatureScaler?**
Post-hoc calibration: learns a single temperature to scale logits so probabilities are better
calibrated on validation data. One per seed in the bundle.

**C10. What loss/optimizer/schedule?**
Training script uses gradient accumulation, gradient clipping, and CosineAnnealing LR schedule;
binary classification (2 logits) with class-balanced handling. Check
`scripts/train_graphshield_improved.py` for exact hyperparameters.

**C11. How do you prevent overfitting?**
Dropout 0.5, graph augmentations, 5-fold group-disjoint CV, early stopping/model selection on
validation, small model (43k params), and ensemble averaging.

**C12. Why group-disjoint folds?**
To prevent the same vendor/family appearing in train and test, which would leak family-specific
structure and inflate scores. CobaltStrike is isolated to Fold 2 as zero-shot.

**C13. What is the v6 hybrid?**
A 3-hop GNN combined with a pure-graph 91D GBDT (LightGBM/sklearn-style tree ensemble, ~440 KB,
fits in ~1 s); improves OOF AUC 0.9376 → 0.9412 and x64 coverage 20.54% → 38.13%.

**C14. Why use trees alongside GNN?**
Trees capture global aggregate statistics (size, density, pooled node features) that complement
message passing, cheaply and with different inductive bias.

**C15. What is GNNExplainer used for?**
Post-hoc explanation: finds important edges/node features for a prediction; exposed through
`/api/explain` and per-block attention in the UI. Faithfulness is modest but positive (v5 Δ=+0.0324
n=51; v6 Δ=+0.0624 n=57).

---

## D. Evaluation & statistics

**D1. What is ROC-AUC?**
Probability that a random malware sample is ranked above a random benign sample; threshold-free
measure of ranking quality.

**D2. Why report balanced accuracy too?**
Classes are imbalanced; BAcc averages TPR and TNR, so it isn't inflated by the majority class.

**D3. What is accepted coverage?**
Fraction of scored samples receiving BENIGN or MALWARE (not REVIEW/ABSTAIN). Always report it with
accepted FPR/TPR.

**D4. What is accepted FPR/TPR?**
False-positive / true-positive rate measured only on accepted (non-REVIEW) samples. It answers "how
reliable is the model when it does decide?"

**D5. What is the 3-zone coverage vs overall FPR?**
Accepted FPR counts only decided benigns; overall FPR counts all benigns including those sent to
REVIEW (conservative). Both are reported in the docs.

**D6. What are cluster-bootstrap CIs?**
Resampling by cluster (vendor for benign, family for malware) rather than by sample, because
samples from one vendor/family are correlated. 1,000 resamples, seed 43. Prevents over-narrow CIs.

**D7. Why is the x64 CI wide?**
Small x64 benign/malware counts and cluster concentration; the 95% FPR CI goes up to 4.45%, so we
explicitly say x64 constraints are not met at useful coverage.

**D8. What is the difference between OOF and external evaluation?**
OOF = out-of-fold predictions on the frozen CV split (internal). External = DikeDataset, TU Delft
blind 2026, v6 external_test_v6 — different populations/sources, testing generalization.

**D9. What is single-shot evaluation?**
Weights and thresholds are frozen before scoring a quarantined set, which is scored exactly once.
`external_test_v6` (n=139) is our single-shot set; `hf26_blind_test` (n=56) is the .NET blind set.

**D10. What is the blind 2026 native result?**
n=55 (53 malware, 2 benign): v5.1.0 AUC 0.9906, direct TPR@0.5 75.47%, 0/2 benign FP, calibrated
coverage 9.09%; v6 AUC 1.0000, TPR 81.13%, coverage 10.91%. Most malware lands in REVIEW — ranking
is good, decisive confidence is low.

**D11. What is the DikeDataset result?**
4,062 scored graphs (776 benign, 3,286 malware): v5.1.0 AUC 0.9931, coverage 48.65%, accepted FPR
0.57%; v6 AUC 0.9961, coverage 74.99%, direct FPR 6.57%. Caveats: 0 x64 malware, strong population
shift, only msvc_rich stratum adequately powered (AUC 0.9760).

**D12. What is the v6 benign result?**
234 scored benign CFGs: 2 BENIGN / 229 REVIEW / 3 MALWARE; external_test_v6 62 scored: all 62
REVIEW (0 accepted). Shows calibration conservatism and covariate shift.

**D13. Why is accuracy lower at p=0.5 than AUC suggests?**
Threshold deflation under covariate shift: scores shift on unseen populations; AUC measures ranking
(robust), while a fixed threshold is not. That's why we use calibrated 3-zone and report coverage.

**D14. What is the v2 mirror counterfactual?**
100 benign x86 files re-extracted with the malware extraction setting (`normalize=False`) shifted
mean `delta_z` by +8.90 and flipped 74 BENIGN→MALWARE, proving the extraction confound. Repeating
across v3/v4/v5 showed the shift shrank (+2.85, +3.20, +1.80), confirming progressive mitigation.

**D15. What is LOFO?**
Leave-one-family-out: hold out an entire malware family to test unseen-family generalization.
Improved model boosted Mediyes recall from 0.35%/12.83% to ~68–70% and Zeroaccess to 100%, and
collapsed seed variance.

---

## E. Engineering & web app

**E1. What is the tech stack?**
Python 3.10, PyTorch + PyTorch Geometric, angr/Capstone/pefile, scikit-learn, FastAPI + uvicorn,
vanilla HTML/CSS/JS front end.

**E2. How does the web app work?**
`POST /api/analyze` uploads or selects a sample → `WebAnalysisPipeline` runs pre-screen, cached or
live angr extraction, PCC+SVD, GNN inference, triage → returns verdict, probabilities, `delta_z`,
graph visualization, warnings, review reasons. `/api/explain` and `/api/block/...` provide
explainability.

**E3. How do you keep the demo safe?**
Static analysis only; files never executed; upload size cap 50 MB; raw PE cap 15 MB; subprocess
timeouts and memory caps; pickle-free SVD `.npz`; `.bin` extension used for malware demo samples so
Defender doesn't lock them.

**E4. What is cached vs live extraction?**
Known dataset graphs are loaded from cache; unseen uploads run angr in a subprocess (60/120 s
timeout). A parity audit showed live extraction matches cached logits to ~2.6e-5.

**E5. How is the model bundle versioned?**
`config/webapp_config.json` pins checkpoint paths, scalers, SVD components, thresholds, spread
cutoffs, and screening rules for `v5.1.0`; `threshold_history` records previous versions. The web
app stays on frozen v5.1.0 while v6/v7 live in separate folders.

**E6. What tests exist?**
pytest suite covering model interface, augmentations, extraction parity/recovery, web API,
adversarial and challenger tests, prototype tests (`tests/`). Run `python -m pytest -q`.

**E7. Why not deploy the newest model?**
Scientific discipline: promotion gates are pre-registered (x64 coverage ≥40%, FPR ≤2%, TPR ≥95%);
v6 misses x64 coverage (38.13%), v7 needs uniform re-extraction/routing. We don't silently swap
models based on one good number.

**E8. How would you deploy v7 later?**
Add format gate in pre-screen → route native to Capstone+v6, .NET to v7.1 CIL, .DLL x86 to v7 tree
model, x64 DLL to REVIEW; re-calibrate per-track thresholds on OOF; wire into `specialists.py`;
add tests and parity checks.

**E9. How fast is inference end-to-end?**
Model inference ~30 ms per graph; PCC reduces it ~38%. Extraction dominates: angr 5–12 s typical
demo sample, up to 60/120 s timeouts; Capstone ~3.5 s for large binaries.

**E10. Can it run on a normal laptop?**
Yes — the model is <1 MB and CPU-only; the demo runs locally. The practical bottleneck is CFG
extraction, which v7 Capstone addresses.

---

## F. Limitations, ethics, curveballs

**F1. Why should we trust your results?**
Uniform extraction after discovering the v2 confound; frozen manifests committed before training;
group-disjoint CV; pre-registered thresholds and promotion gates; cluster-bootstrap CIs; single-shot
external sets; disclosed limitations; artifacts committed in `outputs_*`.

**F2. Which results are NOT valid?**
v2 metrics (extraction confound), and any `holdout_*`/`sealed_*` scores presented as blind tests
(they were reused for model selection). `v5.0.0` thresholds fail cross-fit targets.

**F3. Your blind .NET set has only 13 benign — is that enough?**
No; we explicitly caveat it. AUC CI is wide and we also report a 75-benign third-party set (FPR@0
4.0%) and a re-used 66-sample set (AUC 0.9895) with disclosure.

**F4. What about packed malware?**
Deployed v5.1.0 abstains on `PACKED` (section entropy heuristic + UPX detection). Candidate A
(exec_only entropy) was validated on non-Dike sets but adjusted after observing Dike and only 7
newly admitted files — labeled "validated candidate, not deployed". Opt-in `upx -d` exists but is
off by default; live parity corr(Δz)=0.9601 on 92 pairs.

**F5. What about zero-day / unseen families?**
LOFO and external 2026 tests measure this. Ranking is strong (AUC 0.99–1.0) but calibrated
confidence is low → many REVIEW. That is the honest state.

**F6. Can attackers evade it?**
Possibly via packing/obfuscation (which causes abstention), extreme graph sizes, or novel
toolchains. We don't claim robustness to adaptive adversaries; abstention is a safety net, not a
guarantee.

**F7. Why not use transformers / LLMs?**
Graph CFGs are structured and small; a 43k-parameter GNN is lightweight, interpretable, and
CPU-friendly. Larger models would hurt deployability without evidence of need. We do compare
alternatives (GINEConv, TypedMeanSAGE, API features) and rejected them empirically.

**F8. Why did API-semantic features fail?**
The CFG+API arm dropped sealed AUC to 0.9056 (vs 0.9499 for 44-dim CFG), and API-only was 0.6734:
admin/OS benign tools share Win32 API buckets with malware. Rejected on evidence.

**F9. What is the biggest weakness of the thesis?**
Data confounds and x64 coverage: benign and malware differ in source/era/toolchain, x64 has fewer
samples, and the deployed model is conservative (high REVIEW). We quantify these rather than hide
them.

**F10. If you had one more month, what would you do?**
Collect matched x64 + MinGW/Go/Rust malware/benign data, uniform Capstone re-extraction, retrain v6
hybrid to pass the 40% x64 gate, wire v7 specialists, and run a fresh non-TU-Delft blind test.

**F11. What did each team member do?**
Use the ownership table in `README.md` / `03_TEAMMATE_ONBOARDING.md` — but make sure each person
can actually explain their own part and knows the headline numbers.

**F12. Explain the project to a non-technical person.**
"We don't run suspicious programs. We draw their flowchart and a small AI looks at the shape of the
flowchart to decide if it looks like malware. If it's unsure, it says 'needs review' instead of
guessing."

**F13. Why is REVIEW not a failure?**
In security, a false "BENIGN" on malware is costly. A calibrated REVIEW sends uncertain cases to a
human, which is the intended risk-controlled behaviour. Coverage is reported so the tradeoff is
transparent.

**F14. What exactly does the TemperatureScaler change?**
It scales logits by a learned temperature before softmax so probabilities are calibrated; the
ranking (AUC) is unchanged, but confidence values become more trustworthy.

**F15. Why is `seed_spread` only used on x64?**
x64 has fewer samples and higher variance across seeds; gating accepted verdicts on seed agreement
improves reliability (FPR target) at the cost of coverage (20.46%).
