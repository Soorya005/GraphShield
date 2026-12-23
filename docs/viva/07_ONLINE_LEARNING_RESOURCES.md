# Online Learning Resources (Videos + Docs) for GraphShield

Curated **internet** resources for every technology used in this project. Links checked Dec 2026.
If a YouTube link ever breaks, search the exact title on YouTube.

> **Best order for you:** Section 1 (project-specific) → Section 2 (GNN) → Section 3 (angr/CFG/malware)
> → Section 4 (calibration/eval/XAI) → Section 5 (web/PyTorch). Don't watch whole courses — use the
> "watch this" list at the end.

---

## 1. Project-specific: GNN + malware CFG (watch first)

| Resource | Type | Why it matters |
|---|---|---|
| [Applying Deep Graph Representation Learning to the Malware Graph — CAMLIS 2019 (Bayan Bruss)](https://www.youtube.com/watch?v=w6MUiZzu2AI) | Talk (32 min) | Closest public talk to your project: graph ML for malware, GNN explainability, and why whole-graph classification can be misleading |
| [CIC-SGG-2024 — Statically Generated Graphs for Malware Analysis (UNB)](https://www.unb.ca/cic/datasets/sgg-dataset-2024.html) | Dataset + paper | CFGs/FCGs generated with **angr** for BODMAS and **DikeDataset** — directly overlaps your extraction + Dike evaluation |
| [A Survey of Explainable Graph Neural Networks for Cyber Malware Analysis (IEEE video)](https://www.computer.org/csdl/video-library/video/1NOhJnXSWSA) | Talk (14 min) | GNN explainability in malware detection — maps to your GNNExplainer + faithfulness section |
| [TUM: Anomaly Detection with Graph Structure (CFG malware detection)](https://www.sec.in.tum.de/i20/research/anomaly-detection-with-graph-structure) | Research page + talks | CFG-based Windows malware detection with GNNs; good related-work framing |
| [DikeDataset](https://github.com/iosifache/DikeDataset) | Dataset | The public dataset used in your external evaluation |
| [TU Delft `Thcrull/win-exe-malware-analysis`](https://github.com/Thcrull/win-exe-malware-analysis) | Dataset | The blind 2026 benchmark source |
| [MalwareBazaar](https://bazaar.abuse.ch/) | Dataset/API | Malware source used for v6/v7 collection |

---

## 2. Graph Neural Networks, GraphSAGE, PyTorch Geometric

### Core theory (watch selectively)
- **Stanford CS224W: Machine Learning with Graphs (Jure Leskovec)** — the gold-standard free course.
  - 2021 full playlist (60 videos): https://www.youtube.com/playlist?list=PLoROMvodv4rPLKxIpqhjhPgdQy7imNkDn
  - 2023 playlist (47 videos): https://www.youtube.com/playlist?list=PLoROMvodv4rOP-ImU-O1rYRg2RFxomvFp
  - **Watch these specific lectures:**
    - Lecture 6.1 — Introduction to Graph Neural Networks
    - Lecture 6.3 — Deep Learning for Graphs (message passing)
    - Lecture 7.2 — A Single Layer of a GNN
    - Lecture 8.2 — Training Graph Neural Networks (losses, batching, training tricks)
    - Lecture 17.2 — GraphSAGE Neighbor Sampling
    - Lecture 16.1 — Limitations of Graph Neural Networks
    - Lecture 16.4 — Robustness of Graph Neural Networks
- [GraphSAGE paper (Hamilton, Ying, Leskovec, 2017)](https://arxiv.org/abs/1706.02216) — read the abstract + Section 3 (the algorithm your model uses)
- [GraphSAGE paper overview video](https://www.youtube.com/watch?v=rGn3bmoxnJU) — quick walkthrough
- [GraphSAGE talk/overview](https://www.youtube.com/watch?v=UoEIX3-VjXQ)

### PyTorch Geometric (the library your code uses)
- [PyG — Introduction by Example (official docs)](https://pytorch-geometric.readthedocs.io/en/latest/get_started/introduction.html) — `Data`, `edge_index`, batching
- [PyG — Colab Notebooks and Video Tutorials (official list)](https://pytorch-geometric.readthedocs.io/en/latest/get_started/colabs.html)
- [Antonio Longa — PyTorch Geometric Tutorial series (YouTube playlist)](https://www.youtube.com/playlist?list=PLGMXrbDNfqTzqxB1IGgimuhtfAhGd8lHF)
  - [Tutorial 1 — Introduction to PyTorch Geometric](https://www.youtube.com/watch?v=JtDgmmQ60x8) (covers GNN layers, GraphSAGE, graph classification)
  - Tutorial 3 — Graph Attention Networks (helps understand attention/readout)
  - Tutorial 15 — Graph pooling (helps understand global pooling / readout)
- [PyG `SAGEConv` docs](https://pytorch-geometric.readthedocs.io/en/latest/generated/torch_geometric.nn.conv.SAGEConv.html)
- [PyG `GraphNorm` docs](https://pytorch-geometric.readthedocs.io/en/latest/generated/torch_geometric.nn.norm.GraphNorm.html)
- [PyG `AttentionalAggregation` docs](https://pytorch-geometric.readthedocs.io/en/latest/generated/torch_geometric.nn.aggr.AttentionalAggregation.html)

### PyTorch / deep learning basics (only if you need a refresher)
- [3Blue1Brown — Neural Networks series](https://www.youtube.com/playlist?list=PLZHQObOWTQDNU6R1_67000Dx_ZCJB-3pi) — intuition for weights, backprop, gradient descent
- [PyTorch official tutorials](https://pytorch.org/tutorials/) — tensors, training loop, `nn.Module`
- [scikit-learn — Gradient Boosting docs](https://scikit-learn.org/stable/modules/ensemble.html#gradient-boosting) — for the v6/v7 91D GBDT add-on
- [StatQuest — Gradient Boost](https://www.youtube.com/watch?v=3CC4N4z3GJc) (search title if link moves)

---

## 3. angr, Control-Flow Graphs, static malware analysis

### angr (your extractor)
- [angr docs — Quickstart / Introduction](https://docs.angr.io/en/latest/quickstart.html)
- [angr docs — Control-Flow Graph Recovery (CFGFast)](https://docs.angr.io/en/latest/analyses/cfg.html) — **read this page**: it explains `normalize`, `resolve_indirect_jumps`, FakeRets, indirect jump resolution (all relevant to your Ground Rule 5)
- [angr docs — Examples](https://docs.angr.io/en/latest/examples.html)
- [OpenSecurityTraining2 — Reverse Engineering 3201: Symbolic Analysis (free course)](https://www.classcentral.com/course/youtube-reverse-engineering-3201-symbolic-analysis-512512) — includes angr + CFG lectures (search the title on YouTube)
- [angr CTF exercises (repo)](https://github.com/jakespringer/angr_ctf) — hands-on practice
- [angr in 60s crash course](https://www.youtube.com/watch?v=6Kd6d0gGlmg) — quick install/overview

### CFG basics
- [Control Flow Graphs: Which Path Does a Conditional Take? (Compilers 11)](https://www.youtube.com/watch?v=L03aTW3EULU)
- [Basic Blocks, Flow Graphs, Next-Use Information](https://www.youtube.com/watch?v=s8r__0Jjj-c)
- [Loops in Flow Graphs (dominators, natural loops)](https://www.youtube.com/watch?v=QeRaUuncFtc)

### Static malware analysis & PE format
- [OpenSecurityTraining2 — Malware Analysis playlist](https://www.youtube.com/playlist?list=PLm9C2igk9FNdo-sDcxyjFC124A4zzXQg0) — classic free malware-analysis lectures
- [Practical Malware Analysis Labs (YouTube playlist)](https://www.youtube.com/playlist?list=PLE6W5AAlPcyA) — chapter-by-chapter labs
- [TekTip Episode 4 — Basic Static Malware Analysis](https://www.youtube.com/watch?v=HMgqRp6r3xU) — hashes, packers, strings, PE basics in ~15 min
- [Malware Analysis Complete Beginner's Guide](https://www.youtube.com/watch?v=u_YdzXC4iBo)
- Book (not video): **Practical Malware Analysis** (Sikorski & Honig) — Chapters 1–3 for static analysis/PE
- [Microsoft PE Format specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [pefile docs](https://pefile.readthedocs.io/) — the Python PE parser used in your pre-screen
- [Capstone engine docs](https://www.capstone-engine.org/lang_python.html) — disassembler used in the v7 fast CFG extractor

---

## 4. Calibration, abstention, evaluation, explainability

### Calibration / uncertainty / abstention (your 3-zone triage)
- [On Calibration of Modern Neural Networks (Guo et al., 2017)](https://arxiv.org/abs/1706.04599) — the Temperature Scaling paper
- [Geoff Pleiss — Calibrating Neural Networks (blog with code)](https://geoffpleiss.com/blog/nn_calibration.html) — clear explanation + reliability diagrams + PyTorch snippet
- [KDD 2020 Hands-On Tutorial — How to Calibrate your Neural Network Classifier](https://www.youtube.com/watch?v=WJ-KYsAqyLA)
- [Calibrating prediction uncertainty (lecture playlist)](https://www.youtube.com/playlist?list=PL9-ncTy2ag0FQ2L4t3Fmzy13Q2mt00u28) — deeper statistical perspective
- Search terms for selective classification/abstention: *"selective classification abstention machine learning"*, *"conformal prediction tutorial"*

### Metrics & statistics
- [StatQuest — ROC and AUC, Clearly Explained!](https://www.youtube.com/watch?v=4jRBRDbJemM)
- [scikit-learn — Cross-validation guide](https://scikit-learn.org/stable/modules/cross_validation.html) — group/disjoint CV concepts
- [scikit-learn — Metrics: ROC-AUC, balanced accuracy, precision/recall](https://scikit-learn.org/stable/modules/model_evaluation.html)
- Search: *"cluster bootstrap confidence interval"* and *"bootstrap confidence interval explained StatQuest"* — for your vendor/family clustered CIs

### GNN explainability (GNNExplainer)
- [GNNExplainer paper (Ying et al., 2019)](https://arxiv.org/abs/1903.03894)
- [PyG docs — Explaining Graph Neural Networks](https://pytorch-geometric.readthedocs.io/en/latest/tutorial/explain.html) — `torch_geometric.explain` + GNNExplainer + faithfulness/unfaithfulness metric (your code uses this family)
- [DeepFindr — Explainable AI / GNN explainability playlist](https://www.youtube.com/playlist?list=PLV8yxwGOxvvovp-j6ztxhF3QcKXT6vORU)

---

## 5. Web app & engineering (FastAPI / uvicorn)

- [FastAPI official Tutorial — User Guide](https://fastapi.tiangolo.com/tutorial/) — **start with "First Steps"**, then Request Body, File Uploads, Dependencies, Response Models
- [FastAPI official docs home](https://fastapi.tiangolo.com/)
- [FastAPI Tutorial — From Beginner to Expert (playlist)](https://www.youtube.com/playlist?list=PL6xV3OpvkyrjKvi2YfQlba93WrGb38c5L)
- [Creating Your First API Step-by-Step — FastAPI Tutorial](https://www.youtube.com/watch?v=QgunAxIreW8)
- Search YouTube: *"FastAPI Tutorial: Full Course for Beginners Corey Schafer"* (new full course)
- [Uvicorn docs](https://www.uvicorn.org/)
- [pytest docs — Get Started](https://docs.pytest.org/en/stable/getting-started.html) — for running your test suite

---

## 6. Suggested watch plan (don't watch everything)

### For you (7 days, ~1–1.5 h/day)
- **Day 1 — Big picture + CFG:** CAMLIS malware-graph talk (32 min) + CFG basics video (15 min) + angr CFG docs page (20 min read)
- **Day 2 — angr + static malware:** angr Quickstart + CFG docs (already read) + TekTip static malware (15 min) + PE format skim
- **Day 3 — GNN theory:** CS224W Lecture 6.1 + 6.3 + 7.2 (≈80 min)
- **Day 4 — GraphSAGE + PyG:** CS224W Lecture 17.2 + GraphSAGE paper §3 + PyG Tutorial 1 (Antonio Longa)
- **Day 5 — Training + calibration:** CS224W Lecture 8.2 + Temperature Scaling paper/Geoff Pleiss blog + KDD calibration tutorial (first 30 min)
- **Day 6 — Evaluation + explainability:** StatQuest ROC/AUC (17 min) + GNNExplainer paper skim + PyG explain docs
- **Day 7 — Web app + review:** FastAPI "First Steps" + file upload tutorial + re-read `02_VIVA_STUDY_GUIDE.md`

### For teammates (3 days, ~45 min/day)
- **Day 1:** TekTip static malware analysis + `03_TEAMMATE_ONBOARDING.md`
- **Day 2:** CAMLIS malware-graph talk + CS224W Lecture 6.1 (GNN intro)
- **Day 3:** PyG Tutorial 1 (first 20 min) + FastAPI First Steps + run the demo once

### Minimum if viva is tomorrow
1. CAMLIS talk (32 min)
2. CS224W Lecture 6.1 (10 min) + 7.2 (first 20 min)
3. StatQuest ROC/AUC (17 min)
4. Geoff Pleiss temperature scaling blog (10 min read)
5. `01_ONE_PAGE_CHEATSHEET.md` + `04_VIVA_QA_BANK.md`

---

## 7. Search keywords for specific doubts

| Doubt | Search |
|---|---|
| "How does GraphSAGE aggregate neighbours?" | `GraphSAGE algorithm explained` |
| "What does GraphNorm do?" | `GraphNorm graph neural network explained` |
| "Why global attention pooling?" | `graph attention pooling readout GNN` |
| "How does angr build CFG?" | `angr CFGFast tutorial` |
| "What is indirect jump resolution?" | `angr resolve_indirect_jumps CFGFast` |
| "How to read PE headers?" | `PE format tutorial portable executable` |
| "What is temperature scaling?" | `temperature scaling calibration neural network` |
| "What is cluster bootstrap?" | `cluster bootstrap confidence interval` |
| "What is GNNExplainer?" | `GNNExplainer explained` |
| "How to build FastAPI file upload?" | `FastAPI UploadFile tutorial` |
