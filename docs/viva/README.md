# GraphShield — Viva & Teammate Learning Pack

This folder is everything you need to understand, explain, demo, and defend the project.

## Read in this order

| # | File | Who it's for | Time |
|---|---|---|---|
| 1 | [01_ONE_PAGE_CHEATSHEET.md](01_ONE_PAGE_CHEATSHEET.md) | Everyone (print it) | 10 min |
| 2 | [02_VIVA_STUDY_GUIDE.md](02_VIVA_STUDY_GUIDE.md) | You + teammates (main learning doc) | 60–90 min |
| 3 | [03_TEAMMATE_ONBOARDING.md](03_TEAMMATE_ONBOARDING.md) | Teammates who know nothing yet | 30 min |
| 4 | [04_VIVA_QA_BANK.md](04_VIVA_QA_BANK.md) | Everyone (practice out loud) | 60 min |
| 5 | [05_DEMO_AND_VIDEO_SCRIPT.md](05_DEMO_AND_VIDEO_SCRIPT.md) | Demo person + anyone recording a video | 30 min |
| 6 | [06_SLIDES_OUTLINE.md](06_SLIDES_OUTLINE.md) | Presenter | 20 min |
| 7 | [slides.html](slides.html) | Presenter (open in browser, ← → to navigate) | — |
| 8 | [07_ONLINE_LEARNING_RESOURCES.md](07_ONLINE_LEARNING_RESOURCES.md) | External videos/docs for every technology used | — |
| 9 | [GraphShield_Online_Learning_Resources.docx](GraphShield_Online_Learning_Resources.docx) | Same external links as a Word document (clickable) | — |

## Study plans

### If you have 3 days (recommended)
- **Day 1:** Read `01` + `02` fully. Open `slides.html` and click through it. Run the web app and score 2 demo samples (see `05`).
- **Day 2:** Read `04_VIVA_QA_BANK.md` and answer each question **out loud** without looking. Mark the ones you fumble. Teammates read `03` and pick their topic ownership.
- **Day 3:** Do 2 mock vivas with teammates (one asks, one answers, one checks the cheat sheet). Record a 5-minute demo using the script in `05`. Re-read the "Limitations / Required Disclosures" section of `02` — that is where most marks are won or lost.

### If you have 1 day
- Morning: `01` → `02` → `slides.html`.
- Afternoon: `04` Q&A out loud + run the demo once.
- Evening: `03` for teammates, mock viva, record a 3-minute video.

### If you have 1 hour
- Read `01` and `03`, skim the "Top 15 viva questions" at the top of `04`, run the demo once.

## The 30-second pitch (memorise this)

> GraphShield is a static malware detector for Windows PE executables. It does not run the file.
> It extracts the Control-Flow Graph, compresses it with PCC graph reduction, turns every basic block
> into a 44-dimensional pure-graph feature, and classifies the graph with a lightweight 3-seed
> GraphSAGE ensemble (about 43k parameters). Instead of forcing a binary answer, it uses calibrated
> thresholds to output **BENIGN / REVIEW / MALWARE**, and it abstains cleanly on unsupported inputs
> like .NET, DLLs, packed files, or extraction timeouts. The deployed v5.1.0 model reaches 0.93 OOF
> ROC-AUC, 0.993 AUC on DikeDataset, and runs on CPU in about 30 ms per graph after extraction.

## Suggested teammate ownership (4 people)

| Teammate | Owns | Key files / docs |
|---|---|---|
| **A — Problem & Pipeline** | Why CFG, static analysis, extraction, PCC reduction, pre-screen/abstention | `src/cfg/`, `src/models/abstention.py`, `02` sections 1–3 |
| **B — Model & Features** | 44-dim features, `ImprovedGraphShield`, training, augmentations, calibration math | `src/features/`, `src/models/improved_graphsage.py`, `02` sections 4–6 |
| **C — Data & Evaluation** | Datasets, splits, metrics, v2→v7 progression, confounds, CIs, external tests | `data_v3/manifests/`, `outputs_v5/`, `outputs_v6/`, `02` sections 7–9 |
| **D — Demo & Future Work** | Web app, 3-zone UI, v6/v7 prototypes, limitations, future work | `src/web/`, `05`, `02` sections 10–12 |

If you have 3 teammates, merge A + D. If you are solo, you own everything — use the 3-day plan.

## One rule for the viva

**Never overclaim.** Say what was measured, on how many samples, and what the limits are.
The project has very strong evidence and very honest limitations. Examiners reward that.
