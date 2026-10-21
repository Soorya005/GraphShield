# GraphShield Phase 5 — Colab Training Guide

## What This Is

GraphShield is a research project investigating whether **Protected Chain Compression** of Control Flow Graphs (CFGs) can reduce computational cost while retaining malware classification performance using a GraphSAGE model.

The primary A/B experiment trains **the same GraphSAGE model** on:
- **Arm A**: Original (uncompressed) CFGs
- **Arm B**: Reduced (Protected Chain Compressed) CFGs

The only intended difference is graph structure.

---

## Prerequisites

- A Google account with Google Drive
- Access to [Google Colab](https://colab.research.google.com)
- The prepared feature corpus from this project (`data/processed/features/`)

---

## Step 1 — What to Upload to Google Drive

You need to upload the following from your local machine to Google Drive.

### Required directory structure on Google Drive

Create a folder called `GraphShield` in your Google Drive root:

```
MyDrive/
└── GraphShield/
    ├── features/
    │   ├── original/
    │   │   ├── benign/         <- 965 .npz files
    │   │   └── malware/        <- 7,651 .npz files
    │   └── reduced/
    │       ├── benign/         <- 965 .npz files
    │       └── malware/        <- 7,651 .npz files
    └── outputs/                <- Created automatically by the script
```

### Local path of the feature files

```
C:\Users\SOORYA\projects\major project\malware\data\processed\features\
```

### How to upload

**Option A — Google Drive desktop app (recommended for large datasets):**
1. Install [Google Drive for Desktop](https://www.google.com/drive/download/).
2. Sign in with your Google account.
3. Copy `data/processed/features/` into the synced `My Drive/GraphShield/` folder.
4. Wait for sync to complete (8,616 + 8,616 = 17,232 `.npz` files).

**Option B — Browser upload:**
1. Go to [drive.google.com](https://drive.google.com).
2. Create folder `GraphShield` at the root.
3. Inside it, create folder `features`.
4. Drag-and-drop `features/original/` and `features/reduced/` into it.

> **Important:** Do NOT upload raw PE binaries or original CFG JSON files.
> Only the `.npz` feature files are needed.

### Expected file counts after upload

| Location | Count |
|----------|------:|
| `features/original/benign/` | 965 |
| `features/original/malware/` | 7,651 |
| `features/reduced/benign/` | 965 |
| `features/reduced/malware/` | 7,651 |
| **Total** | **17,232** |

The script will verify these counts before training starts and **STOP** if they are wrong.

---

## Step 2 — Upload the Training Script to Colab

1. Go to [colab.research.google.com](https://colab.research.google.com).
2. Click **File → Upload notebook** (if using `.ipynb`) or just open a new notebook.
3. In a code cell, upload `colab/graphshield_phase5.py`:

```python
from google.colab import files
uploaded = files.upload()   # Select graphshield_phase5.py
```

Then run it:

```python
exec(open("graphshield_phase5.py").read())
```

Alternatively, you can paste the entire contents of `graphshield_phase5.py` directly into a single Colab code cell.

---

## Step 3 — Enable GPU

**This step must be done BEFORE running the script.**

1. In Colab, click **Runtime** in the top menu.
2. Click **Change runtime type**.
3. Under **Hardware accelerator**, select **T4 GPU** (or A100 if available).
4. Click **Save**.

> The script runs on CPU if no GPU is available, but training 50 epochs will be
> significantly slower (hours vs. minutes).

---

## Step 4 — Mount Google Drive

The first section of the script will automatically mount your Google Drive:

```python
from google.colab import drive
drive.mount("/content/drive")
```

When prompted, click the link, sign in with your Google account, and paste the authorization code back into Colab.

---

## Step 5 — Configure the Data Root

At the top of `graphshield_phase5.py`, verify this variable points to your folder:

```python
DATA_ROOT   = "/content/drive/MyDrive/GraphShield"
OUTPUT_ROOT = "/content/drive/MyDrive/GraphShield/outputs"
```

If you used a different folder name on Drive, update `DATA_ROOT` accordingly.

---

## Step 6 — Run the Script

Run the entire script top-to-bottom. It will:

1. Print environment info (Python, PyTorch, PyG, CUDA)
2. Mount Google Drive
3. Count and verify all 17,232 feature files
4. Verify integrity (NaN, Inf, edge bounds, alignment)
5. Create internal 80/20 train/val split (stratified, seed=42)
6. Train Arm A (original CFGs) for up to 50 epochs
7. Select best checkpoint by validation Macro-F1
8. Evaluate Arm A on the official test set (once)
9. Train Arm B (reduced CFGs) for up to 50 epochs
10. Select best checkpoint by validation Macro-F1
11. Evaluate Arm B on the official test set (once)
12. Write final report and metrics CSV

**Expected runtime:** 30–90 minutes on T4 GPU, longer on CPU.

---

## Step 7 — Where Checkpoints Are Saved

Checkpoints are saved to Google Drive automatically:

```
MyDrive/GraphShield/outputs/
├── original_best.pt                        # Best checkpoint for Arm A
├── reduced_best.pt                         # Best checkpoint for Arm B
├── phase5_training_history_original.csv    # Epoch-by-epoch training log (Arm A)
├── phase5_training_history_reduced.csv     # Epoch-by-epoch training log (Arm B)
├── phase5_training_report.txt              # Full text report
└── phase5_metrics.csv                      # Machine-readable results summary
```

---

## Step 8 — Where Results Are Saved

All results are saved to `MyDrive/GraphShield/outputs/`. The most important files are:

| File | Contents |
|------|----------|
| `phase5_training_report.txt` | Full narrative report with all metrics |
| `phase5_metrics.csv` | Machine-readable summary of both arms |
| `phase5_training_history_original.csv` | Per-epoch train/val metrics (Arm A) |
| `phase5_training_history_reduced.csv` | Per-epoch train/val metrics (Arm B) |

---

## Step 9 — How to Download the Final Report

After the script completes, download the report to your local machine:

**Option A — via Colab:**
```python
from google.colab import files
files.download("/content/drive/MyDrive/GraphShield/outputs/phase5_training_report.txt")
files.download("/content/drive/MyDrive/GraphShield/outputs/phase5_metrics.csv")
```

**Option B — via Google Drive:**
Navigate to `MyDrive/GraphShield/outputs/` in [drive.google.com](https://drive.google.com) and download the files directly.

---

## Step 10 — How to Reproduce the Experiment

The experiment is fully reproducible with the following fixed settings:

| Parameter | Value |
|-----------|-------|
| Seed (Python/NumPy/PyTorch) | 42 |
| Internal val split | 80/20 stratified, `random_state=42` |
| Optimizer | Adam |
| Learning rate | 0.001 |
| Weight decay | 1e-4 |
| Batch size | 4 |
| Max epochs | 50 |
| Class weight (benign) | 4.439210 |
| Class weight (malware) | 0.563465 |
| Node cap | NOT APPLIED |
| Checkpoint selection | Best validation Macro-F1 |
| Model architecture | Locked (see script Section 8) |

> Note: Full bit-level reproducibility is not guaranteed on CUDA due to
> non-deterministic CUDA operations in scatter/gather. Results will be
> statistically equivalent across runs.

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `RuntimeError: STOP: Expected 8616 original feature files, found N` | Re-upload the missing `.npz` files to Drive |
| `RuntimeError: STOP: Expected 5842 usable train graphs` | Check the feature files match the ones from local extraction |
| `RuntimeError: Arm alignment FAILED` | Do not mix feature files from different extraction runs |
| `torch_geometric` not found | The script auto-installs it; re-run the cell |
| Drive mount fails | Click the authorization URL and re-enter the code |
| Out of memory (OOM) | Switch to T4 GPU in Runtime -> Change runtime type |

---

## Contact / Reference

Project: GraphShield — Lightweight Explainable Malware Detection  
Method: Protected Chain Compression + GraphSAGE  
Dataset: 8,616 verified static angr CFGs (benign + 5 malware families)  
Features: 44-dimensional node features (12 structural + 32 SVD text)
