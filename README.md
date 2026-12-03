# GraphShield: Control-Flow Graph Neural Network Malware Detection & Abstention Engine

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![PyTorch](https://img.shields.io/badge/PyTorch-2.1+-ee4c2c.svg)](https://pytorch.org/)
[![PyTorch Geometric](https://img.shields.io/badge/PyG-2.4+-3C2179.svg)](https://pyg.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

GraphShield is an end-to-end static binary malware classification and selective abstention system. It extracts Control-Flow Graphs (CFGs) from Windows Portable Executables (PE), reduces graph complexity via Pseudo-Complete Component (PCC) graph reduction, and classifies binaries using a GraphSAGE neural network with formal out-of-distribution (OOD) abstention mechanisms.

> **Deployment Notice (`v2` Experimental Status):** The current `v2` model's `MALWARE` verdicts are **experimental** pending `v3` retraining under a single uniform `CFGFast` extraction setting (`v2` cached training graphs mixed `CFGFast` parameter regimes across benign and malware batches). Treat `v2` as a diagnostic baseline demonstrating the confound, not a deployable detector.

---

## Key Highlights & Scientific Audits

- **Leave-One-Family-Out (LOFO) 5-Fold Evaluation:** Evaluated across structurally distinct unseen malware families (Zeroaccess, Locker, Zbot, Mediyes, Winwebsec) with rigorous 95% Wilson score confidence intervals.
- **Benign Architecture Stratification:** Audited across native compilers (GCC, MSVC, Clang) and large-scale utilities (up to 526,000+ basic block nodes).
- **Seed Variance & Stability:** Tested across 5 independent random initialization seeds (`7`, `42`, `99`, `1337`, `2026`) with individual sample flip tracking.
- **Calibrated Abstention Layer:** Formal pre-inference screening that cleanly abstains on non-representable inputs (e.g. pure managed .NET CLR thunks, non-PE formats, or truncated files) rather than emitting arbitrary predictions.
- **Dynamic On-The-Fly Disassembly:** Live `angr CFGFast` integration capable of disassembling raw PE binaries in seconds and scaling up to commercial AAA binaries (526k nodes).

---

## System Architecture

```mermaid
flowchart TD
    A[Target File Upload / Selection] --> B[Static PE Pre-Screening]
    B -->|Non-PE / Source Code| C[ABSTAIN: UNSUPPORTED_FORMAT]
    B -->|Managed .NET CIL| D[ABSTAIN: MANAGED_DOTNET]
    B -->|Native PE x86/x64| E[Control-Flow Graph Acquisition]
    
    E -->|Pre-extracted NPZ| F[Load Cached Graph]
    E -->|Unseen Native PE| G[angr CFGFast Dynamic Disassembly]
    
    F --> H[44-Dimensional Node Feature Encoding]
    G --> H
    
    H --> I[Structural Graph Topology Screener]
    I -->|Nodes > 20,000| J[EXTREME_OOD_GRAPH Advisory Warning]
    I -->|Valid Graph| K[GraphSAGE Neighborhood Message Passing]
    J --> K
    
    K --> L[Classification Softmax & Margin Check]
    L -->|P >= 0.50| M[MALWARE DETECTED]
    L -->|P < 0.50| N[BENIGN SOFTWARE]
```

---

## Benchmark Results

### 1. Leave-One-Family-Out (LOFO) Generalization
| Held-Out Family | Test Samples | Malware Recall [95% CI] | Benign Recall [95% CI] | Test Balanced Accuracy |
| :--- | :---: | :---: | :---: | :---: |
| **Fold 1: Zeroaccess** | 426 | 62.26% [47.89%, 75.21%] | 98.13% [96.14%, 99.11%] | **80.20%** |
| **Fold 2: Locker** | 569 | 71.73% [65.54%, 77.37%] | 99.38% [97.89%, 99.82%] | **85.55%** |
| **Fold 3: Zbot** | 2404 | 95.73% [94.55%, 96.72%] | 97.50% [95.40%, 98.67%] | **96.62%** |
| **Fold 4: Mediyes** | 1084 | 12.83% [11.15%, 14.67%] | 96.25% [93.97%, 97.70%] | **54.54%** |
| **Fold 5: Winwebsec** | 1341 | 96.60% [96.01%, 97.12%] | 95.63% [93.25%, 97.18%] | **96.11%** |

### 2. Multi-Seed Stability
- **Original CFG Arm (5 seeds):** Test Accuracy **99.64% ± 0.05%** | ROC-AUC **0.9998 ± 0.0001**
- **Reduced PCC CFG Arm (5 seeds):** Test Accuracy **99.53% ± 0.06%** | ROC-AUC **0.9998 ± 0.0001**

---

## Quickstart & Installation

### 1. Clone & Set Up Environment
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

### 2. Launch the Web Application
```bash
python -m uvicorn src.web.app:app --host 127.0.0.1 --port 8000
```
Open your browser and navigate to: **`http://127.0.0.1:8000`**

### 3. Run Automated Tests
```bash
python tests/test_webapp_api.py
```

---

## Repository Structure

```
GraphShield/
├── config/
│   └── webapp_config.json              # Server, model checkpoint & screener thresholds
├── src/
│   ├── cfg/                            # angr CFGFast extraction & graph validation
│   ├── features/                       # 44-dim topological & SVD feature extraction
│   ├── models/
│   │   ├── graphsage.py                # PyTorch GraphSAGE neural network implementation
│   │   └── abstention.py               # Static PE inspector & structural graph screener
│   ├── reduction/                      # Pseudo-Complete Component (PCC) graph reduction
│   └── web/
│       ├── app.py                      # FastAPI server & REST API
│       ├── pipeline.py                 # End-to-end analysis & dynamic angr runner
│       └── static/                     # Glassmorphic UI (HTML5, Vanilla CSS, JS)
├── outputs/
│   ├── presentation_charts/            # 300 DPI high-resolution evaluation figures
│   ├── gnn_lofo_evaluation/            # Full 5-fold LOFO metrics and summaries
│   ├── seed_variance_evaluation/       # 5-seed statistical testing & flip analysis
│   └── local_run_phase5/               # Production deployment PyTorch checkpoints
├── tests/
│   └── test_webapp_api.py              # Automated API & abstention integration tests
├── scripts/
│   ├── test_new_dataset.py             # Batch evaluation runner for independent cohort
│   └── download_new_eval_dataset.py    # Held-out dataset downloader
├── CHANGELOG.md                        # Complete audit log of fixes and milestones
└── requirements.txt                    # Project Python dependencies
```

---

## License

This project is licensed under the MIT License - see the LICENSE file for details.
