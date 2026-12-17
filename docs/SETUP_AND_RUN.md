# GraphShield v5 — Setup & Run Guide (WSL2 laptop)

Exact steps to set up the project on a fresh Windows laptop (WSL2 Ubuntu 22.04) and run the external-validation evaluation. CPU only; no GPU needed. Static analysis only — **never execute any downloaded sample**.

## 0. What you need

- Windows 10/11 with WSL2 enabled
- Ubuntu 22.04 (WSL) with ~10 GB free disk, 8 GB RAM minimum (16 GB recommended)
- Python 3.10
- Repo at the frozen commit (`b1a98ec` or later on `main`) with `models_v5/` present
- Raw samples stored under `/home/<user>/...` (WSL ext4) — **never** under `/mnt/c`

## 1. One-time WSL setup

In an **Administrator PowerShell** (then reboot if WSL was not already installed):

```powershell
wsl --install -d Ubuntu-22.04
```

Inside the Ubuntu WSL terminal:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git curl unzip p7zip-full
python3 --version    # should print Python 3.10.x
```

## 2. Get the project

The evaluation code and `models_v5/` checkpoints must be at commit `b1a98ec` (or later on `main`). The team lead should push `main` to GitHub first (`git push v5 main`), or share a zip of the repo.

```bash
cd ~
git clone https://github.com/Soorya005/GraphShield-V5.git GraphShield
cd GraphShield
git checkout main
git rev-parse --short HEAD      # verify it matches the frozen commit
ls models_v5/                   # must contain 3 .pt checkpoints, 3 scaler .pt, fitted_svd_32_v5.joblib
```

If you received a zip instead of a git clone, unzip it under `~/GraphShield` and `cd ~/GraphShield`.

## 3. Create the Python environment

```bash
python3 -m venv ~/graphshield_venv
source ~/graphshield_venv/bin/activate
python -m pip install --upgrade pip wheel
pip install torch==2.2.2 --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt
```

Do **not** upgrade `angr` (pinned `9.2.213`) or `capstone` (pinned `5.0.6`); extraction must match production.

Tested environment versions:

```
python 3.10.12
torch 2.2.2+cpu
torch-geometric 2.8.1
angr 9.2.213
capstone 5.0.6
pefile 2024.8.26
numpy 1.26.4
pandas 2.3.3
scikit-learn 1.7.2
scipy 1.15.3
networkx 3.4.2
fastapi / uvicorn (from requirements.txt)
```

Verify imports and that the v5 bundle loads (run from repo root):

```bash
python - <<'PY'
import torch, torch_geometric, angr, fastapi
print("torch", torch.__version__, "| pyg", torch_geometric.__version__, "| angr", angr.__version__)

from src.web.pipeline import WebAnalysisPipeline
p = WebAnalysisPipeline()
print("bundles:", {k: v.version for k, v in p.bundles.items()})
PY
```

Expected: `bundles: {'reduced_arm': 'v5.0.0', 'original_arm': 'v5.0.0'}`. An `angr ... unicornlib.so ... unicorn support disabled` log line is harmless.

## 4. Run the project

Always activate the venv and run from the repo root:

```bash
source ~/graphshield_venv/bin/activate
cd ~/GraphShield
```

### A. Web UI / REST API (single files, interactive)

```bash
python -m uvicorn src.web.app:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` in the Windows browser (WSL localhost forwarding works). Health check from another terminal:

```bash
curl http://127.0.0.1:8000/api/health
```

Endpoints: `GET /api/health`, `GET /api/config`, `POST /api/analyze` (multipart upload, `arm=reduced`), `POST /api/explain`.

> The web UI uploads through the browser into `/tmp`; for malware samples prefer the CLI path below so raw files stay in your controlled `/home/<user>` folder.

### B. Batch external validation (the teammate task)

Layout:

```
/home/<user>/ext_eval/
  raw/                  # downloaded/extracted samples
  manifest.csv          # your filled sheet tab
  out/                  # results
```

`manifest.csv` minimum columns: `sha256,label,class,raw_path` (`label`: `0` benign / `1` malware; `class`: `benign` / `malware`; `raw_path` relative to `--data-root`). Add `expected_category`, `source_url`, `download_date`, `vt_detections`, `family`, `architecture` from the template.

**Step 1 — pre-screen check (fast, no angr). Every row must be `PASS`:**

```bash
mkdir -p /home/$USER/ext_eval/raw /home/$USER/ext_eval/out

python scripts/eval_external_manifest.py \
  --manifest /home/$USER/ext_eval/manifest.csv \
  --data-root /home/$USER/ext_eval \
  --output-dir /home/$USER/ext_eval/out \
  --tag t1 --prescreen-only

# inspect:
column -s, -t < /home/$USER/ext_eval/out/external_t1_prescreen.csv | less -S
```

Replace any row whose `prescreen_abstention_code` is not `PASS` (e.g. `PACKED`, `DLL`, `DOTNET`, `INSTALLER`, `UNSUPPORTED_*`, `FILE_MISSING`) and re-run until all rows are `PASS`.

**Step 2 — full frozen v5 pipeline:**

```bash
python scripts/eval_external_manifest.py \
  --manifest /home/$USER/ext_eval/manifest.csv \
  --data-root /home/$USER/ext_eval \
  --output-dir /home/$USER/ext_eval/out \
  --tag t1
```

Outputs in `/home/$USER/ext_eval/out/`:

- `external_t1_prescreen.csv`
- `external_t1_predictions.csv` — one row per file with `decision`, `verdict`, `abstention_code`, `probability_malware`, `delta_z`
- `external_t1_predictions.jsonl` — resume log (rerun skips completed files; `--no-resume` starts fresh)
- `external_t1_summary.json` — outcome counts, coverage, accepted TPR/FPR, graph-only AUC/TPR/FPR, per-arch slices

Send back `manifest.csv`, `external_t1_prescreen.csv`, `external_t1_predictions.csv`, `external_t1_summary.json`.

Do not run several heavy jobs at once: the pipeline processes one file at a time, and angr CFG extraction is CPU-heavy (x86 timeout 60 s, x64 timeout 120 s per file).

### C. Test a single file via a one-row manifest

Put one row (`sha256,label,class,raw_path`) in `/home/$USER/ext_eval/one.csv` and run the same command with `--tag one` (add `--prescreen-only` first to confirm `PASS`).

## 5. Handling sample archives safely

```bash
# extract password-protected MalwareBazaar/theZoo zip into raw/
7z x /home/$USER/downloads/sample.zip -pinfected -o/home/$USER/ext_eval/raw/ -y
sha256sum /home/$USER/ext_eval/raw/*
```

- Never run `.exe` files; do not use Wine.
- Keep malware only in WSL ext4 (`/home/...`), never `/mnt/c`, never git, never cloud storage.
- Keep zips password-protected (`infected`) if you transfer them.

## 6. Troubleshooting

| Symptom | Fix |
|---|---|
| `ModuleNotFoundError: src` / `config` | Run commands from the repo root (`cd ~/GraphShield`). |
| `FileNotFoundError: .../config/webapp_config.json` | Same — repo root, or set `GRAPHSHIELD_CONFIG` to its absolute path. |
| `unbound` / `unicornlib.so` log line | Harmless; Unicorn is optional, angr falls back to VEX. |
| `FileNotFoundError: models_v5/...` | Checkout is incomplete; `ls models_v5/` must list the checkpoints and SVD `.joblib`. |
| Sample much slower than expected | Keep samples on ext4 (`/home`), not `/mnt/c`; x64 files can use up to 120 s angr timeout. |
| `numpy` ABI / import errors after pip install | `pip install numpy==1.26.4 pandas==2.3.3 scikit-learn==1.7.2 scipy==1.15.3 networkx==3.4.2`. |
| Need to restart a batch | Just rerun the same command; completed rows are skipped. Use `--no-resume` only to force a clean rerun. |
