# External Validation Plan — GraphShield v5 (3 Teammates)

_Goal: independent, same-protocol testing of the frozen `models_v5/` bundle on fresh internet-collected files. Do not tune the model, thresholds, pre-screen, or pipeline._

**All test files must be in-scope native PE files that pass pre-screen and get scored** (native unpacked x86/x64 Windows `.exe`, not DLL, not .NET, not installer, not frozen script, ≤ 15 MB, max non-`.rsrc` section entropy < 7.2 and < 7.5 overall, no packer-named sections). Abstention behavior is not part of this external test; every teammate verifies `PASS` with `--prescreen-only` before running the full evaluation and replaces any non-PASS sample.

## Deliverables per teammate

1. `manifest.csv` — one row per file, filled from the template.
2. `external_<tag>_prescreen.csv` — output of `--prescreen-only`; final list must be all `PASS`.
3. `external_<tag>_predictions.csv` — raw pipeline output (decision, verdict, abstention code, p_malware, delta_z).
4. `external_<tag>_summary.json` — machine summary.
5. A short text summary: 3-way outcomes (BENIGN/MALWARE/REVIEW), coverage, accepted TPR/FPR/precision, graph-only AUC/TPR/FPR, per-arch slices.

## Test sets

### Set A — Teammate 1: Classic x86 native PE (in-distribution sanity check)

Purpose: confirm the model behaves as expected where it was designed to work.

- **40 malware**: MalwareBazaar or theZoo; `file_type=exe`; first seen 2015–2021; ≤ 15 MB; x86; no CLR header; **unpacked**; not a DLL; not an installer. Families (4 each): Agent, Fareit, Lokibot, Formbook, Remcos, Andromeda, Dorkbot, Ramnit, Sality, ZeuS.
- **40 benign**: official portable x86 `.exe` builds, not installers, unpacked. Suggested: 7-Zip 19.x, Notepad++ 7.9.x, PuTTY 0.78, VLC 3.0.x, KeePass 2.x, WinMerge 2.16.x, FileZilla 3.x, WinSCP 5.x, SumatraPDF 3.4, Everything 1.4, Sysinternals x86 (TCPView, Process Explorer, Autoruns, Handle), HxD, plus PortableApps x86 apps.
- **Expected**: high TPR, moderate REVIEW, near-zero abstentions after PASS filtering.

### Set B — Teammate 2: Modern x64 native PE (generalization)

Purpose: first real x64 malware test; modern distribution shift.

- **40 malware**: MalwareBazaar; first seen 2023–2026; `file_type=exe`; **PE machine x64**; no CLR header; not a DLL; not an installer; **unpacked**. Families (4 each): Lumma Stealer, Vidar, RedLine, Stealc, Meduza, Gh0stRAT, Cobalt Strike, LockBit, BlackCat/ALPHV, Clop. Packed samples fail pre-screen — replace them, do not include.
- **40 benign**: official portable x64 builds, not installers, unpacked: 7-Zip x64, VLC x64, Notepad++ x64, KeePass x64, WinMerge x64, Sysinternals x64 (`procexp64.exe`, `tcpview64.exe`, `autoruns64.exe`, `handle64.exe`, `sigcheck64.exe`, `strings64.exe`), Git for Windows (`git.exe`), Node.js (`node.exe`), Python embeddable (`python.exe`), ripgrep (`rg.exe`), fd (`fd.exe`), bat (`bat.exe`), Go distribution (`go.exe`), FFmpeg, ImageMagick, PuTTY 0.83 64-bit.
- **Expected**: lower coverage than x86, REVIEW-heavy, precision still high. This set is the key unknown — report it separately.

### Set C — Teammate 3: Cross-family and cross-toolchain native PE (breadth)

Purpose: test family/toolchain breadth well outside Dike's dominant families, all still in-scope.

- **40 malware (20 x86 + 20 x64)**: unpacked native PEs from families not dominant in Dike. Suggested: QakBot, IcedID, BazarLoader, Emotet (unpacked), Dridex, TrickBot, AsyncRAT, QuasarRAT, njRAT, NanoCore, SnakeKeylogger, HawkEye, Warzone RAT, DCRat, Raccoon, Aurora, Vidar, RedLine, Stealc, Lumma. Sources: MalwareBazaar, theZoo, MalShare, VX-Underground. Record family and x86/x64.
- **40 benign (20 x86 + 20 x64)**: official portable exes from diverse toolchains (MSVC, MinGW, Clang, Go, Rust, Zig, Nim). Examples: ripgrep, fd, bat, jq, curl, wget, OpenSSH, GNU coreutils for Windows, busybox, sqlite3, ImageMagick, 7zr, ffmpeg, Go-built tools, Rust-built tools.
- **Expected**: measures how detection holds up across toolchains and families; near-zero abstentions after PASS filtering.

### Shared control set — all three teammates (20 files)

- 10 benign + 10 malware, all in-scope PASS files, selected once by the team lead and shared by SHA-256.
- Every teammate runs the same 20 files to verify identical predictions across laptops.
- **Exclude from pooled accuracy**; use only for environment consistency.

## Sources

**Malware** (defensive analysis only; never execute):
- MalwareBazaar — https://bazaar.abuse.ch/browse/ (account/API key; zipped, password `infected`)
- theZoo — https://github.com/ytisf/theZoo (curated, password `infected`)
- VX-Underground — https://vx-underground.org/
- MalShare — https://malshare.com/
- VirusShare — https://virusshare.com/
- VirusTotal (labels only) — https://www.virustotal.com/

**Benign**:
- PortableApps — https://www.portableapps.com/
- Sysinternals — https://learn.microsoft.com/en-us/sysinternals/downloads/
- Official vendor sites: 7-Zip, Notepad++, VLC, KeePass, WinMerge, PuTTY, SumatraPDF, HxD
- GitHub releases: ripgrep, fd, bat, Git for Windows, Node.js, Python embeddable, Go, Rust
- Windows `C:\Windows\System32` (x64 controls)

**Label rules**:
- Malware: VirusTotal ≥ 10 engines or source-verified family.
- Benign: VirusTotal 0 detections (or only generic/PUP); official source.
- Record the VT snapshot date — labels drift.

## Inclusion criteria (pre-screen PASS)

A file is eligible only if `--prescreen-only` reports `prescreen_abstention_code = PASS`:

- PE executable, architecture x86 or x64
- not DLL, not .NET (`CLR` header absent), not mixed-mode CLI
- not installer (NSIS/Inno/MSI/etc.), not frozen script
- not packed: max non-`.rsrc` section entropy < 7.2, overall < 7.5, no UPX/ASPack/MPRESS/Enigma/Themida/VMProtect sections
- size ≤ 15 MB

Replace any file that fails; the final manifest should contain only `PASS` rows.

## Sheet schema

One tab per set + an `Instructions` tab. Columns:

`set, teammate, sha256, filename, label, class, raw_path, expected_category, source_url, download_date, vt_detections, family, architecture, file_size, prescreen_abstention_code, expected_behavior, decision, verdict, abstention_code, probability_malware, delta_z, notes`

The evaluator requires at minimum `sha256, label, class, raw_path` (`label` is `0` = benign / `1` = malware; `raw_path` is relative to `--data-root`). Extra columns are preserved in the prediction CSV.

- `expected_category`: `native_x86` or `native_x64`
- `prescreen_abstention_code`: fill from `--prescreen-only`; must be `PASS`
- `decision` / `verdict` / `abstention_code` / `probability_malware` / `delta_z`: filled by the evaluator.

## How to run

Prerequisites on each laptop: WSL2 (Ubuntu 22.04), Python 3.10 venv with `pip install -r requirements.txt`, repo checked out at the frozen commit, and `models_v5/` present. Samples and outputs live on WSL ext4, **not** `/mnt/c`. Full step-by-step environment setup (WSL packages, venv, tested versions, verification, troubleshooting) is in [`SETUP_AND_RUN.md`](SETUP_AND_RUN.md).

Folder layout:

```
/home/<user>/ext_eval/
  raw/                      # samples here (never execute)
  manifest.csv              # filled sheet tab
  out/                      # evaluator output
```

**Step 1 — verify every file is in-scope (fast, no angr):**

```bash
cd "/mnt/c/Users/<user>/.../malware"   # repo root
/home/<user>/graphshield_v3/venv/bin/python scripts/eval_external_manifest.py \
  --manifest /home/<user>/ext_eval/manifest.csv \
  --data-root /home/<user>/ext_eval \
  --output-dir /home/<user>/ext_eval/out \
  --tag teammate1 --prescreen-only
```

Open `out/external_teammate1_prescreen.csv`; every row must show `PASS`. Replace any `PACKED` / `DLL` / `DOTNET` / `INSTALLER` / `UNSUPPORTED_*` / `FILE_MISSING` row with a compliant sample and re-run until all rows are `PASS`.

**Step 2 — run the frozen pipeline:**

```bash
/home/<user>/graphshield_v3/venv/bin/python scripts/eval_external_manifest.py \
  --manifest /home/<user>/ext_eval/manifest.csv \
  --data-root /home/<user>/ext_eval \
  --output-dir /home/<user>/ext_eval/out \
  --tag teammate1
```

Outputs:
- `external_teammate1_prescreen.csv`
- `external_teammate1_predictions.csv` (input columns + pipeline results)
- `external_teammate1_predictions.jsonl` (resume log)
- `external_teammate1_summary.json` (outcome counts, coverage, accepted TPR/FPR, graph-only AUC/TPR/FPR, per-arch slices)

The run is resumable: rerunning skips rows already present in `external_teammate1_predictions.jsonl`. Delete the `.jsonl` (or pass `--no-resume`) for a clean rerun.

Send back: `manifest.csv`, `external_<tag>_prescreen.csv`, `external_<tag>_predictions.csv`, and `external_<tag>_summary.json`.

The script calls `WebAnalysisPipeline.analyze_binary(..., arm="reduced")` unchanged — production pre-screen, angr CFG extraction, PCC reduction, v5 SVD featurization, 3-seed ensemble, and 3-zone thresholds. No model or threshold edits.

## Protocol

1. **Freeze**: same git commit, same `models_v5/` bundle (`v5.0.0`), same thresholds. Record model SHA-256.
2. **Collect**: download, extract, and hash every file. Deduplicate by SHA-256 across all three sets. Verify `PASS` pre-screen; replace non-PASS.
3. **Label**: fill metadata and VT detection count on the download date.
4. **Store**: raw malware only on WSL2 ext4 (`/home/...`), never `/mnt/c`; never commit samples.
5. **Run**: network off; never execute payloads; static analysis only.
6. **Report**: 3-way outcomes (BENIGN/MALWARE/REVIEW), coverage, accepted TPR/FPR/precision, graph-only ROC-AUC/TPR/FPR/balanced accuracy/Brier, per-arch slices, Wilson/bootstrap CIs.
7. **One-shot**: no threshold or config changes after seeing results.

## Safety

- Never execute or debug a sample on the host.
- Keep samples in password-protected zips (`infected`) when transferring.
- Do not upload samples to cloud storage or commit them to git.
- Do not disable host antivirus globally; prefer a VM or WSL2 with samples on ext4.
- Follow abuse.ch / source terms; defensive use only.

## Reporting template

| set | model | n | coverage | review | accepted TPR | accepted FPR | graph n | graph AUC | graph TPR | graph FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A | v5 | | | | | | | | | |
| B | v5 | | | | | | | | | |
| C | v5 | | | | | | | | | |
