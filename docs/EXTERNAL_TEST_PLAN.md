# External Validation Plan — GraphShield v5 (3 Teammates)

_Goal: independent, same-protocol testing of the frozen `models_v5/` bundle on fresh internet-collected files. Do not tune the model, thresholds, pre-screen, or pipeline._

## Deliverables per teammate

1. `manifest_<name>.csv` — one row per file, filled from the template.
2. `predictions_<name>.csv` — raw pipeline output (decision, verdict, abstention code, p_malware, delta_z).
3. A short summary: 4-way outcomes, coverage, abstention breakdown, accepted TPR/FPR/precision, graph-only AUC/TPR/FPR.

## Test sets

### Set A — Teammate 1: Classic x86 native PE (in-distribution sanity check)

Purpose: confirm the model behaves as expected where it was designed to work.

- **40 malware**: MalwareBazaar or theZoo; `file_type=exe`; first seen 2015–2021; ≤5 MB; x86; no CLR header; **unpacked** (max section entropy < 7.0); not a DLL. Suggested families: Agent, Fareit, Lokibot, Formbook, Remcos, Andromeda, Dorkbot, Ramnit, Sality, ZeuS.
- **40 benign**: PortableApps / Sysinternals / official portable builds; x86 `.exe`; unpacked; not installers. Suggested: 7-Zip 19.x, Notepad++ 7.9.x, PuTTY 0.78, VLC 3.0.x, KeePass 2.x, WinMerge 2.16.x, FileZilla 3.x, WinSCP 5.x, SumatraPDF 3.4, Everything 1.4.
- **Expected**: high TPR, moderate REVIEW, few abstentions.

### Set B — Teammate 2: Modern x64 native PE (generalization)

Purpose: first real x64 malware test; modern distribution shift.

- **40 malware**: MalwareBazaar; first seen 2023–2026; `file_type=exe`; **PE machine x64**; no CLR header; prefer unpacked. Suggested families: Lumma Stealer, Vidar, RedLine, Stealc, Meduza, Gh0stRAT, Cobalt Strike, LockBit, BlackCat/ALPHV, Clop. If a sample is packed, keep it but record `is_packed=True` and expect `PACKED`.
- **40 benign**: official portable x64 builds, not installers: 7-Zip x64, VLC x64, Notepad++ x64, KeePass x64, WinMerge x64, Sysinternals x64, Git for Windows (`git.exe`), Node.js (`node.exe`), Python embeddable (`python.exe`), Rust/Go binaries, ripgrep, fd, bat.
- **Expected**: lower coverage, REVIEW-heavy, precision still high. This set is the key unknown — report it separately.

### Set C — Teammate 3: Abstention / format stress (behavioral correctness)

Purpose: verify the pipeline refuses correctly and never false-alarms on benign unsupported files.

| Category | Count | Label | Source | Selection |
|---|---:|---|---|---|
| Packed benign | 15 | benign | UPX-packed copies of Set A benign; pre-packed portable apps | `upx -9`; verify `is_packed` |
| Packed malware | 15 | malware | MalwareBazaar / theZoo | UPX or known packer sections; verify `is_packed` |
| .NET benign | 10 | benign | Official .NET apps (ShareX, Greenshot, ILSpy, dnSpy, MSBuild) | CLR header present |
| .NET malware | 10 | malware | MalwareBazaar (AgentTesla, AsyncRAT, QuasarRAT, njRAT, NanoCore, SnakeKeylogger) | CLR header present |
| DLL benign | 5 | benign | Windows `system32`; app folders | `is_dll` |
| DLL malware | 5 | malware | MalwareBazaar | `is_dll` |
| Non-PE malicious | 10 | malware | MalwareBazaar doc types; Contagio | PDF/DOC/XLS/PS1/VBS/JS |
| Installers | 10 | mixed | Official installers (5 benign) + fake installers (5 malware) | NSIS/Inno/MSI |

- **Expected**: mostly `ABSTAINED` with the correct code; zero benign → MALWARE.

### Shared control set — all three teammates (20 files)

- 10 benign + 10 malware, selected once by the team lead and shared by SHA-256.
- Every teammate runs the same 20 files to verify identical predictions across laptops.
- **Exclude from pooled accuracy**; use only for environment consistency.

## Sources

**Malware** (defensive analysis only; never execute):
- MalwareBazaar — https://bazaar.abuse.ch/browse/ (account/API key; zipped, password `infected`)
- theZoo — https://github.com/ytisf/theZoo (curated, password `infected`)
- VX-Underground — https://vx-underground.org/
- MalShare — https://malshare.com/
- VirusShare — https://virusshare.com/
- Contagio (documents) — https://contagiodump.blogspot.com/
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

## Sheet schema

One tab per set + an `Instructions` tab. Columns:

`set, teammate, sha256, filename, label, expected_category, source_url, download_date, vt_detections, family, architecture, file_size, is_packed, is_dll, is_dotnet, decision, verdict, abstention_code, p_malware, delta_z, notes`

- `label`: `malware` / `benign`
- `expected_category`: `native_x86`, `native_x64`, `packed`, `dotnet`, `dll`, `installer`, `non_pe`
- `decision` / `verdict` / `abstention_code` / `p_malware` / `delta_z`: fill from the pipeline output.

## Protocol

1. **Freeze**: same git commit, same `models_v5/` bundle (`v5.0.0`), same thresholds. Record model SHA-256.
2. **Collect**: download, extract, and hash every file. Deduplicate by SHA-256 across all three sets.
3. **Label**: fill metadata and VT detection count on the download date.
4. **Store**: raw malware only on WSL2 ext4 (`/home/...`), never `/mnt/c`; never commit samples.
5. **Run**: network off; never execute payloads; static analysis only.
6. **Report**: 4-way outcomes (BENIGN/MALWARE/REVIEW/ABSTAINED), coverage, abstention codes, accepted TPR/FPR/precision, graph-only ROC-AUC/TPR/FPR/balanced accuracy/Brier, per-arch and per-category slices, Wilson/bootstrap CIs.
7. **One-shot**: no threshold or config changes after seeing results.

## Safety

- Never execute or debug a sample on the host.
- Keep samples in password-protected zips (`infected`) when transferring.
- Do not upload samples to cloud storage or commit them to git.
- Do not disable host antivirus globally; prefer a VM or WSL2 with samples on ext4.
- Follow abuse.ch / source terms; defensive use only.

## Reporting template

| set | model | n | coverage | abstained | review | accepted TPR | accepted FPR | graph n | graph AUC | graph TPR | graph FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A | v5 | | | | | | | | | | |
| B | v5 | | | | | | | | | | |
| C | v5 | | | | | | | | | | |
