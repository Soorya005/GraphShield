# Phase 6 (`MV-v3`): Candidate Vendor List & `protocol_splits_v3.csv` Draft Schema

**Prepared:** 2026-12-03 · **Mode:** Candidate registry + schema draft; initial 33-file benign expansion is frozen, while a later add-on attempt found 37 PEs but stopped at the 40-vendor guard without writing new rows.
**Plan Scope:** Benign-only toolchain expansion (**`MV-v3`**). The old `n=9` usable non-overlap from the initial 54-file Go/MinGW gate is historical, not the current Criterion 2 denominator. The later theZoo cohort has only 2 successful GCC/MinGW CFGs and no Go-tagged successes; recompute eligible current n by SHA, toolchain, and split before drawing conclusions.
**Rules:** Official releases only, SHA-256 verified, installers extracted inside WSL2 and never executed, zero packed files or raw installer stubs, max `<= 4` PEs per vendor/bundle. Split 50/50 by `vendor_group` (using fixed `SEED=42`): half to `v3` training/CV, half to fresh single-use `holdout_v3_toolchain`.

---

## A. Candidate Official-Vendor List (50 Vendors Across Non-MSVC Toolchains)

### 1. MinGW / GCC (Independent of MSYS2/Git bundle) — Target: 12 Vendors
| # | Vendor / Project | Toolchain | Official Source |
|---|---|---|---|
| 1 | **7-Zip (MinGW builds / p7zip/extra)** | MinGW | `https://www.7-zip.org/download.html` |
| 2 | **PuTTY** (`putty.exe`, `plink.exe`, `pscp.exe`) | MinGW / Clang | `https://www.chiark.greenend.org.uk/~sgtatham/putty/latest.html` |
| 3 | **GnuPG / Gpg4win** (`gpg.exe`, `gpg-agent.exe`) | MinGW | `https://gnupg.org/download/` |
| 4 | **FFmpeg (Gyan / BtbN builds)** (`ffmpeg.exe`, `ffprobe.exe`) | MinGW | `https://github.com/BtbN/FFmpeg-Builds/releases` |
| 5 | **ImageMagick (portable)** | MinGW / MSVC | `https://imagemagick.org/script/download.php` |
| 6 | **Graphviz** (`dot.exe`, `neato.exe`) | MinGW / CMake | `https://graphviz.org/download/` |
| 7 | **curl for Windows** (`curl.exe`) | MinGW | `https://curl.se/windows/` |
| 8 | **jq** (already 1 in v2; use only non-overlapping versions/tools) / **busybox-w32** | MinGW | `https://frippery.org/busybox/` |
| 9 | **QEMU for Windows** (`qemu-img.exe`, etc.) | MinGW | `https://qemu.weilnetz.de/w64/` |
| 10 | **VLC Media Player** (`vlc.exe` — official zip, not NSIS stub) | MinGW | `https://get.videolan.org/vlc/` |
| 11 | **GIMP** (`gimp-*.exe` extracted) | MinGW | `https://www.gimp.org/downloads/` |
| 12 | **WinLibs GCC / LLVM-MinGW standalone tools** (`gcc.exe`, `ld.exe`) | MinGW | `https://winlibs.com/` |

### 2. Rust (`x86_64-pc-windows-gnu` + `-msvc`) — Target: 12 Vendors
| # | Vendor / Project | Toolchain | Official Source |
|---|---|---|---|
| 13 | **ripgrep** (`rg.exe`) | Rust | `https://github.com/BurntSushi/ripgrep/releases` |
| 14 | **fd** (`fd.exe`) | Rust | `https://github.com/sharkdp/fd/releases` |
| 15 | **bat** (`bat.exe`) | Rust | `https://github.com/sharkdp/bat/releases` |
| 16 | **hyperfine** (`hyperfine.exe`) | Rust | `https://github.com/sharkdp/hyperfine/releases` |
| 17 | **eza** (`eza.exe`) | Rust | `https://github.com/eza-community/eza/releases` |
| 18 | **zoxide** (`zoxide.exe`) | Rust | `https://github.com/ajeetdsouza/zoxide/releases` |
| 19 | **starship** (`starship.exe`) | Rust | `https://github.com/starship/starship/releases` |
| 20 | **just** (`just.exe`) | Rust | `https://github.com/casey/just/releases` |
| 21 | **uv** (`uv.exe`) | Rust | `https://github.com/astral-sh/uv/releases` |
| 22 | **ruff** (`ruff.exe`) | Rust | `https://github.com/astral-sh/ruff/releases` |
| 23 | **dust** (`dust.exe`) | Rust | `https://github.com/bootandy/dust/releases` |
| 24 | **procs** (`procs.exe`) | Rust | `https://github.com/dalance/procs/releases` |

### 3. Qt / C++ Framework Binaries (Extracted Portable Zips) — Target: 10 Vendors
| # | Vendor / Project | Toolchain | Official Source |
|---|---|---|---|
| 25 | **qBittorrent** (extracted) | Qt / MSVC | `https://www.qbittorrent.org/download` |
| 26 | **Krita** (portable zip) | Qt / MinGW | `https://krita.org/en/download/` |
| 27 | **ShareX** / **Flameshot** (`flameshot.exe`) | Qt | `https://github.com/flameshot-org/flameshot/releases` |
| 28 | **KeePassXC** (portable zip) | Qt | `https://keepassxc.org/download/` |
| 29 | **OBS Studio** (portable zip) | Qt / MSVC | `https://obsproject.com/download` |
| 30 | **Wireshark / tshark** (extracted) | Qt / MSVC | `https://www.wireshark.org/download.html` |
| 31 | **DB Browser for SQLite** (`DB Browser for SQLite.exe`) | Qt | `https://sqlitebrowser.org/dl/` |
| 32 | **Calibre** (extracted CLI tools `ebook-convert.exe`) | Qt / C | `https://calibre-ebook.com/download_windows` |
| 33 | **Clementine / Strawberry** | Qt | `https://www.strawberrymusicplayer.org/` |
| 34 | **MeshLab / FreeCAD** (`FreeCADCmd.exe`) | Qt | `https://www.freecad.org/downloads.php` |

### 4. Delphi / Lazarus / FreePascal — Target: 8 Vendors
| # | Vendor / Project | Toolchain | Official Source |
|---|---|---|---|
| 35 | **HeidiSQL** (portable zip) | Delphi | `https://www.heidisql.com/download.php` |
| 36 | **Total Commander** (extracted `TOTALCMD64.EXE`) | Delphi | `https://www.ghisler.com/download.htm` |
| 37 | **PeaZip** (portable zip) | FreePascal/Lazarus | `https://peazip.github.io/` |
| 38 | **Double Commander** (portable zip) | FreePascal/Lazarus | `https://doublecmd.sourceforge.io/` |
| 39 | **HWiNFO** (portable zip) | C++/Delphi | `https://www.hwinfo.com/download/` |
| 40 | **Inno Setup CLI** (`ISCC.exe`, payload tool) | Delphi | `https://jrsoftware.org/isdl.php` |
| 41 | **NirSoft Utilities** (`cports.exe`, `usbdeview.exe`) | C/MSVC/Delphi | `https://www.nirsoft.net/` |
| 42 | **Rufus** (`rufus-*.exe`, MinGW/WDM build) | MinGW | `https://rufus.ie/en/` |

### 5. Extracted Application Payloads (NSIS/Inno *Inside* Extracted) — Target: 4 Vendors
| # | Vendor / Project | Toolchain | Official Source |
|---|---|---|---|
| 43 | **Notepad++** (`notepad++.exe` extracted from archive) | MSVC/NSIS-wrapped | `https://notepad-plus-plus.org/downloads/` |
| 44 | **FileZilla Client** (`filezilla.exe` extracted) | MinGW/GCC | `https://filezilla-project.org/download.php` |
| 45 | **Audacity** (`Audacity.exe` extracted zip) | C++/CMake | `https://www.audacityteam.org/download/windows/` |
| 46 | **SumatraPDF** (portable zip) | C++/MSVC | `https://www.sumatrapdfreader.org/download-free-pdf-viewer` |

### 6. Go *(Low Priority — 61% Timeout Finding)* — Target: 4 Small CLI Vendors
| # | Vendor / Project | Toolchain | Official Source |
|---|---|---|---|
| 47 | **yq** (`yq_windows_amd64.exe`) | Go | `https://github.com/mikefarah/yq/releases` |
| 48 | **fzf** (`fzf.exe`) | Go | `https://github.com/junegunn/fzf/releases` |
| 49 | **age** (`age.exe`, `age-keygen.exe`) | Go | `https://github.com/FiloSottile/age/releases` |
| 50 | **lazygit** (`lazygit.exe`) | Go | `https://github.com/jesseduffield/lazygit/releases` |

---

## B. `protocol_splits_v3.csv` Draft Schema

Inherits all columns from `protocol_splits_v2.csv`, adds explicit toolchain/provenance tracking, keeps old holdouts (`holdout_x64_benign_fpr`, `holdout_v2_third_party`, `sealed_*`) strictly frozen & untouched:

```csv
sha256,label,family,source,architecture,file_size,is_packed_guess,label_confidence,is_legacy,group_id,vendor_group,report_bucket,toolchain_tag,has_rich_header,linker_ver,split,cv_fold,cell_weight,v3_cohort
```

| Column | Values / Rules |
|---|---|
| `sha256` | Lowercase hex SHA-256 (verified distinct from `holdout_*` and `sealed_*`) |
| `label` | `0` (benign) / `1` (malware) |
| `vendor_group` | Normalized vendor/suite cluster key (`vendor:<slug>`, `suite:<slug>`, `mal:<family>`); **vendor-disjoint** across `train/val/test` and `holdout_v3_toolchain` |
| `report_bucket` | `OS`, `MS_3P`, `MSYS2`, `NON_MS_3P`, `V3_TOOLCHAIN_TRAIN`, `HOLDOUT_V3_TOOLCHAIN`, `MALWARE`, `GO_MINGW_EVAL` |
| `toolchain_tag` | `msvc_rich`, `gcc_mingw`, `msys2_dll`, `rust_gnu`, `rust_msvc`, `delphi_fpc`, `qt_cpp`, `go_buildinfo`, `non_rich_other` |
| `split` | `train`, `val`, `test`, `holdout_v3_toolchain`, `eval_go_mingw` *(proposed eval-only cohort; eligibility and n must be recomputed)*, `holdout_x64_benign_fpr` *(locked)*, `holdout_v2_third_party` *(locked)*, `sealed_benign` *(locked)*, `sealed_malware` *(locked)* |
| `cv_fold` | `0..4` for `train/val/test`; `-1` for all holdouts/sealed/eval-only |
| `v3_cohort` | `v2_base` or `v3_expansion_2026` |

**Pre-Evaluation Lock Rule:**
Before training `v3`, score `holdout_v3_toolchain` using the **frozen `v2` model** (`models_v2/best_production_graphshield_v3.pt`) and record `v2`'s baseline FPR + per-toolchain breakdown into `outputs_v3/v2_baseline_on_holdout_v3.json`. Only after committing `protocol_splits_v3.csv` + `v2_baseline_on_holdout_v3.json` can `v3` training start.
