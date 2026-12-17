# External Evaluation of GraphShield v5 on DikeDataset (Public PEs)

_Generated from isolated evaluation artifacts in `outputs_v5_public_eval/`. Raw samples and reduced CFGs live on WSL2 ext4 under `/home/sungod/v5_public_eval/`; `data_v3` was not modified._

## 1. Dataset and isolation

- **Source:** DikeDataset / figshare record DOI `10.6084/m9.figshare.6635642.v1` (`Dataset.rar`), labels from the official DikeDataset GitHub mirror. DikeDataset labels are VirusTotal-derived soft scores; benign files have malice 0.
- **Archive:** size `2399094363` bytes; MD5 `a4dd3e1d5df21b73827cab03bd66fc17` (verified against the published MD5).
- **PE cohort (type=0 labels):** `9952` raw PE files staged (benign `982`, malware `8970`); OLE samples (type=1) were excluded.
- **Leakage audit:** SHA-256 overlap with `data_v3/manifests/protocol_splits_v5.csv`: `258`; overlap with the union of all `data_v3/manifests/*.csv` hashes: `1260`. Because the target is the full DikeDataset PE cohort (`9,952` PEs), all PE files are evaluated and reported as the primary full-cohort result; leak-free sensitivity subsets are reported in §3.5.
- **Evaluated in this run:** `9952` PEs (benign `982`, malware `8970`).
- **Overlap among evaluated predictions:** `258` rows overlap `protocol_splits_v5.csv` and `1260` rows overlap any `data_v3` manifest; `data_v3` itself was not modified.

### Cohort composition (static PE screening metadata)

| class | n | arch | prescreen_codes |
| --- | --- | --- | --- |
| benign | 982 | x64: 520, x86: 441, unsupported: 21 | PASS: 797, DOTNET: 133, UNSUPPORTED_FORMAT: 20, INSTALLER: 15, DLL: 12, MIXED_MODE_CLI: 3, PACKED: 2 |
| malware | 8970 | x86: 8967, x64: 3 | PACKED: 4368, PASS: 3650, DLL: 913, DOTNET: 18, FROZEN_SCRIPT: 12, INSTALLER: 9 |

_Note: all production pre-screening gates are applied before angr. The DikeDataset malware subset is overwhelmingly x86 (8,967/8,970 PE files; only 3 x64); per-architecture results are shown in §3.1._

## 2. End-to-end production pipeline results

| class | n | abstained | predicted | BENIGN / REVIEW / MALWARE | review_or_malware (all) |
| --- | --- | --- | --- | --- | --- |
| benign | 982 | 206 (21.0%) | 776 | 189 / 586 / 1 | 59.8% |
| malware | 8970 | 5684 (63.4%) | 3286 | 1 / 991 / 2294 | 36.6% |

**Three-zone accepted decisions** (REVIEW and ABSTAINED both withheld):

- Accepted: `2485` / `9952` (coverage `25.0%`, benign `19.4%`, malware `25.6%`)
- Accepted TPR: `100.0%` [99.8%, 100.0%]; Accepted FPR: `0.5%` [0.0%, 1.7%]; coverage 95% CI [24.2%, 25.9%]

### Abstention / outcome breakdown by class

| class | outcomes |
| --- | --- |
| benign | ANGR_CRASH: 1 (0.1%), DLL: 12 (1.2%), DOTNET: 133 (13.5%), INSTALLER: 15 (1.5%), MIXED_MODE_CLI: 3 (0.3%), PACKED: 2 (0.2%), PREDICTED: 776 (79.0%), TIMEOUT: 20 (2.0%), UNSUPPORTED_FORMAT: 20 (2.0%) |
| malware | DLL: 913 (10.2%), DOTNET: 18 (0.2%), FROZEN_SCRIPT: 12 (0.1%), INSTALLER: 9 (0.1%), PACKED: 4368 (48.7%), PREDICTED: 3286 (36.6%), TIMEOUT: 162 (1.8%), ZERO_NODES: 202 (2.2%) |

## 3. Graph-model-only results (successfully extracted/reduced graphs)

Cohort: `4062` v5-scored graphs (malware `3286`, benign `776`). Scores are the 3-seed ensemble mean of temperature-scaled malware probabilities; the binary decision boundary uses the raw-logit margin `delta_z >= 0`.

| metric | value | 95% CI |
| --- | --- | --- |
| ROC-AUC | 0.9927 | [0.9898, 0.9952] |
| PR-AUC (average precision) | 0.9981 | [0.9973, 0.9988] |
| Accuracy (delta_z >= 0) | 97.0% | [96.5%, 97.5%] |
| Balanced accuracy | 94.3% | [93.2%, 95.3%] |
| TPR (recall) | 98.7% | [98.2%, 99.0%] |
| FPR | 10.1% | [8.0%, 12.2%] |
| Precision | 97.7% | — |
| F1 | 0.9815 | — |
| Brier score | 0.0303 | [0.0280, 0.0328] |
| ECE (10 bins) | 0.0864 | [0.0821, 0.0914] |
| Mean P(malware): malware / benign | 0.9038 / 0.2130 | — |

Three-zone verdict counts among these scored graphs: `{'MALWARE': 2295, 'REVIEW': 1577, 'BENIGN': 190}`. Bootstrap CIs are class-stratified simple per-sample bootstrap (1,000 resamples); they do not cluster by family.

### 3.1 Per-architecture slices

| arch | n | malware / benign | malware abstention | benign abstention | accepted TPR | accepted FPR | graph n | graph ROC-AUC | graph TPR / FPR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| unsupported | 21 | 0 / 21 | — | 100.0% | — | — | 0 | — | — / — |
| x64 | 523 | 3 / 520 | 100.0% | 4.0% | — | 0.0% | 499 | — | — / 5.6% |
| x86 | 9408 | 8967 / 441 | 63.3% | 37.2% | 100.0% | 0.7% | 3563 | 0.9831 | 98.7% / 18.1% |

### 3.2 Per-family slices

| family | class | n | predicted | abstention | P(MALWARE | predicted) | P(REVIEW | predicted) | mean P(malware) | mean delta_z |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| benign | benign | 982 | 776 | 21.0% | 0.1% | 75.5% | 0.2130 | -2.1189 |
| trojan | malware | 6650 | 2675 | 59.8% | 70.5% | 29.5% | 0.9061 | 3.6572 |
| generic | malware | 2306 | 609 | 73.6% | 67.0% | 32.8% | 0.8937 | 3.7354 |
| worm | malware | 14 | 2 | 85.7% | 50.0% | 50.0% | 0.8832 | 2.7352 |

### 3.3 Per-size slices

| size | n | malware / benign | abstention | graph n | graph ROC-AUC | graph TPR / FPR |
| --- | --- | --- | --- | --- | --- | --- |
| <100KB | 981 | 353 / 628 | 35.0% | 638 | 0.9821 | 82.9% / 5.4% |
| 100KB-1MB | 8914 | 8603 / 311 | 61.8% | 3405 | 0.9893 | 99.2% / 19.9% |
| 1-5MB | 56 | 13 / 43 | 67.9% | 18 | 1.0000 | 100.0% / 14.3% |
| 5-15MB | 1 | 1 / 0 | 0.0% | 1 | — | 100.0% / — |
| >15MB | 0 | 0 / 0 | — | 0 | — | — / — |

### 3.4 Label-confidence sensitivity (DikeDataset malice threshold)

| malice >=  | n | malware | accepted TPR | accepted FPR | graph ROC-AUC | graph accuracy |
| --- | --- | --- | --- | --- | --- | --- |
| 0.0 | 9952 | 8970 | 100.0% | 0.5% | 0.9927 | 97.0% |
| 0.5 | 9952 | 8970 | 100.0% | 0.5% | 0.9927 | 97.0% |
| 0.7 | 9950 | 8968 | 100.0% | 0.5% | 0.9927 | 97.0% |
| 0.9 | 6992 | 6010 | 100.0% | 0.5% | 0.9925 | 96.6% |

### 3.5 Leakage-audit sensitivity subsets

The full DikeDataset cohort contains SHA-256 overlaps with the internal `data_v3` manifests (including `protocol_splits_v5.csv`). Because those hashes may have appeared in training data for both v5 and the baselines, the table below repeats the main metrics after excluding overlaps. The full-cohort results above remain the primary requested evaluation.

| subset | n | malware / benign | graph n | graph ROC-AUC | graph TPR / FPR | accepted TPR / FPR | coverage |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Full DikeDataset PE cohort | 9952 | 8970 / 982 | 4062 | 0.9927 | 98.7% / 10.1% | 100.0% / 0.5% | 25.0% |
| Exclude protocol_splits_v5 overlap | 9694 | 8969 / 725 | 3819 | 0.9964 | 98.7% / 5.4% | 100.0% / 0.7% | 25.2% |
| Exclude any data_v3 manifest overlap | 8692 | 7967 / 725 | 3429 | 0.9970 | 99.1% / 5.4% | 100.0% / 0.7% | 25.3% |

## 4. Same-cohort public baseline comparison

Baselines were trained on the frozen v5 train/val splits (seed 43; `cap_ms_os=280`, CobaltStrike cap 60, arch×label cell weights) and evaluated once on the exact same v5-scored DikeDataset graphs, using the same 44-D node features and v5 SVD. No baseline was tuned or threshold-adjusted on DikeDataset.

| model | family | params | ROC-AUC | PR-AUC | accuracy | balanced acc | TPR | FPR | Brier | AUC diff vs v5 (95% CI); McNemar |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| graphshield_v5 | Ours (ImprovedGraphShield) | 43331 | 0.9927 | 0.9981 | 97.0% | 94.3% | 98.7% | 10.1% | 0.0303 | — |
| gbdt_cfg_stats | Tabular GBDT | 0 | 0.9635 | 0.9897 | 92.0% | 87.0% | 95.2% | 21.3% | 0.0548 | -0.0292 [-0.0363, -0.0221]; McNemar p=0.000 |
| gbdt_stats_plus_pool44 | Tabular GBDT | 0 | 0.9960 | 0.9991 | 96.9% | 95.8% | 97.6% | 5.9% | 0.0211 | 0.0032 [0.0009, 0.0060]; McNemar p=0.836 |
| pool_mlp_no_mp | Non-GNN MLP | 5954 | 0.5212 | 0.8196 | 34.5% | 51.7% | 23.9% | 20.4% | 0.3216 | -0.4715 [-0.4905, -0.4503]; McNemar p=0.000 |
| gcn | Public GNN (Kipf & Welling) | 15426 | 0.8350 | 0.9411 | 64.5% | 72.6% | 59.4% | 14.2% | 0.2004 | -0.1578 [-0.1726, -0.1412]; McNemar p=0.000 |
| gin | Public GNN (Xu et al. / MalNet) | 23748 | 0.8438 | 0.9526 | 77.5% | 77.4% | 77.5% | 22.7% | 0.1476 | -0.1489 [-0.1640, -0.1348]; McNemar p=0.000 |
| gat | Public GNN (Velickovic et al.) | 15682 | 0.9014 | 0.9660 | 81.3% | 82.7% | 80.5% | 15.1% | 0.1446 | -0.0913 [-0.1040, -0.0795]; McNemar p=0.000 |
| vanilla_sage | Public GNN (2-layer GraphSAGE) | 22338 | 0.9624 | 0.9838 | 95.1% | 87.7% | 99.7% | 24.2% | 0.0693 | -0.0304 [-0.0401, -0.0217]; McNemar p=0.000 |

_Paired AUC differences are model minus v5; negative values mean the baseline has lower AUC. McNemar exact tests compare binary predictions: tabular baselines use the 0.5 probability boundary; GNN baselines and v5 use the raw-logit margin `delta_z >= 0`._

**Leak-free baseline sensitivity** (same v5 graph-scored cohort, excluding hashes present in any `data_v3/manifests/*.csv`):

| model | n | ROC-AUC | PR-AUC | accuracy | balanced acc | TPR | FPR | Brier |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| graphshield_v5 | 3429 | 0.9970 | 0.9994 | 98.4% | 96.8% | 99.1% | 5.4% | 0.0228 |
| gbdt_cfg_stats | 3429 | 0.9691 | 0.9934 | 93.3% | 86.5% | 96.4% | 23.4% | 0.0467 |
| gbdt_stats_plus_pool44 | 3429 | 0.9975 | 0.9995 | 97.5% | 96.7% | 97.9% | 4.5% | 0.0163 |
| pool_mlp_no_mp | 3429 | 0.5754 | 0.8821 | 32.7% | 54.7% | 22.8% | 13.5% | 0.3253 |
| gcn | 3429 | 0.8640 | 0.9614 | 63.8% | 74.4% | 59.0% | 10.3% | 0.2004 |
| gin | 3429 | 0.8399 | 0.9610 | 77.0% | 76.6% | 77.2% | 24.0% | 0.1459 |
| gat | 3429 | 0.9324 | 0.9797 | 82.9% | 85.9% | 81.6% | 9.9% | 0.1348 |
| vanilla_sage | 3429 | 0.9705 | 0.9878 | 96.8% | 90.1% | 99.8% | 19.7% | 0.0603 |


## 5. Internal frozen-split reference (not directly comparable)

| model | test AUC | sealed AUC | sealed benign FPR | sealed malware TPR |
| --- | --- | --- | --- | --- |
| gbdt_cfg_stats | 0.7939 | 0.6506 | 48.2% | 62.2% |
| gbdt_stats_plus_pool44 | 0.9502 | 0.9287 | 10.8% | 83.8% |
| pool_mlp_no_mp | 0.8709 | 0.5728 | 50.6% | 59.5% |
| gcn | 0.8527 | 0.7769 | 18.1% | 64.9% |
| gin | 0.8724 | 0.8362 | 21.7% | 67.6% |
| gat | 0.8900 | 0.8776 | 9.6% | 70.3% |
| vanilla_sage | 0.9379 | 0.8105 | 34.9% | 67.6% |
| graphshield_v5 | 0.9246 | 0.9538 | 26.5% | 97.3% |

These internal numbers come from the frozen v5 protocol splits (`outputs_v5/public_benchmark_fold0_seed43.json`) and are shown only as a reference point; they use a different cohort and protocol from the DikeDataset external evaluation above.

## 6. Limitations

- DikeDataset is a 2018 collection; its malware is overwhelmingly x86 (8,967/8,970 PEs; only 3 x64 malware, all abstained), so x64 malware generalization is untested here.
- The DikeDataset PE subset has many more malware than benign files; accuracy is dominated by malware. Balanced accuracy, TPR, and FPR are the primary summaries.
- Production pre-screening abstains on packed/installer/frozen/unsupported samples; those samples never reach the GNN and are counted separately rather than as benign predictions.
- DikeDataset labels are VirusTotal-derived soft labels. Primary families are the argmax of the dataset's soft family columns, not hard ground-truth family assignments.
- Bootstrap intervals are simple class-stratified per-sample intervals (1,000 resamples), not family/vendor-clustered intervals.
- Baseline models are single-seed (seed 43) runs on the frozen v5 splits; v5 numbers on DikeDataset are from the deployed 3-seed ensemble.
