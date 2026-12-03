# GraphShield: project context and rules

GraphShield is a GNN malware detector for native, unpacked x86/x64 Windows PE
binaries (thesis + live demo). Pipeline: angr CFGFast -> PCC compression ->
node features (struct12 + svd32 tokens) -> GraphSAGE -> verdict
(BENIGN / REVIEW / MALWARE / ABSTAIN) + GNNExplainer. Web demo: FastAPI/uvicorn
(src/web/*). Repo: c:\Users\SOORYA\projects\major project\malware.
angr runs in WSL2 (angr==9.2.213, capstone==5.0.6). Do not upgrade angr.

## Ground rules (non-negotiable)
1. One heavy CPU job at a time. Estimate runtime in your notes.
2. Commit any split/manifest change BEFORE the training run that uses it.
3. Single-use holdouts: never tune on holdout_x64_benign_fpr,
   holdout_v2_third_party, sealed_*, or holdout_v3_toolchain.
4. No raw-PE features as model inputs (Rich Header, imports, entropy are INFO
   and routing/abstain only).
5. Do not change CFGFast knobs in src/web/bundle.py. Live extraction stays
   CFGFast(normalize=True, data_references=True, resolve_indirect_jumps=True).
   Do not change timeouts (60s x86 / 120s x64).
6. Never download, execute, or touch malware unless the user has explicitly
   said "go" in this chat AND the key file exists. Never print, log or commit
   keys (ABUSECH_AUTH_KEY is read from env only). Malware stays on WSL2 ext4,
   never /mnt/c (Defender deletes files there). Never execute any payload.
7. Never delete data, compact the vhdx, run EMBER, or train v3 unless the user
   says so explicitly in this chat.
8. Commit after each step with a clear message. Keep pre-existing unrelated
   uncommitted files untouched.

## Reporting rules
- Report what you measured, n, and limits. Do not oversell. Say what you
  skipped or did not check. Don't assert a cause until it's tested.
- Label results as descriptive when n is small. Use vendor-clustered CIs
  (the MSYS2 bundle is one cluster).
- Stop and report on any unexpected failure or any result that contradicts
  the roadmap. Don't push on.
- Don't tune detectors or thresholds on a single failing example.

## Key findings so far (do not contradict without evidence)
- The v2 cache (stage2_cache_v2, 4,124 graphs) mixes extraction settings:
  595 malware graphs used normalize=False/rij=False (100% malware, none
  benign), 459 benign used data_references=True, and the rest used
  normalize=True/data_references=False. This confounds batch with label.
- Mirror counterfactual: 100 OOF benign x86 files re-extracted with
  normalize=False scored +8.9 logits higher on average (98/98 up, 74
  BENIGN->MALWARE). 16/16 normalize=False malware re-extracted the deployed
  way shifted down (7 left MALWARE). Most consistent with a learned
  extraction-setting signature (OOD input not ruled out). The shift also
  correlates with relative edge loss (r ~ -0.67).
- Consequence: v2 CV AUCs (x86 0.988 etc.), Phase 1/2 results and malware
  recall are PROVISIONAL. The CobaltStrike zero-shot ablation (all 123 CS
  graphs in one batch) is the least confounded. The v2 production model
  (best_production_graphshield_v3.pt = v2-protocol Fold 0 model; the name is
  misleading) is a baseline that demonstrates the confound, not a deployable
  detector.
- Fixed bugs: is_hooked train/serve skew in bundle.py (live matches frozen
  scores, mean |dlogit| 2.6e-5); pefile fast_load=True skipped Rich Header
  parsing (Phase 0 "0/191 malware have Rich Header" was wrong; corrected
  32/92 readable survivors vs 97.6% of benign).
- Other facts: PCC is lossy (8% disagreement, -4.5pp accuracy); explainer
  faithfulness is modest/inconclusive; UPX gate caught 96/96 stock UPX by
  section name (entropy fallback caught 10/10 renamed); PACKED/INSTALLER
  heuristics were adjusted after observing failures (disclose); 61% of
  Go/MinGW raw malware timed out; holdout_x64_benign_fpr is Microsoft-OS only
  (76% DLLs); 35/36 MSYS2 benign are false positives on every seed;
  benign_v3 timeouts are real (serial retry recovered 6/72).

## v3 plan (current)
Single extraction setting for ALL graphs, via one shared function
(src.web.bundle.run_angr_subprocess), parameters logged per SHA. v3 is
trained from scratch, NEVER from stage2_cache_v2. Benign-only expansion
(MV-v3) is withdrawn because it worsens the confound. Needs malware raw PEs
re-retrieved (878 missing: 726 MalwareBazaar, ~152 theZoo) with a >=70%
success target and a family-balance check.
v3 pass/fail: (1) non-MSVC benign FPR drops >=25pp vs v2 on
holdout_v3_toolchain (vendor-clustered paired bootstrap, upper CI < 25%);
(2) regression guard: OOF AUC and MSVC benign FPR within max(seed SD, 0.005);
(3) non-MSVC malware TPR drop <=5pp if n>=30, else Inconclusive.

## Key files
graphshield_execution_roadmap.md, docs/RESULTS_DRAFT.md,
V3_DATA_AND_EXTRACTION_PLAN.md, PHASE6_CANDIDATE_VENDORS_AND_V3_SCHEMA.md,
data_v3/manifests/protocol_splits_v2.csv and protocol_splits_v3.csv,
scripts/extract_v3_uniform_benign.py, scripts/collect_v3_toolchain_benign.py,
scripts/retrieve_and_extract_v3_malware.py, src/web/bundle.py,
src/models/abstention.py, outputs_v2/, outputs_v3/.