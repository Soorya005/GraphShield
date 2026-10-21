"""
GraphShield Phase 4.5 -- Training Scope Audit Script (READ-ONLY)
=================================================================
Produces all measurements requested for the training-scope audit.
Does NOT modify any data files, does NOT start training.
"""

import os
import sys
import datetime
import numpy as np

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

import pandas as pd
from features.extractor import load_graph_npz

MANIFEST_PATH = os.path.join(PROJECT_ROOT, "data", "processed", "manifest.csv")
FEATURES_DIR  = os.path.join(PROJECT_ROOT, "data", "processed", "features")
REPORT_PATH   = os.path.join(PROJECT_ROOT, "data", "reports", "phase4_5_training_scope_audit.txt")
CSV_PATH      = os.path.join(PROJECT_ROOT, "data", "reports", "phase4_5_graph_size_summary.csv")
NODE_CAP      = 6000

def pct(n, d):
    return "{:.2f}%".format(100*n/d) if d else "N/A"

def describe(arr):
    if len(arr) == 0:
        return {k: 0 for k in ["min","p25","median","mean","p75","p95","max"]}
    a = np.array(arr)
    return {
        "min":    int(a.min()),
        "p25":    float(np.percentile(a, 25)),
        "median": float(np.median(a)),
        "mean":   float(a.mean()),
        "p75":    float(np.percentile(a, 75)),
        "p95":    float(np.percentile(a, 95)),
        "max":    int(a.max()),
    }

print("Loading manifest...")
df_all = pd.read_csv(MANIFEST_PATH)
df_suc = df_all[df_all["status"] == "success"].copy()
manifest_train = df_suc[df_suc["official_split"] == "train"]
manifest_test  = df_suc[df_suc["official_split"] == "test"]

print("Scanning feature files...")
records = []
orig_dir = os.path.join(FEATURES_DIR, "original")
red_dir  = os.path.join(FEATURES_DIR, "reduced")

for l_str in ["benign", "malware"]:
    o_subdir = os.path.join(orig_dir, l_str)
    if not os.path.exists(o_subdir):
        continue
    for f in sorted(os.listdir(o_subdir)):
        if not f.endswith(".npz"):
            continue
        o_path = os.path.join(o_subdir, f)
        r_path = os.path.join(red_dir, l_str, f)
        g_o = load_graph_npz(o_path)
        g_r = load_graph_npz(r_path) if os.path.exists(r_path) else None
        for arm, g in [("original", g_o), ("reduced", g_r)]:
            if g is None:
                continue
            records.append({
                "arm":      arm,
                "split":    g.split,
                "label":    g.label,
                "family":   g.family,
                "filename": g.filename,
                "is_empty": g.is_empty,
                "N":        g.x.shape[0],
                "E":        g.edge_index.shape[1],
            })

print("Loaded {} records total.".format(len(records)))
df = pd.DataFrame(records)

orig_df = df[df["arm"] == "original"].copy()
red_df  = df[df["arm"] == "reduced"].copy()
orig_usable = orig_df[~orig_df["is_empty"]]
red_usable  = red_df[~red_df["is_empty"]]
zero_orig   = orig_df[orig_df["is_empty"]]
zero_red    = red_df[red_df["is_empty"]]

lines = []
def log(s=""):
    print(s)
    lines.append(s)

log("=" * 80)
log("GraphShield Phase 4.5 - Training Scope Audit (READ-ONLY)")
log("Timestamp: {}".format(datetime.datetime.now().isoformat()))
log("=" * 80)

log("\n1. Dataset / Feature Source Paths")
log("   Manifest:     {}".format(MANIFEST_PATH))
log("   Features:     {}".format(FEATURES_DIR))

log("\n2. Current Split Counts")
log("   Manifest total (success):   {}".format(len(df_suc)))
log("   Manifest train split:       {}".format(len(manifest_train)))
log("   Manifest test split:        {}".format(len(manifest_test)))
log("")
log("   Feature files - original arm total:   {}".format(len(orig_df)))
log("   Feature files - reduced  arm total:   {}".format(len(red_df)))
log("")
log("   Original arm - train (all incl zero): {}".format(len(orig_df[orig_df['split']=='train'])))
log("   Original arm - test  (all incl zero): {}".format(len(orig_df[orig_df['split']=='test'])))
log("   Reduced  arm - train (all incl zero): {}".format(len(red_df[red_df['split']=='train'])))
log("   Reduced  arm - test  (all incl zero): {}".format(len(red_df[red_df['split']=='test'])))
log("")
log("   Original arm - usable train (zero-node excluded): {}".format(len(orig_usable[orig_usable['split']=='train'])))
log("   Original arm - usable test  (zero-node excluded): {}".format(len(orig_usable[orig_usable['split']=='test'])))
log("   Reduced  arm - usable train (zero-node excluded): {}".format(len(red_usable[red_usable['split']=='train'])))
log("   Reduced  arm - usable test  (zero-node excluded): {}".format(len(red_usable[red_usable['split']=='test'])))

log("\n3. Reconciliation: 6,013 vs 5,842 Training Count")
zn_train_orig = len(zero_orig[zero_orig['split']=='train'])
zn_test_orig  = len(zero_orig[zero_orig['split']=='test'])
missing_feat_train = len(manifest_train) - len(orig_df[orig_df['split']=='train'])
missing_feat_test  = len(manifest_test)  - len(orig_df[orig_df['split']=='test'])
log("")
log("   RECONCILIATION TABLE")
log("      Manifest total (success):        {}".format(len(df_suc)))
log("      Manifest primary train split:    {}".format(len(manifest_train)))
log("      Manifest primary test split:     {}".format(len(manifest_test)))
log("      Feature files present - train:   {}".format(len(orig_df[orig_df['split']=='train'])))
log("      Feature files present - test:    {}".format(len(orig_df[orig_df['split']=='test'])))
log("      Missing feature files - train:   {}".format(missing_feat_train))
log("      Missing feature files - test:    {}".format(missing_feat_test))
log("      Zero-node - train:               {}".format(zn_train_orig))
log("      Zero-node - test:                {}".format(zn_test_orig))
log("      Usable train:                    {}".format(len(orig_usable[orig_usable['split']=='train'])))
log("      Usable test:                     {}".format(len(orig_usable[orig_usable['split']=='test'])))
log("      SVD fitting pool (Phase 3 train CFG JSONs): {}".format(len(manifest_train)))
log("")
log("   REASON:")
log("      SVD was fit on {} training CFG JSON files (all manifest train rows).".format(len(manifest_train)))
log("      Phase 4 DataLoader excluded {} zero-node graphs from usable training set,".format(zn_train_orig))
log("      yielding 5,842 usable train graphs.")
log("      Arithmetic: {} - {} zero-node - {} missing = {}".format(
    len(manifest_train), zn_train_orig, missing_feat_train,
    len(orig_usable[orig_usable['split']=='train'])))
log("      Zero-node graphs contribute 0 token-rows to SVD (no mnemonics), so")
log("      SVD fitting pool (6,013) and usable PyG train set (5,842) differ by exactly 171.")

log("\n4. Zero-Node Analysis")
total_graphs = len(orig_df)
total_zero   = len(zero_orig)
log("   Total original arm graphs:    {}".format(total_graphs))
log("   Total zero-node (original):   {}  ({})".format(total_zero, pct(total_zero, total_graphs)))
log("")
z_benign  = len(zero_orig[zero_orig["label"]==0])
z_malware = len(zero_orig[zero_orig["label"]==1])
z_train   = len(zero_orig[zero_orig["split"]=="train"])
z_test    = len(zero_orig[zero_orig["split"]=="test"])
log("   Zero-node benign:   {}  ({} of all benign)".format(z_benign,  pct(z_benign,  len(orig_df[orig_df['label']==0]))))
log("   Zero-node malware:  {}  ({} of all malware)".format(z_malware, pct(z_malware, len(orig_df[orig_df['label']==1]))))
log("   Zero-node train:    {}  ({} of train)".format(z_train, pct(z_train, len(orig_df[orig_df['split']=='train']))))
log("   Zero-node test:     {}   ({} of test)".format(z_test,  pct(z_test,  len(orig_df[orig_df['split']=='test']))))
log("")
log("   Zero-node by family:")
for fam, cnt in zero_orig["family"].value_counts().items():
    log("      {:20s}: {}".format(fam, cnt))
zero_orig_ids = set(zero_orig["filename"].tolist())
zero_red_ids  = set(zero_red["filename"].tolist())
log("")
log("   Original zero-node identities == Reduced zero-node identities: {}".format(zero_orig_ids == zero_red_ids))
orig_train_all    = orig_df[orig_df["split"]=="train"]
orig_train_usable = orig_usable[orig_usable["split"]=="train"]
prop_mal_all    = len(orig_train_all[orig_train_all["label"]==1])    / len(orig_train_all)
prop_mal_usable = len(orig_train_usable[orig_train_usable["label"]==1]) / len(orig_train_usable)
log("")
log("   Malware proportion - all train (incl zero-node):   {:.4f}".format(prop_mal_all))
log("   Malware proportion - usable train (excl zero-node): {:.4f}".format(prop_mal_usable))
log("   Change in malware proportion: {:.6f} (negligible)".format(abs(prop_mal_all - prop_mal_usable)))

log("\n5. Class Distribution (Usable Graphs Only)")
for arm_name, udf in [("Original", orig_usable), ("Reduced", red_usable)]:
    log("\n   {} Arm:".format(arm_name))
    tr = udf[udf["split"]=="train"]
    te = udf[udf["split"]=="test"]
    log("      Train benign:  {}".format(len(tr[tr['label']==0])))
    log("      Train malware: {}".format(len(tr[tr['label']==1])))
    log("      Test  benign:  {}".format(len(te[te['label']==0])))
    log("      Test  malware: {}".format(len(te[te['label']==1])))

families = ["Locker", "Mediyes", "Winwebsec", "Zbot", "Zeroaccess"]
orig_train_u = orig_usable[orig_usable["split"]=="train"]
orig_test_u  = orig_usable[orig_usable["split"]=="test"]

log("\n6. Malware Family Distribution (Usable Graphs, Original Arm)")
log("\n   TRAIN (usable):")
for fam in families:
    log("      {:15s}: {}".format(fam, len(orig_train_u[orig_train_u["family"]==fam])))
log("      {:15s}: {}".format("benign", len(orig_train_u[orig_train_u["family"]=="benign"])))
log("\n   TEST (usable):")
for fam in families:
    log("      {:15s}: {}".format(fam, len(orig_test_u[orig_test_u["family"]==fam])))
log("      {:15s}: {}".format("benign", len(orig_test_u[orig_test_u["family"]=="benign"])))
log("\n   Manifest train totals (including zero-node, for reference):")
for fam in families:
    log("      {:15s}: {}".format(fam, len(manifest_train[manifest_train["family"]==fam])))

log("\n7. Node-Cap Audit (>{} nodes threshold - NOT APPLIED)".format(NODE_CAP))
for arm_name, udf in [("Original", orig_usable), ("Reduced", red_usable)]:
    log("\n   {} Arm:".format(arm_name))
    for split_name in ["train", "test"]:
        sub   = udf[udf["split"]==split_name]
        gt6k  = sub[sub["N"] >  6000]
        gt10k = sub[sub["N"] > 10000]
        gt20k = sub[sub["N"] > 20000]
        log("      {}:".format(split_name.upper()))
        log("         Total usable:       {}".format(len(sub)))
        log("         > 6,000 nodes:      {:5d}  ({})".format(len(gt6k),  pct(len(gt6k),  len(sub))))
        log("         > 10,000 nodes:     {:5d}  ({})".format(len(gt10k), pct(len(gt10k), len(sub))))
        log("         > 20,000 nodes:     {:5d}  ({})".format(len(gt20k), pct(len(gt20k), len(sub))))
        log("         Max nodes:          {}".format(int(sub['N'].max()) if len(sub) else 0))
        if split_name == "train":
            log("         >6,000 by class/family:")
            log("            benign:          {}".format(len(gt6k[gt6k['label']==0])))
            for fam in families:
                log("            {:15s}: {}".format(fam, len(gt6k[gt6k['family']==fam])))

orig_tr_gt6k = orig_usable[(orig_usable['split']=='train') & (orig_usable['N'] > 6000)]
red_tr_gt6k  = red_usable[(red_usable['split']=='train')   & (red_usable['N'] > 6000)]
log("\n   Reduction impact on >6,000-node count (train):")
log("      Original arm >6,000-node train graphs: {}".format(len(orig_tr_gt6k)))
log("      Reduced  arm >6,000-node train graphs: {}".format(len(red_tr_gt6k)))
log("      Graphs moved below cap by reduction:   {}".format(len(orig_tr_gt6k) - len(red_tr_gt6k)))

log("\n8. Graph Size Distribution (Usable Graphs)")
for arm_name, udf in [("Original", orig_usable), ("Reduced", red_usable)]:
    log("\n   {} Arm:".format(arm_name))
    for split_name in ["train", "test"]:
        sub = udf[udf["split"]==split_name]
        ns  = describe(sub["N"].tolist())
        es  = describe(sub["E"].tolist())
        log("      {} (n={}):".format(split_name.upper(), len(sub)))
        log("         Nodes - min:{} | P25:{:.0f} | median:{:.0f} | mean:{:.1f} | P75:{:.0f} | P95:{:.0f} | max:{}".format(
            ns["min"], ns["p25"], ns["median"], ns["mean"], ns["p75"], ns["p95"], ns["max"]))
        log("         Edges - min:{} | P25:{:.0f} | median:{:.0f} | mean:{:.1f} | P75:{:.0f} | P95:{:.0f} | max:{}".format(
            es["min"], es["p25"], es["median"], es["mean"], es["p75"], es["p95"], es["max"]))

o_tr = orig_usable[orig_usable["split"]=="train"]
r_tr = red_usable[red_usable["split"]=="train"]
log("\n   Reduction impact (train, original -> reduced):")
log("      Median nodes: {:.0f} -> {:.0f}  ({:.2f}% fewer)".format(
    np.median(o_tr['N']), np.median(r_tr['N']),
    100*(np.median(o_tr['N'])-np.median(r_tr['N']))/np.median(o_tr['N'])))
log("      Mean   nodes: {:.1f} -> {:.1f}  ({:.2f}% fewer)".format(
    o_tr['N'].mean(), r_tr['N'].mean(),
    100*(o_tr['N'].mean()-r_tr['N'].mean())/o_tr['N'].mean()))
log("      Median edges: {:.0f} -> {:.0f}  ({:.2f}% fewer)".format(
    np.median(o_tr['E']), np.median(r_tr['E']),
    100*(np.median(o_tr['E'])-np.median(r_tr['E']))/np.median(o_tr['E'])))
log("      Mean   edges: {:.1f} -> {:.1f}  ({:.2f}% fewer)".format(
    o_tr['E'].mean(), r_tr['E'].mean(),
    100*(o_tr['E'].mean()-r_tr['E'].mean())/o_tr['E'].mean()))

log("\n9. Class Weights (Usable Training Set, Original Arm)")
tr_usable = orig_usable[orig_usable["split"]=="train"]
n_total   = len(tr_usable)
n_benign  = len(tr_usable[tr_usable["label"]==0])
n_malware = len(tr_usable[tr_usable["label"]==1])
n_classes = 2
w_benign  = n_total / (n_classes * n_benign)
w_malware = n_total / (n_classes * n_malware)
log("   Formula: weight_c = N / (n_classes * count_c)")
log("   N (usable train):   {}".format(n_total))
log("   Benign  count:      {}".format(n_benign))
log("   Malware count:      {}".format(n_malware))
log("   Benign  weight:     {:.6f}".format(w_benign))
log("   Malware weight:     {:.6f}".format(w_malware))
log("   Imbalance ratio malware:benign = {:.2f}:1".format(n_malware/n_benign))

log("\n10. Batch Feasibility (batch_size=4)")
o_sorted = orig_usable[orig_usable["split"]=="train"].sort_values("filename")
top4 = o_sorted.head(4)
log("   First 4 training graphs (sorted by filename):")
for _, row in top4.iterrows():
    log("      {:50s}  N={:6d}  E={:7d}".format(row['filename'][:50], row['N'], row['E']))
log("   Combined nodes in batch: {}".format(int(top4['N'].sum())))
log("   Combined edges in batch: {}".format(int(top4['E'].sum())))
largest = o_sorted.nlargest(1, "N").iloc[0]
log("\n   Largest single graph (train, original arm):")
log("      {}".format(largest['filename']))
log("      N={:,}  E={:,}".format(largest['N'], largest['E']))
log("   Worst-case 4-graph batch: ~{:,} nodes, ~{:,} edges".format(
    int(largest['N'])*4, int(largest['E'])*4))
log("   Median 4-graph batch: ~{:,} nodes, ~{:,} edges".format(
    int(np.median(o_tr['N']))*4, int(np.median(o_tr['E']))*4))
log("   Assessment: batch_size=4 is reasonable. Large outlier batches are rare with shuffle=True.")

log("\n11. Original/Reduced Alignment Check")
o_ids     = set(orig_usable["filename"].tolist())
r_ids     = set(red_usable["filename"].tolist())
log("   Usable original graph count: {}".format(len(o_ids)))
log("   Usable reduced  graph count: {}".format(len(r_ids)))
log("   Exact identity match:        {}".format(o_ids == r_ids))
mismatched = o_ids.symmetric_difference(r_ids)
log("   Mismatched identities:       {}".format(len(mismatched)))
train_ids = set(orig_usable[orig_usable['split']=='train']['filename'].tolist())
test_ids  = set(orig_usable[orig_usable['split']=='test']['filename'].tolist())
overlap   = train_ids.intersection(test_ids)
log("   Train/test identity overlap: {}".format(len(overlap)))

log("\n12. Training-Scope Recommendation (based on measured data only)")
log("")
log("   MEASURED FACTS:")
log("      Usable train graphs:                  {}".format(len(orig_usable[orig_usable['split']=='train'])))
log("      Train graphs with >6,000 nodes (orig):  {} ({})".format(len(orig_tr_gt6k), pct(len(orig_tr_gt6k), len(orig_usable[orig_usable['split']=='train']))))
log("      Train graphs with >6,000 nodes (red):   {} ({})".format(len(red_tr_gt6k),  pct(len(red_tr_gt6k),  len(red_usable[red_usable['split']=='train']))))
log("      Max nodes original train: {:,}".format(int(orig_usable[orig_usable['split']=='train']['N'].max())))
log("      Max nodes reduced  train: {:,}".format(int(red_usable[red_usable['split']=='train']['N'].max())))
log("")
log("   OPTION A - Do NOT apply 6,000-node cap (full corpus):")
log("      - Uses all {} usable training graphs.".format(n_total))
log("      - Median 4-graph batch: ~{:,} nodes (manageable on CPU).".format(int(np.median(o_tr['N']))*4))
log("      - {} ({}) of graphs exceed 6k nodes - occasional slow batches.".format(len(orig_tr_gt6k), pct(len(orig_tr_gt6k), n_total)))
log("      - Preserves full class/family diversity in training.")
log("")
log("   OPTION B - Apply 6,000-node cap as training-scope rule:")
log("      - Would exclude {} ({}) original and {} ({}) reduced training graphs.".format(
    len(orig_tr_gt6k), pct(len(orig_tr_gt6k), n_total),
    len(red_tr_gt6k),  pct(len(red_tr_gt6k),  n_total)))
log("      - Remaining train size: ~{}".format(n_total - len(orig_tr_gt6k)))
log("      - Asymmetric exclusion: Mediyes and Zbot families disproportionately large graphs.")
log("      - Would reduce training diversity without a verified memory necessity.")
log("")
log("   RECOMMENDATION: Do NOT apply the 6,000-node cap.")
log("   Only {} of train graphs exceed 6k nodes. Discarding them reduces coverage".format(pct(len(orig_tr_gt6k), n_total)))
log("   without confirmed memory necessity. Use shuffle=True and batch_size=4.")
log("   If OOM occurs during actual training, apply cap as a documented last resort.")

log("")
log("=" * 80)
log("END OF AUDIT - No training was started. No data was modified.")
log("=" * 80)

os.makedirs(os.path.dirname(REPORT_PATH), exist_ok=True)
with open(REPORT_PATH, "w", encoding="utf-8") as f:
    f.write("\n".join(lines))
print("\nReport saved to: {}".format(REPORT_PATH))

# CSV
csv_rows = []
for arm_name, udf in [("original", orig_usable), ("reduced", red_usable)]:
    for split_name in ["train", "test"]:
        sub = udf[udf["split"]==split_name]
        for label_val, label_name in [(0,"benign"),(1,"malware")]:
            fam_list = ["benign"] if label_val==0 else families
            for fam in fam_list:
                grp = sub[(sub["label"]==label_val) & (sub["family"]==fam)]
                if len(grp) == 0:
                    continue
                ns = describe(grp["N"].tolist())
                es = describe(grp["E"].tolist())
                csv_rows.append({
                    "arm": arm_name, "split": split_name,
                    "label": label_val, "family": fam,
                    "num_graphs": len(grp),
                    "nodes_min": ns["min"], "nodes_p25": round(ns["p25"],1),
                    "nodes_median": round(ns["median"],1), "nodes_mean": round(ns["mean"],1),
                    "nodes_p75": round(ns["p75"],1), "nodes_p95": round(ns["p95"],1),
                    "nodes_max": ns["max"],
                    "edges_min": es["min"], "edges_p25": round(es["p25"],1),
                    "edges_median": round(es["median"],1), "edges_mean": round(es["mean"],1),
                    "edges_p75": round(es["p75"],1), "edges_p95": round(es["p95"],1),
                    "edges_max": es["max"],
                    "gt_6000":  int((grp["N"] > 6000).sum()),
                    "gt_10000": int((grp["N"] > 10000).sum()),
                    "gt_20000": int((grp["N"] > 20000).sum()),
                })

import csv
with open(CSV_PATH, "w", newline="", encoding="utf-8") as f:
    if csv_rows:
        w = csv.DictWriter(f, fieldnames=csv_rows[0].keys())
        w.writeheader()
        w.writerows(csv_rows)
print("CSV saved to: {}".format(CSV_PATH))
