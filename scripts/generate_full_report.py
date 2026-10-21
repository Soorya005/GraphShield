import pandas as pd
import numpy as np
from pathlib import Path

def generate_report():
    manifest_path = Path('C:/Users/SOORYA/projects/major project/malware/data/processed/manifest.csv')
    if not manifest_path.exists():
        print(f"Manifest not found at {manifest_path}")
        return

    df = pd.read_csv(manifest_path)
    total_attempted = len(df)
    
    print("============================================================")
    print("PHASE 1 FULL EXTRACTION AGGREGATE REPORT")
    print("============================================================")
    
    success_df = df[df['status'] == 'success']
    failed_df = df[df['status'] == 'failure']
    timeout_df = df[df['status'] == 'timeout']
    
    print(f"Total Attempted: {total_attempted}")
    print(f"Successful:      {len(success_df)}")
    print(f"Failed (crash):  {len(failed_df)}")
    print(f"Timeout (>120s): {len(timeout_df)}")
    print(f"Overall Success: {(len(success_df)/total_attempted)*100 if total_attempted else 0:.1f}%")
    print("\n--- Success Rate by Class ---")
    for lbl_name, lbl_val in [('Benign', 0), ('Malware', 1)]:
        sub = df[df['label'] == lbl_val]
        if len(sub) > 0:
            succ = len(sub[sub['status'] == 'success'])
            print(f"{lbl_name}: {succ}/{len(sub)} ({succ/len(sub)*100:.1f}%)")

    print("\n--- Success Rate by Malware Family ---")
    malware_df = df[df['label'] == 1]
    for family in malware_df['family'].unique():
        sub = malware_df[malware_df['family'] == family]
        if len(sub) > 0:
            succ = len(sub[sub['status'] == 'success'])
            print(f"{family:12s}: {succ}/{len(sub)} ({succ/len(sub)*100:.1f}%)")
            
    print("\n--- Exception Breakdown ---")
    print(df[df['status'] != 'success']['failure_reason'].value_counts())
    
    def compute_stats(series):
        series = pd.to_numeric(series, errors='coerce').dropna()
        if len(series) == 0: return {'min': 0, 'median': 0, 'mean': 0, 'p95': 0, 'max': 0}
        return {'min': np.min(series), 'median': np.median(series), 'mean': np.mean(series), 'p95': np.percentile(series, 95), 'max': np.max(series)}

    print("\n--- Graph Statistics (Successful Only) ---")
    metrics = {
        'Node Count': 'num_nodes',
        'Edge Count': 'num_edges',
        'Extract Time (s)': 'extraction_time_s',
        'Conn. Components': 'num_connected_components',
        'Largest Comp Frac': 'largest_component_fraction',
        'Entry Reachability': 'entry_point_reachability',
        'Duplicate Addrs': 'duplicate_address_count',
        'Regular Self-Loops': 'self_loop_regular',
        'Hooked Self-Loops': 'self_loop_hooked'
    }
    
    for lbl_name, lbl_val in [('Benign', 0), ('Malware', 1)]:
        print(f"\n[{lbl_name} Medians/Means]")
        sub = success_df[success_df['label'] == lbl_val]
        if len(sub) == 0:
            continue
        for name, col in metrics.items():
            s = compute_stats(sub[col])
            print(f"  {name:18s}: median={s['median']:.2f}, mean={s['mean']:.2f}, max={s['max']:.2f}")

    print("\n--- >6,000 Node Constraints ---")
    success_df_copy = success_df.copy()
    success_df_copy['num_nodes'] = pd.to_numeric(success_df_copy['num_nodes'], errors='coerce')
    over_6k = success_df_copy[success_df_copy['num_nodes'] > 6000]
    total_succ = len(success_df_copy)
    
    print(f"Total samples >6,000 nodes: {len(over_6k)} out of {total_succ} ({len(over_6k)/total_succ*100 if total_succ else 0:.1f}%)")
    
    b_6k = over_6k[over_6k['label'] == 0]
    m_6k = over_6k[over_6k['label'] == 1]
    tot_b = len(success_df_copy[success_df_copy['label'] == 0])
    tot_m = len(success_df_copy[success_df_copy['label'] == 1])
    
    print(f"Benign >6,000:  {len(b_6k)} / {tot_b} ({len(b_6k)/tot_b*100 if tot_b else 0:.1f}%)")
    print(f"Malware >6,000: {len(m_6k)} / {tot_b} ({len(m_6k)/tot_m*100 if tot_m else 0:.1f}%)")
    
    print("\n>6,000 by Malware Family:")
    for family in m_6k['family'].unique():
        fam_6k = len(m_6k[m_6k['family'] == family])
        fam_tot = len(success_df_copy[(success_df_copy['label'] == 1) & (success_df_copy['family'] == family)])
        print(f"  {family:12s}: {fam_6k}/{fam_tot} ({fam_6k/fam_tot*100 if fam_tot else 0:.1f}%)")
        
    print("\n>6,000 by Official Split:")
    for split in ['train', 'test']:
        spl_6k = len(over_6k[over_6k['official_split'] == split])
        spl_tot = len(success_df_copy[success_df_copy['official_split'] == split])
        print(f"  {split:12s}: {spl_6k}/{spl_tot} ({spl_6k/spl_tot*100 if spl_tot else 0:.1f}%)")
        
    print("============================================================")

if __name__ == '__main__':
    generate_report()
