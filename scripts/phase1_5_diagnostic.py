import os
import json
import pandas as pd
from collections import defaultdict
from datetime import datetime

TARGET_MNEMONICS = {'hlt', 'in', 'out', 'sti', 'cli', 'iretd', 'wait', 'aam', 'aas', 'das', 'ljmp'}

def main():
    manifest_path = r"data/processed/manifest.csv"
    processed_dir = r"data/processed"
    txt_report_path = r"data/reports/phase1_5_mnemonic_diagnostic.txt"
    csv_report_path = r"data/reports/phase1_5_function_metrics.csv"
    
    os.makedirs(r"data/reports", exist_ok=True)
    
    df_manifest = pd.read_csv(manifest_path)
    success_df = df_manifest[df_manifest['status'] == 'success']
    
    print(f"Loaded manifest, {len(success_df)} successful files to process.")
    
    # Global tracking
    total_cfgs = 0
    total_nodes = 0
    total_instructions = 0
    
    nodes_missing_func = 0
    instructions_missing_func = 0
    
    # Store function metrics for CSV
    all_functions = []
    
    # Store CFG-level suspicious stats to find the "manually observed" CFG
    cfg_stats = []
    
    start_time = datetime.now()
    
    for idx, row in success_df.iterrows():
        fname = row['filename']
        label = row['label']
        family = row['family'] if pd.notnull(row['family']) else 'benign'
        split_name = row['official_split']
        folder = 'benign' if label == 0 else 'malware'
        stem = os.path.splitext(fname)[0]
        json_path = os.path.join(processed_dir, folder, f"{stem}_cfg.json")
        
        if not os.path.exists(json_path):
            continue
            
        with open(json_path, 'r', encoding='utf-8') as f:
            try:
                data = json.load(f)
            except json.JSONDecodeError:
                continue
                
        total_cfgs += 1
        cfg_suspicious_count = 0
        cfg_instructions = 0
        
        # Group by function
        func_stats = defaultdict(lambda: {'instructions': 0, 'suspicious': 0, 'func_name': None})
        
        nodes = data.get('nodes', [])
        for node in nodes:
            total_nodes += 1
            inst_count = node.get('instruction_count', 0)
            if inst_count == 0 and node.get('size', 0) > 0:
                inst_count = max(node.get('size', 0) // 4, 1) # Fallback if missing
                
            total_instructions += inst_count
            cfg_instructions += inst_count
            
            # Count suspicious mnemonics
            mnemonics = node.get('mnemonics', [])
            suspicious_in_node = sum(1 for m in mnemonics if m.lower() in TARGET_MNEMONICS)
            cfg_suspicious_count += suspicious_in_node
            
            # Function attribution
            f_addr = node.get('function_address')
            f_name = node.get('function_name')
            
            if f_addr is None or str(f_addr).strip() == '':
                nodes_missing_func += 1
                instructions_missing_func += inst_count
                # Do not group into artificial function, skip from function-level metrics
            else:
                func_stats[f_addr]['instructions'] += inst_count
                func_stats[f_addr]['suspicious'] += suspicious_in_node
                if f_name:
                    func_stats[f_addr]['func_name'] = f_name
                    
        cfg_density = cfg_suspicious_count / cfg_instructions if cfg_instructions > 0 else 0
        cfg_stats.append({
            'filename': fname,
            'label': label,
            'family': family,
            'split': split_name,
            'cfg_instructions': cfg_instructions,
            'cfg_suspicious': cfg_suspicious_count,
            'cfg_density': cfg_density
        })
        
        # Record function-level stats
        for f_addr, stats in func_stats.items():
            f_inst = stats['instructions']
            f_susp = stats['suspicious']
            f_name = stats['func_name']
            if f_inst > 0:
                f_density = f_susp / f_inst
                # Only keep functions that actually have suspicious mnemonics to save memory/CSV space
                if f_susp > 0:
                    all_functions.append({
                        'filename': fname,
                        'family': family,
                        'label': 'malware' if label == 1 else 'benign',
                        'split': split_name,
                        'function_address': f_addr,
                        'function_name': f_name,
                        'instructions': f_inst,
                        'suspicious': f_susp,
                        'density': f_density,
                        'cfg_density': cfg_density
                    })
                    
        if total_cfgs % 1000 == 0:
            print(f"Processed {total_cfgs} files...")

    end_time = datetime.now()
    duration = (end_time - start_time).total_seconds()
    
    # Process results
    df_funcs = pd.DataFrame(all_functions)
    if len(df_funcs) > 0:
        df_funcs.to_csv(csv_report_path, index=False)
        top_10 = df_funcs.sort_values(by=['density', 'suspicious'], ascending=[False, False]).head(10)
    else:
        top_10 = pd.DataFrame()
        
    df_cfgs = pd.DataFrame(cfg_stats)
    manually_observed = df_cfgs[df_cfgs['cfg_suspicious'] >= len(TARGET_MNEMONICS) // 2].sort_values(by='cfg_suspicious', ascending=False)
    # If couldn't find one with many different ones, just sort by most suspicious mnemonics
    if len(manually_observed) == 0:
        manually_observed = df_cfgs[df_cfgs['cfg_suspicious'] > 0].sort_values(by='cfg_suspicious', ascending=False).head(5)
    else:
        manually_observed = manually_observed.head(5)

    # Calculate recommendation A/B/C/D
    # Hypothesis: If function level density is much higher than CFG level (e.g. max function density > 0.1), 
    # it means whole-CFG watered it down (B - Diagnostic too coarse). 
    # If even at function level density is very low, maybe extraction didn't pull those instructions (C).
    max_func_density = df_funcs['density'].max() if len(df_funcs) > 0 else 0
    max_cfg_density = df_cfgs['cfg_density'].max() if len(df_cfgs) > 0 else 0
    
    if max_func_density >= 0.05 and max_cfg_density < 0.05:
        recommendation = "B - Diagnostic too coarse (Function-level grouping reveals strong density signals hidden at CFG-level)"
    elif max_func_density < 0.01:
        recommendation = "C - Evidence requires CFG extraction investigation (Suspicious mnemonics are practically absent even at function level)"
    elif max_func_density >= 0.05 and max_cfg_density >= 0.05:
        recommendation = "A - Diagnostic adequate (Both CFG-level and function-level capture the signal)"
    else:
        recommendation = "D - Insufficient evidence"
        
    lines = []
    lines.append("================================================================================")
    lines.append("         GRAPHSHIELD PHASE 1.5 CFG MNEMONIC DIAGNOSTIC REPORT                   ")
    lines.append("================================================================================")
    lines.append(f"Timestamp               : {datetime.now().isoformat()}")
    lines.append(f"Total Scanned CFGs      : {total_cfgs:,}")
    lines.append(f"Total Nodes Processed   : {total_nodes:,}")
    lines.append(f"Processing Time         : {duration:.2f} seconds")
    lines.append("================================================================================\n")
    
    lines.append("1. ATTRIBUTION MISSINGNESS (Data Quality Check)")
    lines.append("--------------------------------------------------------------------------------")
    lines.append(f"Nodes missing function_address        : {nodes_missing_func:,} ({(nodes_missing_func/total_nodes)*100:.2f}% of all nodes)")
    lines.append(f"Instructions missing function_address : {instructions_missing_func:,} ({(instructions_missing_func/total_instructions)*100:.2f}% of all instructions)")
    lines.append("Note: These were excluded from function-level density calculations to strictly follow schema semantics.\n")
    
    lines.append("2. MANUALLY OBSERVED CFG INVESTIGATION")
    lines.append("--------------------------------------------------------------------------------")
    if len(manually_observed) > 0:
        lines.append("Identified top CFGs containing target suspicious mnemonics:")
        for idx, row in manually_observed.iterrows():
            lines.append(f"  - File: {row['filename']}")
            lines.append(f"    Family: {row['family']} | Suspicious Count: {row['cfg_suspicious']} | CFG Density: {row['cfg_density']:.4f}")
    else:
        lines.append("Could not locate any CFGs containing the target suspicious mnemonics.\n")
    lines.append("")
    
    lines.append("3. WHOLE-CFG VS FUNCTION-LEVEL DENSITY COMPARISON")
    lines.append("--------------------------------------------------------------------------------")
    lines.append(f"Max Whole-CFG Density Observed : {max_cfg_density:.4f}")
    lines.append(f"Max Function-Level Density     : {max_func_density:.4f}")
    if len(df_funcs) > 0:
        mean_func = df_funcs['density'].mean()
        lines.append(f"Mean Function-Level Density (when >0) : {mean_func:.4f}")
    lines.append("")
    
    lines.append("4. TOP 10 HIGHEST-DENSITY FUNCTION OUTLIERS")
    lines.append("--------------------------------------------------------------------------------")
    if len(top_10) > 0:
        lines.append(f"{'Filename':<35} | {'Function Addr':<15} | {'Inst.':<6} | {'Susp.':<6} | {'Density'}")
        lines.append("-" * 80)
        for idx, row in top_10.iterrows():
            fname_trunc = row['filename'][:33] + ".." if len(row['filename']) > 35 else row['filename']
            lines.append(f"{fname_trunc:<35} | {row['function_address']:<15} | {row['instructions']:<6} | {row['suspicious']:<6} | {row['density']:.4f}")
    else:
        lines.append("No functions with suspicious mnemonics were found.")
    lines.append("\n")
    
    lines.append("5. STRATIFIED RESULTS (Functions with Suspicious Mnemonics)")
    lines.append("--------------------------------------------------------------------------------")
    if len(df_funcs) > 0:
        lines.append(f"{'Category':<15} | {'Func Count':<10} | {'Max Density':<15}")
        lines.append("-" * 50)
        for cat in df_funcs['family'].unique():
            sub = df_funcs[df_funcs['family'] == cat]
            lines.append(f"{cat:<15} | {len(sub):<10} | {sub['density'].max():.4f}")
            
        lines.append("\nBy Label:")
        for cat in df_funcs['label'].unique():
            sub = df_funcs[df_funcs['label'] == cat]
            lines.append(f"{cat:<15} | {len(sub):<10} | {sub['density'].max():.4f}")
    else:
        lines.append("No data to stratify.")
    lines.append("\n")
    
    lines.append("6. FINAL RECOMMENDATION")
    lines.append("--------------------------------------------------------------------------------")
    lines.append(recommendation)
    lines.append("================================================================================")
    
    report_content = "\n".join(lines)
    with open(txt_report_path, 'w', encoding='utf-8') as f:
        f.write(report_content)
        
    print(f"Audit completed. Report written to {txt_report_path}")
    print(f"Final Recommendation: {recommendation}")

if __name__ == "__main__":
    main()
