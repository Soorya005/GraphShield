import os
import sys
import time
import datetime
import hashlib
import json
import subprocess
import ast
import traceback

DATA_ROOT = "/content/drive/MyDrive/GraphShield"
OUTPUT_ROOT = os.path.join(DATA_ROOT, "outputs")
ORIG_SCRIPT = "/content/graphshield_phase5.py"

def hash_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()

def snapshot_dir(path, exclude_dir=None):
    if not os.path.exists(path):
        return {}
    snap = {}
    
    def on_walk_error(err):
        raise err

    exclude_dir_real = os.path.realpath(exclude_dir) if exclude_dir else None

    for root, _, files in os.walk(path, onerror=on_walk_error):
        root_real = os.path.realpath(root)
        if exclude_dir_real and os.path.commonpath([root_real, exclude_dir_real]) == exclude_dir_real:
            continue
            
        for name in files:
            p = os.path.join(root, name)
            p_real = os.path.realpath(p)
            if exclude_dir_real and os.path.commonpath([p_real, exclude_dir_real]) == exclude_dir_real:
                continue
            # Raises exception if unreadable, intentionally failing closed
            snap[p] = hash_file(p)
    return snap

def verify_ast(src_code, expected_bench_dir, filename="<string>"):
    try:
        compile(src_code, filename, "exec")
        tree = ast.parse(src_code)
    except SyntaxError as e:
        raise ValueError(f"Generated script failed to compile: {e}")
        
    train_calls = 0
    output_root_assignments = 0
    output_root_val = None
    
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "OUTPUT_ROOT":
                    output_root_assignments += 1
                    if isinstance(node.value, ast.Constant):
                        output_root_val = node.value.value
                        
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
                if func_name == "train_arm":
                    train_calls += 1
                    if not node.args or not isinstance(node.args[0], ast.Constant) or node.args[0].value != "original":
                        raise ValueError("train_arm was called with an argument other than 'original'.")
                elif func_name in ("train_reduced", "run_all", "main"):
                    raise ValueError(f"Unexpected runner call detected: {func_name}")
                    
    if output_root_assignments != 1:
        raise ValueError(f"Expected exactly 1 OUTPUT_ROOT assignment, found {output_root_assignments}")
                    
    if output_root_val != expected_bench_dir:
        raise ValueError(f"OUTPUT_ROOT not correctly replaced in AST. Expected {expected_bench_dir}, got {output_root_val}")
        
    if train_calls != 1:
        raise ValueError(f"Expected exactly 1 call to train_arm, found {train_calls}")

def parse_time_output(stderr_text):
    elapsed = None
    peak_ram = None
    for line in stderr_text.splitlines():
        if "Elapsed (wall clock) time" in line:
            elapsed = line.split("):")[-1].strip()
        elif "Maximum resident set size (kbytes)" in line:
            peak_ram = line.split(":")[-1].strip()
            
    return elapsed, peak_ram

def run_benchmark():
    if not os.path.isfile(ORIG_SCRIPT):
        print(f"ERROR: {ORIG_SCRIPT} not found.")
        sys.exit(1)

    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    bench_dir = os.path.join(OUTPUT_ROOT, f"benchmark_original_{timestamp}")
    os.makedirs(bench_dir, exist_ok=True)
    
    print(f"Isolated benchmark directory: {bench_dir}")
    
    with open(ORIG_SCRIPT, "r", encoding="utf-8") as f:
        src = f.read()
    
    target_str = 'OUTPUT_ROOT = "/content/drive/MyDrive/GraphShield/outputs"'
    if src.count(target_str) != 1:
        print(f"ERROR: OUTPUT_ROOT replacement string not found exactly once. Aborting isolation.")
        sys.exit(1)
        
    src = src.replace(target_str, f'OUTPUT_ROOT = {repr(bench_dir)}')
    
    idx = src.find("# SECTION 11")
    if idx == -1:
        print("ERROR: Could not find '# SECTION 11' in original script. Aborting.")
        sys.exit(1)
    
    src = src[:idx]
    src += "\n# --- ISOLATED BENCHMARK EXECUTION ---\n"
    src += "train_arm('original', orig_int_train, orig_int_val, orig_test_pool)\n"
    
    try:
        verify_ast(src, bench_dir)
    except ValueError as e:
        print(f"AST Verification Failed: {e}")
        sys.exit(1)
        
    temp_script = "/content/isolated_benchmark.py"
    with open(temp_script, "w", encoding="utf-8") as f:
        f.write(src)
        
    print("Capturing pre-run production snapshot...")
    try:
        pre_snap = snapshot_dir(OUTPUT_ROOT, exclude_dir=bench_dir)
    except Exception as e:
        print(f"Failed to capture pre-run snapshot: {e}")
        sys.exit(1)
    
    print("Executing benchmark (GRAPHSHIELD_EPOCHS=1)...")
    env = os.environ.copy()
    env["GRAPHSHIELD_EPOCHS"] = "1"
    
    if os.path.exists("/usr/bin/time"):
        cmd = ["/usr/bin/time", "-v", sys.executable, temp_script]
    else:
        print("Warning: /usr/bin/time not found, timing manually without peak RAM profiling.")
        cmd = [sys.executable, temp_script]
        
    ret_code = -1
    res = None
    start_time = time.time()
    elapsed_manual = 0
    try:
        res = subprocess.run(cmd, env=env, capture_output=True, text=True)
        ret_code = res.returncode
    except Exception as e:
        print(f"Subprocess raised exception: {e}")
    finally:
        elapsed_manual = time.time() - start_time
        print("Capturing post-run production snapshot...")
        try:
            post_snap = snapshot_dir(OUTPUT_ROOT, exclude_dir=bench_dir)
        except Exception as e:
            print(f"Failed to capture post-run snapshot: {e}")
            sys.exit(1)
            
        violations = []
        for k, v in post_snap.items():
            if k not in pre_snap:
                violations.append(f"Added: {k}")
            elif pre_snap[k] != v:
                violations.append(f"Modified: {k}")
                
        for k in pre_snap:
            if k not in post_snap:
                violations.append(f"Deleted: {k}")
                
        if violations:
            print("\n[!] CRITICAL SECURITY VIOLATION: Production files were modified outside benchmark directory!")
            for v in violations[:10]:
                print(f"  {v}")
            if len(violations) > 10:
                print(f"  ... and {len(violations)-10} more.")
            print("Run declared FAILED due to snapshot violations.")
            sys.exit(1)
        else:
            print("Snapshot verification PASSED. (Note: This validates the production directory only; it does not prove complete system-wide sandbox isolation).")
            
        if ret_code != 0:
            print(f"\n[!] ERROR: Benchmark run FAILED with exit code {ret_code}")
            if res and res.stdout:
                print("--- stdout ---")
                print(res.stdout)
            if res and res.stderr:
                print("--- stderr ---")
                print(res.stderr)
            sys.exit(1)
            
        json_path = os.path.join(bench_dir, "benchmark_result_original.json")
        if not os.path.exists(json_path):
            print(f"\n[!] ERROR: Benchmark JSON not found at {json_path}")
            sys.exit(1)
            
        try:
            with open(json_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            
            expected_keys = {
                "arm", "best_epoch", "best_val_f1", "best_val_auc", 
                "ckpt_path", "history_path", "peak_gpu_memory_gb", 
                "generated_at", "effective_epochs", "is_benchmark_run"
            }
            actual_keys = set(data.keys())
            if expected_keys - actual_keys:
                print(f"\n[!] ERROR: Benchmark JSON missing required fields: {expected_keys - actual_keys}")
                sys.exit(1)
            if actual_keys - expected_keys:
                print(f"\n[!] ERROR: Benchmark JSON contains unexpected fields: {actual_keys - expected_keys}")
                sys.exit(1)
                
            if data.get("arm") != "original":
                print(f"\n[!] ERROR: Benchmark JSON arm mismatch: expected 'original', got '{data.get('arm')}'")
                sys.exit(1)
            if data.get("effective_epochs") != 1:
                print(f"\n[!] ERROR: Benchmark JSON effective_epochs mismatch: expected 1, got {data.get('effective_epochs')}")
                sys.exit(1)
            if data.get("is_benchmark_run") is not True:
                print(f"\n[!] ERROR: Benchmark JSON is_benchmark_run is not True")
                sys.exit(1)
                
            ckpt_p = data.get("ckpt_path")
            hist_p = data.get("history_path")
            
            # Normalize paths for secure comparison using commonpath
            ckpt_p_real = os.path.realpath(ckpt_p)
            hist_p_real = os.path.realpath(hist_p)
            bench_dir_real = os.path.realpath(bench_dir)

            if os.path.commonpath([ckpt_p_real, bench_dir_real]) != bench_dir_real:
                print(f"\n[!] ERROR: Checkpoint path escaped benchmark dir: {ckpt_p_real}")
                sys.exit(1)
            if os.path.commonpath([hist_p_real, bench_dir_real]) != bench_dir_real:
                print(f"\n[!] ERROR: History path escaped benchmark dir: {hist_p_real}")
                sys.exit(1)
                
            if not os.path.isfile(ckpt_p):
                print(f"\n[!] ERROR: Checkpoint file missing: {ckpt_p}")
                sys.exit(1)
            if not os.path.isfile(hist_p):
                print(f"\n[!] ERROR: History file missing: {hist_p}")
                sys.exit(1)

        except Exception as e:
            print(f"\n[!] JSON/Output Validation exception: {e}")
            sys.exit(1)
            
        print("\n=== Benchmark Successful ===")
        elapsed, peak_ram = None, None
        if res and res.stderr:
            elapsed, peak_ram = parse_time_output(res.stderr)
            
        if elapsed and peak_ram:
            print(f"Elapsed Time (time -v): {elapsed}")
            print(f"Peak RAM (time -v): {peak_ram} kbytes")
        else:
            print(f"Elapsed Time (Manual): {elapsed_manual:.2f} seconds")
            print("Peak RAM: Not available (profiling failed or missing).")

if __name__ == "__main__":
    run_benchmark()
