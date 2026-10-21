import os
import json
import re
import time

manifest_path = r"data/processed/manifest.csv"
processed_dir = r"data/processed"

df = pd = __import__('pandas').read_csv(manifest_path)
success = df[df['status'] == 'success']

target_mnemonics = {'hlt', 'in', 'out', 'sti', 'cli', 'iretd', 'wait', 'aam', 'aas', 'das', 'ljmp'}
target_pattern = re.compile(r'"(' + '|'.join(target_mnemonics) + r')"')

print(f"Testing fast text scan on {len(success)} files...")
t0 = time.time()

processed = 0
for idx, r in success.head(500).iterrows():
    fname = r['filename']
    lbl = r['label']
    stem = os.path.splitext(fname)[0]
    folder = 'benign' if lbl == 0 else 'malware'
    json_path = os.path.join(processed_dir, folder, f"{stem}_cfg.json")
    if os.path.exists(json_path):
        with open(json_path, 'r', encoding='utf-8') as f:
            text = f.read()
        matches = target_pattern.findall(text.lower())
        processed += 1

t1 = time.time()
print(f"Scanned {processed} files in {t1-t0:.2f}s (Rate: {processed/(t1-t0):.1f} files/sec)")
