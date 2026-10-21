"""
Root-cause diagnosis: inspect the specific cycle (4292688, 4292699, 4292717, 4292730, 4292745)
from vnetstats.exe to understand exactly WHY it was destroyed.
"""
import sys, json, collections
sys.path.insert(0, "src/cfg")
from reducer import compress_cfg

def parse_addr(a):
    if isinstance(a, int): return a
    try:   return int(a, 16)
    except: return str(a)

path = r"data/processed/benign/vnetstats_cfg.json"
with open(path, 'r', encoding='utf-8') as f:
    cfg = json.load(f)

nodes = cfg['nodes']
edges = cfg['edges']
entry = cfg.get('entry_point')

# Build adjacency
in_e  = {parse_addr(n["address"]): [] for n in nodes}
out_e = {parse_addr(n["address"]): [] for n in nodes}
node_meta = {parse_addr(n["address"]): n for n in nodes}

for e in edges:
    s = parse_addr(e["source"]); t = parse_addr(e["target"])
    if s in out_e: out_e[s].append(e)
    if t in in_e:  in_e[t].append(e)

# Inspect the specific cycle nodes
cycle_nodes = [4292688, 4292699, 4292717, 4292730, 4292745]
print("=== CYCLE NODE DETAILS ===")
for addr in cycle_nodes:
    n = node_meta.get(addr)
    in_d  = len(in_e.get(addr, []))
    out_d = len(out_e.get(addr, []))
    fa    = n.get("function_address") if n else None
    hooked = n.get("is_hooked", False) if n else False
    fa_int = parse_addr(fa) if fa else None
    is_func_entry = (fa_int == addr) if fa_int is not None else False
    print(f"  {hex(addr)}  in={in_d} out={out_d}  func_entry={is_func_entry}  hooked={hooked}")
    print(f"    in_edges:  {[(e['source'], e.get('jumpkind')) for e in in_e.get(addr, [])]}")
    print(f"    out_edges: {[(e['target'], e.get('jumpkind')) for e in out_e.get(addr, [])]}")

print()
print("=== ARE ANY CYCLE NODES CANDIDATES IN ORIGINAL REDUCER? ===")
entry_addr = parse_addr(entry) if entry else None
for addr in cycle_nodes:
    in_d  = len(in_e.get(addr, []))
    out_d = len(out_e.get(addr, []))
    n = node_meta.get(addr, {})
    fa = n.get("function_address")
    fa_int = parse_addr(fa) if fa else None
    is_func_entry = (fa_int == addr) if fa_int is not None else False
    is_hooked = n.get("is_hooked", False)
    is_protected = (addr == entry_addr or is_func_entry or is_hooked or in_d != 1 or out_d != 1)
    print(f"  {hex(addr)}: in={in_d} out={out_d} protected={is_protected}")

# Now run reduction and check which cycle nodes survived
red = compress_cfg(cfg)
red_addrs = {parse_addr(n["address"]) for n in red['nodes']}
print()
print("=== CYCLE NODES IN REDUCED GRAPH? ===")
for addr in cycle_nodes:
    print(f"  {hex(addr)}: {'PRESENT' if addr in red_addrs else 'REMOVED !!!'}")
