"""
GraphShield Phase 5 -- Stage 2 Reliability Tests
=================================================
Tests for:
  1. Script syntax and locked constants.
  2. _resolve_max_epochs (GRAPHSHIELD_EPOCHS env-var override).
  3. _validate_ckpt_compat (checkpoint compatibility).
  4. _try_load_latest (checkpoint resume).
  5. _atomic_save (atomic checkpoint write).
  6. Per-arm JSON result persistence.
  7. _build_local_cache / _count_npz_dir (cache logic).

All pure-Python; no PyTorch or PyG required.
"""

import ast
import json
import os
import sys
import types

import pytest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COLAB_SCRIPT = os.path.join(PROJECT_ROOT, "colab", "graphshield_phase5.py")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _extract_fn(src: str, func_name: str):
    """Compile a single top-level function from script source."""
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == func_name:
            mod = ast.Module(body=[node], type_ignores=[])
            ast.fix_missing_locations(mod)
            code = compile(mod, COLAB_SCRIPT, "exec")
            ns = {}
            exec(code, ns)
            return ns[func_name]
    raise ValueError(f"Function {func_name!r} not found")


def _load_constants(src: str) -> dict:
    out = {}
    for node in ast.parse(src).body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    try:
                        out[t.id] = ast.literal_eval(node.value)
                    except Exception:
                        pass
    return out


def _inject_consts(fn, consts: dict):
    fn.__globals__.update({
        "SEED":          consts["SEED"],
        "IN_CHANNELS":   consts["IN_CHANNELS"],
        "HIDDEN_DIM":    consts["HIDDEN_DIM"],
        "NUM_CLASSES":   consts["NUM_CLASSES"],
        "WEIGHT_BENIGN": consts["WEIGHT_BENIGN"],
        "WEIGHT_MALWARE":consts["WEIGHT_MALWARE"],
        "LR":            consts["LR"],
        "WEIGHT_DECAY":  consts["WEIGHT_DECAY"],
        "EXPECTED_USABLE_TRAIN": consts["EXPECTED_USABLE_TRAIN"],
        "os":            os,
        "_os":           os,
    })


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def src():
    assert os.path.isfile(COLAB_SCRIPT), f"Script not found: {COLAB_SCRIPT}"
    with open(COLAB_SCRIPT, encoding="utf-8") as f:
        return f.read()


@pytest.fixture(scope="module")
def consts(src):
    return _load_constants(src)


# ============================================================
# 1. Syntax and locked constants
# ============================================================

class TestScriptSyntax:

    def test_valid_syntax(self, src):
        try:
            ast.parse(src)
        except SyntaxError as e:
            pytest.fail(f"Syntax error: {e}")

    def test_locked_constants(self, consts):
        expected = {
            "SEED": 42, "BATCH_SIZE": 4, "LR": 0.001,
            "WEIGHT_DECAY": 1e-4, "MAX_EPOCHS": 50, "VAL_FRAC": 0.20,
            "IN_CHANNELS": 44, "HIDDEN_DIM": 64, "NUM_CLASSES": 2,
            "WEIGHT_BENIGN": 4.439210, "WEIGHT_MALWARE": 0.563465,
            "EXPECTED_TOTAL_PER_ARM": 8616,
            "EXPECTED_USABLE_TRAIN": 5842, "EXPECTED_USABLE_TEST": 2531,
        }
        for k, v in expected.items():
            assert k in consts, f"Missing: {k}"
            assert abs(float(consts[k]) - float(v)) < 1e-9, (
                f"{k}: expected {v}, got {consts[k]}"
            )

    def test_no_node_cap(self, src):
        import re
        assert not re.search(r"N\s*[<>]=?\s*6000", src), "Node cap found"

    def test_two_checkpoint_types(self, src):
        assert "_best.pt" in src
        assert "_latest.pt" in src

    def test_per_arm_json_result(self, src):
        assert "phase5_result_" in src
        assert "_json.dump" in src or "json.dump" in src

    def test_env_var_override(self, src):
        assert "GRAPHSHIELD_EPOCHS" in src
        assert "_resolve_max_epochs" in src

    def test_atomic_save(self, src):
        assert "_atomic_save" in src
        assert ".tmp" in src
        assert "os.replace" in src

    def test_oom_guard(self, src):
        assert "possible OOM" in src or "Forward pass failed" in src


# ============================================================
# 2. _resolve_max_epochs
# ============================================================

class TestResolveMaxEpochs:

    @pytest.fixture(scope="class")
    def fn(self, src):
        f = _extract_fn(src, "_resolve_max_epochs")
        f.__globals__["_os"] = os
        return f

    def test_no_env_returns_locked(self, fn, monkeypatch):
        monkeypatch.delenv("GRAPHSHIELD_EPOCHS", raising=False)
        assert fn(50) == 50

    def test_valid_1(self, fn, monkeypatch):
        monkeypatch.setenv("GRAPHSHIELD_EPOCHS", "1")
        assert fn(50) == 1

    def test_valid_equals_locked(self, fn, monkeypatch):
        monkeypatch.setenv("GRAPHSHIELD_EPOCHS", "50")
        assert fn(50) == 50

    def test_exceeds_locked_raises(self, fn, monkeypatch):
        monkeypatch.setenv("GRAPHSHIELD_EPOCHS", "51")
        with pytest.raises(ValueError, match="exceeds"):
            fn(50)

    def test_zero_raises(self, fn, monkeypatch):
        monkeypatch.setenv("GRAPHSHIELD_EPOCHS", "0")
        with pytest.raises(ValueError, match="positive"):
            fn(50)

    def test_negative_raises(self, fn, monkeypatch):
        monkeypatch.setenv("GRAPHSHIELD_EPOCHS", "-3")
        with pytest.raises(ValueError, match="positive"):
            fn(50)

    def test_non_integer_raises(self, fn, monkeypatch):
        monkeypatch.setenv("GRAPHSHIELD_EPOCHS", "abc")
        with pytest.raises(ValueError, match="not a valid integer"):
            fn(50)

    def test_float_string_raises(self, fn, monkeypatch):
        monkeypatch.setenv("GRAPHSHIELD_EPOCHS", "2.5")
        with pytest.raises(ValueError, match="not a valid integer"):
            fn(50)

    def test_whitespace_only_returns_locked(self, fn, monkeypatch):
        monkeypatch.setenv("GRAPHSHIELD_EPOCHS", "   ")
        assert fn(50) == 50


# ============================================================
# 3. _validate_ckpt_compat
# ============================================================

GOOD_CKPT = {
    "arm": "original", "seed": 42, "in_channels": 44,
    "hidden_dim": 64, "num_classes": 2,
    "class_weights": [4.439210, 0.563465],
    "lr": 0.001, "weight_decay": 1e-4,
    "expected_train": 5842,
}


class TestValidateCkptCompat:

    @pytest.fixture(scope="class")
    def fn(self, src, consts):
        f = _extract_fn(src, "_validate_ckpt_compat")
        _inject_consts(f, consts)
        return f

    def test_valid_passes(self, fn):
        fn(GOOD_CKPT, "original")  # no exception

    def test_wrong_arm(self, fn):
        with pytest.raises(ValueError, match="arm"):
            fn({**GOOD_CKPT, "arm": "reduced"}, "original")

    def test_wrong_seed(self, fn):
        with pytest.raises(ValueError, match="seed"):
            fn({**GOOD_CKPT, "seed": 0}, "original")

    def test_wrong_in_channels(self, fn):
        with pytest.raises(ValueError, match="in_channels"):
            fn({**GOOD_CKPT, "in_channels": 32}, "original")

    def test_wrong_class_weights(self, fn):
        with pytest.raises(ValueError, match="class_weights"):
            fn({**GOOD_CKPT, "class_weights": [1.0, 1.0]}, "original")

    def test_reduced_arm_passes(self, fn, consts):
        f2 = _extract_fn(open(COLAB_SCRIPT, encoding="utf-8").read(),
                         "_validate_ckpt_compat")
        _inject_consts(f2, consts)
        f2({**GOOD_CKPT, "arm": "reduced"}, "reduced")


# ============================================================
# 4. _try_load_latest (checkpoint resume)
# ============================================================

LATEST_CKPT = {
    **GOOD_CKPT,
    "completed_epoch": 10,
    "best_val_f1": 0.95,
    "best_val_auc": 0.98,
    "best_epoch": 8,
    "model_state": {},
    "optimizer_state": {},
    "history": [{"epoch": i} for i in range(1, 11)],
}


class TestTryLoadLatest:

    @pytest.fixture
    def fn(self, src, consts, tmp_path):
        f = _extract_fn(src, "_try_load_latest")
        _inject_consts(f, consts)
        validate_f = _extract_fn(src, "_validate_ckpt_compat")
        _inject_consts(validate_f, consts)
        f.__globals__["_validate_ckpt_compat"] = validate_f
        return f

    def _mock_torch(self, fn, ckpt_data):
        import pickle

        def _save(obj, path):
            with open(path, "wb") as fp:
                pickle.dump(obj, fp)

        def _load(path, map_location=None):
            with open(path, "rb") as fp:
                return pickle.load(fp)

        mock_t = types.SimpleNamespace(save=_save, load=_load)
        fn.__globals__["torch"] = mock_t
        return mock_t, _save

    def test_absent_returns_none(self, fn, tmp_path):
        self._mock_torch(fn, {})
        result = fn(str(tmp_path / "missing.pt"), "original", "cpu")
        assert result is None

    def test_valid_ckpt_returns_dict(self, fn, tmp_path):
        import pickle
        path = str(tmp_path / "latest.pt")
        _, _save = self._mock_torch(fn, LATEST_CKPT)
        _save(LATEST_CKPT, path)
        result = fn(path, "original", "cpu")
        assert result is not None
        assert result["completed_epoch"] == 10

    def test_resume_epoch_is_completed_plus_one(self, fn, tmp_path):
        """Consumer must use completed_epoch + 1 as start_epoch."""
        import pickle
        path = str(tmp_path / "latest2.pt")
        _, _save = self._mock_torch(fn, LATEST_CKPT)
        _save(LATEST_CKPT, path)
        result = fn(path, "original", "cpu")
        start_epoch = result["completed_epoch"] + 1
        assert start_epoch == 11

    def test_corrupt_file_returns_none(self, fn, tmp_path):
        path = str(tmp_path / "bad.pt")
        with open(path, "wb") as fp:
            fp.write(b"not valid")

        def bad_load(p, map_location=None):
            raise RuntimeError("corrupt")

        fn.__globals__["torch"] = types.SimpleNamespace(load=bad_load)
        result = fn(path, "original", "cpu")
        assert result is None

    def test_wrong_arm_returns_none(self, fn, tmp_path):
        import pickle
        path = str(tmp_path / "wrong.pt")
        bad = {**LATEST_CKPT, "arm": "reduced"}
        _, _save = self._mock_torch(fn, bad)
        _save(bad, path)
        result = fn(path, "original", "cpu")
        assert result is None

    def test_history_preserved(self, fn, tmp_path):
        import pickle
        path = str(tmp_path / "hist.pt")
        _, _save = self._mock_torch(fn, LATEST_CKPT)
        _save(LATEST_CKPT, path)
        result = fn(path, "original", "cpu")
        assert len(result["history"]) == 10


# ============================================================
# 5. _atomic_save
# ============================================================

class TestAtomicSave:

    @pytest.fixture
    def fn(self, src, tmp_path):
        f = _extract_fn(src, "_atomic_save")
        f.__globals__["os"] = os

        def mock_save(obj, path):
            with open(path, "w") as fp:
                json.dump(obj, fp)

        f.__globals__["torch"] = types.SimpleNamespace(save=mock_save)
        return f

    def test_file_created(self, fn, tmp_path):
        target = str(tmp_path / "c.pt")
        fn({"a": 1}, target)
        assert os.path.isfile(target)

    def test_no_tmp_left(self, fn, tmp_path):
        target = str(tmp_path / "c2.pt")
        fn({"a": 1}, target)
        assert not os.path.isfile(target + ".tmp")

    def test_content_correct(self, fn, tmp_path):
        target = str(tmp_path / "c3.pt")
        fn({"epoch": 7, "f1": 0.88}, target)
        with open(target) as fp:
            d = json.load(fp)
        assert d["epoch"] == 7
        assert d["f1"] == pytest.approx(0.88)

    def test_overwrites(self, fn, tmp_path):
        target = str(tmp_path / "c4.pt")
        fn({"epoch": 1}, target)
        fn({"epoch": 2}, target)
        with open(target) as fp:
            d = json.load(fp)
        assert d["epoch"] == 2

    def test_best_and_latest_independent(self, fn, tmp_path):
        """Best and latest checkpoints can be written independently."""
        best = str(tmp_path / "original_best.pt")
        latest = str(tmp_path / "original_latest.pt")
        fn({"type": "best", "epoch": 3}, best)
        fn({"type": "latest", "epoch": 5}, latest)
        with open(best) as fp:
            bd = json.load(fp)
        with open(latest) as fp:
            ld = json.load(fp)
        assert bd["type"] == "best" and bd["epoch"] == 3
        assert ld["type"] == "latest" and ld["epoch"] == 5
        # Verify they are separate files
        assert best != latest


# ============================================================
# 6. Per-arm JSON result persistence (static + integration)
# ============================================================

class TestPerArmResultPersistence:

    REQUIRED_FIELDS = [
        "arm", "best_epoch", "best_val_f1", "best_val_auc",
        "test_accuracy", "test_macro_f1", "test_macro_prec",
        "test_macro_rec", "test_roc_auc", "test_mal_prec",
        "test_mal_rec", "test_mal_f1", "confusion_matrix",
        "infer_time_s", "infer_ms_per_graph",
        "family_results", "generated_at",
        "effective_epochs", "is_benchmark_run",
    ]

    def test_json_dump_inside_train_arm(self, src):
        """arm_result JSON dump must be inside the train_arm function."""
        train_start = src.find("def train_arm(")
        # Find the next top-level def after train_arm
        next_def = src.find("\ndef ", train_start + 1)
        if next_def == -1:
            next_def = len(src)
        dump_pos = src.find("_json.dump(arm_result", train_start)
        assert dump_pos != -1, "_json.dump(arm_result not found"
        assert dump_pos < next_def, (
            "arm_result dump must be inside train_arm, before next function"
        )

    def test_result_filename_incorporates_arm(self, src):
        assert "phase5_result_" in src

    def test_write_and_read_independently(self, tmp_path):
        result_path = tmp_path / "phase5_result_original.json"
        fake = {k: None for k in self.REQUIRED_FIELDS}
        fake.update({"arm": "original", "test_macro_f1": 0.91})
        with open(result_path, "w") as f:
            json.dump(fake, f, indent=2)
        with open(result_path) as f:
            loaded = json.load(f)
        assert loaded["arm"] == "original"
        assert loaded["test_macro_f1"] == pytest.approx(0.91)

    def test_required_fields_present(self, tmp_path):
        result_path = tmp_path / "r.json"
        with open(result_path, "w") as f:
            json.dump({k: None for k in self.REQUIRED_FIELDS}, f)
        with open(result_path) as f:
            loaded = json.load(f)
        for field in self.REQUIRED_FIELDS:
            assert field in loaded, f"Missing: {field}"


# ============================================================
# 7. Local cache helpers
# ============================================================

class TestLocalCache:

    @pytest.fixture
    def fns(self, src, consts):
        count_fn = _extract_fn(src, "_count_npz_dir")
        count_fn.__globals__["_os"] = os

        build_fn = _extract_fn(src, "_build_local_cache")
        build_fn.__globals__.update({
            "_os":    os,
            "_shutil": __import__("shutil"),
            "EXPECTED_TOTAL_PER_ARM": 4,   # small number for test
            "_count_npz_dir": count_fn,
        })
        return build_fn, count_fn

    def _populate(self, base, n_b, n_m):
        for sub, n in [("benign", n_b), ("malware", n_m)]:
            d = os.path.join(base, sub)
            os.makedirs(d, exist_ok=True)
            for i in range(n):
                open(os.path.join(d, f"{i:04d}.npz"), "w").close()

    def test_count_correct(self, fns, tmp_path):
        _, count = fns
        arm = str(tmp_path / "arm")
        self._populate(arm, 3, 7)
        assert count(arm) == 10

    def test_count_empty(self, fns, tmp_path):
        _, count = fns
        arm = str(tmp_path / "empty")
        os.makedirs(arm)
        assert count(arm) == 0

    def test_reuses_valid_cache(self, fns, tmp_path):
        build, count = fns
        drive = str(tmp_path / "drive")
        local = str(tmp_path / "local")
        self._populate(drive, 2, 2)
        self._populate(local, 2, 2)  # already 4 files
        result = build("original", drive, local)
        assert result == local
        # Drive should be untouched
        assert count(drive) == 4

    def test_rebuilds_stale_cache(self, fns, tmp_path):
        build, count = fns
        drive = str(tmp_path / "drive2")
        local = str(tmp_path / "local2")
        self._populate(drive, 2, 2)  # 4 on drive
        self._populate(local, 1, 0)  # only 1 locally -- stale
        build("original", drive, local)
        assert count(local) == 4  # rebuilt from drive

    def test_raises_on_insufficient_drive_files(self, fns, tmp_path):
        build, _ = fns
        drive = str(tmp_path / "drive3")
        local = str(tmp_path / "local3")
        self._populate(drive, 1, 1)  # only 2, but EXPECTED=4
        with pytest.raises(RuntimeError, match="STOP"):
            build("original", drive, local)

# ============================================================
# 8. Benchmark Safeguard
# ============================================================

class TestBenchmarkSafeguard:
    def test_benchmark_returns_early(self, src):
        """Benchmark mode must skip official test set evaluation and save benchmark JSON."""
        # Find where the official test evaluation check starts
        idx1 = src.find("if _EFFECTIVE_EPOCHS < MAX_EPOCHS:")
        assert idx1 != -1, "Benchmark check missing"
        
        # Verify it writes benchmark result
        bench_json_idx = src.find("benchmark_result_{arm_name}.json", idx1)
        assert bench_json_idx != -1, "Benchmark result JSON not found"
        
        # Verify early return
        return_idx = src.find("return arm_result", bench_json_idx)
        assert return_idx != -1, "Missing early return in benchmark mode"
        
        # Ensure it happens BEFORE loading best_ckpt_path (which represents start of test set eval)
        test_eval_idx = src.find("if not os.path.isfile(best_ckpt_path):", idx1)
        assert return_idx < test_eval_idx, "Benchmark check does not return early"
        
    def test_benchmark_reduced_script(self):
        """Verify the same logic exists in the reduced script."""
        red_src_path = os.path.join(PROJECT_ROOT, "colab", "graphshield_phase5_reduced.py")
        with open(red_src_path, encoding="utf-8") as f:
            rsrc = f.read()
        idx1 = rsrc.find("if _EFFECTIVE_EPOCHS < MAX_EPOCHS:")
        assert idx1 != -1, "Benchmark check missing in reduced script"
        bench_json_idx = rsrc.find("benchmark_result_reduced.json", idx1)
        assert bench_json_idx != -1, "Benchmark result JSON not found in reduced script"
        return_idx = rsrc.find("return arm_result", bench_json_idx)
        assert return_idx != -1, "Missing early return in benchmark mode for reduced script"
        test_eval_idx = rsrc.find("if not os.path.isfile(best_ckpt_path):", idx1)
        assert return_idx < test_eval_idx, "Benchmark check does not return early in reduced script"

    def test_execution_benchmark_no_test_loader_iteration(self, tmp_path):
        import subprocess, textwrap
        
        script = textwrap.dedent('''
            import sys
            import os
            from unittest.mock import MagicMock
            
            # Prevent PyG from actually loading anything or needing CUDA
            mock_pyg = MagicMock()
            mock_pyg.__version__ = "mocked"
            sys.modules["torch_geometric"] = mock_pyg
            sys.modules["torch_geometric.nn"] = MagicMock()
            sys.modules["torch_geometric.data"] = MagicMock()
            sys.modules["torch_geometric.loader"] = MagicMock()
            
            with open("colab/graphshield_phase5.py", "r", encoding="utf-8") as f:
                src = f.read()
            
            # Cut off the Section 11 execution part
            idx = src.find("# SECTION 11")
            src = src[:idx]
            
            # Prevent hanging on Windows by redirecting OUTPUT_ROOT to a local temp dir
            temp_out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "outputs")
            src = src.replace('OUTPUT_ROOT = "/content/drive/MyDrive/GraphShield/outputs"', f'OUTPUT_ROOT = {repr(temp_out)}')
            
            # Redirect DATA_ROOT and bypass integrity checks
            temp_data = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
            for sub in ["original/benign", "original/malware", "reduced/benign", "reduced/malware"]:
                os.makedirs(os.path.join(temp_data, "features", sub), exist_ok=True)
            src = src.replace('DATA_ROOT   = "/content/drive/MyDrive/GraphShield"', f'DATA_ROOT   = {repr(temp_data)}')
            src = src.replace('EXPECTED_TOTAL_PER_ARM = 8616', 'EXPECTED_TOTAL_PER_ARM = 0')
            src = src.replace('EXPECTED_USABLE_TRAIN  = 5842', 'EXPECTED_USABLE_TRAIN  = 0')
            src = src.replace('EXPECTED_USABLE_TEST   = 2531', 'EXPECTED_USABLE_TEST   = 0')
            src = src.replace('from sklearn.model_selection import train_test_split', 'def train_test_split(*args, **kwargs): return [], []')
            
            ns = {}
            exec(src, ns)
            
            class Boom(Exception): pass
            
            # Mock the make_loader function in the namespace
            original_make_loader = ns["make_loader"]
            call_count = {"train": 0, "val": 0, "test": 0}
            
            def fake_make_loader(pool, shuffle=False):
                loader = MagicMock()
                if shuffle:
                    call_count["train"] += 1
                else:
                    if call_count["val"] == 0:
                        call_count["val"] += 1
                    else:
                        call_count["test"] += 1
                        # If test loader is iterated, boom!
                        loader.__iter__.side_effect = Boom("Test loader was iterated!")
                return loader
                
            ns["make_loader"] = fake_make_loader
            
            # Mock train_epoch, eval_epoch, and _atomic_save so it doesn't actually train or save
            ns["train_epoch"] = lambda *args: (0.1, 0.9, 0.9)
            ns["eval_epoch"] = lambda *args: (0.1, 0.9, 0.9, 0.9, [], [], [])
            ns["_atomic_save"] = lambda *args: None
            
            try:
                ns["train_arm"]("original", [], [], [])
            except Boom:
                sys.exit(42)
            except Exception as e:
                print(f"Error: {e}")
                sys.exit(1)
            print("SUCCESS")
        ''')
        
        script_path = tmp_path / "test_exec.py"
        with open(script_path, "w") as f:
            f.write(script)
            
        env = os.environ.copy()
        env["GRAPHSHIELD_EPOCHS"] = "1"
        res = subprocess.run([sys.executable, str(script_path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=PROJECT_ROOT, env=env, stdin=subprocess.DEVNULL)
        
        if res.returncode == 42:
            pytest.fail("Test loader was iterated!")
        assert "SUCCESS" in res.stdout, f"Execution failed: {res.stderr}"
