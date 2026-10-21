import os
import sys
import json
import pytest
from unittest.mock import patch, MagicMock

# Import functions to test
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'colab')))
import colab_benchmark

class TestColabBenchmark:
    def test_verify_ast_valid(self):
        src = """OUTPUT_ROOT = "/path/to/bench_dir"
train_arm('original', orig_int_train, orig_int_val, orig_test_pool)
"""
        # Should not raise
        colab_benchmark.verify_ast(src, "/path/to/bench_dir")

    def test_verify_ast_malformed_compilation_fails(self):
        src = """OUTPUT_ROOT = "/path/to/bench_dir"
train_arm('original'  # Missing closing parenthesis
"""
        with pytest.raises(ValueError, match="Generated script failed to compile"):
            colab_benchmark.verify_ast(src, "/path/to/bench_dir")

    def test_verify_ast_wrong_output_root(self):
        src = """OUTPUT_ROOT = "/wrong/path"
train_arm('original')
"""
        with pytest.raises(ValueError, match="OUTPUT_ROOT not correctly replaced in AST"):
            colab_benchmark.verify_ast(src, "/path/to/bench_dir")

    def test_verify_ast_multiple_train_calls(self):
        src = """OUTPUT_ROOT = "/path/to/bench_dir"
train_arm('original')
train_arm('original')
"""
        with pytest.raises(ValueError, match="Expected exactly 1 call to train_arm"):
            colab_benchmark.verify_ast(src, "/path/to/bench_dir")

    def test_verify_ast_wrong_arm_arg(self):
        src = """OUTPUT_ROOT = "/path/to/bench_dir"
train_arm('reduced')
"""
        with pytest.raises(ValueError, match="train_arm was called with an argument other than 'original'"):
            colab_benchmark.verify_ast(src, "/path/to/bench_dir")

    @patch('colab_benchmark.hashlib.sha256')
    def test_snapshot_dir_unreadable_file_fails_closed(self, mock_sha256, tmp_path):
        # Create a dummy file
        test_file = tmp_path / "test.txt"
        test_file.write_text("hello")
        
        # Mock open to raise PermissionError
        with patch('builtins.open', side_effect=PermissionError("Access denied")):
            with pytest.raises(PermissionError):
                colab_benchmark.snapshot_dir(str(tmp_path))

    @patch('colab_benchmark.subprocess.run')
    @patch('colab_benchmark.snapshot_dir')
    @patch('colab_benchmark.os.makedirs')
    @patch('colab_benchmark.os.path.isfile')
    @patch('builtins.open')
    @patch('colab_benchmark.verify_ast')
    def test_subprocess_exception_takes_snapshot_and_fails(self, mock_verify, mock_open, mock_isfile, mock_makedirs, mock_snapshot, mock_subproc):
        mock_isfile.return_value = True
        mock_snapshot.side_effect = [{"file1": "hash1"}, {"file1": "hash1"}] # Pre and post snap are the same
        
        # Simulate a source code that passes string checks
        mock_file = MagicMock()
        mock_file.read.return_value = 'OUTPUT_ROOT = "/content/drive/MyDrive/GraphShield/outputs"\n# SECTION 11'
        mock_open.return_value.__enter__.return_value = mock_file
        
        mock_subproc.side_effect = Exception("OS ran out of memory")
        
        with patch('colab_benchmark.sys.exit') as mock_exit:
            with patch('builtins.print') as mock_print:
                colab_benchmark.run_benchmark()
                
        # Subprocess exception should result in an exit code 1
        mock_exit.assert_called_with(1)
        
        # But we must have called snapshot twice (pre and post)
        assert mock_snapshot.call_count == 2
        
        # Verify the exception was caught and printed
        mock_print.assert_any_call("Subprocess raised exception: OS ran out of memory")
        # And since ret_code != 0 (it defaults to -1 on exception), it prints FAILED
        mock_print.assert_any_call("\n[!] ERROR: Benchmark run FAILED with exit code -1")

    @patch('colab_benchmark.subprocess.run')
    @patch('colab_benchmark.snapshot_dir')
    @patch('colab_benchmark.os.makedirs')
    @patch('colab_benchmark.os.path.isfile')
    @patch('colab_benchmark.os.path.exists')
    @patch('builtins.open')
    @patch('colab_benchmark.verify_ast')
    def test_invalid_json_missing_fields(self, mock_verify, mock_open, mock_exists, mock_isfile, mock_makedirs, mock_snapshot, mock_subproc):
        mock_isfile.return_value = True
        mock_exists.return_value = True # For json path
        mock_snapshot.side_effect = [{}, {}] # Clean snapshot
        
        mock_subproc.return_value = MagicMock(returncode=0)
        
        def open_side_effect(*args, **kwargs):
            mock_f = MagicMock()
            if args and args[0] == colab_benchmark.ORIG_SCRIPT:
                mock_f.read.return_value = 'OUTPUT_ROOT = "/content/drive/MyDrive/GraphShield/outputs"\n# SECTION 11'
            elif args and "json" in str(args[0]):
                mock_f.read.return_value = '{"arm": "original"}' # Missing fields!
            else:
                mock_f.read.return_value = ''
            
            mock_cm = MagicMock()
            mock_cm.__enter__.return_value = mock_f
            return mock_cm
            
        mock_open.side_effect = open_side_effect
        
        with patch('colab_benchmark.json.load') as mock_json:
            mock_json.return_value = {"arm": "original"} # Missing all other fields
            with patch('colab_benchmark.sys.exit') as mock_exit:
                with patch('builtins.print') as mock_print:
                    colab_benchmark.run_benchmark()
                    
            mock_exit.assert_called_with(1)
            # Find the print call about missing fields
            missing_call = [call for call in mock_print.call_args_list if "missing required fields" in call[0][0]]
            assert len(missing_call) == 1

    @patch('colab_benchmark.subprocess.run')
    @patch('colab_benchmark.snapshot_dir')
    @patch('colab_benchmark.os.makedirs')
    @patch('colab_benchmark.os.path.isfile')
    @patch('colab_benchmark.os.path.exists')
    @patch('builtins.open')
    @patch('colab_benchmark.verify_ast')
    def test_json_output_path_escape_attempt(self, mock_verify, mock_open, mock_exists, mock_isfile, mock_makedirs, mock_snapshot, mock_subproc):
        mock_isfile.return_value = True
        mock_exists.return_value = True # For json path
        mock_snapshot.side_effect = [{}, {}] # Clean snapshot
        
        mock_subproc.return_value = MagicMock(returncode=0)
        
        def open_side_effect(*args, **kwargs):
            mock_f = MagicMock()
            if args and args[0] == colab_benchmark.ORIG_SCRIPT:
                mock_f.read.return_value = 'OUTPUT_ROOT = "/content/drive/MyDrive/GraphShield/outputs"\n# SECTION 11'
            else:
                mock_f.read.return_value = ''
                
            mock_cm = MagicMock()
            mock_cm.__enter__.return_value = mock_f
            return mock_cm
            
        mock_open.side_effect = open_side_effect
        
        with patch('colab_benchmark.json.load') as mock_json:
            # Provide a complete JSON but with malicious paths
            mock_json.return_value = {
                "arm": "original", "best_epoch": 1, "best_val_f1": 0.9, "best_val_auc": 0.9,
                "ckpt_path": "/etc/passwd", # Escaped path!
                "history_path": "/content/drive/MyDrive/GraphShield/outputs/benchmark_original_123/hist.csv", # Valid path (assuming)
                "peak_gpu_memory_gb": 0, "generated_at": "now", "effective_epochs": 1, "is_benchmark_run": True
            }
            with patch('colab_benchmark.sys.exit') as mock_exit:
                with patch('builtins.print') as mock_print:
                    colab_benchmark.run_benchmark()
                    
            mock_exit.assert_called_with(1)
            escaped_call = [call for call in mock_print.call_args_list if "Checkpoint path escaped benchmark dir" in call[0][0]]
            assert len(escaped_call) == 1

    def test_snapshot_dir_path_prefix_collision(self, tmp_path):
        import os
        # Create a mock directory structure
        bench_dir = tmp_path / "outputs" / "benchmark_123"
        collision_dir = tmp_path / "outputs" / "benchmark_1234"
        bench_dir.mkdir(parents=True)
        collision_dir.mkdir(parents=True)
        (collision_dir / "test.txt").write_text("hello")
        
        # Test that excluding benchmark_123 does not exclude benchmark_1234
        snap = colab_benchmark.snapshot_dir(str(tmp_path / "outputs"), exclude_dir=str(bench_dir))
        assert str(collision_dir / "test.txt") in snap

    def test_verify_ast_duplicate_output_root(self):
        src = """OUTPUT_ROOT = "/path/to/bench_dir"
OUTPUT_ROOT = "/path/to/bench_dir"
train_arm('original')
"""
        with pytest.raises(ValueError, match="Expected exactly 1 OUTPUT_ROOT assignment"):
            colab_benchmark.verify_ast(src, "/path/to/bench_dir")

    def test_verify_ast_unexpected_runner_calls(self):
        src = """OUTPUT_ROOT = "/path/to/bench_dir"
train_arm('original')
main()
"""
        with pytest.raises(ValueError, match="Unexpected runner call detected: main"):
            colab_benchmark.verify_ast(src, "/path/to/bench_dir")

    @patch('colab_benchmark.os.walk')
    def test_snapshot_dir_traversal_errors(self, mock_walk, tmp_path):
        def walk_side_effect(*args, **kwargs):
            if 'onerror' in kwargs and kwargs['onerror']:
                kwargs['onerror'](PermissionError("Traversal denied"))
            return []
        
        mock_walk.side_effect = walk_side_effect
        with pytest.raises(PermissionError, match="Traversal denied"):
            colab_benchmark.snapshot_dir(str(tmp_path))
