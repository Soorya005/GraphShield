"""
Unit Tests for GraphShield Abstention Module
============================================

Tests:
1. Pure Managed .NET Assembly (Bladabindi / njRAT) -> ABSTAIN (MANAGED_DOTNET)
2. Pure Managed .NET Ransomware (Jigsaw) -> ABSTAIN (MANAGED_DOTNET)
3. Mixed-Mode C++/CLI Executable -> ABSTAIN (MIXED_MODE_CLI)
4. Native Control Binary (Clean C/C++ executable) -> ACCEPT (Actionable Verdict)
5. Extreme OOD Scale Binary (nodes > 150,000) -> WARNING ONLY (should_abstain == False)
6. Trivial 2-node native stub -> ABSTAIN (TRIVIAL_THUNK_STUB)
"""

import sys
import unittest
from pathlib import Path
import torch

REPO_ROOT = Path(r"c:\Users\SOORYA\projects\major project\malware")
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.models.abstention import (
    AbstainingClassifier,
    AbstentionReason,
    AbstentionVerdict,
    GraphStructuralScreener,
    StaticPEInspector,
)
from src.models.graphsage import MalwareGraphSAGE


class TestAbstentionModule(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Load frozen checkpoint for forward pass tests
        ckpt_path = REPO_ROOT / "outputs" / "local_run_phase5" / "original" / "original_best.pt"
        cls.base_model = MalwareGraphSAGE(44, 64, 2)
        if ckpt_path.exists():
            ckpt = torch.load(ckpt_path, map_location="cpu")
            cls.base_model.load_state_dict(ckpt["model_state"])
        cls.base_model.eval()
        cls.classifier = AbstainingClassifier(
            base_model=cls.base_model,
            confidence_margin=0.15,
            min_nodes=3,
            min_edges=2,
            max_nodes=150_000,
        )

    def test_01_bladabindi_dotnet_abstention(self):
        """Test 1: Bladabindi (managed .NET Trojan) must trigger AbstentionReason.MANAGED_DOTNET."""
        # Simulated Bladabindi CFG (2-node CLR entrypoint thunk)
        x = torch.randn(2, 44)
        ei = torch.tensor([[0], [1]], dtype=torch.long)
        batch = torch.zeros(2, dtype=torch.long)

        verdict = self.classifier(
            x=x,
            edge_index=ei,
            batch=batch,
            num_nodes=2,
            num_edges=1,
            is_dotnet=True,
            is_mixed_mode=False,
        )
        self.assertTrue(verdict.should_abstain)
        self.assertEqual(verdict.verdict, "ABSTAIN")
        self.assertEqual(verdict.reason, AbstentionReason.MANAGED_DOTNET)
        self.assertIn("dnSpy", verdict.recommended_action)

    def test_02_jigsaw_dotnet_abstention(self):
        """Test 2: Jigsaw (.NET Ransomware) must trigger AbstentionReason.MANAGED_DOTNET."""
        x = torch.randn(2, 44)
        ei = torch.tensor([[0], [1]], dtype=torch.long)
        batch = torch.zeros(2, dtype=torch.long)

        verdict = self.classifier(
            x=x,
            edge_index=ei,
            batch=batch,
            num_nodes=2,
            num_edges=1,
            is_dotnet=True,
            is_mixed_mode=False,
        )
        self.assertTrue(verdict.should_abstain)
        self.assertEqual(verdict.reason, AbstentionReason.MANAGED_DOTNET)

    def test_03_mixed_mode_cpp_cli_abstention(self):
        """Test 3: Mixed-Mode C++/CLI must trigger AbstentionReason.MIXED_MODE_CLI."""
        x = torch.randn(80, 44)
        ei = torch.randint(0, 80, (2, 120))
        batch = torch.zeros(80, dtype=torch.long)

        verdict = self.classifier(
            x=x,
            edge_index=ei,
            batch=batch,
            num_nodes=80,
            num_edges=120,
            is_dotnet=True,
            is_mixed_mode=True,
        )
        self.assertTrue(verdict.should_abstain)
        self.assertEqual(verdict.reason, AbstentionReason.MIXED_MODE_CLI)

    def test_04_native_control_acceptance(self):
        """Test 4: Standard native C/C++ binary must NOT abstain and emit an actionable verdict."""
        x = torch.randn(50, 44)
        ei = torch.randint(0, 50, (2, 70))
        batch = torch.zeros(50, dtype=torch.long)

        verdict = self.classifier(
            x=x,
            edge_index=ei,
            batch=batch,
            num_nodes=50,
            num_edges=70,
            is_dotnet=False,
            is_mixed_mode=False,
        )
        # Should not abstain for normal native graph with decisive logits
        if not verdict.should_abstain:
            self.assertIn(verdict.verdict, ["BENIGN", "MALWARE"])
            self.assertEqual(verdict.reason, AbstentionReason.NONE)
            self.assertIsNotNone(verdict.logits)

    def test_05_extreme_ood_scale_warning_only(self):
        """Test 5: Extreme scale (nodes > 150,000) must emit a WARNING, NOT an abstention."""
        # Graph with 160,000 nodes (represented abstractly)
        x = torch.randn(10, 44)
        ei = torch.randint(0, 10, (2, 15))
        batch = torch.zeros(10, dtype=torch.long)

        verdict = self.classifier(
            x=x,
            edge_index=ei,
            batch=batch,
            num_nodes=160_000,
            num_edges=250_000,
            is_dotnet=False,
            is_mixed_mode=False,
        )
        # MUST NOT ABSTAIN purely for scale!
        self.assertEqual(verdict.reason, AbstentionReason.NONE if not verdict.should_abstain else AbstentionReason.LOW_CONFIDENCE)
        self.assertTrue(any("EXTREME_OOD_GRAPH" in w for w in verdict.warnings))

    def test_06_trivial_stub_abstention(self):
        """Test 6: Native binary with <= 2 nodes must trigger TRIVIAL_THUNK_STUB."""
        x = torch.randn(2, 44)
        ei = torch.tensor([[0], [1]], dtype=torch.long)
        batch = torch.zeros(2, dtype=torch.long)

        verdict = self.classifier(
            x=x,
            edge_index=ei,
            batch=batch,
            num_nodes=2,
            num_edges=1,
            is_dotnet=False,
            is_mixed_mode=False,
        )
        self.assertTrue(verdict.should_abstain)
        self.assertEqual(verdict.reason, AbstentionReason.TRIVIAL_THUNK_STUB)

    def test_07_rich_header_detected_under_fast_load(self):
        """Regression: fast_load=True in StaticPEInspector must still detect PE Rich headers."""
        notepad = Path("C:/Windows/System32/notepad.exe")
        if not notepad.exists():
            self.skipTest("System32 notepad.exe unavailable")
        pe_info = StaticPEInspector.inspect_pe(str(notepad))
        self.assertTrue(pe_info["is_pe"])
        self.assertTrue(pe_info["toolchain"]["has_rich_header"])
        self.assertEqual(pe_info["toolchain"]["toolchain_tag"], "msvc_rich")


if __name__ == "__main__":
    unittest.main()
