import importlib.util
import io
import sys
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("check_bbn_build", Path(__file__).parents[1] / "check-bbn-build.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class DiagnosticComparisonTest(unittest.TestCase):
    def parse(self, text, root="/work/bbn"):
        with TemporaryDirectory() as directory:
            log = Path(directory) / "firmware.log"
            log.write_text(text)
            return list(check.diagnostics(log, root))

    def test_worktree_path_and_line_number_do_not_affect_matching(self):
        bbn = self.parse("src/radio.cpp:51:8: warning: deprecated API\n")
        vanilla = self.parse("/work/vanilla/src/radio.cpp:17:2: warning: deprecated API\n", "/work/vanilla")
        self.assertEqual([shared for _, shared, _ in check.classify(bbn, vanilla)], [True])

    def test_preserves_counts_and_source_file_identity_in_both_directions(self):
        bbn = self.parse("src/radio.cpp:1: warning: deprecated API\n"
                         "src/radio.cpp:2: warning: deprecated API\n"
                         "src/bbn-only.cpp:1: warning: deprecated API\n")
        vanilla = self.parse("src/radio.cpp:1: warning: deprecated API\n"
                             "src/vanilla-only.cpp:1: warning: deprecated API\n")
        self.assertEqual([shared for _, shared, _ in check.classify(bbn, vanilla)], [True, False, False])
        self.assertEqual([shared for _, shared, _ in check.classify(vanilla, bbn)], [True, False])

    def test_compares_errors_and_warnings_separately(self):
        bbn = self.parse("src/radio.cpp:51:8: error: deprecated API\n")
        vanilla_error = self.parse("src/radio.cpp:1: error: deprecated API\n")
        vanilla_warning = self.parse("src/radio.cpp:1: warning: deprecated API\n")
        self.assertEqual([(level, shared) for level, shared, _ in check.classify(bbn, vanilla_error)],
                         [("error", True)])
        self.assertEqual([(level, shared) for level, shared, _ in check.classify(bbn, vanilla_warning)],
                         [("error", False)])

    def test_clean_bbn_build_still_runs_vanilla_comparison(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "firmware-build.log"
            log.write_text("")
            (root / "firmware.uf2").write_bytes(b"test")
            args = ["check-bbn-build", str(log), str(root), "uf2", "--compare-vanilla", "Xiao"]
            with patch.object(sys, "argv", args), patch.object(check, "vanilla_build", return_value=([], True)) as build:
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(check.main(), 0)
                build.assert_called_once_with("Xiao", "uf2", root / "vanilla-build.log")

    def test_shared_error_still_fails_bbn_gate(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "firmware-build.log"
            log.write_text("src/radio.cpp:7: error: build failed\n")
            (root / "firmware.uf2").write_bytes(b"test")
            args = ["check-bbn-build", str(log), str(root), "uf2", "--compare-vanilla", "Xiao"]
            vanilla = self.parse("src/radio.cpp:14: error: build failed\n")
            with patch.object(sys, "argv", args), patch.object(check, "vanilla_build", return_value=(vanilla, False)):
                with redirect_stdout(io.StringIO()) as report:
                    self.assertEqual(check.main(), 1)
                self.assertIn("Also in vanilla", report.getvalue())

    def test_known_dependency_notices_are_skipped(self):
        log = "\n".join(sorted(check.KNOWN_PACKAGE_NOTICES))
        self.assertEqual(self.parse(log), [])

    def test_other_directory_cleanup_warnings_are_retained(self):
        log = "warning: unable to rmdir 'libraries/Other': Directory not empty"
        self.assertEqual([line for _, _, line in self.parse(log)], [log])


if __name__ == "__main__":
    unittest.main()
