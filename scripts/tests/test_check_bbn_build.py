import importlib.util
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest


spec = importlib.util.spec_from_file_location("check_bbn_build", Path(__file__).parents[1] / "check-bbn-build.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class WarningComparisonTest(unittest.TestCase):
    def parse(self, text, root):
        with TemporaryDirectory() as directory:
            log = Path(directory) / "firmware.log"
            log.write_text(text)
            return list(check.diagnostics(log, root))

    def test_worktree_path_and_line_number_do_not_affect_matching(self):
        bbn = self.parse("src/radio.cpp:51:8: warning: deprecated API\n", "/work/bbn")
        upstream = self.parse("/work/official/src/radio.cpp:17:2: warning: deprecated API\n", "/work/official")
        counts = Counter(key for _, key, _ in upstream)
        self.assertEqual([sources for sources, _ in check.classify(bbn, {"MeshCore": counts})],
                         [["MeshCore"]])

    def test_inheritance_preserves_warning_counts_and_file_identity(self):
        bbn = self.parse("src/radio.cpp:1: warning: deprecated API\n"
                         "src/radio.cpp:2: warning: deprecated API\n"
                         "src/other.cpp:1: warning: deprecated API\n", "/work/bbn")
        counts = Counter({bbn[0][1]: 1})
        self.assertEqual([sources for sources, _ in check.classify(bbn, {"MeshCore": counts, "Spam9b": counts})],
                         [["MeshCore", "Spam9b"], [], []])

    def test_build_errors_never_match_warning_baseline(self):
        bbn = self.parse("src/radio.cpp:51:8: error: deprecated API\n", "/work/bbn")
        counts = Counter({bbn[0][1]: 1})
        self.assertEqual([sources for sources, _ in check.classify(bbn, {"MeshCore": counts})], [[]])

    def test_known_dependency_notice_is_skipped(self):
        self.assertEqual(self.parse(check.KNOWN_DIAGNOSTIC + "\n", "/work/bbn"), [])


if __name__ == "__main__":
    unittest.main()
