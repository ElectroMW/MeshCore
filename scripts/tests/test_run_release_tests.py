"""run-release-tests.sh, with a stand-in for `pio` so it runs in seconds."""
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[2]
FAKE_PIO = """#!/usr/bin/env bash
# args: test -e a -e b -vv
echo "pio $*" >> "$FAKE_PIO_LOG"
for a in "$@"; do [[ $a == "$FAKE_PIO_FAIL" ]] && { echo "ERROR: LeakSanitizer: detected memory leaks"; exit 23; }; done
echo "[  PASSED  ] ${FAKE_PIO_PASSED:-90} tests."
"""


def config(*envs):
    return json.dumps([['platformio', []], *[[f'env:{e}', []] for e in ('A_repeater', *envs)]])


class RunReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'bin').mkdir()
        pio = self.root / 'bin' / 'pio'
        pio.write_text(FAKE_PIO)
        pio.chmod(pio.stat().st_mode | stat.S_IEXEC)
        self.src = self.root / 'src'
        self.src.mkdir()
        self.log = self.root / 'pio.log'

    def run_script(self, envs, filter_feature=False, layout=None, **extra):
        (self.root / 'pio.json').write_text(config(*envs))
        if filter_feature:
            (self.src / 'examples' / 'simple_repeater').mkdir(parents=True, exist_ok=True)
            (self.src / 'examples' / 'simple_repeater' / 'FilterFeature.h').write_text('')
        scripts = self.src / '.github' / 'scripts'
        scripts.mkdir(parents=True, exist_ok=True)
        if layout is not None:
            (scripts / 'check_flash_layout.py').write_text(f'import sys; print("layout"); sys.exit({layout})')
        env = {**os.environ, 'PATH': f'{self.root / "bin"}:{os.environ["PATH"]}',
               'FAKE_PIO_LOG': str(self.log), 'RELEASE_TEST_LOGS': str(self.root), **extra}
        result = subprocess.run(['bash', str(TOOLS / 'scripts' / 'run-release-tests.sh'),
                                 str(self.root / 'pio.json'), str(TOOLS)],
                                cwd=self.src, env=env, capture_output=True, text=True)
        calls = self.log.read_text().splitlines() if self.log.exists() else []
        return result, calls

    def test_runs_every_native_environment_the_branch_has(self):
        result, calls = self.run_script(['native_packet_filter', 'native_spam_scorer', 'native_extra_san'])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(calls, ['pio test -e native_packet_filter -e native_spam_scorer -e native_extra_san -vv'])

    def test_a_branch_with_fewer_environments_is_not_failed_for_the_missing_ones(self):
        result, calls = self.run_script(['native_packet_filter'])
        self.assertEqual(result.returncode, 0)
        self.assertEqual(calls, ['pio test -e native_packet_filter -vv'])

    def test_no_native_environment_at_all_fails(self):
        result, calls = self.run_script([])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, [])

    def test_a_failure_behind_the_pipe_fails_the_run(self):
        result, _ = self.run_script(['native_packet_filter_san'], FAKE_PIO_FAIL='native_packet_filter_san')
        self.assertNotEqual(result.returncode, 0)

    def test_noc_filter_suites_run_alone_and_must_run_in_full_when_the_filter_is_there(self):
        envs = ['native_packet_filter', 'native_noc_filter', 'native_noc_filter_san']
        result, calls = self.run_script(envs, filter_feature=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(calls, ['pio test -e native_packet_filter -vv', 'pio test -e native_noc_filter -vv',
                                 'pio test -e native_noc_filter_san -vv'])
        result, _ = self.run_script(envs, filter_feature=True, FAKE_PIO_PASSED='12')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('only 12 tests ran', result.stdout)

    def test_without_the_filter_the_noc_suites_just_run_with_the_rest(self):
        result, calls = self.run_script(['native_noc_filter'])
        self.assertEqual(result.returncode, 0)
        self.assertEqual(calls, ['pio test -e native_noc_filter -vv'])

    def test_flash_layout_check_runs_when_the_branch_has_it_and_can_fail_the_release(self):
        result, _ = self.run_script(['native_packet_filter'], layout=0)
        self.assertEqual(result.returncode, 0)
        self.assertIn('layout', result.stdout)
        result, _ = self.run_script(['native_packet_filter'], layout=1)
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
