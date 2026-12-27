"""The release packaging finds the files build.sh really writes, on every branch's naming."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from package_release_images import find_base, package  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


class BuildNameTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)
        self.base = self.out / 'RAK_4631_repeater-v1.19.0'

    def write(self, *names):
        for name in names:
            (self.out / name).write_bytes(b'x')

    def test_name_without_commit(self):
        self.write('RAK_4631_repeater-v1.19.0.uf2')
        self.assertEqual(find_base(self.base, 'nrf52', 'abc1234'), (str(self.base), None))

    def test_name_with_commit(self):
        self.write('RAK_4631_repeater-v1.19.0-abc1234.uf2', 'RAK_4631_repeater-v1.19.0-abc1234.zip')
        self.assertEqual(package('RAK_4631_repeater', 'nrf52', self.out / 'd', self.base, commit='abc1234'), [])
        self.assertEqual(sorted(p.name for p in (self.out / 'd').iterdir()),
                         ['RAK_4631_repeater--nrf52.uf2', 'RAK_4631_repeater--nrf52.zip'])

    def test_file_from_another_commit_is_refused(self):
        self.write('RAK_4631_repeater-v1.19.0-fffffff.uf2')
        self.assertIn('missing', find_base(self.base, 'nrf52', 'abc1234')[1])

    def test_two_builds_are_refused(self):
        self.write('RAK_4631_repeater-v1.19.0.uf2', 'RAK_4631_repeater-v1.19.0-abc1234.uf2')
        self.assertIn('not guessing', find_base(self.base, 'nrf52', 'abc1234')[1])

    def test_missing_bluetooth_file_fails(self):
        self.write('RAK_4631_repeater-v1.19.0.uf2')
        self.assertIn('Bluetooth', package('RAK_4631_repeater', 'nrf52', self.out / 'd', self.base)[0])

    def test_board_with_no_bluetooth_file_is_allowed(self):
        self.write('wio_wm1110_repeater-v1.uf2')
        self.assertEqual(package('wio_wm1110_repeater', 'nrf52', self.out / 'd', self.out / 'wio_wm1110_repeater-v1'), [])

    def test_workflow_never_publishes_by_itself(self):
        text = (ROOT / '.github/workflows/prebuilt-firmware.yml').read_text()
        lines = [l for l in text.splitlines() if not l.strip().startswith('#')]
        self.assertFalse([l for l in lines if '--draft=false' in l])
        self.assertIn('--verify-tag --draft', text)


if __name__ == '__main__':
    unittest.main()
