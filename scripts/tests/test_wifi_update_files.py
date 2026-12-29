"""The app-only Wi-Fi update file that rides with each ESP32 repeater and room server image."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rb = load('release_boards', 'release_boards.py')
validator = load('validate_release_images', 'validate-release-images.py')
packager = load('package_release_images', 'package_release_images.py')


def run_main(args):
    """rb.main with its printed lines kept here (in run_main.output), not on stdout. GitHub turns any
    '::error' or '::notice' line a workflow step prints into an annotation on the run, and these tests
    make broken releases on purpose, so their lines would show as errors on every real release run."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = rb.main(args)
    run_main.output = out.getvalue()
    return code

APP = b'\xe9\x03app' + bytes(100)
MERGED = b'\xe9' + b'\xff' * 4095 + b'\xaa\x50' + b'\xff' * 4094 + APP


def pio(**envs):
    return [[f'env:{name}', [['build_flags', flags]]] for name, flags in envs.items()]


CONFIG = pio(
    A_repeater=['-D ESP32_PLATFORM', '-D ADMIN_PASSWORD="x"'],
    A_room_server=['-D ESP32_PLATFORM'],
    A_companion_radio_ble=['-D ESP32_PLATFORM'],
    C6_repeater=['-D ESP32_PLATFORM', '-D DISABLE_WIFI_OTA=1'],
    N_repeater=['-D NRF52_PLATFORM'],
    S_room_server=['-D STM32_PLATFORM'],
)


class Fixture:
    def __init__(self, test):
        self.tmp = tempfile.TemporaryDirectory()
        test.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'out').mkdir()
        self.app = self.root / 'firmware.bin'
        self.app.write_bytes(APP)
        self.base = self.root / 'out' / 'A_repeater-v1.0'
        Path(f'{self.base}-merged.bin').write_bytes(MERGED)
        self.dest = self.root / 'dest'


class WhichTargetsGetOne(unittest.TestCase):
    def test_only_esp32_repeaters_and_room_servers_with_the_page_built_in(self):
        got = {t: rb.target_info(CONFIG, t) for t in
               ('A_repeater', 'A_room_server', 'A_companion_radio_ble', 'C6_repeater',
                'N_repeater', 'S_room_server')}
        self.assertEqual(got, {
            'A_repeater': ('esp32', True), 'A_room_server': ('esp32', True),
            'A_companion_radio_ble': ('esp32', False), 'C6_repeater': ('esp32', False),
            'N_repeater': ('nrf52', False), 'S_room_server': ('stm32', False)})

    def test_a_target_without_a_chip_family_is_an_error_not_a_guess(self):
        with self.assertRaises(rb.DataError):
            rb.target_info(pio(X_repeater=['-D FOO']), 'X_repeater')

    def test_flags_may_be_one_string(self):
        self.assertEqual(rb.target_info(pio(X_repeater='-D ESP32_PLATFORM'), 'X_repeater'), ('esp32', True))


class TestEnvironments(unittest.TestCase):
    def test_native_test_environments_are_never_release_targets(self):
        # native_repeater_features exists on schema-01-rebuild and ends like a repeater role.
        self.assertEqual(rb.shippable(['native_repeater_features', 'native_noc_filter', 'native',
                                       'A_repeater']), ['A_repeater'])


class Packaging(unittest.TestCase):
    def test_esp32_repeater_gets_two_files_with_unmistakable_names(self):
        f = Fixture(self)
        self.assertEqual(packager.package('A_repeater', 'esp32', f.dest, f.base, f.app, True), [])
        self.assertEqual(sorted(p.name for p in f.dest.iterdir()),
                         ['A_repeater--esp32-wifi-update.bin', 'A_repeater--esp32.bin'])
        self.assertEqual((f.dest / 'A_repeater--esp32.bin').read_bytes(), MERGED)
        self.assertEqual((f.dest / 'A_repeater--esp32-wifi-update.bin').read_bytes(), APP)
        validator.validate('esp32', f.dest, f.app, require_wifi_update=True)

    def test_companion_gets_only_the_merged_file(self):
        f = Fixture(self)
        packager.package('A_companion_radio_ble', 'esp32', f.dest, f.base, f.app, False)
        self.assertEqual([p.name for p in f.dest.iterdir()], ['A_companion_radio_ble--esp32.bin'])
        validator.validate('esp32', f.dest, f.app)
        with self.assertRaises(ValueError):
            validator.validate('esp32', f.dest, f.app, require_wifi_update=True)

    def test_missing_merged_or_app_file_is_reported_and_nothing_is_written(self):
        f = Fixture(self)
        Path(f'{f.base}-merged.bin').unlink()
        self.assertTrue(packager.package('A_repeater', 'esp32', f.dest, f.base, f.app, True))
        Path(f'{f.base}-merged.bin').write_bytes(MERGED)
        f.app.write_bytes(b'')
        self.assertTrue(packager.package('A_repeater', 'esp32', f.dest, f.base, f.app, True))
        self.assertFalse(f.dest.exists())

    def test_other_chips_are_packaged_as_before(self):
        f = Fixture(self)
        base = f.root / 'out' / 'N_repeater-v1.0'
        for suffix in ('.uf2', '.zip'):
            Path(f'{base}{suffix}').write_bytes(b'x')
        hex_file = f.root / 'firmware.hex'
        hex_file.write_bytes(b'x')
        packager.package('N_repeater', 'nrf52', f.dest, base, hex_file=hex_file)
        self.assertEqual(sorted(p.name for p in f.dest.iterdir()),
                         ['N_repeater--nrf52.hex', 'N_repeater--nrf52.uf2', 'N_repeater--nrf52.zip'])


class Validation(unittest.TestCase):
    def check(self, files, require=True):
        f = Fixture(self)
        f.dest.mkdir()
        for name, data in files.items():
            (f.dest / name).write_bytes(data)
        validator.validate('esp32', f.dest, f.app, require_wifi_update=require)

    def test_good_pair_passes(self):
        self.check({'T--esp32.bin': MERGED, 'T--esp32-wifi-update.bin': APP})

    def test_bad_sets_fail(self):
        bad = {
            'wifi file is the merged image': {'T--esp32.bin': MERGED, 'T--esp32-wifi-update.bin': MERGED},
            'wifi file is not the built app': {'T--esp32.bin': MERGED, 'T--esp32-wifi-update.bin': APP + b'x'},
            'wifi file only': {'T--esp32-wifi-update.bin': APP},
            'app-only file under the USB name': {'T--esp32.bin': APP, 'T--esp32-wifi-update.bin': APP},
            'wifi file of another target': {'T--esp32.bin': MERGED, 'U--esp32-wifi-update.bin': APP},
            'two merged files': {'T--esp32.bin': MERGED, 'U--esp32.bin': MERGED},
            'stray file': {'T--esp32.bin': MERGED, 'T--esp32-wifi-update.bin': APP, 'T--esp32.zip': b'x'},
        }
        for label, files in bad.items():
            with self.subTest(label), self.assertRaises(ValueError):
                self.check(files)


class Completeness(unittest.TestCase):
    def test_verify_wants_exactly_the_planned_wifi_files(self):
        files = ['A_repeater--esp32.bin', 'A_repeater--esp32-wifi-update.bin', 'A_companion_radio_ble--esp32.bin']
        planned = ['A_repeater', 'A_companion_radio_ble']
        self.assertEqual(rb.verify(planned, {}, files, ['A_repeater']), [])
        self.assertTrue(rb.verify(planned, {}, files[:1] + files[2:], ['A_repeater']))
        self.assertTrue(rb.verify(planned, {}, files, []))
        self.assertTrue(rb.verify(planned, {}, files[1:], ['A_repeater']))
        self.assertEqual(rb.verify(planned, {}, files), [])

    def test_command_line_plan_and_verify(self):
        data = json.loads((SCRIPTS.parent / 'release' / 'unsupported-boards.json').read_text())
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / 'names.txt').write_text('A_repeater A_room_server A_companion_radio_ble N_repeater\n')
            (tmp / 'pio.json').write_text(json.dumps(CONFIG))
            (tmp / 'data.json').write_text(json.dumps({**data, 'release_types': {k: [] for k in data['release_types']}}))
            common = ['--data', str(tmp / 'data.json'), '--tag', 'bbn-brew-v1.0.0']
            self.assertEqual(run_main(['plan', *common, '--names-file', str(tmp / 'names.txt'),
                                      '--plan-file', str(tmp / 'plan.txt'), '--pio-config', str(tmp / 'pio.json'),
                                      '--wifi-plan-file', str(tmp / 'wifi.txt')]), 0)
            self.assertEqual((tmp / 'wifi.txt').read_text().split(), ['A_repeater', 'A_room_server'])
            images = tmp / 'images'
            images.mkdir()
            for name in ('A_repeater--esp32.bin', 'A_room_server--esp32.bin', 'A_companion_radio_ble--esp32.bin',
                         'N_repeater--nrf52.uf2', 'A_repeater--esp32-wifi-update.bin'):
                (images / name).write_bytes(b'x')
            verify = ['verify', *common, '--plan-file', str(tmp / 'plan.txt'), '--images', str(images),
                      '--wifi-plan-file', str(tmp / 'wifi.txt')]
            self.assertEqual(run_main(verify), 1)   # the room server has no Wi-Fi file
            self.assertIn('No Wi-Fi update file for: A_room_server', run_main.output)
            (images / 'A_room_server--esp32-wifi-update.bin').write_bytes(b'x')
            self.assertEqual(run_main(verify), 0)
            self.assertEqual(run_main(['target-info', '--target', 'C6_repeater', '--pio-config', str(tmp / 'pio.json')]), 0)


@unittest.skipUnless(os.environ.get('RELEASE_REAL_BUILDS'), 'set RELEASE_REAL_BUILDS to a folder of bench build downloads')
class RealBuilds(unittest.TestCase):
    """Run by hand on the downloaded bench builds: package, validate, and checksum each one."""

    def test_every_real_build_packages_and_validates(self):
        found = 0
        for merged in sorted(Path(os.environ['RELEASE_REAL_BUILDS']).glob('*/*/*-merged.bin')):
            base = str(merged)[:-len('-merged.bin')]
            app = Path(base + '.bin')
            target = merged.parent.name.removeprefix('bench-').rsplit('-', 1)[0]
            with self.subTest(target), tempfile.TemporaryDirectory() as dest:
                self.assertEqual(packager.package(target, 'esp32', dest, base, app, True), [])
                validator.validate('esp32', Path(dest), app, require_wifi_update=True)
                self.assertEqual((Path(dest) / f'{target}--esp32-wifi-update.bin').read_bytes(), app.read_bytes())
                self.assertEqual((Path(dest) / f'{target}--esp32.bin').read_bytes(), merged.read_bytes())
                found += 1
        self.assertGreaterEqual(found, 1)


if __name__ == '__main__':
    unittest.main()
