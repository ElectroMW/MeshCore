import contextlib
import copy
import io
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('release_boards', ROOT / 'scripts' / 'release_boards.py')
rb = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rb)


def run_main(args):
    """rb.main with its printed lines kept here (in run_main.output), not on stdout. GitHub turns any
    '::error' or '::notice' line a workflow step prints into an annotation on the run, and these tests
    make broken releases on purpose, so their lines would show as errors on every real release run."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = rb.main(args)
    run_main.output = out.getvalue()
    return code

NAMES = [
    'Good_repeater', 'Good_room_server', 'Good_companion_radio_usb', 'Good_companion_radio_ble',
    'Small_repeater', 'Small_repeater_ina219', 'Small_companion_radio_usb',
    'Tiny-board_repeater', 'Tiny-board_room_server',
    'Good_repeater_bridge_espnow', 'Good_repeater_observer', 'Good_repeater_ota',
    'Good_repeater_room_hybrid', 'Good_kiss_modem', 'Odd_repeater_',
]


def sample_data():
    return {
        'format': 1,
        'upstream_release': {'version': 'v1.19.0', 'commit': 'cc2c3fa0'},
        'reasons': {
            'flash': {'title': 'Too little program space', 'text': 'It does not fit.'},
            'slot': {'title': 'Small app slot', 'text': 'Slot is small.'},
        },
        'release_types': {
            'bbn-brew': [
                {'target': 'Small_repeater', 'board': 'Small board', 'role': 'repeater',
                 'reason': 'flash', 'over_by_bytes': 81920},
                {'target': 'Small_repeater_ina219', 'board': 'Small board with INA219',
                 'role': 'repeater', 'reason': 'flash'},
            ],
            'noc-schema-01': [
                {'target': 'Small_repeater', 'board': 'Small board', 'role': 'repeater', 'reason': 'flash'},
                {'target': 'Tiny-board_repeater', 'board': 'Tiny board', 'role': 'repeater', 'reason': 'slot'},
            ],
            'noc-schema-02': [],
        },
    }


def write(directory, data):
    path = Path(directory) / 'data.json'
    path.write_text(json.dumps(data))
    return path


class SelectionTests(unittest.TestCase):
    def test_special_builds_are_left_out_but_are_not_unsupported_boards(self):
        self.assertEqual(rb.shippable(NAMES), [
            'Good_companion_radio_ble', 'Good_companion_radio_usb', 'Good_repeater', 'Good_room_server',
            'Small_companion_radio_usb', 'Small_repeater', 'Small_repeater_ina219',
            'Tiny-board_repeater', 'Tiny-board_room_server'])

    def test_a_listed_board_gets_no_build(self):
        data = sample_data()
        targets, left_out = rb.plan(NAMES, 'bbn-brew', data)
        self.assertNotIn('Small_repeater', targets)
        self.assertNotIn('Small_repeater_ina219', targets)
        self.assertIn('Small_companion_radio_usb', targets)
        self.assertEqual(left_out, ['Small_repeater', 'Small_repeater_ina219'])

    def test_the_lists_are_per_release_type(self):
        data = sample_data()
        self.assertIn('Tiny-board_repeater', rb.plan(NAMES, 'bbn-brew', data)[0])
        self.assertNotIn('Tiny-board_repeater', rb.plan(NAMES, 'noc-schema-01', data)[0])
        self.assertIn('Small_repeater', rb.plan(NAMES, 'noc-schema-02', data)[0])

    def test_a_stale_entry_is_an_error(self):
        data = sample_data()
        data['release_types']['bbn-brew'][0]['target'] = 'Renamed_repeater'
        with self.assertRaisesRegex(rb.DataError, 'Renamed_repeater'):
            rb.plan(NAMES, 'bbn-brew', data)

    def test_tag_names(self):
        self.assertEqual(rb.release_type_of('noc-schema-02-v1.0.1'), 'noc-schema-02')
        self.assertEqual(rb.release_type_of('prebuild-bbn-brew-v0.3.4'), 'bbn-brew')
        with self.assertRaises(rb.DataError):
            rb.release_type_of('v1.19.0')


class StopOnFailureTests(unittest.TestCase):
    def test_a_complete_build_passes(self):
        planned = ['Good_repeater', 'Good_room_server']
        files = ['Good_repeater--esp32.bin', 'Good_room_server--esp32.bin', 'SHA256SUMS.txt']
        self.assertEqual(rb.verify(planned, {'Small_repeater': {}}, files), [])

    def test_an_unlisted_board_that_did_not_build_stops_the_release_and_is_named(self):
        planned = ['Good_repeater', 'Surprise_repeater']
        files = ['Good_repeater--esp32.bin']
        problems = rb.verify(planned, {}, files)
        self.assertEqual(len(problems), 1)
        self.assertIn('Surprise_repeater', problems[0])
        self.assertNotIn('Good_repeater,', problems[0])

    def test_a_file_for_a_listed_board_is_an_error(self):
        problems = rb.verify(['Good_repeater'], {'Small_repeater': {}},
                             ['Good_repeater--esp32.bin', 'Small_repeater--stm32.hex'])
        self.assertTrue(any('Small_repeater' in p and 'unsupported' in p for p in problems))

    def test_similar_names_do_not_count_as_a_file(self):
        # Small_repeater_ina219 must not satisfy Small_repeater.
        problems = rb.verify(['Small_repeater'], {}, ['Small_repeater_ina219--stm32.hex'])
        self.assertEqual(len(problems), 1)

    def test_command_line_verify_fails_with_the_board_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / 'images').mkdir()
            (tmp / 'images' / 'Good_repeater--esp32.bin').write_bytes(b'x')
            (tmp / 'plan.txt').write_text('Good_repeater\nSurprise_repeater\n')
            data = write(tmp, sample_data())
            args = ['verify', '--data', str(data), '--tag', 'bbn-brew-v1.0.0',
                    '--plan-file', str(tmp / 'plan.txt'), '--images', str(tmp / 'images')]
            self.assertEqual(run_main(args), 1)
            self.assertIn('::error title=Release is not complete::', run_main.output)
            self.assertIn('Surprise_repeater', run_main.output)
            (tmp / 'images' / 'Surprise_repeater--esp32.bin').write_bytes(b'x')
            self.assertEqual(run_main(args), 0)

    def test_command_line_plan_writes_shards_without_listed_boards(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / 'names.txt').write_text('\n'.join(NAMES))
            data = write(tmp, sample_data())
            out = tmp / 'out.txt'
            code = run_main(['plan', '--data', str(data), '--tag', 'bbn-brew-v1.0.0',
                            '--names-file', str(tmp / 'names.txt'), '--github-output', str(out),
                            '--plan-file', str(tmp / 'plan.txt')])
            self.assertEqual(code, 0)
            planned = (tmp / 'plan.txt').read_text().split()
            self.assertNotIn('Small_repeater', planned)
            shards = json.loads(out.read_text().split('shards=')[1])
            self.assertEqual(sorted(t for s in shards for t in s['targets']), sorted(planned))


class WorkflowWiringTests(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / '.github' / 'workflows' / 'prebuilt-firmware.yml').read_text()

    def test_attach_needs_every_build_to_succeed(self):
        attach = self.text[self.text.index('\n  attach:'):]
        self.assertIn("needs.build.result == 'success'", attach)
        self.assertNotIn('!cancelled()', attach.split('runs-on')[0])

    def test_attach_checks_the_plan_before_uploading(self):
        attach = self.text[self.text.index('\n  attach:'):]
        self.assertLess(attach.index('release_boards.py verify'), attach.index('gh release upload'))

    def test_plan_checks_the_readme_and_uses_the_data_file(self):
        plan = self.text[:self.text.index('\n  build:')]
        self.assertIn('release_boards.py" check-readme', plan)
        self.assertIn('release_boards.py" plan', plan)
        self.assertNotIn('too_large', self.text)

    def test_failed_builds_are_errors_not_warnings(self):
        self.assertNotIn('::warning title=Firmware build failed', self.text)


class DataFileTests(unittest.TestCase):
    def check(self, mutate, message):
        data = sample_data()
        mutate(data)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(rb.DataError, message):
                rb.load_data(write(tmp, data))

    def test_valid_sample_loads(self):
        with tempfile.TemporaryDirectory() as tmp:
            rb.load_data(write(tmp, sample_data()))

    def test_unknown_reason(self):
        self.check(lambda d: d['release_types']['bbn-brew'][0].update(reason='nope'), 'unknown reason')

    def test_special_builds_cannot_be_listed(self):
        def listed(d):
            d['release_types']['bbn-brew'].append({'target': 'Good_repeater_observer', 'board': 'x',
                                                   'role': 'repeater', 'reason': 'flash'})
        self.check(listed, 'not a plain release target')

    def test_role_must_match_the_name(self):
        self.check(lambda d: d['release_types']['bbn-brew'][0].update(role='room server'), 'role should be')

    def test_duplicate_entries(self):
        self.check(lambda d: d['release_types']['bbn-brew'].append(
            copy.deepcopy(d['release_types']['bbn-brew'][0])), 'listed twice')

    def test_all_three_release_types_are_needed(self):
        self.check(lambda d: d['release_types'].pop('noc-schema-02'), 'needs exactly')

    def test_the_real_data_file_loads_and_is_consistent(self):
        data = rb.load_data(ROOT / 'release' / 'unsupported-boards.json')
        for entries in data['release_types'].values():
            for entry in entries:
                self.assertEqual(entry['role'], rb.role_of(entry['target']))


class ReadmeTests(unittest.TestCase):
    def test_section_groups_by_reason_and_names_the_roles_that_remain(self):
        text = rb.render_section('noc-schema-01', sample_data(), NAMES)
        self.assertIn('## Boards this build doesn\'t support', text)
        self.assertIn('### Too little program space', text)
        self.assertIn('### Small app slot', text)
        self.assertIn('**Small board** (`Small_repeater`): no repeater firmware. '
                      'Still in the release as companion radio firmware.', text)
        self.assertIn('**Tiny board** (`Tiny-board_repeater`): no repeater firmware. '
                      'Still in the release as room server firmware.', text)

    def companion_section(self, *targets):
        data = sample_data()
        data['release_types']['bbn-brew'] = [
            {'target': t, 'board': 'Good board', 'role': 'companion', 'reason': 'flash'} for t in targets]
        return rb.render_section('bbn-brew', data, NAMES)

    def test_one_missing_companion_names_the_one_that_remains(self):
        self.assertIn('(`Good_companion_radio_ble`): no Bluetooth companion radio firmware. Still in the release '
                      'as repeater, USB companion radio and room server firmware.',
                      self.companion_section('Good_companion_radio_ble'))

    def test_both_companions_missing_are_not_offered(self):
        text = self.companion_section('Good_companion_radio_ble', 'Good_companion_radio_usb')
        for kind in ('Bluetooth', 'USB'):
            self.assertIn(f'no {kind} companion radio firmware. Still in the release as repeater and '
                          'room server firmware.', text)

    def test_section_differs_by_release_type_and_shows_size(self):
        bbn = rb.render_section('bbn-brew', sample_data(), NAMES)
        s2 = rb.render_section('noc-schema-02', sample_data(), NAMES)
        self.assertIn('about 80 KB too big', bbn)
        self.assertNotIn('Small board', s2)
        self.assertNotIn('Tiny board', bbn)

    def test_a_board_with_no_other_files_says_so(self):
        names = ['Only_repeater']
        data = sample_data()
        data['release_types']['bbn-brew'] = [{'target': 'Only_repeater', 'board': 'Lonely',
                                              'role': 'repeater', 'reason': 'flash'}]
        text = rb.render_section('bbn-brew', data, names)
        self.assertIn('No firmware for this board is in the release.', text)

    def test_listing_a_board_upstream_does_not_have_fails(self):
        with self.assertRaisesRegex(rb.DataError, 'not in the upstream'):
            rb.render_section('bbn-brew', sample_data(), ['Good_repeater'])

    def test_check_passes_then_fails_when_stale_or_missing(self):
        data = sample_data()
        with tempfile.TemporaryDirectory() as tmp:
            readme = Path(tmp) / 'README.md'
            readme.write_text('# T\n\n## Getting the firmware\n\ntext\n\n## Next\n\nmore\n')
            self.assertEqual(len(rb.readme_problems(readme.read_text(), 'bbn-brew', data, NAMES)), 1)
            rb.write_readme(readme, 'bbn-brew', data, NAMES)
            body = readme.read_text()
            self.assertLess(body.index('## Getting the firmware'), body.index('## Boards this build'))
            self.assertLess(body.index('## Boards this build'), body.index('## Next'))
            self.assertEqual(rb.readme_problems(body, 'bbn-brew', data, NAMES), [])
            # Writing again changes nothing.
            rb.write_readme(readme, 'bbn-brew', data, NAMES)
            self.assertEqual(readme.read_text(), body)
            # A hand edit or a changed list is caught.
            self.assertEqual(len(rb.readme_problems(body.replace('no repeater', 'no rptr'),
                                                    'bbn-brew', data, NAMES)), 1)
            data['release_types']['bbn-brew'].pop()
            self.assertEqual(len(rb.readme_problems(body, 'bbn-brew', data, NAMES)), 1)

    def test_section_goes_in_when_getting_the_firmware_is_the_last_section(self):
        data = sample_data()
        with tempfile.TemporaryDirectory() as tmp:
            readme = Path(tmp) / 'README.md'
            readme.write_text('# T\n\n## Getting the firmware\n\ntext\n')
            rb.write_readme(readme, 'bbn-brew', data, NAMES)
            body = readme.read_text()
            self.assertTrue(body.endswith(rb.SECTION_END + '\n'))
            self.assertEqual(rb.readme_problems(body, 'bbn-brew', data, NAMES), [])

    def test_every_real_entry_is_an_upstream_target(self):
        import subprocess
        data = rb.load_data(ROOT / 'release' / 'unsupported-boards.json')
        commit = data['upstream_release']['commit']
        have = subprocess.run(['git', '-C', str(ROOT), 'cat-file', '-e', commit + '^{commit}'],
                              capture_output=True).returncode == 0
        if not have:
            self.skipTest('upstream release commit is not in this clone')
        names = rb.upstream_names(str(ROOT), commit)
        for release_type in rb.RELEASE_TYPES:
            rb.render_section(release_type, data, names)

    def test_upstream_names_come_from_the_variants_at_a_commit(self):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            run = lambda *a: subprocess.run(['git', '-C', tmp, '-c', 'user.name=t', '-c', 'user.email=t@t', *a],
                                            check=True, capture_output=True)
            run('init', '-q')
            (Path(tmp) / 'variants' / 'b').mkdir(parents=True)
            (Path(tmp) / 'variants' / 'b' / 'platformio.ini').write_text(
                '[Base]\n[env:B_repeater]\nx=1\n[env:B_room_server]\n')
            run('add', '.')
            run('commit', '-q', '-m', 'x')
            self.assertEqual(rb.upstream_names(tmp, 'HEAD'), ['B_repeater', 'B_room_server'])


if __name__ == '__main__':
    unittest.main()
