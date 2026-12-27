#!/usr/bin/env python3
"""Which boards a firmware release builds, and the README section for those it can't.

The list of boards each release type cannot build lives in
release/unsupported-boards.json. This script is used by the prebuilt-firmware
workflow (plan, verify) and by people (readme, check-readme).

  plan          choose the targets to build for a tag; print the shards as JSON
  verify        after building: every planned target has a file, no listed board has one,
                and every repeater or room server on ESP32 has its Wi-Fi update file
  native-envs   print every native test environment of the tagged source, one per line
  target-info   print "<arch> <wifi-update yes|no>" for one target, from PlatformIO's config
  readme        print the README section for a release type
  check-readme  fail if the README section is missing or out of date
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

RELEASE_TYPES = ('bbn-brew', 'noc-schema-01', 'noc-schema-02')
TAG_PATTERN = re.compile(r'^(bbn-brew|noc-schema-01|noc-schema-02)-v[0-9][A-Za-z0-9._-]{0,79}$')

# The firmware roles a release ships. BLE builds also give Wi-Fi setup on ESP32.
ROLE_NAME = re.compile(r'[-_](?:companion_radio_(?:usb|ble)|room_server|repeater(?:_.+)?)$', re.I)
# Special builds we leave out on purpose. They are not "unsupported boards".
SPECIAL_BUILD = re.compile(r'[-_]repeater_(?:bridge|observer|room_hybrid)(?:_|$)', re.I)
BOARD_AND_ROLE = re.compile(
    r'^(?P<board>.+?)[-_](?P<role>companion_radio_usb|companion_radio_ble|room_server|repeater(?:_.+)?)$', re.I)
ROLES = ('repeater', 'companion', 'room server')
ROLE_TEXT = {
    'repeater': 'repeater',
    'companion': 'companion radio',
    'room server': 'room server',
}
SECTION_START = '<!-- unsupported-boards:start -->'
SECTION_END = '<!-- unsupported-boards:end -->'
SECTION_TITLE = "Boards this build doesn't support"
README_INTRO = (
    "Standard MeshCore has firmware for these boards, but this build ships no file for them. "
    "You won't find a download for them in the release, and the release build leaves them out "
    "rather than publish firmware that can't run.")
README_OTHER = (
    "This build only makes repeater, room server and companion radio (USB and Bluetooth) firmware. "
    "Other kinds of firmware that standard MeshCore offers for some boards, such as KISS modem, "
    "sensor, terminal chat and Wi-Fi, Ethernet or serial companions, aren't built here.")


ARCH_FLAG = re.compile(r'(ESP32|NRF52|STM32|RP2040)_PLATFORM')
WIFI_UPDATE_SUFFIX = '--esp32-wifi-update.bin'
# Only these have the Wi-Fi update page ("start ota" in CommonCLI, ESP32Board::startOTAUpdate,
# built where ADMIN_PASSWORD is set and DISABLE_WIFI_OTA is not): repeaters and room servers.
WIFI_UPDATE_ROLES = ('repeater', 'room server')


class DataError(Exception):
    pass


def special_build(name):
    """True for builds we leave out on purpose: bridge, observer, room_hybrid, OTA."""
    return bool(SPECIAL_BUILD.search(name)) or name.lower().endswith('_ota')


def release_type_of(tag):
    tag = tag.removeprefix('prebuild-')
    if not TAG_PATTERN.match(tag):
        raise DataError('Expected a BBN Brew or schema-01/schema-02 firmware tag')
    return tag.rsplit('-v', 1)[0]


def role_of(target):
    """repeater, companion or room server, from the target's name."""
    lower = target.lower()
    if '_companion_radio_' in lower or '-companion_radio_' in lower:
        return 'companion'
    if lower.endswith('room_server'):
        return 'room server'
    return 'repeater'


def firmware_name(target):
    """What the README calls this firmware. A board can lose one companion and keep the other."""
    lower = target.lower()
    if lower.endswith('companion_radio_ble'):
        return 'Bluetooth companion radio'
    if lower.endswith('companion_radio_usb'):
        return 'USB companion radio'
    return ROLE_TEXT[role_of(target)]


def board_of(target):
    match = BOARD_AND_ROLE.match(target)
    return match.group('board') if match else target


def shippable(names):
    """Every target that a release would build if nothing were unsupported."""
    # Test environments (native, native_repeater_features, ...) run on the build machine and
    # are never firmware. A name like native_repeater_features also looks like a repeater.
    return sorted({n for n in names if ROLE_NAME.search(n) and not special_build(n)
                   and not n.lower().startswith('native')})


def load_data(path):
    data = json.loads(Path(path).read_text())
    if data.get('format') != 1:
        raise DataError('unsupported-boards.json: unknown format')
    reasons = data.get('reasons')
    if not isinstance(reasons, dict) or not reasons:
        raise DataError('unsupported-boards.json: no reasons')
    for key, reason in reasons.items():
        if not reason.get('title') or not reason.get('text'):
            raise DataError(f'reason {key!r} needs a title and text')
    types = data.get('release_types')
    if not isinstance(types, dict) or set(types) != set(RELEASE_TYPES):
        raise DataError('unsupported-boards.json: needs exactly ' + ', '.join(RELEASE_TYPES))
    for rtype, entries in types.items():
        seen = set()
        for entry in entries:
            target = entry.get('target', '')
            if not re.fullmatch(r'[A-Za-z0-9_-]{1,100}', target):
                raise DataError(f'{rtype}: bad target name {target!r}')
            if target in seen:
                raise DataError(f'{rtype}: {target} is listed twice')
            seen.add(target)
            if entry.get('reason') not in reasons:
                raise DataError(f'{rtype}: {target} has an unknown reason {entry.get("reason")!r}')
            if not entry.get('board'):
                raise DataError(f'{rtype}: {target} has no board name')
            if entry.get('role') != role_of(target) or entry['role'] not in ROLES:
                raise DataError(f'{rtype}: {target} role should be {role_of(target)!r}')
            if special_build(target) or not ROLE_NAME.search(target):
                raise DataError(f'{rtype}: {target} is not a plain release target, '
                                'so it is not an unsupported board')
    return data


def unsupported_for(data, release_type):
    return {e['target']: e for e in data['release_types'][release_type]}


def plan(names, release_type, data):
    """Return (targets to build, listed targets that are left out).

    Raises DataError if the data file lists a target the build doesn't have, so a
    renamed board can't leave a stale entry behind.
    """
    listed = unsupported_for(data, release_type)
    candidates = shippable(names)
    stale = sorted(set(listed) - set(candidates))
    if stale:
        raise DataError('unsupported-boards.json lists targets this build does not have: '
                        + ', '.join(stale))
    targets = [n for n in candidates if n not in listed]
    if not targets:
        raise DataError('No firmware targets found')
    left_out = sorted(listed)
    return targets, left_out


def build_flags(config, target):
    """The build_flags of one environment, from `pio project config --json-output`."""
    flags = []
    for section, items in config:
        if section != f'env:{target}':
            continue
        for key, value in items:
            if key == 'build_flags':
                flags += [value] if isinstance(value, str) else [str(v) for v in value]
    return flags


def target_info(config, target):
    """(architecture, whether the target gets an app-only Wi-Fi update file)."""
    flags = build_flags(config, target)
    found = next((m.group(1) for m in map(ARCH_FLAG.search, flags) if m), None)
    if found is None:
        raise DataError(f'{target}: no chip family in its build flags')
    arch = found.lower()
    wifi = (arch == 'esp32' and role_of(target) in WIFI_UPDATE_ROLES
            and not any(re.search(r'DISABLE_WIFI_OTA', flag) for flag in flags))
    return arch, wifi


def native_test_envs(config):
    """Every native (host-run) test environment, in the order PlatformIO lists them."""
    return [section[4:] for section, _ in config if section.startswith('env:native')]


def wifi_update_targets(targets, config):
    return [t for t in targets if target_info(config, t)[1]]


def shard(targets, count=12):
    return [{'targets': targets[i::count]} for i in range(min(len(targets), count))]


def verify(planned, listed, files, wifi_planned=None):
    """Check the finished build. Returns a list of problems (empty means fine).

    planned: targets that must each have a file; listed: targets that must have none;
    files: names of the files that would be attached; wifi_planned: the targets that
    must each have an app-only Wi-Fi update file, and no other target may have one
    (None skips this check).
    """
    have = {f.split('--', 1)[0] for f in files if '--' in f}
    problems = []
    if wifi_planned is not None:
        wifi_have = {f[:-len(WIFI_UPDATE_SUFFIX)] for f in files if f.endswith(WIFI_UPDATE_SUFFIX)}
        merged_have = {f[:-len('--esp32.bin')] for f in files if f.endswith('--esp32.bin')}
        no_wifi = sorted(set(wifi_planned) - wifi_have)
        if no_wifi:
            problems.append('No Wi-Fi update file for: ' + ', '.join(no_wifi))
        extra = sorted(wifi_have - set(wifi_planned))
        if extra:
            problems.append('Wi-Fi update files for targets that should not have one: ' + ', '.join(extra))
        orphans = sorted(wifi_have - merged_have)
        if orphans:
            problems.append('Wi-Fi update file without its merged USB file: ' + ', '.join(orphans))
    missing = sorted(set(planned) - have)
    if missing:
        problems.append('No firmware file for: ' + ', '.join(missing)
                        + '. If a board cannot run this build, add it to '
                        'release/unsupported-boards.json; otherwise fix the build.')
    unwanted = sorted(set(listed) & have)
    if unwanted:
        problems.append('Files exist for boards listed as unsupported: ' + ', '.join(unwanted))
    return problems


# ---- README section ------------------------------------------------------

def other_roles(target, names, listed):
    """Firmware the same board still gets files for, from the release's target list.

    Another repeater build for the same board isn't mentioned. The other companion is,
    because Bluetooth and USB are separate downloads.
    """
    board = board_of(target).lower()
    own = role_of(target)
    found = {}
    for name in shippable(names):
        if name == target or name in listed or board_of(name).lower() != board:
            continue
        role = role_of(name)
        if role != own:
            found[role] = ROLE_TEXT[role]
        elif role == 'companion':
            found[role] = firmware_name(name)
    return [found[r] for r in ROLES if r in found]


def join_words(items):
    return items[0] if len(items) == 1 else ', '.join(items[:-1]) + ' and ' + items[-1]


def render_section(release_type, data, names):
    listed = unsupported_for(data, release_type)
    unknown = sorted(set(listed) - set(names))
    if unknown:
        raise DataError('Listed targets not in the upstream target list: ' + ', '.join(unknown))
    lines = [SECTION_START, f'## {SECTION_TITLE}', '', README_INTRO, '']
    for key, reason in data['reasons'].items():
        entries = [e for e in data['release_types'][release_type] if e['reason'] == key]
        if not entries:
            continue
        lines += [f'### {reason["title"]}', '', reason['text'], '']
        for entry in sorted(entries, key=lambda e: (e['board'].lower(), e['target'])):
            roles = other_roles(entry['target'], names, listed)
            where = (f'Still in the release as {join_words(roles)} firmware.'
                     if roles else 'No firmware for this board is in the release.')
            size = (f' (about {round(entry["over_by_bytes"] / 1024)} KB too big)'
                    if entry.get('over_by_bytes') else '')
            lines.append(f'- **{entry["board"]}** (`{entry["target"]}`): no '
                         f'{firmware_name(entry["target"])} firmware{size}. {where}')
        lines.append('')
    lines += [README_OTHER, '', SECTION_END]
    return '\n'.join(lines) + '\n'


def extract_section(readme):
    start, end = readme.find(SECTION_START), readme.find(SECTION_END)
    if start < 0 or end < start:
        return None
    return readme[start:end + len(SECTION_END)] + '\n'


def upstream_names(repo, commit):
    """Every PlatformIO environment in the variants at an upstream commit."""
    listing = subprocess.run(['git', '-C', repo, 'ls-tree', '-r', '--name-only', commit],
                             check=True, capture_output=True, text=True).stdout.split('\n')
    names = set()
    for path in listing:
        if re.fullmatch(r'variants/[^/]+/platformio\.ini', path):
            text = subprocess.run(['git', '-C', repo, 'show', f'{commit}:{path}'], check=True,
                                  capture_output=True, text=True, errors='replace').stdout
            names.update(re.findall(r'^\[env:([^\]]+)\]', text, re.M))
    return sorted(names)


def readme_problems(readme, release_type, data, names):
    section = extract_section(readme)
    if section is None:
        return [f'README has no "{SECTION_TITLE}" section (the markers {SECTION_START} and '
                f'{SECTION_END} are missing)']
    if section != render_section(release_type, data, names):
        return [f'README "{SECTION_TITLE}" section is out of date. Run: '
                f'python3 scripts/release_boards.py readme --type {release_type} --write README.md']
    return []


def write_readme(path, release_type, data, names):
    text = Path(path).read_text()
    section = render_section(release_type, data, names)
    if extract_section(text) is not None:
        start, end = text.find(SECTION_START), text.find(SECTION_END) + len(SECTION_END)
        text = text[:start] + section.rstrip('\n') + text[end:]
    else:
        match = re.search(r'^## Getting the firmware\n.*?(?=^## |\Z)', text, re.M | re.S)
        if not match:
            raise DataError('README has no "Getting the firmware" section')
        head = text[:match.end()].rstrip('\n') + '\n\n'
        tail = text[match.end():]
        text = head + section + ('\n' + tail if tail else '')
    Path(path).write_text(text)


# ---- command line ---------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = parser.add_subparsers(dest='command', required=True)
    for name in ('plan', 'verify', 'readme', 'check-readme', 'target-info', 'native-envs'):
        p = sub.add_parser(name)
        p.add_argument('--data', default='release/unsupported-boards.json')
        if name in ('target-info', 'native-envs'):
            if name == 'target-info':
                p.add_argument('--target', required=True)
            p.add_argument('--pio-config', required=True)
        elif name in ('plan', 'verify'):
            p.add_argument('--tag', required=True)
        else:
            p.add_argument('--type', choices=RELEASE_TYPES)
            p.add_argument('--tag')
            p.add_argument('--readme', default='README.md')
            p.add_argument('--repo', default='.')
            p.add_argument('--commit', help='upstream release commit (default: from the data file)')
            p.add_argument('--names-file', help='one target per line instead of reading git')
        if name == 'plan':
            p.add_argument('--names-file', required=True)
            p.add_argument('--github-output')
            p.add_argument('--plan-file', help='write the planned targets here, one per line')
            p.add_argument('--pio-config', help='`pio project config --json-output` of the tagged source')
            p.add_argument('--wifi-plan-file', help='write the targets that get a Wi-Fi update file here')
        if name == 'verify':
            p.add_argument('--plan-file', required=True)
            p.add_argument('--images', required=True)
            p.add_argument('--wifi-plan-file', help='the targets that must have a Wi-Fi update file')
        if name == 'readme':
            p.add_argument('--write')
    args = parser.parse_args(argv)
    try:
        if args.command == 'native-envs':
            envs = native_test_envs(json.loads(Path(args.pio_config).read_text()))
            if not envs:
                raise DataError('this source has no native test environment, so the release has no unit tests')
            print('\n'.join(envs))
            return 0
        if args.command == 'target-info':
            arch, wifi = target_info(json.loads(Path(args.pio_config).read_text()), args.target)
            print(arch, 'yes' if wifi else 'no')
            return 0
        data = load_data(args.data)
        if args.command == 'plan':
            rtype = release_type_of(args.tag)
            names = Path(args.names_file).read_text().split()
            targets, left_out = plan(names, rtype, data)
            for target in left_out:
                entry = unsupported_for(data, rtype)[target]
                print(f'::notice title=Unsupported board::{target} ({entry["board"]}) is left '
                      f'out of {args.tag}: {data["reasons"][entry["reason"]]["title"]}')
            if args.plan_file:
                Path(args.plan_file).write_text('\n'.join(targets) + '\n')
            if args.wifi_plan_file:
                if not args.pio_config:
                    raise DataError('--wifi-plan-file needs --pio-config')
                config = json.loads(Path(args.pio_config).read_text())
                Path(args.wifi_plan_file).write_text(
                    ''.join(t + '\n' for t in wifi_update_targets(targets, config)))
            out = {'targets': json.dumps(targets),
                   'shards': json.dumps(shard(targets), separators=(',', ':'))}
            if args.github_output:
                with open(args.github_output, 'a') as handle:
                    for key, value in out.items():
                        if key != 'targets':
                            print(f'{key}={value}', file=handle)
            else:
                print(out['shards'])
        elif args.command == 'verify':
            rtype = release_type_of(args.tag)
            planned = Path(args.plan_file).read_text().split()
            files = [p.name for p in Path(args.images).iterdir()]
            wifi = (Path(args.wifi_plan_file).read_text().split() if args.wifi_plan_file else None)
            problems = verify(planned, unsupported_for(data, rtype), files, wifi)
            for problem in problems:
                print(f'::error title=Release is not complete::{problem}')
            return 1 if problems else 0
        else:
            rtype = args.type or release_type_of(args.tag)
            commit = args.commit or data['upstream_release']['commit']
            names = (Path(args.names_file).read_text().split() if args.names_file
                     else upstream_names(args.repo, commit))
            if args.command == 'readme':
                if args.write:
                    write_readme(args.write, rtype, data, names)
                else:
                    sys.stdout.write(render_section(rtype, data, names))
            else:
                problems = readme_problems(Path(args.readme).read_text(), rtype, data, names)
                for problem in problems:
                    print(f'::error title=README out of date::{problem}')
                return 1 if problems else 0
    except DataError as error:
        print(f'::error title=Release boards::{error}')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
