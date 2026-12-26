#!/usr/bin/env python3
"""Which boards a firmware release builds, and the README section for those it can't.

The list of boards each release type cannot build lives in
release/unsupported-boards.json. This script is used by the prebuilt-firmware
workflow (plan, verify) and by people (readme, check-readme).

  plan          choose the targets to build for a tag; print the shards as JSON
  verify        after building: every planned target has a file, no listed board has one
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


def board_of(target):
    match = BOARD_AND_ROLE.match(target)
    return match.group('board') if match else target


def shippable(names):
    """Every target that a release would build if nothing were unsupported."""
    return sorted({n for n in names if ROLE_NAME.search(n) and not special_build(n)})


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


def shard(targets, count=12):
    return [{'targets': targets[i::count]} for i in range(min(len(targets), count))]


def verify(planned, listed, files):
    """Check the finished build. Returns a list of problems (empty means fine).

    planned: targets that must each have a file; listed: targets that must have none;
    files: names of the files that would be attached.
    """
    have = {f.split('--', 1)[0] for f in files if '--' in f}
    problems = []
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
    """Roles the same board still gets files for, from the release's target list."""
    board = board_of(target).lower()
    own = role_of(target)
    found = []
    for name in shippable(names):
        if name == target or name in listed:
            continue
        if board_of(name).lower() == board and role_of(name) not in (own, *found):
            found.append(role_of(name))
    return [r for r in ROLES if r in found]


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
            where = (f'Still in the release as {join_words([ROLE_TEXT[r] for r in roles])} firmware.'
                     if roles else 'No firmware for this board is in the release.')
            size = (f' (about {round(entry["over_by_bytes"] / 1024)} KB too big)'
                    if entry.get('over_by_bytes') else '')
            lines.append(f'- **{entry["board"]}** (`{entry["target"]}`): no '
                         f'{ROLE_TEXT[entry["role"]]} firmware{size}. {where}')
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
    for name in ('plan', 'verify', 'readme', 'check-readme'):
        p = sub.add_parser(name)
        p.add_argument('--data', default='release/unsupported-boards.json')
        if name in ('plan', 'verify'):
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
        if name == 'verify':
            p.add_argument('--plan-file', required=True)
            p.add_argument('--images', required=True)
        if name == 'readme':
            p.add_argument('--write')
    args = parser.parse_args(argv)
    try:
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
            problems = verify(planned, unsupported_for(data, rtype), files)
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
