#!/usr/bin/env python3
"""Refuse a release whose source starts a watchdog.

Sam's rule (26-27 Dec 2026): the watchdog lives only on its own branch and is
never part of a release, because one that fires in the middle of an update can
leave a repeater dead. Run it on a checked-out source folder:

    check_release_no_watchdog.py SOURCE_DIR [--tag TAG --approvals FILE]

Exit 0 = nothing starts a watchdog (or the tag has a recorded approval),
exit 1 = refused, with a plain-words message naming each file and line.

It looks at what code DOES, not at words: comments, strings and documentation
are ignored, and so is feeding a watchdog that something else started
(resetGuardFeed, wdtFeed, nrf_wdt_feed, esp_task_wdt_reset, watchdog_update).
Uses that stock MeshCore v1.19.0 (cc2c3fa0) already has are not starts: the
reset-reason names (ESP_RST_TASK_WDT, POWER_RESETREAS_DOG_Msk) and the
Heltec Mesh Solar / Tower V2 watchdog CHIP on the board (HAS_EXTERNAL_WATCHDOG).

The rules match .github/scripts/check_no_watchdog.sh on bbn-brew-rebuild
(same file-name rule, same start words, same external-watchdog rule), with
three differences: comments and strings are skipped, feeding is allowed, and
the stage-0 update-copy watchdog of the released bbn-brew-v0.3.x line is
allowed (see ALLOWED_STARTS). The rebuild's check also refuses a history that
contains the watchdog branch's commit; this one looks at the source only.

Approval: with --tag and --approvals, a line in the approvals file

    TAG FULL_COMMIT_SHA PROOF=<where the hardware proof is> OWNER_OK=<who and when>

lets exactly that tag at exactly that commit through, if both fields are
non-empty. The release workflow reads release/watchdog-approved-tags.txt from
main. That file does not exist until Sam has the proof and says OK.
"""
import argparse
import os
import re
import sys

CODE_DIRS = ('src', 'examples', 'variants', 'lib', 'arch', 'boards', 'test')
C_EXT = {'.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.ino', '.inc', '.S', '.s'}
SKIP_DIRS = {'.git', '.pio', 'node_modules', '__pycache__'}

# File names that exist only for a watchdog (same rule as the rebuild's check).
FILE_NAME_RE = re.compile(r'(resetguard|reset_guard|nrfwatchdog|watchdog)[^/]*(/|\.|$)', re.I)
FILE_NAME_OK = {'src/helpers/ExternalWatchdogManager.h'}   # stock v1.19.0

# Feeding something that is already running. Removed before the start words are looked for.
FEED_RE = re.compile(
    r'nrf_wdt::wdtFeed|nrf_ota::wdtFeed|\bwdtFeed\b|resetGuardFeed|nrfx?_wdt_(?:channel_)?feed'
    r'|nrf_wdt_reload_request_set|NRF_WDT\s*->\s*RR\s*\[[^\]]*\]|esp_task_wdt_reset'
    r'|wdt_hal_feed|rtc_wdt_feed|watchdog_update|rp2040\.wdt_reset|TIMERG[01]\.wdt_feed')

# Words that start one, per chip.
START_RES = [
    ('nRF52 hardware watchdog (NRF_WDT)', re.compile(
        r'\bNRF_WDT|\bnrfx?_wdt|\bNrfWatchdog|\bwdtStart\s*\(|\b0x40010000\b', re.I)),
    ('ESP32 watchdog or reset-guard timer', re.compile(
        r'\besp_task_wdt_(?:init|add|reconfigure)|\besp_int_wdt_init|\brtc_wdt_|\bwdt_hal_'
        r'|\benableLoopWDT|\benableCore[01]WDT|\bTIMERG[01]\.wdt|\bresetGuardTick')),
    ('RP2040 watchdog', re.compile(r'\bwatchdog_enable|\brp2040\.wdt_begin|\bwdt_begin')),
    ('STM32 watchdog', re.compile(r'\bIWatchdog|\bHAL_IWDG|\bHAL_WWDG')),
    ('the ResetGuard watchdog', re.compile(
        r'\bResetGuard|\bresetGuard(?!Feed\b|Cause\b)\w*')),
]

# The stage-0 update copier of the released bbn-brew-v0.3.x line starts a 60 s watchdog
# for the length of one flash copy (nrf_ota::wdtStart, in namespace nrf_ota). It is not
# the ResetGuard watchdog and is not new. Allowed by exact line, not by file: any other
# start in these same files is still refused.
ALLOWED_STARTS = {
    'examples/simple_repeater/NrfOtaLayout.h': [
        re.compile(r'^\s*constexpr\s+uint32_t\s+kWdtBase\s*=\s*0x40010000\s*;\s*$'),
        re.compile(r'^\s*inline\s+void\s+wdtStart\s*\(\s*\)\s*\{\s*$'),
    ],
    'boards/nrf_ota_stage0/stage0.cpp': [
        re.compile(r'^\s*nrf_ota::wdtStart\s*\(\s*\)\s*;.*$'),
    ],
}

# The one exception the rebuild's check also has, by its exact place: the code that moves a
# stock board's settings formats the settings area once, pausing the ESP32 framework's idle-task
# check and putting it back as it was. Allowed only as exactly this sequence, once.
SETTINGS_FILE = 'examples/simple_repeater/StockSettingsEsp32.cpp'
SETTINGS_SEQ = ('disableCore0WDT(); const bool ok = esp_vfs_spiffs_register(&conf) == ESP_OK; '
                'enableCore0WDT();')
ENABLE_LINE_RE = re.compile(r'^\s+enableCore0WDT\(\);\s*$')

EXTERNAL_RE = re.compile(r'\bHAS_EXTERNAL_WATCHDOG\b')
EXTERNAL_OK_RE = re.compile(r'^variants/heltec_(mesh_solar|tower_v2)/')


def strip_c(text):
    """Blank comments and string/char literals, keeping newlines so line numbers hold."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        two = text[i:i + 2]
        if two == '//':
            while i < n and text[i] != '\n':
                i += 1
        elif two == '/*':
            j = text.find('*/', i + 2)
            j = n if j < 0 else j + 2
            out.append(''.join('\n' if ch == '\n' else ' ' for ch in text[i:j]))
            i = j
        elif c in '"\'':
            q, j = c, i + 1
            while j < n and text[j] != q and text[j] != '\n':
                j += 2 if text[j] == '\\' else 1
            out.append(' ' * (min(j, n - 1) - i + 1) if j < n and text[j] == q else ' ')
            i = j + 1 if j < n and text[j] == q else j
        else:
            out.append(c)
            i += 1
    return ''.join(out)


def strip_hash(text):
    """Python: # comments, quote-aware for single-line strings."""
    lines = []
    for line in text.split('\n'):
        q = None
        cut = len(line)
        for k, ch in enumerate(line):
            if q:
                if ch == q and line[k - 1] != '\\':
                    q = None
            elif ch in '"\'':
                q = ch
            elif ch == '#':
                cut = k
                break
        lines.append(line[:cut])
    return '\n'.join(lines)


def strip_ini(text):
    """platformio.ini: whole-line # or ; comments, and ' ;' inline comments."""
    lines = []
    for line in text.split('\n'):
        if re.match(r'^\s*[#;]', line):
            line = ''
        else:
            line = re.split(r'\s;', line, maxsplit=1)[0]
        lines.append(line)
    return '\n'.join(lines)


def code_files(root):
    """Relative paths (with /) of the files that can start a watchdog."""
    for top in CODE_DIRS:
        base = os.path.join(root, top)
        for d, dirs, files in os.walk(base):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
            for f in files:
                yield os.path.relpath(os.path.join(d, f), root).replace(os.sep, '/')
    for f in sorted(os.listdir(root)):
        if f.endswith('.ini') or f.endswith('.py'):
            yield f
    # platformio.ini files and build scripts inside the code folders are covered above.


def read_clean(root, rel):
    ext = os.path.splitext(rel)[1]
    try:
        with open(os.path.join(root, rel), encoding='utf-8', errors='replace') as fh:
            text = fh.read()
    except OSError:
        return None
    if ext in C_EXT:
        return strip_c(text)
    if ext == '.ini':
        return strip_ini(text)
    if ext == '.py':
        return strip_hash(text)
    return None


def scan(root):
    """Return a list of (file, line_no, kind, text) for every start found."""
    found = []
    for rel in sorted(set(code_files(root))):
        if FILE_NAME_RE.search(rel) and rel not in FILE_NAME_OK and \
                (rel.split('/')[0] in CODE_DIRS):
            found.append((rel, 0, 'a file that exists only for a watchdog', os.path.basename(rel)))
        clean = read_clean(root, rel)
        if clean is None:
            continue
        settings_ok = (rel == SETTINGS_FILE and clean.count('enableCore0WDT();') == 1
                       and SETTINGS_SEQ in re.sub(r'\s+', ' ', clean))
        for no, line in enumerate(clean.split('\n'), 1):
            if settings_ok and ENABLE_LINE_RE.match(line):
                continue
            if EXTERNAL_RE.search(line) and rel.split('/')[0] in ('variants', 'boards') \
                    and not EXTERNAL_OK_RE.match(rel):
                found.append((rel, no, 'a board watchdog chip switched on outside the stock boards',
                              line.strip()))
            if rel in ALLOWED_STARTS and any(p.match(line) for p in ALLOWED_STARTS[rel]):
                continue
            probe = FEED_RE.sub(' ', line)
            for kind, rx in START_RES:
                if rx.search(probe):
                    found.append((rel, no, kind, line.strip()))
                    break
    return found


def approved(tag, sha, approvals):
    if not (tag and sha and approvals and os.path.isfile(approvals)):
        return None
    with open(approvals, encoding='utf-8') as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            m = re.match(r'^(\S+)\s+([0-9a-f]{40})\s+PROOF=(.+?)\s+OWNER_OK=(.+)$', line)
            if m and m.group(1) == tag and m.group(2) == sha and m.group(3).strip() and m.group(4).strip():
                return line
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('source', help='checked-out source folder')
    ap.add_argument('--tag')
    ap.add_argument('--source-sha', help='full commit id of the tag')
    ap.add_argument('--approvals', help='file on main that records hardware proof and the owner OK')
    a = ap.parse_args(argv)
    if not os.path.isdir(a.source):
        print('error: %s is not a folder' % a.source, file=sys.stderr)
        return 2
    found = scan(a.source)
    if not found:
        print('No watchdog is started by this source.')
        return 0
    ok = approved(a.tag, a.source_sha, a.approvals)
    files = sorted({f for f, _, _, _ in found})
    shown = ', '.join(files[:4]) + (' and %d more' % (len(files) - 4) if len(files) > 4 else '')
    if ok:
        print('This source starts a watchdog (%s), but the tag has a recorded hardware proof and '
              'owner OK, so it is allowed: %s' % (shown, ok))
        return 0
    gh = os.environ.get('GITHUB_ACTIONS') == 'true'
    pre = '::error::' if gh else 'REFUSED: '
    print(pre + 'This release is refused. %s starts a watchdog, and a watchdog is not allowed in a '
          'release: one that fires during an update can leave a repeater dead. It lives only on the '
          '`watchdog` branch until it is proven on hardware and the owner says OK '
          '(then the tag goes in release/watchdog-approved-tags.txt on main).'
          % shown)
    for f, no, kind, text in found:
        print('  %s%s: %s: %s' % (f, ':%d' % no if no else '', kind, text[:140]))
    return 1


if __name__ == '__main__':
    sys.exit(main())
