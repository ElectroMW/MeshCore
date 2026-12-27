#!/usr/bin/env python3
"""Fails if a target that is not an allowed repeater has a different flash layout from stock.

Plain Python, reads only platformio.ini and variants/*/platformio.ini, needs no network.

Files, in .github/layout/:
  repeater-targets.txt  the repeaters that may differ from stock: "<env> <partition file>"
  stock-layout.txt      "<env> <partition file or ->" as stock MeshCore gives every env

Checks:
  1. Every env in stock-layout.txt that is not a listed repeater resolves to stock's value.
  2. Every listed repeater resolves to its listed partition file.
  3. A line marked "; repeater-layout" exists only in a listed repeater's own [env:] section,
     and no unlisted env gets its partition file from such a line.
New upstream envs are not in stock-layout.txt, so merging upstream needs no update here.
Refresh stock-layout.txt only if upstream itself changes an existing env's layout:
  check_flash_layout.py --write-stock-layout > .github/layout/stock-layout.txt  (run on stock's files)
"""
import glob, os, re, sys

KEY = 'board_build.partitions'
MARK = 'repeater-layout'


def load(root):
    secs = {}  # name -> {'extends': [...], 'part': (value, marked) or None}
    files = [os.path.join(root, 'platformio.ini')] + sorted(glob.glob(os.path.join(root, 'variants/*/platformio.ini')))
    for f in files:
        if not os.path.exists(f):
            continue
        sec = key = None
        for raw in open(f, encoding='utf-8', errors='replace'):
            line = raw.rstrip('\r\n')
            m = re.match(r'\[([^\]]+)\]', line)
            if m:
                sec = secs.setdefault(m.group(1).strip(), {'extends': [], 'part': None})
                key = None
                continue
            if sec is None or not line.strip() or line[0] in ';#':
                continue
            if line[0] in ' \t':  # continuation of the previous key
                if key == 'extends':
                    sec['extends'] += [p.strip() for p in re.split(r'[,\s]+', line.split(';')[0]) if p.strip()]
                continue
            m = re.match(r'([^=\s]+)\s*=\s*(.*)', line)
            if not m:
                continue
            key, val = m.group(1), m.group(2)
            if key == 'extends':
                sec['extends'] += [p.strip() for p in re.split(r'[,\s]+', val.split(';')[0]) if p.strip()]
            elif key == KEY:
                code, _, comment = val.partition(';')
                sec['part'] = (code.strip(), MARK in comment)
    return secs


def resolve(secs, name, seen=None):
    """(value, marked, defining section) for the env, or None."""
    seen = seen or set()
    if name in seen or name not in secs:
        return None
    seen.add(name)
    s = secs[name]
    if s['part']:
        return s['part'] + (name,)
    for p in s['extends']:
        r = resolve(secs, p[4:] if p.startswith('env:') and p not in secs else p, seen)
        if r:
            return r
    return None


def envs(secs):
    return sorted(n[4:] for n in secs if n.startswith('env:'))


def read_pairs(path):
    out = {}
    for line in open(path):
        line = line.split('#')[0].strip()
        if line:
            a, b = line.split()
            out[a] = b
    return out


def main():
    root = os.getcwd()
    secs = load(root)
    if '--write-stock-layout' in sys.argv:
        for e in envs(secs):
            r = resolve(secs, 'env:' + e)
            print(e, r[0] if r else '-')
        return 0
    here = os.path.join(root, '.github', 'layout')
    allowed = read_pairs(os.path.join(here, 'repeater-targets.txt'))
    stock = read_pairs(os.path.join(here, 'stock-layout.txt'))
    errors = []
    names = envs(secs)
    for e in sorted(allowed):
        if e not in names:
            errors.append(f'{e}: listed in repeater-targets.txt but there is no such env')
    for e in names:
        r = resolve(secs, 'env:' + e)
        got = r[0] if r else '-'
        if e in allowed:
            if got != allowed[e]:
                errors.append(f'{e}: repeater should use {allowed[e]}, resolves to {got}')
            if not (r and r[1] and r[2] == 'env:' + e):
                errors.append(f'{e}: repeater layout must be set by a "; {MARK}" line in its own [env:] section')
            continue
        if e in stock and got != stock[e]:
            errors.append(f'{e}: stock gives {stock[e]}, this env resolves to {got} (from [{r[2] if r else "-"}])'
                          ' - only the repeaters in repeater-targets.txt may differ from stock')
        if r and r[1]:
            errors.append(f'{e}: gets its layout from a "; {MARK}" line in [{r[2]}] but is not in repeater-targets.txt')
    for n, s in secs.items():
        if s['part'] and s['part'][1] and not (n.startswith('env:') and n[4:] in allowed):
            errors.append(f'[{n}]: has a "; {MARK}" line but is not a listed repeater env')
    if errors:
        print('Flash layout check FAILED: only listed repeaters may differ from stock.')
        print('\n'.join('  ' + x for x in errors))
        return 1
    print(f'Flash layout OK: {len(allowed)} repeaters on the larger layouts, '
          f'{len(stock) - len(allowed)} other stock envs match stock.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
