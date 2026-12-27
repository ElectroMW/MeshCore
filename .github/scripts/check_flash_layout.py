#!/usr/bin/env python3
"""Fails if any target has a different flash layout from stock MeshCore.

Owners can then move between stock and this firmware, over Wi-Fi or USB without
an erase, and keep the identity and settings: see PARTITIONS.md. There are no
exceptions. Boards for which stock itself has a bigger firmware area keep that.

Plain Python, reads only platformio.ini and variants/*/platformio.ini, needs no network.

.github/layout/stock-layout.txt has "<env> <partition file>" for every env of stock
MeshCore, or "-" where stock leaves it to the board (boards/*.json).
New upstream envs are not in it, so merging upstream needs no update here.
Refresh it only if upstream itself changes an existing env's layout:
  check_flash_layout.py --write-stock-layout > .github/layout/stock-layout.txt  (run on stock's files)
"""
import glob, os, re, sys

KEY = 'board_build.partitions'


def load(root):
    secs = {}  # name -> {'extends': [...], 'part': value or None}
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
                sec['part'] = val.split(';')[0].strip()
    return secs


def resolve(secs, name, seen=None):
    """(value, defining section) for the env, or None."""
    seen = seen or set()
    if name in seen or name not in secs:
        return None
    seen.add(name)
    s = secs[name]
    if s['part']:
        return s['part'], name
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
    names = envs(secs)
    if '--write-stock-layout' in sys.argv:
        for e in names:
            r = resolve(secs, 'env:' + e)
            print(e, r[0] if r else '-')
        return 0
    stock = read_pairs(os.path.join(root, '.github', 'layout', 'stock-layout.txt'))
    errors, checked = [], 0
    for e in names:
        if e not in stock:
            continue
        checked += 1
        r = resolve(secs, 'env:' + e)
        got = r[0] if r else '-'
        if got != stock[e]:
            errors.append(f'{e}: stock gives {stock[e]}, this env resolves to {got} (from [{r[1] if r else "-"}])')
    if errors or not checked:
        print("Flash layout check FAILED: every target must have stock's layout. See PARTITIONS.md.")
        print('\n'.join('  ' + x for x in errors))
        return 1
    print(f'Flash layout OK: all {checked} stock envs match stock, with no exceptions.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
