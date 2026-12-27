#!/usr/bin/env python3
"""Fails unless KEEP_STOCK_SETTINGS reaches exactly the repeaters with the larger flash layouts.

Those are listed in .github/layout/repeater-targets.txt. They need the code that
copies stock's settings across (docs/keep_stock_settings.md). Nothing else does,
because everything else keeps stock's layout. Plain Python, needs no network.
"""
import configparser, glob, os, re, sys

FLAG = 'KEEP_STOCK_SETTINGS'


def main():
    ini = configparser.RawConfigParser(strict=False, allow_no_value=True, delimiters=('=',),
                                       inline_comment_prefixes=(';',))
    ini.optionxform = str
    for f in ['platformio.ini'] + sorted(glob.glob('variants/*/platformio.ini')):
        ini.read(f, encoding='utf-8')

    def value(sec, key, seen=()):
        """The option with extends and ${section.option} followed."""
        if (sec, key) in seen or not ini.has_section(sec):
            return ''
        seen += ((sec, key),)
        if ini.has_option(sec, key):
            return re.sub(r'\$\{([^}]+)\.([^.}]+)\}', lambda m: value(m[1], m[2], seen), ini.get(sec, key) or '')
        for parent in reversed(re.split(r'[,\s]+', (ini.get(sec, 'extends', fallback='') or '').strip())):
            v = value(parent, key, seen)
            if v:
                return v
        return ''

    lines = open(os.path.join('.github', 'layout', 'repeater-targets.txt'))
    want = {l.split()[0] for l in lines if l.strip() and not l.startswith('#')}
    have = {s[4:] for s in ini.sections() if s.startswith('env:') and re.search(rf'-D\s*{FLAG}\b', value(s, 'build_flags'))}
    # An observer build is one of those repeaters with more in it: it takes the layout and the flag from there.
    have -= {e for e in have - want if e.endswith('_observer') and
             ini.get(f'env:{e}', 'extends', fallback='').removeprefix('env:') in want}
    for e in sorted(want - have):
        print(f'{e}: has the larger layout but not -D {FLAG}, so it would lose its settings on a move from stock')
    for e in sorted(have - want):
        print(f'{e}: has -D {FLAG} but is not in repeater-targets.txt')
    if want != have or not want:
        return 1
    print(f'{FLAG} OK: exactly the {len(want)} repeaters on the larger layouts.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
