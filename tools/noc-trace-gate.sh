#!/bin/bash
# noc-trace-gate.sh: the stage gate of plan 10a (design 6.3, card 10a-1c). Builds the noc_trace
# driver into an old and a new tree of each of schema-01, schema-02 and BBN Brew, with ASan and
# UBSan, and compares the two traces: they must be byte-identical, with no sanitizer report. Then
# it plants each known fault in the new tree and checks that something sees it: the trace, or
# the unit test named for it. A fault that nothing sees fails the gate.
#
# The old trees are given the driver of $DRV (the one under test), so both sides run the same one,
# and a new tree whose test/repeater/noc_trace differs from $DRV's fails. Where two trees' APIs
# differ, noc_trace_shim.h covers both (by what the tree's headers define), so the whole driver
# directory is the same everywhere.
# Native g++ only, no PlatformIO; the flags and sources come from the suites' platformio.ini.
#
# Expected differences (design 6.3 step 4): $DRV's test/repeater/noc_trace/expected-diffs.txt
# lists, for this stage, each trace difference old against new that is expected, with its
# reason. A pair passes only if every differing line is covered by an entry for that tree, and
# every entry for that tree covers exactly its pinned count. Empty list: the traces must be identical.
#
# Units (card 10a-5c): the driver writes the trace in units (section-number at the start of every
# line), each on a fresh repeater with its own generator, so a difference can't run on into
# another unit. A build that changes behaviour on purpose is gated by cause entries: a unit that
# differs is passed only if the parts it signed hold one of the causes the reader checks itself
# (the list is CAUSES in expected.py: field 15, field 1E, field 16 mode 03, field 07 naming a channel
# not stored, the same with 0C = 1 (or field 01 not stored, card 10a-F6), field 07 naming a private channel (no #) not
# stored with 0C = 1, the owner's pause command, field 01 naming an alias channel not stored,
# the filter off), and if old and new are the same
# unit line for line apart from what the entry names: a few named values (relayed, heard, last,
# held, skipped), a few named line kinds, and rule lines. Packet lines, signed parts and the part
# lines must otherwise be the same. Each cause entry pins its number of units and lines.
# expected-diffs.txt's [driver] injected = <trees>: those pairs' new trees are pins from an earlier
# stage that predate the driver, so they get DRV's driver as an old tree does.
#
# Usage: S01_OLD=<sha> S01_NEW=<sha> S02_OLD=<sha> S02_NEW=<sha> BBN_OLD=<sha> BBN_NEW=<sha> \
#        DRV=<sha> [B=<work dir>] [J=<jobs>] [ONLY="s01 s02 bbn"] [FAULTS="m1 n13 ..."] \
#        tools/noc-trace-gate.sh 2>&1 | tee <work dir>/report.txt
# Only the defaults (all three trees, every fault, ASan and UBSan) are the gate. Anything else
# says NOT THE GATE on every result line and at the end, and exits 3 even if all it ran passed.
# Exit status: 0 the gate passed; 1 something failed; 2 bad arguments; 3 not the gate.
set -u
SD=$(cd $(dirname $0) && pwd)
B=${B:-$PWD/noc-trace-gate}; REPO=${REPO:-https://github.com/ElectroMW/MeshCore}; J=${J:-2}
ONLY_DEF="s01 s02 bbn"; ONLY=${ONLY:-$ONLY_DEF}; FAULTS=${FAULTS:-all}
SANF_DEF="-fsanitize=address,undefined -fno-omit-frame-pointer"
SANF=${SANF-$SANF_DEF}   # SANF= for a quick look only: not the gate
MIN_LINES=100000         # a clean trace shorter than this didn't run the driver (the full one is ~450k)
# GATE_SELFTEST=1: also plant faults the gate must NOT count as caught, and check it doesn't (and
# check the expected-differences reader). Never the gate.
SELFTEST=${GATE_SELFTEST:-}; SELFBAD=0
READER_TRACES=${READER_TRACES:-}   # see the next block
GATE=1; [ "$SANF" = "$SANF_DEF" ] && [ "$ONLY" = "$ONLY_DEF" ] && [ "$FAULTS" = all ] && [ -z "$SELFTEST" ] && [ -z "$READER_TRACES" ] || GATE=0
NG=; [ $GATE = 1 ] || NG=" (NOT THE GATE)"
inforce() { echo "=== in force: SANF=\"$SANF\" ONLY=\"$ONLY\" FAULTS=\"$FAULTS\" DRV=$DRV$NG"; }
# READER_ONLY=1 (with GATE_SELFTEST=1): run only the expected-differences reader's self-test (light:
# no clone, no build); the six SHAs and DRV are not needed.
READER_ONLY=${READER_ONLY:-}
# READER_TRACES=<dir> (card 10a-5e): run only the reader, on a pair of traces already made: <dir>/<tree>-old.txt and
# <dir>/<tree>-new.txt (tree s01 unless READER_TREE says otherwise), against EXPECT_FILE (default: this checkout's
# test/repeater/noc_trace/expected-diffs.txt). Nothing is cloned or built. Never the gate (exit 0 reader passed, 1 it
# didn't, 2 no traces); the result line says so.
[ -z "$READER_TRACES" ] || READER_ONLY=1
# READER_SHAPES=<path> (card 10a-5f, for an exploratory run): the reader also writes <path>.<tree>: for each differing unit
# a cause entry took, its section, the causes it holds, the entry, the verdict, its differing line kinds and pkt
# relayed,heard values; for each other differing line its section, side, kind, filter state and the entry that took it.
# Counts and names only, never packet bytes or message text. It changes no result.
if [ -n "$READER_ONLY" ]; then for v in S01_OLD S01_NEW S02_OLD S02_NEW BBN_OLD BBN_NEW DRV; do eval ": \${$v:=none}"; done; fi
for v in S01_OLD S01_NEW S02_OLD S02_NEW BBN_OLD BBN_NEW DRV; do
  [ -n "${!v:-}" ] || { echo "set $v"; exit 2; }
done
declare -A SHA=([s01-old]=$S01_OLD [s01-new]=$S01_NEW [s02-old]=$S02_OLD [s02-new]=$S02_NEW [bbn-old]=$BBN_OLD [bbn-new]=$BBN_NEW)
mkdir -p $B/o $B/traces; cd $B || exit 2
FAILED=0
inforce
# expected.py <tree> <list> [<old trace> <new trace>] < diff: every differing line is covered by an
# entry for <tree>, each entry covers exactly its pinned count of lines, and every pair is whole.
# An entry: [name], trees = s01 s02 bbn, side = < or > (one side per entry), match = <Python regex,
# searched in the line without its "< "/"> ">, count = <the exact number of lines it covers>,
# why = <reason>, and either side-only = yes, or (on the old side) pair = <regex> with = <the new
# side entry>: each line, with the pair regex's matches replaced, must have a partner on the other
# entry's side, the same apart from what the regex names. Optional: rise = <regex, one group> (the
# new side's number must be higher than the old side's), fall = <regex, one group> (lower; card 10a-5h),
# filter = on|off and scorer = <mode> (the filter and spam scorer state in force at that line of the
# trace, which needs the two traces), and cause = <cause> (card 10a-5h; only with pair and with): the pair
# then applies only inside the units a cause entry takes that hold that cause, on differing lines where
# each side's entry's filter/scorer state holds, and its two entries take no line anywhere else.
cat > $B/expected.py <<'PY'
import collections, configparser, re, sys
tree, path = sys.argv[1:3]
trace = {'<': sys.argv[3] if len(sys.argv) > 4 else None, '>': sys.argv[4] if len(sys.argv) > 4 else None}
c = configparser.ConfigParser(interpolation=None, delimiters=('=',)); c.optionxform = str
c.read(path)
def die(m): print("  expected-diffs " + m); sys.exit(1)
def num(v): return None if v.strip() == '?' else int(v)   # '?': not pinned yet (card 10a-5f); never passes
# The causes the reader can check, each from the unit's own lines (see the gate's header).
CAUSES = ('15', '1E', '16-mode-03', 'unadded', 'unadded-let-through', 'private-let-through', 'pause', 'alias-unstored', 'filter-off')
# Field 01's numbers, in order (NocRules.cpp ChannelAliases[]): the channel each names.
ALIASES = ('Public', '#test', '#wardriving', '#ping', '#bot', '#testing', '#weather')
# What a cause entry may name, and nothing else: values whose token may change or come and go,
# line kinds whose text after the kind may change, and line kinds that may come and go.
VALUES = ('relayed', 'last', 'held', 'skipped')   # not heard: a line entry with in-units = yes names that (card 10a-5c, OVERLAY)
KINDS = ('filter-stats', 'filter-spam', 'pause')
FREE = ('rule',)
es = {}; cs = {}
for n in c.sections():
    e = c[n]
    if n == 'driver': continue   # read by the gate itself
    if e.get('cause', '').strip() and 'side' not in e:   # with side =, cause = is a line entry's (card 10a-5h, below)
        for k in ('trees', 'cause', 'units', 'lines', 'why'):
            if not e.get(k, '').strip(): die(f"[{n}]: no {k}")
        for k in ('side', 'match', 'count', 'pair', 'with', 'side-only', 'rise', 'scorer', 'in-units'):
            if k in e: die(f"[{n}]: a cause entry has no {k}")
        if e.get('filter', 'on').strip() not in ('on', 'off'): die(f"[{n}]: filter must be on or off")
        if e['cause'].strip() not in CAUSES: die(f"[{n}]: no such cause {e['cause'].strip()} (the reader knows {' '.join(CAUSES)})")
        if any(not (e[k].strip().isdigit() or e[k].strip() == '?') for k in ('units', 'lines')): die(f"[{n}]: units and lines must be whole numbers (or ? before they are pinned)")
        values, kinds, free = (e.get(k, '').split() for k in ('values', 'kinds', 'free'))
        if not values and not kinds and not free: die(f"[{n}]: say what may change: values =, kinds = or free =")
        if any(x not in VALUES for x in values) or any(x not in KINDS for x in kinds) or any(x not in FREE for x in free):
            die(f"[{n}]: values may name only {' '.join(VALUES)}; kinds only {' '.join(KINDS)}; free only {' '.join(FREE)}")
        if tree in e['trees'].split():
            cs[n] = dict(n=n, cause=e['cause'].strip(), units=num(e['units']), lines=num(e['lines']), why=e['why'],
                         values=values, kinds=set(kinds), free=set(free), got_units=0, got_lines=0, filt=e.get('filter', '').strip())
        continue
    for k in ('trees', 'side', 'match', 'why', 'count'):
        if not e.get(k, '').strip(): die(f"[{n}]: no {k}")
    if e['side'].strip() not in ('<', '>'): die(f"[{n}]: side must be < or > (one entry per side)")
    if not (e['count'].strip().isdigit() or e['count'].strip() == '?'): die(f"[{n}]: count must be a whole number (or ? before it is pinned)")
    if e.get('pair', '').strip() and not e.get('with', '').strip(): die(f"[{n}]: pair needs with")
    # Card 10a-5h: cause = <cause> on a line entry (only with pair and with, on the old side) keeps the pair to the units a
    # cause entry takes that hold that cause; fall = is rise's mirror (the new side's number must be lower).
    lc = e.get('cause', '').strip()
    if lc:
        if not (e.get('pair', '').strip() and e.get('with', '').strip()): die(f"[{n}]: cause on a line entry needs pair and with")
        if lc not in CAUSES: die(f"[{n}]: no such cause {lc} (the reader knows {' '.join(CAUSES)})")
        for k in ('units', 'lines', 'values', 'kinds', 'free', 'in-units', 'side-only'):
            if k in e: die(f"[{n}]: a line entry with cause has no {k}")
    for k in ('rise', 'fall'):
        if e.get(k, '').strip() and not e.get('pair', '').strip(): die(f"[{n}]: {k} needs pair")
    if e.get('rise', '').strip() and e.get('fall', '').strip(): die(f"[{n}]: rise and fall together")
    if tree in e['trees'].split():
        es[n] = dict(n=n, side=e['side'].strip(), re=re.compile(e['match']), why=e['why'], count=num(e['count']),
                     pair=re.compile(e['pair']) if e.get('pair', '').strip() else None, w=e.get('with', '').strip(),
                     rise=re.compile(e['rise']) if e.get('rise', '').strip() else None,
                     fall=re.compile(e['fall']) if e.get('fall', '').strip() else None,
                     filt=e.get('filter', '').strip(), scorer=e.get('scorer', '').strip(), lines=[],
                     inunits=e.get('in-units', '').strip() == 'yes', cause=lc, upairs=[])
for e in es.values():
    if e['pair'] and (e['w'] not in es or es[e['w']]['side'] == e['side'] or es[e['w']]['pair']): die(f"[{e['n']}]: with must name an entry for the other side that has no pair of its own")
for e in es.values():   # the entry a cause-kept pair names is kept to the same units (it may not say cause = itself)
    if e['cause'] and e['side'] != '<': die(f"[{e['n']}]: cause goes on the old-side entry, the one with pair")
for e in [x for x in es.values() if x['cause']]:
    w = es[e['w']]
    if any(x is not e and x['w'] == w['n'] for x in es.values()): die(f"[{e['n']}]: the entry its with names is named by another entry too")
    if w['inunits']: die(f"[{w['n']}]: in-units and a cause-kept pair together")
    w['cause'] = e['cause']
for e in es.values():
    if e['inunits'] and not e['pair'] and not any(x['w'] == e['n'] for x in es.values()): die(f"[{e['n']}]: in-units needs a pair")
for e in es.values():
    so = c[e['n']].get('side-only', '').strip() == 'yes'; tgt = any(x['w'] == e['n'] for x in es.values())
    if e['pair'] and so: die(f"[{e['n']}]: pair and side-only together")
    if not e['pair'] and not so and not tgt: die(f"[{e['n']}]: say side-only = yes, or pair = <regex> with = <entry>, or be named by an entry's with")
if cs and not (trace['<'] and trace['>']): die("cause entries need the two traces")

# A trace line is "<unit> <text>", a unit's name being section-number (six digits). An older
# trace's lines start with a running number instead, or nothing (a reply's later lines): no unit,
# so all its lines are one unit together.
def split(l):
    l = l.rstrip('\n'); k, _, t = l.partition(' ')
    if re.fullmatch(r'[a-z][a-z0-9]*-\d{6}', k): return k, t
    return '', (t if k.isdigit() else l)
def load(p):
    lines = [None]; units = collections.OrderedDict()
    for l in open(p, errors='replace'):
        k, t = split(l); lines.append((k, t)); units.setdefault(k, []).append(t)
    return lines, units
tr = {k: (load(v) if v else None) for k, v in trace.items()}

def states(side):   # per line of a trace: (filter, scorer mode) in force when that line was printed
    out = [('on', '')]; f, s, unit = 'on', '', None
    for k, t in tr[side][0][1:]:
        if k != unit: unit = k; f, s = 'on', ''
        m = re.match(r'(on|off) OK - filter (on|off)$', t)
        if m: f = m[1]
        m = re.match(r'unit .*\bfilter=(on|off) spam=(\w+)', t)
        if m: f, s = m[1], m[2]
        m = re.match(r'filter-spam spam (\w+);', t)
        if m: s = m[1]
        out.append((f, s))
    return out
need = any(e['filt'] or e['scorer'] for e in es.values()) or any(e['filt'] for e in cs.values())
st = {k: (states(k) if tr[k] and need else None) for k in tr}

# The causes a unit holds: from each part it signed (the records, and the channels stored then),
# and the owner's pause command.
def fields(body):
    out = []; i = 0
    while i + 1 < len(body):
        t, n = body[i], body[i + 1]; v = body[i + 2:i + 2 + n]
        if len(v) < n: break
        out.append((t, v)); i += 2 + n
    return out
def records(h):
    b = bytes.fromhex(h); i = 0; out = []
    while i < len(b):
        e = b[i]; i += 1
        if e in (0x12, 0x13): continue
        if i >= len(b): break
        if e == 0xE1 or 0xE4 <= e <= 0xEF: i += 1 + b[i]; continue
        if e not in (0xE0, 0xE2, 0xE3): break
        n = b[i]; i += 1
        if e != 0xE2 and n: out.append(fields(b[i + 1:i + n]))
        i += n
    return out
def causes(lines):
    got = set()
    for t in lines:
        m = re.fullmatch(r'signed by=\d rev=\S+ schema=\d stored=(\S+) rec=([0-9A-F]*)', t)
        if m:
            stored = m[1].split(',')
            for fs in records(m[2]):
                tags = {t for t, v in fs}
                if 0x15 in tags: got.add('15')
                if 0x1E in tags: got.add('1E')
                if any(t == 0x16 and v[:1] == b'\x03' for t, v in fs): got.add('16-mode-03')
                lt = any(t == 0x0C and v == b'\x01' for t, v in fs)   # a let-through (0C = 1)
                if any(t == 1 and any(1 <= a <= len(ALIASES) and ALIASES[a - 1] not in stored for a in v) for t, v in fs):
                    got.add('alias-unstored')
                    if lt: got.add('unadded-let-through')   # card 10a-F6: Minimal refuses a let-through on an unstored built-in too
                if any(t == 7 and v.decode('latin1') not in stored for t, v in fs):
                    got.add('unadded')
                    if lt: got.add('unadded-let-through')
                    # card 10a-F6: a let-through on a private name (no #, or a bare #) not stored, which every build refuses
                    if lt and any(t == 7 and v.decode('latin1') not in stored and not (v[:1] == b'#' and len(v) > 1) for t, v in fs):
                        got.add('private-let-through')
        if re.match(r'pause \[filter pause', t): got.add('pause')
        if re.match(r'unit .*\bfilter=off\b', t) or t == 'off OK - filter off': got.add('filter-off')
    return got

# The diff, line by line.
diff = []; ol = nl = 0
for line in sys.stdin:
    m = re.match(r'(\d+)(?:,(\d+))?([acd])(\d+)(?:,(\d+))?$', line)
    if m: ol = int(m[1]) - 1; nl = int(m[4]) - 1; continue
    if line[:2] not in ('< ', '> '): continue
    side = line[0]
    if side == '<': ol += 1; pos = ol
    else: nl += 1; pos = nl
    diff.append((side, pos, line.rstrip('\n')))

bad = []; badunits = []; ok = True
import os
shapes = {'unit': collections.Counter(), 'line': collections.Counter()} if os.environ.get('READER_SHAPES') else None
lineby = {}
# Units with a cause first: the whole unit, old against new, may differ only in what its entry names.
taken = set()
if cs:
    upos = {sd: collections.defaultdict(list) for sd in '<>'}   # per side, per unit: the positions of its lines
    for sd in '<>':
        for p in range(1, len(tr[sd][0])): upos[sd][tr[sd][0][p][0]].append(p)
    byunit = collections.OrderedDict()
    for side, pos, line in diff: byunit.setdefault(tr[side][0][pos][0], []).append((side, pos))
    def scoped(e, side, pos): return not e['filt'] or st[side][pos][0] == e['filt']
    def cpair(u, t, side, pos, got):   # card 10a-5h: the cause-kept pair (old entry) whose side entry takes this line here, if any
        for x in es.values():
            if not (x['pair'] and x['cause'] and x['cause'] in got): continue
            y = x if side == '<' else es[x['w']]
            if y['re'].search(u + ' ' + t) and instate(y, side, pos): return x
        return None
    def norm(u, t, e, side, differs, inscope=True, pos=None, got=()):
        if differs:   # a line-level difference the list names (the caps) is set aside first: on a differing line, and on its own side
            for x in es.values():   # (not the in-units entries: heard is taken off both sides alike below, and judged per line;
                                    # not the cause-kept pairs: those only in a unit holding their cause, in their state, below)
                if x['pair'] and not x['inunits'] and not x['cause'] and (x['re'] if side == '<' else es[x['w']]['re']).search(u + ' ' + t): t = x['pair'].sub('', t)
            x = cpair(u, t, side, pos, got)
            if x: t = x['pair'].sub('', t)
        kind = t.split(' ', 1)[0]
        if not inscope: return re.sub(r' ?(?<![\w-])heard=[^\s\]]*', '', t)
        if kind in e['kinds']: return kind + ' #'
        for v in e['values']: t = re.sub(r' ?(?<![\w-])' + re.escape(v) + r'=[^\s\]]*', '', t)
        return re.sub(r' ?(?<![\w-])heard=[^\s\]]*', '', t)   # heard comes off both sides alike (card 10a-5e); how it moved is judged line by line
    def instate(x, side, pos):   # a line entry's filter = and scorer = hold at that line
        if not (x['filt'] or x['scorer']): return True
        f, sc = st[side][pos] if pos < len(st[side]) else ('?', '?')
        return (not x['filt'] or f == x['filt']) and (not x['scorer'] or sc == x['scorer'])
    for u, where in byunit.items():
        if u == '': continue
        O, N = tr['<'][1].get(u, []), tr['>'][1].get(u, [])
        so, sn = [t for t in O if t.startswith('signed ')], [t for t in N if t.startswith('signed ')]
        got = causes(O)
        if not got: continue
        e = next((x for x in cs.values() if x['cause'] in got), None)
        if not e: continue
        if so != sn:
            if shapes is not None: shapes['unit'][(u.split('-')[0], ' '.join(sorted(got)), e['n'], 'SIGNED-DIFFER', ']')] += 1
            ok = False; badunits.append(f"{u}: SIGNED PARTS DIFFER (cause {' '.join(sorted(got))})"); taken.add(u); continue
        dp = {sd: {p for s2, p in where if s2 == sd} for sd in '<>'}   # the unit's own lines, by position, that differ
        up = {sd: upos[sd][u] for sd in '<>'}
        ko = [i for i, t in enumerate(O) if not (t.split(' ', 1)[0] in e['free'] and scoped(e, '<', up['<'][i]))]
        kn = [i for i, t in enumerate(N) if not (t.split(' ', 1)[0] in e['free'] and scoped(e, '>', up['>'][i]))]
        a = [norm(u, O[i], e, '<', up['<'][i] in dp['<'], scoped(e, '<', up['<'][i]), up['<'][i], got) for i in ko]
        b = [norm(u, N[i], e, '>', up['>'][i] in dp['>'], scoped(e, '>', up['>'][i]), up['>'][i], got) for i in kn]
        taken.add(u)
        # Card 10a-5h: the lines a cause-kept pair took out, old and new paired line by line (the unit's lines line up when
        # a == b). Both sides must be taken by the same pair; one side alone is beyond the cause.
        cpairs = []; cbad = 0
        if a == b:
            for io, inn in zip(ko, kn):
                xo = cpair(u, O[io], '<', up['<'][io], got) if up['<'][io] in dp['<'] else None
                xn = cpair(u, N[inn], '>', up['>'][inn], got) if up['>'][inn] in dp['>'] else None
                if xo is None and xn is None: continue
                if xo is not xn: cbad += 1; continue
                cpairs.append((xo, u + ' ' + O[io], u + ' ' + N[inn]))
        # heard, line by line (card 10a-5e). Where relayed differs on the line, a heard change comes with the cause.
        # Where relayed is the same, heard may move only as an in-units pair of line entries says (the old entry takes the
        # old line, the entry it names in with = the new one, each in its filter/scorer state; card 10a-5f): OVERLAY's 1 to 0,
        # #71 "ii"'s 0 to 1 with the filter off. Those count the line; any other heard move is beyond the cause.
        tok = lambda t, k: (re.search(r'(?<![\w-])' + k + r'=(\S*)', t) or [None, None])[1]
        hpairs = []; hbad = 0
        if a == b:
            for io, inn in zip(ko, kn):
                ho, hn = tok(O[io], 'heard'), tok(N[inn], 'heard')
                if ho == hn or tok(O[io], 'relayed') != tok(N[inn], 'relayed'): continue
                fo, fn = u + ' ' + O[io], u + ' ' + N[inn]
                po, pn = up['<'][io], up['>'][inn]
                xo = next((x for x in es.values() if x['inunits'] and x['pair'] and x['re'].search(fo) and instate(x, '<', po) and
                           es[x['w']]['re'].search(fn) and instate(es[x['w']], '>', pn)), None)
                if xo: hpairs.append((xo, fo, es[xo['w']], fn))
                else: hbad += 1
        if shapes is not None:
            kinds_o = collections.Counter(O[i].split(' ', 1)[0] for i in range(len(O)) if up['<'][i] in dp['<'])
            kinds_n = collections.Counter(N[i].split(' ', 1)[0] for i in range(len(N)) if up['>'][i] in dp['>'])
            rh = lambda L, D, sd: collections.Counter(','.join(re.findall(r'(?:relayed|heard)=(\d+)', L[i])) for i in range(len(L))
                                                      if up[sd][i] in D and L[i].startswith('pkt '))
            po, pn = rh(O, dp['<'], '<'), rh(N, dp['>'], '>')
            left = collections.Counter(x.split(' ', 1)[0] for x in (collections.Counter(a) - collections.Counter(b)).elements())
            right = collections.Counter(x.split(' ', 1)[0] for x in (collections.Counter(b) - collections.Counter(a)).elements())
            shapes['unit'][(u.split('-')[0], ' '.join(sorted(got)), e['n'], 'ok' if a == b and not hbad else 'BEYOND',
                            ' '.join(f"{k}:{kinds_o[k]}/{kinds_n[k]}" for k in sorted(set(kinds_o) | set(kinds_n))) +
                            '] pkt<relayed,heard>=[' + ' '.join(f"{k}:{po[k]}/{pn[k]}" for k in sorted(set(po) | set(pn))) +
                            '] unexplained<old/new>=[' + ' '.join(f"{k}:{left[k]}/{right[k]}" for k in sorted(set(left) | set(right))) +
                            f'] heard-uncovered={hbad}')] += 1
        if a != b or hbad or cbad:
            ok = False; badunits.append(f"{u}: CHANGED BEYOND ITS CAUSE [{e['n']}] (cause {' '.join(sorted(got))})" + (f"; {hbad} lines with heard moved the wrong way or uncovered, relayed the same" if a == b and hbad else "") + (f"; {cbad} lines a cause-kept pair took on one side only" if a == b and cbad else ""))
        else:
            e['got_units'] += 1; e['got_lines'] += len(where)
            for xo, fo, xn, fn in hpairs: xo['lines'].append(fo); xn['lines'].append(fn)
            for xo, fo, fn in cpairs: xo['lines'].append(fo); es[xo['w']]['lines'].append(fn); xo['upairs'].append((fo, fn))

# Every other differing line: the line entries.
for side, pos, line in diff:
    if tr[side] and tr[side][0][pos][0] in taken: continue
    text = line[2:]
    for e in es.values():
        if e['cause']: continue   # a cause-kept pair (both its entries) takes lines only inside the units above (card 10a-5h)
        if e['side'] != side or not e['re'].search(text): continue
        if e['filt'] or e['scorer']:
            s = st[side]
            if s is None: continue
            f, sc = s[pos] if pos < len(s) else ('?', '?')
            if (e['filt'] and f != e['filt']) or (e['scorer'] and sc != e['scorer']): continue
        e['lines'].append(text); lineby[(side, pos)] = e['n']; break
    else: bad.append((side, pos, line))
ok = ok and not bad
if shapes is not None:   # every differing line outside the units a cause entry took: section, side, kind, filter state, entry
    for side, pos, line in diff:
        if tr[side] and tr[side][0][pos][0] in taken: continue
        k, t = tr[side][0][pos] if tr[side] else ('', line[2:])
        x = lineby.get((side, pos), 'NONE')
        sh = t.split(' ', 1)[0]
        if sh == 'pkt': sh = 'pkt ' + t.split(' ')[1] + ' ' + ' '.join(re.findall(r'(?:relayed|heard)=\d+', t))
        f = st[side][pos][0] if st[side] else '?'
        shapes['line'][(k.split('-')[0], side, sh, 'filter=' + f, x)] += 1
    with open(os.environ['READER_SHAPES'] + '.' + tree, 'w') as out:   # one file per tree: <READER_SHAPES>.s01 ...
        for (sec, got, n, verdict, kinds), c in sorted(shapes['unit'].items()): out.write(f"unit {sec} causes=[{got}] entry={n} {verdict} lines<old/new>=[{kinds}: {c}\n")
        for (sec, side, sh, f, x), c in sorted(shapes['line'].items()): out.write(f"line {sec} {side} {sh} {f} entry={x}: {c}\n")
def keyed(e, p): return collections.Counter(p.sub('', t) for t in e['lines'])
for e in es.values():
    k = len(e['lines'])
    if e['count'] is None: print(f"  UNPINNED [{e['n']}] {e['side']}: {k} lines (no count pinned yet): {e['why']}")
    else: print(f"  listed [{e['n']}] {e['side']} {k} lines (pinned {e['count']}): {e['why']}" if k == e['count'] else f"  WRONG COUNT [{e['n']}]: {k} lines, pinned {e['count']}: {e['why']}")
    ok = ok and k == e['count']
for e in cs.values():
    good = e['got_units'] == e['units'] and e['got_lines'] == e['lines']
    print(f"  {'listed' if good else 'UNPINNED' if e['units'] is None or e['lines'] is None else 'WRONG COUNT'} [{e['n']}] cause {e['cause']}: {e['got_units']} units, {e['got_lines']} lines (pinned {'?' if e['units'] is None else e['units']}, {'?' if e['lines'] is None else e['lines']}): {e['why']}")
    ok = ok and good
for e in es.values():
    if not e['pair']: continue
    w = es[e['w']]; a, b = keyed(e, e['pair']), keyed(w, e['pair'])
    if a != b:
        ok = False; print(f"  ONE-SIDED or CHANGED [{e['n']}] against [{w['n']}]: {sum((a - b).values())} old-side lines with no partner, {sum((b - a).values())} new-side lines with no partner")
        for t in list((a - b).elements())[:3] + list((b - a).elements())[:3]: print('   ', t[:200])
    elif e['rise'] and not e['cause']:
        old = {e['pair'].sub('', t): int(e['rise'].search(t)[1]) for t in e['lines']}
        low = [t for t in w['lines'] if int(e['rise'].search(t)[1]) <= old[e['pair'].sub('', t)]]
        if low: ok = False; print(f"  NOT HIGHER [{e['n']}]: {len(low)} new-side lines whose count is not above the old side's; the first: {low[0][:200]}")
    elif e['rise'] or e['fall']:   # card 10a-5h: fall, and rise on a cause-kept pair, judged on the pairs as they lined up
        d = e['rise'] or e['fall']
        if e['cause']: prs = e['upairs']
        else:
            old = {e['pair'].sub('', t): t for t in e['lines']}
            prs = [(old[e['pair'].sub('', t)], t) for t in w['lines']]
        def moved(o, n):
            mo, mn = d.search(o), d.search(n)
            if not (mo and mn): return False
            return int(mn[1]) > int(mo[1]) if e['rise'] else int(mn[1]) < int(mo[1])
        wrong = [n for o, n in prs if not moved(o, n)]
        if wrong: ok = False; print(f"  NOT {'HIGHER' if e['rise'] else 'LOWER'} [{e['n']}]: {len(wrong)} new-side lines whose number is not {'above' if e['rise'] else 'below'} the old side's; the first in unit {wrong[0].split(' ', 1)[0]}")
if badunits:
    print(f"  {len(badunits)} units with a cause changed beyond it; the first:")
    for l in badunits[:20]: print('   ', l)
if bad:
    us = list(dict.fromkeys(tr[s][0][p][0] for s, p, l in bad if tr[s])) if tr['<'] else []
    print(f"  {len(bad)} differing lines no entry covers, in {len(us)} units" + (f" (the first units: {' '.join(us[:20])})" if us else "") + "; the first lines:")
    for s, p, l in bad[:20]: print('   ', l[:260])
sys.exit(0 if ok else 1)
PY
[ $GATE = 1 ] || echo "=== NOT THE GATE: SANF, ONLY or FAULTS is not at its default, or GATE_SELFTEST or READER_TRACES is set, so nothing below is the gate's result"
if [ -n "$READER_TRACES" ]; then
  RT=${READER_TREE:-s01}; RE=${EXPECT_FILE:-$SD/../test/repeater/noc_trace/expected-diffs.txt}
  [ -s "$READER_TRACES/$RT-old.txt" ] && [ -s "$READER_TRACES/$RT-new.txt" ] && [ -s "$RE" ] || { echo "reader only: no $RT-old.txt, $RT-new.txt or expected-diffs in $READER_TRACES / $RE"; exit 2; }
  echo "=== reader only, on kept traces: $RT old $(wc -l < $READER_TRACES/$RT-old.txt) lines, new $(wc -l < $READER_TRACES/$RT-new.txt) lines"
  diff $READER_TRACES/$RT-old.txt $READER_TRACES/$RT-new.txt > $B/reader-$RT.diff
  if python3 $B/expected.py $RT $RE $READER_TRACES/$RT-old.txt $READER_TRACES/$RT-new.txt < $B/reader-$RT.diff; then
    if [ -s $B/reader-$RT.diff ]; then echo "READER $RT: ONLY THE LISTED DIFFERENCES (reader only, nothing rebuilt; NOT THE GATE)"; else echo "READER $RT: IDENTICAL (reader only, NOT THE GATE)"; fi
    [ -n "$SELFTEST" ] || exit 0
  else echo "READER $RT: FAILED (reader only, NOT THE GATE)"; [ -n "$SELFTEST" ] || exit 1; SELFBAD=1; fi
fi
if [ -n "$SELFTEST" ]; then   # the reader, on made-up diffs: <case> <want 0|1> <diff text> <list text>
  rcase() {
    printf '%b' "$4" > $B/st-list.txt; printf '%b' "$3" | python3 $B/expected.py s01 $B/st-list.txt > /dev/null; local got=$?
    [ $got = $2 ] && echo "  selftest reader $1: ok" || { echo "  selftest reader $1: WRONG (exit $got, wanted $2)"; SELFBAD=1; }
  }
  E='[e]\ntrees = s01\nside = >\nmatch = ^pkt x\ncount = 1\nside-only = yes\nwhy = test\n'
  rcase "no diff, no entry" 0 "" ""
  rcase "a diff no entry covers" 1 "1c1\n< pkt x\n---\n> pkt y\n" ""
  rcase "an entry never seen" 1 "" "$E"
  rcase "an entry covers it" 0 "1a2\n> pkt x 1\n" "$E"
  rcase "the entry is for the wrong side" 1 "1d0\n< pkt x 1\n" "$E"
  rcase "the entry is for another tree" 1 "1a2\n> pkt x 1\n" "${E/s01/s02}"
  rcase "an entry with no reason" 1 "1a2\n> pkt x 1\n" "[e]\ntrees = s01\nside = >\nmatch = x\ncount = 1\nside-only = yes\n"
  rcase "an entry with no count" 1 "1a2\n> pkt x 1\n" "${E/count = 1\\n/}"
  rcase "more lines than the pinned count" 1 "1a2,3\n> pkt x 1\n> pkt x 2\n" "$E"
  rcase "an entry for both sides" 1 "1a2\n> pkt x 1\n" "${E/side = >/side = <>}"
  rcase "neither side-only nor paired" 1 "1a2\n> pkt x 1\n" "${E/side-only = yes\\n/}"
  # The reviewer's made-up differences (10a-3b review, F1), each on a small old and new trace pair
  # shaped like the driver's: the legitimate #71 pair must pass, and each of the rest must be refused.
  cat > $B/st-gen.py <<'GEN'
import subprocess, sys
want = sys.argv[1]
ST = lambda mode, n, tail: f"filter-spam spam {mode}; threshold 80; scored {n}; flagged 0; dropped 0{tail}"
PK = lambda h, b='15AA', r=1, k='fuzz': f"pkt {k} {b} relayed={r} heard={h}"
def base():
    o = [ST('off', 0, ''), 'off OK - filter off', ST('shadow', 5, '; warmed up'), PK(0), ST('shadow', 6, '; warmed up'),
         'on OK - filter on', ST('off', 0, ''), PK(0, '15BB')]
    n = list(o); n[2] = ST('shadow', 6, '; warmed up'); n[3] = PK(1); n[4] = ST('shadow', 8, '; warmed up'); n[6] = ST('off', 1, '')
    return o, n
o, n = base()
if want == 'real': pass
elif want == 'mode-changes': n[6] = ST('shadow', 1, '; warmed up')
elif want == 'count-down': n[4] = ST('shadow', 2, '; warmed up')
elif want == 'tail-changes': n[4] = ST('shadow', 8, '; warming up 9h')
elif want == 'status-line-old-only': del n[4]
elif want == 'status-line-new-only': del o[4]
elif want == 'text-heard-with-filter-on': n[7] = PK(1, '15BB')
elif want == 'text-heard-scorer-off': o[2:2] = [ST('off', 0, ''), PK(0, '15CC')]; n[2:2] = [ST('off', 0, ''), PK(1, '15CC')]
elif want == 'packet-missing-from-new': del n[3]
elif want == 'packet-extra-on-new': n.insert(4, PK(1, '15DD'))
elif want == 'packet-bytes-differ': n[3] = PK(1, '15AB')
elif want == 'one-sided-counts-equal': del n[3]; n.insert(4, PK(1, '15EE'))
elif want == 'relayed-changes': n[3] = PK(1, r=0)
elif want == 'not-a-fuzz-packet': o[3] = PK(0, k='real'); n[3] = PK(1, k='real')
else: sys.exit('no such case ' + want)
for name, t in (('old', o), ('new', n)):
    open(f'st-{name}.txt', 'w').write(''.join(f'{i:06d} {l}\n' for i, l in enumerate(t)))
GEN
  SL="[g-old]\ntrees = s01\nside = <\nmatch = ^\\\\d+ pkt fuzz 15[0-9A-F]+ relayed=1 heard=0\$\nfilter = off\nscorer = shadow\npair = heard=\\\\d\nwith = g-new\ncount = 1\nwhy = t\n"
  SL="$SL\n[g-new]\ntrees = s01\nside = >\nmatch = ^\\\\d+ pkt fuzz 15[0-9A-F]+ relayed=1 heard=1\$\nfilter = off\nscorer = shadow\ncount = 1\nwhy = t\n"
  for m in off shadow; do
    case $m in off) T=''; N=1;; shadow) T='(; warmed up|; warming up \\dh)'; N=2;; esac
    for sd in old new; do
      SL="$SL\n[s-$m-$sd]\ntrees = s01\nside = $([ $sd = old ] && echo '<' || echo '>')\nmatch = ^\\\\d+ filter-spam spam $m; threshold 80; scored \\\\d+; flagged 0; dropped 0$T\$\ncount = $N\nwhy = t\n"
      [ $sd = old ] && SL="$SL""pair = scored \\\\d+\nrise = scored (\\\\d+)\nwith = s-$m-new\n"
    done
  done
  printf '%b' "$SL" > $B/st-list.txt
  scase() {   # scase <case> <want 0|1>
    (cd $B && python3 st-gen.py $1 && { diff st-old.txt st-new.txt > st.diff; python3 expected.py s01 st-list.txt st-old.txt st-new.txt < st.diff > st.out; }); local got=$?
    [ $got = $2 ] && echo "  selftest reader $1: ok$([ $2 = 1 ] && echo " (refused: $(grep -E 'WRONG|ONE-SIDED|NOT HIGHER|no entry covers' $B/st.out | head -1 | cut -c1-90))")" || { echo "  selftest reader $1: WRONG (exit $got, wanted $2)"; sed 's/^/    /' $B/st.out | head -5; SELFBAD=1; }
  }
  scase real 0
  for c in mode-changes count-down tail-changes status-line-old-only status-line-new-only text-heard-with-filter-on \
           text-heard-scorer-off packet-missing-from-new packet-extra-on-new packet-bytes-differ one-sided-counts-equal \
           relayed-changes not-a-fuzz-packet; do scase $c 1; done
  # The real 10a-3b diffs (the builder's saved s01 traces), against this tree's expected-diffs.txt.
  TR=${SELFTEST_TR:-/mnt/media/meshcore-firmware-tmp/10a-3/tr}; LIST=$SD/../test/repeater/noc_trace/expected-diffs-10a-3b.txt
  if [ -s $TR/old.txt ] && [ -s $TR/e.txt ] && [ -s $TR/diff.txt ] && [ -s $LIST ]; then
    python3 $B/expected.py s01 $LIST $TR/old.txt $TR/e.txt < $TR/diff.txt > $B/st.out; got=$?
    [ $got = 0 ] && echo "  selftest reader the real 10a-3b diffs: ok ($(grep -c '^  listed' $B/st.out) entries, counts exact)" || { echo "  selftest reader the real 10a-3b diffs: WRONG (exit $got)"; head -5 $B/st.out; SELFBAD=1; }
    grep -v '^> .* heard=1$' $TR/diff.txt | python3 $B/expected.py s01 $LIST $TR/old.txt $TR/e.txt > /dev/null; got=$?
    [ $got = 1 ] && echo "  selftest reader the real diffs with new-side packet lines dropped: ok (refused)" || { echo "  selftest reader the real diffs with new-side packet lines dropped: WRONG (exit $got)"; SELFBAD=1; }
  else echo "  selftest reader the real 10a-3b diffs: not checked ($TR has no old.txt, e.txt, diff.txt)"; fi
  # Units and causes (card 10a-5c), on small made-up traces in the driver's unit form: a unit whose
  # signed part holds a cause may differ in what its entry names, and nothing else may differ.
  cat > $B/ut-gen.py <<'GEN'
import sys
want = sys.argv[1]
R15 = 'E006310101011500'       # a rule with field 15 (left out on the new side)
PLAIN = 'E009310101010203414243'  # a rule without it
def unit(name, rec, stored='Public,#test', new=False, relayed=None, extra=None):
    l = [f'unit chans={stored} own=0 filter=on spam=off warm=0 feed=on chanhash=on',
         f'signed by=1 rev=+3601 schema=1 stored={stored} rec={rec}',
         'part by=1 schema=1 rec=' + rec + (' last=applied held=0 skipped=1' if new else ' last=applied held=1 skipped=(none)')]
    if not new: l.append('rule 1/1 schema=01 id=31 shadow=0 left=3600s key=AB')
    l += ['pkt fuzz 1501AA relayed=%d heard=0' % (relayed if relayed is not None else (1 if new else 0)),
          'filter-stats lim:0 abort:0 air:0s:%d%%; hits:' % (0 if new else 3), 'filter-list no rules']
    if extra: extra(l)
    return [f'{name} {x}' for x in l]
def same(name, rec=PLAIN): return unit(name, rec, new=False)
o = unit('fuzz-000001', R15) + same('fuzz-000002')
n = unit('fuzz-000001', R15, new=True) + same('fuzz-000002')
if want == 'real': pass
elif want == 'cascade':   # the next unit, which holds no cause, differs too
    n = n[:len(n) - 7] + unit('fuzz-000002', PLAIN, relayed=1)
elif want == 'no-cause':   # the same differences in a unit whose part holds no cause
    o = unit('fuzz-000001', PLAIN) + same('fuzz-000002'); n = unit('fuzz-000001', PLAIN, new=True) + same('fuzz-000002')
elif want == 'packet-bytes-differ': n = [x.replace('pkt fuzz 1501AA', 'pkt fuzz 1501AB') for x in n]
elif want == 'packet-missing': n = [x for x in n if not x.startswith('fuzz-000001 pkt')]
elif want == 'line-kind-not-named': n = [x.replace('filter-list no rules', 'filter-list 0: drop type=txt') for x in n]
elif want == 'signed-differs': n = [x.replace('rec=' + R15, 'rec=' + R15 + '12') if 'signed' in x else x for x in n]
elif want == 'stored-channel-not-unadded':   # 07 #test with #test stored is no cause
    rec = 'E00831070523746573740'[:-1]
    o = unit('fuzz-000001', rec) + same('fuzz-000002'); n = unit('fuzz-000001', rec, new=True) + same('fuzz-000002')
elif want in ('relayed-moved-heard0', 'relayed-moved-heard1'):   # relayed moves, heard the same on both sides (card 10a-5e)
    o = unit('fuzz-000001', R15) + same('fuzz-000002'); n = unit('fuzz-000001', R15, new=True, relayed=1) + same('fuzz-000002')
    if want == 'relayed-moved-heard1': o = [x.replace('heard=0', 'heard=1') if x.startswith('fuzz-000001 pkt') else x for x in o]; n = [x.replace('heard=0', 'heard=1') if x.startswith('fuzz-000001 pkt') else x for x in n]
elif want in ('heard-moved', 'heard-and-relayed-moved', 'heard-the-other-way'):   # OVERLAY's shape: heard 1 on the old side, 0 on the new
    o = unit('fuzz-000001', R15) + same('fuzz-000002')
    n = unit('fuzz-000001', R15, new=True, relayed=(1 if want == 'heard-and-relayed-moved' else 0)) + same('fuzz-000002')
    if want == 'heard-the-other-way': n = [x.replace('relayed=0 heard=0', 'relayed=0 heard=1') if x.startswith('fuzz-000001 ') else x for x in n]
    else: o = [x.replace('relayed=0 heard=0', 'relayed=0 heard=1') if x.startswith('fuzz-000001 ') else x for x in o]
    if want == 'heard-moved': o = [x.replace('heard=0', 'heard=1') if x.startswith('fuzz-000002 pkt') else x for x in o]; n = [x.replace('heard=0', 'heard=1') if x.startswith('fuzz-000002 pkt') else x for x in n]   # an unchanged heard=1 line beside it
elif want in ('alias-unstored', 'alias-stored', 'alias-out-of-range', 'alias-no-field-01'):   # card 10a-5f, A1: field 01 names Public (1), #test (2), ...
    rec = {'alias-unstored': 'E00431010101', 'alias-stored': 'E00431010102', 'alias-out-of-range': 'E00431010108',
           'alias-no-field-01': 'E0053107015A'}[want]   # the last: 07 naming "Z", no 01 (a stored-name rule is no alias cause)
    o = unit('fuzz-000001', rec, stored='#test') + same('fuzz-000002'); n = unit('fuzz-000001', rec, stored='#test', new=True) + same('fuzz-000002')
    if want == 'alias-no-field-01': o = [x.replace('stored=#test', 'stored=#test,Z') for x in o]; n = [x.replace('stored=#test', 'stored=#test,Z') for x in n]
elif want in ('alias-let-through', 'alias-let-through-stored', 'private-let-through', 'hash-let-through', 'private-block'):   # card 10a-F6
    rec = {'alias-let-through': 'E007310101010C0101', 'alias-let-through-stored': 'E007310101020C0101',   # 01 Public / #test, 0C = 1
           'private-let-through': 'E0073107015A0C0101', 'hash-let-through': 'E008310702237A0C0101',     # 07 "Z" / "#z", 0C = 1
           'private-block': 'E0053107015A'}[want]                                                        # 07 "Z", no 0C
    o = unit('fuzz-000001', rec, stored='#test') + same('fuzz-000002'); n = unit('fuzz-000001', rec, stored='#test', new=True) + same('fuzz-000002')
elif want.startswith('off-'):   # card 10a-5f, #71 "ii": the filter off, the whole unit (fuzz) or between an off and an on line (two)
    mid = want.startswith('off-mid') or want == 'off-keys-after'
    def offunit(name, new):
        heard = '1' if new and want in ('off-keys', 'off-keys-and-overlay') else '0'
        relayed = '0' if new and want in ('off-real', 'off-mid-real', 'off-mid-after', 'off-not-a-cause') else '1'
        l = ['unit chans=Public,#test own=0 filter=%s spam=shadow warm=0 feed=on chanhash=on' % ('on' if mid or want == 'off-not-a-cause' else 'off'),
             'signed by=1 rev=+3601 schema=1 stored=Public,#test rec=' + PLAIN, 'part by=1 schema=1 rec=' + PLAIN + ' last=applied held=1 skipped=(none)',
             'rule 1/1 schema=01 id=31 shadow=0 left=3600s key=AB']
        if mid: l.append('off OK - filter off')
        l.append(f'pkt fuzz 1501AA relayed={relayed} heard={heard}')
        if want == 'off-keys-and-overlay': l.append('pkt fuzz 1501CC relayed=1 heard=%s' % ('0' if new else '1'))
        l.append('filter-spam spam shadow; threshold 80; scored %d; flagged 0; dropped 0; warmed up' % (2 if new else 1))
        if mid: l.append('on OK - filter on')
        after_r = '0' if new and want == 'off-mid-after' else '1'
        after_h = '1' if new and want == 'off-keys-after' else '0'
        l += [f'pkt fuzz 1501BB relayed={after_r} heard={after_h}', 'filter-list no rules']
        return [f'{name} {x}' for x in l]
    o = offunit('fuzz-000001', False) + same('fuzz-000002'); n = offunit('fuzz-000001', True) + same('fuzz-000002')
elif want.startswith('air-'):   # card 10a-5h: two filter-stats lines, the first printed with the filter off, the second after `on`
    offon = want not in ('air-other-cause', 'air-outside', 'air-outside-higher')   # those two: the filter stays on (a cause-15 unit; a unit with no cause)
    rec = R15 if want == 'air-other-cause' else PLAIN
    FS = lambda lim=0, ab=0, s=5, p=40, h=2: f'filter-stats lim:{lim} abort:{ab} air:{s}s:{p}%; hits: 0:{h}'
    def airunit(name, new):
        l = ['unit chans=Public,#test own=0 filter=on spam=shadow warm=0 feed=on chanhash=on',
             'signed by=1 rev=+3601 schema=1 stored=Public,#test rec=' + rec, 'part by=1 schema=1 rec=' + rec + ' last=applied held=1 skipped=(none)',
             'rule 1/1 schema=01 id=31 shadow=0 left=3600s key=AB']
        if offon: l.append('off OK - filter off')
        l += ['pkt fuzz 1501AA relayed=1 heard=0', FS(p=30 if new and want == 'air-off' else 40)]
        if offon: l.append('on OK - filter on')
        k = {}
        if new and want != 'air-off':
            k['p'] = 50 if want in ('air-higher', 'air-outside-higher') else 30
            k.update({'air-and-secs': {'s': 6}, 'air-and-lim': {'lim': 1}, 'air-and-abort': {'ab': 1}, 'air-and-hits': {'h': 3}}.get(want, {}))
        l += ['pkt fuzz 1501BB relayed=1 heard=0', FS(**k), 'filter-list no rules']
        return [f'{name} {x}' for x in l]
    o = airunit('fuzz-000001', False) + same('fuzz-000002'); n = airunit('fuzz-000001', True) + same('fuzz-000002')
else: sys.exit('no such case ' + want)
for name, t in (('old', o), ('new', n)): open(f'ut-{name}.txt', 'w').write(''.join(x + '\n' for x in t))
GEN
  UL='[c]\ntrees = s01\ncause = CAUSE\nvalues = relayed last held skipped\nkinds = filter-stats\nfree = rule\nunits = 1\nlines = LINES\nwhy = t\n'
  ucase() {   # ucase <case> <want 0|1> [list text]
    printf '%b' "${3:-$(echo "$UL" | sed 's/CAUSE/15/; s/LINES/7/')}" > $B/ut-list.txt
    (cd $B && python3 ut-gen.py $1 && { diff ut-old.txt ut-new.txt > ut.diff; python3 expected.py s01 ut-list.txt ut-old.txt ut-new.txt < ut.diff > ut.out; }); local got=$?
    [ $got = $2 ] && echo "  selftest reader units $1: ok$([ $2 = 1 ] && echo " (refused: $({ grep -E 'CHANGED|DIFFER|no entry covers|expected-diffs' $B/ut.out; grep -E 'WRONG|ONE-SIDED|UNPINNED|NOT LOWER|NOT HIGHER' $B/ut.out; } | head -1 | sed 's/^ *//' | cut -c1-90))")" || { echo "  selftest reader units $1: WRONG (exit $got, wanted $2)"; sed 's/^/    /' $B/ut.out | head -5; SELFBAD=1; }
  }
  ucase real 0
  for u in cascade no-cause packet-bytes-differ packet-missing line-kind-not-named signed-differs stored-channel-not-unadded; do ucase $u 1; done
  # OVERLAY (card 10a-5c): heard 1 on the old side and 0 on the new, inside a unit with a cause. Not a value a cause entry may
  # name: refused without the line entry, passed and counted with it, refused if it is the wrong way, a miscount, or moves relayed too.
  OV='[o]\ntrees = s01\nside = <\nmatch = ^\\S+ pkt .* relayed=\\d+ heard=1$\nin-units = yes\npair = heard=\\d\nwith = n\ncount = COUNT\nwhy = t\n[n]\ntrees = s01\nside = >\nmatch = ^\\S+ pkt .* relayed=\\d+ heard=0$\nin-units = yes\ncount = COUNT\nwhy = t\n'
  UL15="$(echo "$UL" | sed 's/CAUSE/15/; s/LINES/7/')"
  ucase heard-moved 1; echo "    (that was: heard moved inside a cause unit, no line entry for it)"
  ucase heard-moved 0 "$UL15\n$(echo "$OV" | sed 's/COUNT/1/g')"
  ucase heard-moved 1 "$UL15\n$(echo "$OV" | sed 's/COUNT/2/g')"; echo "    (that was: the heard pairs pinned wrong)"
  ucase heard-the-other-way 1 "$UL15\n$(echo "$OV" | sed 's/COUNT/1/g')"; echo "    (that was: heard 0 to 1, the wrong way)"
  # Card 10a-5e: where relayed moves on the line, heard may move with it (it comes with the cause); it isn't an OVERLAY line, so it is not counted there.
  ucase heard-and-relayed-moved 0 "$UL15\n$(echo "$OV" | sed 's/COUNT/0/g')"; echo "    (that was: heard and relayed both moved: passes, counted by no overlay entry)"
  ucase heard-and-relayed-moved 0 "$UL15"; echo "    (that was: the same with no overlay entries)"
  ucase heard-and-relayed-moved 1 "$UL15\n$(echo "$OV" | sed 's/COUNT/1/g')"; echo "    (that was: the same, but an overlay count pinned for it)"
  ucase relayed-moved-heard0 0 "$UL15\n$(echo "$OV" | sed 's/COUNT/0/g')"; echo "    (that was: relayed moved, heard 0 on both sides, with the overlay entries)"
  ucase relayed-moved-heard1 0 "$UL15\n$(echo "$OV" | sed 's/COUNT/0/g')"; echo "    (that was: relayed moved, heard 1 on both sides, with the overlay entries)"
  ucase relayed-moved-heard0 0 "$UL15"; ucase relayed-moved-heard1 0 "$UL15"
  ucase "real" 1 "$(echo "$UL" | sed 's/CAUSE/15/; s/LINES/6/')"; echo "    (that was: the lines pinned one short)"
  ucase "real" 1 "$(echo "$UL" | sed 's/CAUSE/15/; s/LINES/7/; s/units = 1/units = 2/')"; echo "    (that was: the units pinned wrong)"
  ucase "real" 1 "$(echo "$UL" | sed 's/CAUSE/1E/; s/LINES/7/')"; echo "    (that was: an entry for a cause the unit doesn't hold)"
  ucase "real" 1 "$(echo "$UL" | sed 's/CAUSE/anything/; s/LINES/7/')"; echo "    (that was: a cause the reader doesn't know)"
  for broad in 'kinds = filter-stats/kinds = filter-stats pkt' 'kinds = filter-stats/kinds = filter-stats part' \
               'kinds = filter-stats/kinds = filter-stats state' 'values = relayed/values = rec relayed' 'free = rule/free = rule signed'; do
    ucase "real" 1 "$(echo "$UL" | sed "s/CAUSE/15/; s/LINES/7/; s/$broad/")"; echo "    (that was: a broad entry, ${broad#*/})"
  done
  # Card 10a-5f: a count not pinned yet (?) is printed and never passes, for a cause entry and for a line entry.
  ucase "real" 1 "$(echo "$UL" | sed 's/CAUSE/15/; s/LINES/?/')"; echo "    (that was: lines = ?, not pinned yet)"
  ucase "real" 1 "$(echo "$UL" | sed 's/CAUSE/15/; s/LINES/7/; s/units = 1/units = ?/')"; echo "    (that was: units = ?, not pinned yet)"
  rcase "an entry covers it, its count not pinned yet (?)" 1 "1a2\n> pkt x 1\n" "${E/count = 1/count = ?}"
  # A1 (card 10a-5f, alias-unstored): field 01 names a channel by number (1 Public, 2 #test, ... 7 #weather); the cause is a
  # number 1 to 7 whose channel the unit hasn't stored. Not a stored one, not a number out of range, not field 07.
  ULA="$(echo "$UL" | sed 's/CAUSE/alias-unstored/; s/LINES/7/')"
  ucase alias-unstored 0 "$ULA"; echo "    (that was: field 01 names Public, which the unit hasn't stored)"
  ucase alias-unstored 1; echo "    (that was: the same with only a cause-15 entry)"
  ucase alias-stored 1 "$ULA"; echo "    (that was: field 01 names #test, which the unit has stored: no cause)"
  ucase alias-out-of-range 1 "$ULA"; echo "    (that was: field 01's number 8 names no channel: no cause)"
  ucase alias-no-field-01 1 "$ULA"; echo "    (that was: no field 01, a stored 07 name: no cause)"
  # Card 10a-F6: unadded-let-through also holds for a let-through naming an unstored alias (01); private-let-through is a
  # let-through on a field 07 name without # that the unit hasn't stored (refused on every build), not a # name or a block.
  ULL="$(echo "$UL" | sed 's/CAUSE/unadded-let-through/; s/LINES/7/')"; ULP="$(echo "$UL" | sed 's/CAUSE/private-let-through/; s/LINES/7/')"
  ucase alias-let-through 0 "$ULL"; echo "    (that was: a let-through naming Public by 01, not stored)"
  ucase alias-let-through-stored 1 "$ULL"; echo "    (that was: the same naming #test, which is stored: no cause)"
  ucase alias-let-through 1 "$ULP"; echo "    (that was: an alias let-through is no private-let-through)"
  ucase private-let-through 0 "$ULP"; echo "    (that was: a let-through on Z, no #, not stored)"
  ucase private-let-through 0 "$ULL"; echo "    (that was: the same is an unadded-let-through too)"
  ucase hash-let-through 1 "$ULP"; echo "    (that was: a let-through on #z: not private)"
  ucase hash-let-through 0 "$ULL"; echo "    (that was: the same is an unadded-let-through)"
  ucase private-block 1 "$ULP"; echo "    (that was: a block on Z, not a let-through)"
  # #71 "ii" (card 10a-5f, filter-off): with filter = off the entry frees its values and kinds only on lines printed with the
  # filter off: the whole of a unit whose first line says filter=off, or the lines between `off OK - filter off` and `on`.
  ULF='[f]\ntrees = s01\ncause = filter-off\nvalues = relayed\nkinds = filter-spam\nfilter = off\nunits = 1\nlines = LINES\nwhy = t\n'
  KO='[ko]\ntrees = s01\nside = <\nmatch = ^\\S+ pkt .* relayed=\\d+ heard=0$\nfilter = off\nin-units = yes\npair = heard=\\d\nwith = kn\ncount = COUNT\nwhy = t\n[kn]\ntrees = s01\nside = >\nmatch = ^\\S+ pkt .* relayed=\\d+ heard=1$\nfilter = off\nin-units = yes\ncount = COUNT\nwhy = t\n'
  ucase off-real 0 "$(echo "$ULF" | sed 's/LINES/4/')"; echo "    (that was: the unit's filter off, a packet dropped and the scorer's count up)"
  ucase off-real 1 "$(echo "$UL" | sed 's/CAUSE/15/; s/LINES/4/')"; echo "    (that was: the same with only a cause-15 entry)"
  ucase off-not-a-cause 1 "$(echo "$ULF" | sed 's/LINES/4/')"; echo "    (that was: the same changes in a unit with the filter on: no cause)"
  ucase off-mid-real 0 "$(echo "$ULF" | sed 's/LINES/4/')"; echo "    (that was: the changes between filter off and filter on)"
  ucase off-mid-after 1 "$(echo "$ULF" | sed 's/LINES/6/')"; echo "    (that was: a packet after filter on dropped too: outside the off lines)"
  ucase off-mid-after 0 "$(echo "$ULF" | sed 's/LINES/6/; s/filter = off\\n//')"; echo "    (that was: the same, the entry not kept to the off lines: passes, so the scope is what refused it)"
  ucase off-keys 1 "$(echo "$ULF" | sed 's/LINES/4/')"; echo "    (that was: heard 0 to 1 with relayed the same, no in-units entry for it)"
  ucase off-keys 0 "$(echo "$ULF" | sed 's/LINES/4/')\n$(echo "$KO" | sed 's/COUNT/1/g')"; echo "    (that was: the same, counted by in-units entries kept to filter off)"
  ucase off-keys 1 "$(echo "$ULF" | sed 's/LINES/4/')\n$(echo "$KO" | sed 's/COUNT/1/g; s/filter = off/filter = on/g')"; echo "    (that was: the in-units entries kept to filter on)"
  ucase off-keys 1 "$(echo "$ULF" | sed 's/LINES/4/')\n$(echo "$KO" | sed 's/COUNT/2/g')"; echo "    (that was: the in-units pairs pinned wrong)"
  ucase off-keys 1 "$(echo "$ULF" | sed 's/LINES/4/')\n$(echo "$OV" | sed 's/COUNT/1/g')"; echo "    (that was: only OVERLAY's 1-to-0 entries: they don't take 0 to 1)"
  ucase off-keys-after 1 "$(echo "$ULF" | sed 's/LINES/4/')\n$(echo "$KO" | sed 's/COUNT/1/g')"; echo "    (that was: heard 0 to 1 after filter on: the in-units entries are kept to filter off)"
  ucase off-keys-and-overlay 0 "$(echo "$ULF" | sed 's/LINES/6/')\n$(echo "$KO" | sed 's/COUNT/1/g')\n$(echo "$OV" | sed 's/COUNT/1/g')"; echo "    (that was: one line each way, each counted by its own pair of entries)"
  ucase off-keys-and-overlay 1 "$(echo "$ULF" | sed 's/LINES/6/')\n$(echo "$KO" | sed 's/COUNT/2/g')\n$(echo "$OV" | sed 's/COUNT/0/g')"; echo "    (that was: the same, both lines given to the 0-to-1 entries)"
  # Card 10a-5h: a cause-kept pair (cause = on a line entry). Inside a unit holding the filter-off cause, on filter-stats lines
  # printed with the filter on, only the air percent may differ, and new must be lower (fall). The cause entry here frees no
  # filter-stats, so what takes the line is the pair alone.
  ULO='[f]\ntrees = s01\ncause = filter-off\nfilter = off\nvalues = relayed\nkinds = filter-spam\nunits = 1\nlines = 2\nwhy = t\n'
  AIR='[ao]\ntrees = s01\nside = <\nmatch = ^\\S+ filter-stats lim:\\d+ abort:\\d+ air:\\d+s:\\d+%; hits:\ncause = filter-off\nfilter = on\npair = (?<=\\ds:)\\d+(?=%; hits:)\nfall = air:\\d+s:(\\d+)%\nwith = an\ncount = COUNT\nwhy = t\n[an]\ntrees = s01\nside = >\nmatch = ^\\S+ filter-stats lim:\\d+ abort:\\d+ air:\\d+s:\\d+%; hits:\nfilter = on\ncount = COUNT\nwhy = t\n'
  AIR1="$(echo "$AIR" | sed 's/COUNT/1/g')"
  ucase air-real 0 "$ULO\n$AIR1"; echo "    (that was: filter on, in a filter-off unit, the air percent alone, new lower: passes, counted 1 a side)"
  ucase air-real 0 "$(echo "$ULO" | sed 's/kinds = filter-spam/kinds = filter-stats filter-spam/')\n$AIR1"; echo "    (that was: the same with s02's shape of cause entry, which frees filter-stats printed with the filter off)"
  ucase air-real 1 "$ULO"; echo "    (that was: the same with no pair: the cause entry alone doesn't take it)"
  ucase air-real 1 "$ULO\n$(echo "$AIR1" | sed 's/cause = filter-off\\n//')"; echo "    (that was: the same pair without cause =, as the reader before 10a-5h could say it)"
  ucase air-off 1 "$ULO\n$AIR1"; echo "    (that was: the air percent differs on a line printed with the filter off)"
  ucase air-other-cause 1 "$(echo "$ULO" | sed 's/cause = filter-off/cause = 15/; s/filter = off\\n//')\n$AIR1"; echo "    (that was: in a unit with cause 15 only)"
  ucase air-other-cause 0 "$(echo "$ULO" | sed 's/cause = filter-off/cause = 15/; s/filter = off\\n//')\n$(echo "$AIR1" | sed 's/cause = filter-off/cause = 15/')"; echo "    (that was: the same, the pair kept to cause 15: passes, so the cause is what refused it)"
  ucase air-outside 1 "$AIR1"; echo "    (that was: outside any unit with a cause)"
  ucase air-outside 0 "$(echo "$AIR1" | sed 's/cause = filter-off\\n//')"; echo "    (that was: the same, a line entry without cause = covers it: passes)"
  ucase air-outside-higher 1 "$(echo "$AIR1" | sed 's/cause = filter-off\\n//')"; echo "    (that was: the same, new higher: fall holds on a pair without cause = too)"
  for f in secs lim abort hits; do ucase air-and-$f 1 "$ULO\n$AIR1"; echo "    (that was: the air percent and $f differ)"; done
  ucase air-higher 1 "$ULO\n$AIR1"; echo "    (that was: new higher, with fall)"
  ucase air-real 1 "$ULO\n$(echo "$AIR" | sed 's/COUNT/2/g')"; echo "    (that was: the pair pinned wrong)"
  # The keys themselves: cause = on a line entry needs pair and with, goes on the old side, names a cause the reader knows;
  # fall needs pair, and not with rise.
  rcase "cause on a side-only line entry" 1 "1a2\n> pkt x 1\n" "${E/side-only = yes/side-only = yes\\ncause = filter-off}"
  rcase "fall on a side-only line entry" 1 "1a2\n> pkt x 1\n" "${E/side-only = yes/side-only = yes\\nfall = x(\\\\d)}"
  ucase air-real 1 "$ULO\n$(echo "$AIR1" | sed 's/cause = filter-off/cause = anything/')"; echo "    (that was: a cause the reader doesn't know on the pair)"
  ucase air-real 1 "$ULO\n$(echo "$AIR1" | sed 's/fall = /rise = air:\\\\d+s:(\\\\d+)%\\nfall = /')"; echo "    (that was: rise and fall together)"
  ucase air-real 1 "$ULO\n$(echo "$AIR1" | sed 's/with = an\\n/with = an\\nin-units = yes\\n/')"; echo "    (that was: cause = with in-units = yes)"
  if [ -n "$READER_ONLY" ]; then echo "=== selftest (reader only): $([ $SELFBAD = 0 ] && echo ok || echo WRONG)"; exit $SELFBAD; fi
fi
G=$B/gtest
[ -d $G ] || git clone -q --depth 1 -b v1.14.0 https://github.com/google/googletest $G
[ -d $B/MeshCore ] || git clone -q $REPO $B/MeshCore
git -C $B/MeshCore fetch -q origin
[ -e $G/gtest-all.o ] || nice -n 19 g++ -std=c++17 -O1 -w -DGTEST_HAS_POSIX_RE=0 -I$G/googletest/include -I$G/googletest -c $G/googletest/src/gtest-all.cc -o $G/gtest-all.o
[ -e $G/gtest_main.o ] || nice -n 19 g++ -std=c++17 -O1 -w -DGTEST_HAS_POSIX_RE=0 -I$G/googletest/include -c $G/googletest/src/gtest_main.cc -o $G/gtest_main.o
EXPECT=$B/expected-diffs.txt
git -C $B/MeshCore show $DRV:test/repeater/noc_trace/expected-diffs.txt > $EXPECT 2>/dev/null ||
  { echo "DRV $DRV has no test/repeater/noc_trace/expected-diffs.txt"; exit 2; }
INJECTED=$(python3 -c "import configparser,sys; c=configparser.ConfigParser(interpolation=None,delimiters=('=',)); c.read(sys.argv[1]); print(c.get('driver','injected',fallback=''))" $EXPECT)
[ -n "$INJECTED" ] && echo "=== driver injected into the new trees of: $INJECTED"

tree() {   # tree <name>: a worktree at its sha; an old one gets the driver under test
  local n=$1; rm -rf $B/w-$n; git -C $B/MeshCore worktree prune
  git -C $B/MeshCore worktree add -q --detach $B/w-$n ${SHA[$n]} || { echo "TREE FAILED $n"; return 1; }
  case $n in
    *-old) rm -rf $B/w-$n/test/repeater/noc_trace; git -C $B/w-$n checkout -q $DRV -- test/repeater/noc_trace;;
    *-new) if [[ " $INJECTED " == *" ${n%-new} "* ]]; then
             rm -rf $B/w-$n/test/repeater/noc_trace; git -C $B/w-$n checkout -q $DRV -- test/repeater/noc_trace
             echo "$n: given DRV's driver (an earlier stage's pin; expected-diffs.txt [driver] injected)"; return 0
           fi
           git -C $B/MeshCore diff --quiet $DRV ${SHA[$n]} -- test/repeater/noc_trace ||
             { echo "DRIVER MISMATCH $n: its test/repeater/noc_trace is not DRV $DRV's:"
               git -C $B/MeshCore diff --stat $DRV ${SHA[$n]} -- test/repeater/noc_trace; return 1; };;
  esac
}

# build <worktree> <suite> <outdir> [base outdir]: objects, then $O/run. With a base outdir, an
# object is copied from it unless its source is $CHANGED or (for a changed header) includes it.
build() {
  local W=$1 S=$2 f; O=$3; BASE=${4:-}; rm -rf $O; mkdir -p $O; cd $W || return 1
  readarray -t L < <(python3 - $W $S <<'P'
import configparser,sys,glob,os,shlex,re
w,s=sys.argv[1:]
c=configparser.RawConfigParser(strict=False)
for f in [w+'/platformio.ini']+glob.glob(w+'/test/repeater/*/platformio.ini'): c.read(f)
def get(sec,k):
    if not c.has_option(sec,k): return get(c.get(sec,'extends'),k)
    return re.sub(r'\$\{([^}]+)\.(\w+)\}',lambda m:get(m[1],m[2]),c.get(sec,k))
def tf(x):
    try: return get(x,'test_filter')
    except Exception: return ''
e=next(x for x in c.sections() if x.startswith('env:native') and not x.endswith('_san') and tf(x)=='repeater/'+s)
fl='\n'.join(l.split(';')[0] for l in get(e,'build_flags').splitlines())
print(' '.join(shlex.quote(x) for x in shlex.split(fl)))
src=[]
for m in re.findall(r'\+<\.\./([^>]+)>',get(e,'build_src_filter')):
    src+=glob.glob(m) if '*' in m else [m]
no=set(re.findall(r'-<\.\./([^>]+)>',get(e,'build_src_filter')))
print(' '.join(x for x in dict.fromkeys(src) if x not in no and os.path.exists(x)))
P
)
  printf '%s\n' "${L[0]} -w -O0 -I$G/googletest/include -Ilib/ed25519 -Isrc -DGTEST_HAS_POSIX_RE=0 $SANF" > $O/flags
  { for f in ${L[1]} test/repeater/$S/*.cpp; do echo $f; done; } > $O/list
  export O BASE CHANGED
  xargs -P $J -I{} bash -c '
    f={}; o=$O/$(echo $f | tr / _).o; F=$(cat $O/flags)
    if [ -n "$BASE" ] && [ -e $BASE/$(basename $o) ]; then
      case "$CHANGED" in
        "") cp $BASE/$(basename $o) $o; exit 0;;
        *.cpp) [ "$f" = "$CHANGED" ] || { cp $BASE/$(basename $o) $o; exit 0; };;
        *) eval g++ $F -MM $f 2>/dev/null | grep -q "$(basename $CHANGED)" || { cp $BASE/$(basename $o) $o; exit 0; };;
      esac
    fi
    eval nice -n 19 g++ $F -c $f -o $o || { echo "COMPILE FAILED $f"; touch $O/COMPILE_FAILED; }' < $O/list
  [ -e $O/COMPILE_FAILED ] && { cd $B; return 1; }
  for f in lib/ed25519/*.c; do local o=$O/$(basename $f).o; [ -e $o ] || nice -n 19 gcc -O1 -w -c $f -o $o; done
  local M=$G/gtest_main.o; grep -qs 'int main' test/repeater/$S/*.cpp && M=
  nice -n 19 g++ ${SANF:+-fsanitize=address,undefined} $(while read f; do echo $O/$(echo $f | tr / _).o; done < $O/list) $O/*.c.o \
    $G/gtest-all.o $M -lpthread -o $O/run || { echo "LINK FAILED $O"; cd $B; return 1; }
  cd $B
}

# Sets RC, SAN and LINES. A clean trace has exit 0, no sanitizer report and at least MIN_LINES.
trace() {   # trace <name> <binary>: the full trace, and its sanitizer reports
  local s=$(date +%s)
  rm -f $B/traces/$1.txt $B/traces/$1.log   # never read a trace an earlier run left behind
  NOC_TRACE_OUT=$B/traces/$1.txt UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 nice -n 19 $2 > $B/traces/$1.log 2>&1
  RC=$?
  SAN=$(grep -c 'runtime error\|ERROR: AddressSanitizer\|ERROR: LeakSanitizer' $B/traces/$1.log)
  touch $B/traces/$1.txt; LINES=$(wc -l < $B/traces/$1.txt)
  echo "$1 exit=$RC seconds=$(( $(date +%s) - s )) lines=$LINES sha256=$(sha256sum < $B/traces/$1.txt | cut -c1-16) sanitizer_reports=$SAN$NG"
  [ $RC = 0 ] && [ $SAN = 0 ]
}

pair() {   # pair <s01|s02|bbn>: old against new
  local t=$1 v ok=1
  rm -f traces/$t-old.txt traces/$t-new.txt
  for v in new old; do   # new first: a driver mismatch stops the pair before anything is built
    CHANGED=; tree $t-$v && build $B/w-$t-$v noc_trace $B/o/$t-$v && trace $t-$v $B/o/$t-$v/run || { ok=0; break; }
    [ $LINES -ge $MIN_LINES ] || { ok=0; echo "$t-$v: only $LINES lines, fewer than $MIN_LINES: the driver didn't run"; }
  done
  if [ $ok = 1 ]; then
    diff traces/$t-old.txt traces/$t-new.txt > traces/$t.diff
    if python3 $B/expected.py $t $EXPECT traces/$t-old.txt traces/$t-new.txt < traces/$t.diff; then
      if [ -s traces/$t.diff ]; then echo "GATE $t: ONLY THE LISTED DIFFERENCES, no sanitizer reports$NG"
      else echo "GATE $t: IDENTICAL, no sanitizer reports$NG"; fi
    else ok=0; fi
  fi
  if [ $ok = 0 ]; then
    FAILED=1; echo "GATE $t: FAILED$NG"
  fi
  rm -rf $B/w-$t-old $B/o/$t-old; git -C $B/MeshCore worktree prune
}

# The unit test that sees a fault the trace can't: it must fail on the faulty tree, after passing
# on the clean one.
unit() {   # unit <fault> <tree> <suite> <gtest filter>
  local n=$1 t=$2 s=$3 filter=$4
  if [ ! -e $B/o/$t-new-u-$s/run ]; then local was=$CHANGED; CHANGED=; build $B/w-$t-new $s $B/o/$t-new-u-$s; local ok=$?; CHANGED=$was; [ $ok = 0 ] || return 1; fi
  (cd $B/w-$t-new && UBSAN_OPTIONS=halt_on_error=1 $B/o/$t-new-u-$s/run --gtest_filter="$filter") > $B/traces/u-$t-$s.log 2>&1 ||
    { echo "  $s $filter FAILS ON THE CLEAN TREE"; return 1; }
  grep -qE '^\[  PASSED  \] [1-9][0-9]* test' $B/traces/u-$t-$s.log || { echo "  $s $filter NAMES NO TEST"; return 1; }
  build $B/w-$n $s $B/o/$n-u $B/o/$t-new-u-$s || return 1
  (cd $B/w-$n && UBSAN_OPTIONS=halt_on_error=1 $B/o/$n-u/run --gtest_filter="$filter") > $B/traces/u-$n.log 2>&1 && return 1
  echo "  failed: $(grep -E '^\[  FAILED  \] [A-Za-z]' $B/traces/u-$n.log | head -3 | cut -c14- | tr '\n' ' ')"
}

# SCAN=1: for a fault the trace misses and no test is named for, run these suites whole and say
# which tests fail (to find the one to name).
SUITES="test_noc test_noc_filter test_noc_targeting test_packet_filter"
scan() {   # scan <fault> <tree>
  local n=$1 t=$2 s
  for s in $SUITES; do
    [ -d $B/w-$n/test/repeater/$s ] || continue
    if [ ! -e $B/o/$t-new-u-$s/run ]; then local was=$CHANGED; CHANGED=; build $B/w-$t-new $s $B/o/$t-new-u-$s; local ok=$?; CHANGED=$was; [ $ok = 0 ] || continue; fi
    build $B/w-$n $s $B/o/$n-u-$s $B/o/$t-new-u-$s || continue
    (cd $B/w-$n && UBSAN_OPTIONS=halt_on_error=1 $B/o/$n-u-$s/run) > $B/traces/u-$n-$s.log 2>&1
    echo "  scan $s: $(grep -E '^\[  (PASSED|FAILED)  \]' $B/traces/u-$n-$s.log | tr '\n' ' ' | cut -c1-400)"
    rm -rf $B/o/$n-u-$s
  done
}

declare -A RESULT
# fault <name> <tree> <file> <sed script> <unit: suite filter | "-" | "harmless: why">
fault() {
  local n=$1 t=$2 f=$3 e=$4 u=$5
  [ "$FAULTS" = all ] || [[ " $FAULTS " == *" $n "* ]] || return 0
  [[ " $ONLY " == *" $t "* ]] || return 0
  [ -e $B/o/$t-new/run ] && [ -s traces/$t-new.txt ] ||
    { RESULT[$n]="NOT RUN: the clean $t tree has no trace"; FAILED=1; echo "$n NOT RUN: the clean $t tree has no trace"; return; }
  rm -rf $B/w-$n; cp -a $B/w-$t-new $B/w-$n
  sed -i "$e" $B/w-$n/$f
  if cmp -s $B/w-$n/$f $B/w-$t-new/$f; then echo "$n PATCH DID NOT APPLY"; RESULT[$n]="NOT APPLIED"; FAILED=1; rm -rf $B/w-$n; return; fi
  CHANGED=$f
  if build $B/w-$n noc_trace $B/o/$n $B/o/$t-new; then
    if ! trace $n $B/o/$n/run > /dev/null; then
      # A crash counts only where the sanitizers can say what it was; any other non-zero exit
      # (a failed ASSERT, a crash without them) is not a catch.
      if [ -n "$SANF" ] && { [ $SAN -gt 0 ] || [ $RC -ge 128 ]; }; then
        RESULT[$n]="crash (exit $RC, $SAN sanitizer reports)"; echo "$n ($t, $f) CAUGHT as a crash: ${RESULT[$n]}$NG"
      else
        RESULT[$n]="NOT CAUGHT: exit $RC with no sanitizer report"; FAILED=1
        echo "$n ($t, $f) NOT CAUGHT: the trace exited $RC $([ -n "$SANF" ] && echo 'with no sanitizer report' || echo 'and sanitizers are off'); that is not a catch"
      fi
    elif ! cmp -s traces/$n.txt traces/$t-new.txt; then
      RESULT[$n]="trace ($(diff traces/$t-new.txt traces/$n.txt | grep -c '^>') lines)"
      echo "$n ($t, $f) CAUGHT by the trace$NG: ${RESULT[$n]}; first: $(diff traces/$t-new.txt traces/$n.txt | sed -n 2p | cut -c1-200)"
    fi
  else
    # F1: a fault that doesn't build tells us nothing about what the gate sees. Rewrite its sed.
    RESULT[$n]="NOT CAUGHT: does not build"; FAILED=1; echo "$n ($t, $f) NOT CAUGHT: the planted fault does not build"
  fi
  if [ -z "${RESULT[$n]:-}" ]; then
    case "$u" in
      -) RESULT[$n]="NOT CAUGHT"; FAILED=1; echo "$n ($t, $f) NOT CAUGHT by the trace, and no unit test is named"
         [ -n "${SCAN:-}" ] && scan $n $t;;
      harmless:*) RESULT[$n]="allowed (${u#harmless: })"; echo "$n ($t, $f) not seen, as expected: ${u#harmless: }";;
      *) set -- $u
         if unit $n $t $1 "$2"; then RESULT[$n]="unit $1 $2"; echo "$n ($t, $f) CAUGHT by unit test $1 $2$NG"
         else RESULT[$n]="NOT CAUGHT"; FAILED=1; echo "$n ($t, $f) NOT CAUGHT by the trace or by $1 $2"; fi;;
    esac
  fi
  rm -rf $B/o/$n $B/o/$n-u traces/$n.txt traces/$n.log $B/w-$n
}

NR=examples/simple_repeater/NocRules.cpp NH=examples/simple_repeater/NocRules.h PF=examples/simple_repeater/PacketFilter.cpp
SL=examples/simple_repeater/NocSpamLeases.cpp S1=examples/simple_repeater/NocSchema1Adapter.h
S2=examples/simple_repeater/NocSchema2Adapter.cpp NF=examples/simple_repeater/NocFeature.cpp
BA=examples/simple_repeater/NocBbnAdapter.h

# probe <fault args...> <the RESULT it must get, as a prefix>: a self-test fault. FAILED is kept.
probe() {
  local want=${@: -1} was=$FAILED FAULTS=all; fault "${@:1:$#-1}" -; FAILED=$was
  [[ "${RESULT[$1]:-}" == "$want"* ]] && echo "  selftest $1: ok (${RESULT[$1]})" ||
    { echo "  selftest $1: WRONG: got '${RESULT[$1]:-}', wanted '$want...'"; SELFBAD=1; }
}
probes_s01() {
  local hit='if (named || contentOnly) return NocVerdict::Pass;'
  probe p-nomatch s01 $NR 's/this text is nowhere in the file/x/' "NOT APPLIED"
  probe p-build   s01 $NR "s/$hit/$hit this does not compile;/" "NOT CAUGHT: does not build"
  probe p-noop    s01 $NR '1s|^|// a comment, no behaviour change\n|' "NOT CAUGHT"
  probe p-exit    s01 $NR "s/$hit/if (named || contentOnly) { __builtin_exit(7); }/" "NOT CAUGHT: exit 7"
  if [ -n "$SANF" ]; then want="crash"; else want="NOT CAUGHT: exit"; fi
  probe p-crash   s01 $NR "s/$hit/if (named || contentOnly) { volatile char* q = nullptr; q[0] = 1; return NocVerdict::Pass; }/" "$want"
  local was=$FAILED FAULTS=all; fault p-nounit s01 $NR "s/$hit/$hit int unused_probe = 0; (void)unused_probe;/" "test_noc NocCore.NoSuchTestName"; FAILED=$was
  [[ "${RESULT[p-nounit]:-}" == "NOT CAUGHT"* ]] && echo "  selftest p-nounit: ok" || { echo "  selftest p-nounit: WRONG: ${RESULT[p-nounit]:-}"; SELFBAD=1; }
}

faults_s01() {
  # Card 10a-1b's six, and M7 in two halves.
  fault m1  s01 $NR '/if (_exempt & _publisherBits\[number\]) return false;/d' -
  fault m2  s01 $NR '/if (_partIsCurrent || (_verified/d' -
  fault m3  s01 $NR '/if (match.hasOrigin \&\& !(origin/d; /if (origin \&\& admitsAdvert(number, origin, now)) return NocVerdict::Pass;/d' -
  fault m4  s01 $NR '/if (slot.channelTag \&\& !_channelHash) return NocVerdict::Pass;/d' -
  # m5 and n16 are written for Jason's PacketFilter.cpp, which s01 runs from card 10a-3b on.
  fault m5  s01 $PF 's/if (enabled \&\& source \&\& !rule_decided) {/if (enabled \&\& source) {/' -
  fault m6  s01 $NR 's/if (named || contentOnly) return NocVerdict::Pass;/if (contentOnly) return NocVerdict::Pass;/' -
  fault m7a s01 $NR 's/if (_partIsCurrent || (_verified/if ((_verified/' -
  fault m7b s01 $NR 's/if (_partIsCurrent || (_verified \&\& memcmp(_verifiedHash, hash.hash(), MAX_HASH_SIZE) == 0)) return/if (_partIsCurrent) return/' \
    "test_noc NocCore.AVerifiedPartPassesAndTheNextPacketInTheSameBufferDoesNot"
  # The 10a-1b re-review's.
  fault n1  s01 $NR 's/return !((slot.match.shadowFresh || slot.match.onlyNewNames) \&\& !_host->storesChannel(\*channel));/return true;/' \
    "test_noc NocUnstoredChannel.ARuleOnNewNamesMatchesNothingOnAChannelTheOwnerHasNotStored"
  fault n2  s01 $NR 's/if ((slot.match.hasName || slot.content.aliases) \&\& !matchesChannel(slot, \*channel)) return false;/if (slot.match.hasName \&\& !matchesChannel(slot, *channel)) return false;/' -
  fault n3  s01 $NH '/^    _exempt = 0;$/d' -
  fault n4  s01 $NR 's/_exempt |= _publisherBits\[number\];/_exempt = 0xFFFF;/' -
  fault n5  s01 $NH '/^    _advert = nullptr;$/d' -
  fault n6  s01 $NR 's/if (!_host || !_host->hostEnabled() || !_host->storesChannel(channel)) return;/if (!_host || !_host->hostEnabled() || !_ruleCount || !_host->storesChannel(channel)) return;/' -
  fault n7  s01 $NR 's/if (!_host || !_host->hostEnabled() || !_host->storesChannel(channel)) return;/if (!_host || !_host->hostEnabled()) return;/' -
  fault n8  s01 $NR 's/length > NocRuleMatch::MaxNameBytes/length > 16/' -
  fault n9  s01 $NR 's/for (int from = 0; _host->storedKeys(tag, \&key, 1, from) == 1; ++from) {/for (int from = 0; from < 1 \&\& _host->storedKeys(tag, \&key, 1, from) == 1; ++from) {/' -
  fault n15 s01 $NR 's/memcpy(match.data + NocRuleMatch::NamesAt, fields, length);/memcpy(match.data + NocRuleMatch::NamesAt - 8, fields, length);/' -
  fault n16 s01 $PF 's/if (!source->mayMatch(i, nullptr) || !matches(r) ||/if (!matches(r) ||/' \
    "test_packet_filter FilteringSlice.ASourceCanRuleOutARuleBeforeAnyPatternRuns"
}
faults_s02() {
  fault n10 s02 $SL 's/memcmp(lease.publisher, publisher, sizeof(lease.publisher)) == 0) memset(\&lease, 0, sizeof(lease));/memcmp(lease.publisher, publisher, sizeof(lease.publisher)) == 0) (void)0;/' -
  fault n11 s02 $SL '/^  if (!lease.active(now)) memset(&lease, 0, sizeof(lease));$/d' \
    "harmless: a lease that isn't active has both halves zero or out of date, so a half the record keeps still counts for nothing"
  fault n17 s02 $SL 's/lease.thresholdExpires = value\[1\] ? expires : 0;/lease.thresholdExpires = value[1] ? lease.modeExpires : 0;/' -
  # Card 10a-5f: s02 is clean Plus (tmp/c/schema-02), which has no forwarding pause (BBN only, Sam 30 Dec "keep on bbn
  # only"): its test for n12 and n14 is ACurrentPartIsProtectedEvenWhenNotFresh (10a-6c), and n13, a pause fault, is on bbn.
  fault n12 s02 $S2 's/if (part.current) protectRelay/if (part.fresh) protectRelay/' \
    "test_noc_filter RelayProtection.ACurrentPartIsProtectedEvenWhenNotFresh"
  fault n14 s02 $NF 's/if ((fresh || current) \&\& _rules) {/if (fresh \&\& _rules) {/' \
    "test_noc_filter RelayProtection.ACurrentPartIsProtectedEvenWhenNotFresh"
  fault n3b s02 $NH '/^    _exempt = 0;$/d' -
}
faults_bbn() {
  # The forwarding pause is BBN Brew's only (card 10a-5f moved n13 here from s02). Card 10a-5f step 3: bbn new is card 10a-7's
  # BBN, where the feed reaches the pause through NocBbnAdapter::passVerified (card 10a-7b), so n13 lets a part that is current
  # but not fresh (an older part within the lag, new bytes, so the record below doesn't hold it) through the pause there. The
  # trace's pause units send such parts (back=1, 300); if it misses them, RepeatsAreRefusedAndEarnNoPauseExemption hears one.
  # (The sed spells the call's name in two pieces so that tools/check-build-tree.sh bbn doesn't count this line as the link.)
  fault n13 bbn $BA 's/if (part.fresh) _filter.allow\(VerifiedFeedPart(\)/_filter.allow\1/' \
    "test_noc_filter NocFilterLink.RepeatsAreRefusedAndEarnNoPauseExemption"
  # Card 10a-7b's record (which absorbs 10a-P): it forgets what it has seen, so a replayed part passes the pause again.
  fault n18 bbn $PF 's/memcmp(seen.hash, hash, sizeof(hash)) == 0) return false;/memcmp(seen.hash, hash, sizeof(hash)) == 0) (void)0;/' \
    "test_noc_filter NocPauseReplay.AnUnsupportedPartPassesThePauseOnceAndItsReplayDoesNot"
  # BBN's relay protection is Plus's (NocSchema2Adapter, NocFeature; NocBbnAdapter calls it first): n12 and n14 again, on the
  # BBN tree, with BBN's own copy of RelayProtection.ACurrentPartIsProtectedEvenWhenNotFresh (test_noc_dale.cpp, 10a-6c).
  fault n12b bbn $S2 's/if (part.current) protectRelay/if (part.fresh) protectRelay/' \
    "test_noc_filter RelayProtection.ACurrentPartIsProtectedEvenWhenNotFresh"
  fault n14b bbn $NF 's/if ((fresh || current) \&\& _rules) {/if (fresh \&\& _rules) {/' \
    "test_noc_filter RelayProtection.ACurrentPartIsProtectedEvenWhenNotFresh"
}

for t in s01 s02 bbn; do
  [[ " $ONLY " == *" $t "* ]] || continue
  echo "=== $t: old against new"
  pair $t
  echo "=== $t: planted faults"
  case $t in s01) [ -n "$SELFTEST" ] && probes_s01; faults_s01;; s02) faults_s02;; bbn) faults_bbn;; esac
  rm -rf $B/w-$t-new $B/o/$t-new $B/o/$t-new-u-*; git -C $B/MeshCore worktree prune
done

echo "=== planted faults$NG"
for n in $(printf '%s\n' "${!RESULT[@]}" | sort -V); do printf '%-4s %s\n' $n "${RESULT[$n]}"; done
inforce
if [ $GATE = 1 ]; then echo "=== gate: $([ $FAILED = 0 ] && echo PASSED || echo FAILED)"; exit $FAILED; fi
[ -n "$SELFTEST" ] && echo "=== selftest: $([ $SELFBAD = 0 ] && echo ok || echo WRONG)"
[ $SELFBAD = 0 ] || FAILED=1
echo "=== NOT THE GATE: what ran $([ $FAILED = 0 ] && echo passed || echo FAILED); SANF, ONLY or FAULTS is not at its default"
[ $FAILED = 0 ] && exit 3 || exit 1
