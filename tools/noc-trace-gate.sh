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
# every entry for that tree covers at least one line. Empty list: the traces must be identical.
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
GATE=1; [ "$SANF" = "$SANF_DEF" ] && [ "$ONLY" = "$ONLY_DEF" ] && [ "$FAULTS" = all ] && [ -z "$SELFTEST" ] || GATE=0
NG=; [ $GATE = 1 ] || NG=" (NOT THE GATE)"
inforce() { echo "=== in force: SANF=\"$SANF\" ONLY=\"$ONLY\" FAULTS=\"$FAULTS\" DRV=$DRV$NG"; }
# READER_ONLY=1 (with GATE_SELFTEST=1): run only the expected-differences reader's self-test (light:
# no clone, no build); the six SHAs and DRV are not needed.
READER_ONLY=${READER_ONLY:-}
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
# new side's number must be higher than the old side's), filter = on|off and scorer = <mode> (the
# filter and spam scorer state in force at that line of the trace, which needs the two traces).
cat > $B/expected.py <<'PY'
import collections, configparser, re, sys
tree, path = sys.argv[1:3]
trace = {'<': sys.argv[3] if len(sys.argv) > 4 else None, '>': sys.argv[4] if len(sys.argv) > 4 else None}
c = configparser.ConfigParser(interpolation=None, delimiters=('=',)); c.optionxform = str
c.read(path)
def die(m): print("  expected-diffs " + m); sys.exit(1)
es = {}
for n in c.sections():
    e = c[n]
    for k in ('trees', 'side', 'match', 'why', 'count'):
        if not e.get(k, '').strip(): die(f"[{n}]: no {k}")
    if e['side'].strip() not in ('<', '>'): die(f"[{n}]: side must be < or > (one entry per side)")
    if not e['count'].strip().isdigit(): die(f"[{n}]: count must be a whole number")
    if e.get('pair', '').strip() and not e.get('with', '').strip(): die(f"[{n}]: pair needs with")
    if tree in e['trees'].split():
        es[n] = dict(n=n, side=e['side'].strip(), re=re.compile(e['match']), why=e['why'], count=int(e['count']),
                     pair=re.compile(e['pair']) if e.get('pair', '').strip() else None, w=e.get('with', '').strip(),
                     rise=re.compile(e['rise']) if e.get('rise', '').strip() else None,
                     filt=e.get('filter', '').strip(), scorer=e.get('scorer', '').strip(), lines=[])
for e in es.values():
    if e['pair'] and (e['w'] not in es or es[e['w']]['side'] == e['side'] or es[e['w']]['pair']): die(f"[{e['n']}]: with must name an entry for the other side that has no pair of its own")
for e in es.values():
    so = c[e['n']].get('side-only', '').strip() == 'yes'; tgt = any(x['w'] == e['n'] for x in es.values())
    if e['pair'] and so: die(f"[{e['n']}]: pair and side-only together")
    if not e['pair'] and not so and not tgt: die(f"[{e['n']}]: say side-only = yes, or pair = <regex> with = <entry>, or be named by an entry's with")
def states(p):   # per line of a trace: (filter, scorer mode) in force when that line was printed
    out = [('on', '')]; f, s = 'on', ''
    for l in open(p, errors='replace'):
        m = re.match(r'\d+ (on|off) OK - filter (on|off)$', l)
        if m: f = m[1]
        m = re.match(r'\d+ filter-spam spam (\w+);', l)
        if m: s = m[1]
        out.append((f, s))
    return out
need = any(e['filt'] or e['scorer'] for e in es.values())
st = {k: (states(v) if v and need else None) for k, v in trace.items()}
bad = []; ol = nl = 0; cnt = collections.Counter()
for line in sys.stdin:
    m = re.match(r'(\d+)(?:,(\d+))?([acd])(\d+)(?:,(\d+))?$', line)
    if m: ol = int(m[1]) - 1; nl = int(m[4]) - 1; continue
    if line[:2] not in ('< ', '> '): continue
    side = line[0]
    if side == '<': ol += 1; pos = ol
    else: nl += 1; pos = nl
    text = line[2:].rstrip('\n')
    for e in es.values():
        if e['side'] != side or not e['re'].search(text): continue
        if e['filt'] or e['scorer']:
            s = st[side]
            if s is None: continue
            f, sc = s[pos] if pos < len(s) else ('?', '?')
            if (e['filt'] and f != e['filt']) or (e['scorer'] and sc != e['scorer']): continue
        e['lines'].append(text); break
    else: bad.append(line.rstrip('\n'))
ok = not bad
def keyed(e, p): return collections.Counter(p.sub('#', t) for t in e['lines'])
for e in es.values():
    k = len(e['lines'])
    print(f"  listed [{e['n']}] {e['side']} {k} lines (pinned {e['count']}): {e['why']}" if k == e['count'] else f"  WRONG COUNT [{e['n']}]: {k} lines, pinned {e['count']}: {e['why']}")
    ok = ok and k == e['count']
for e in es.values():
    if not e['pair']: continue
    w = es[e['w']]; a, b = keyed(e, e['pair']), keyed(w, e['pair'])
    if a != b:
        ok = False; print(f"  ONE-SIDED or CHANGED [{e['n']}] against [{w['n']}]: {sum((a - b).values())} old-side lines with no partner, {sum((b - a).values())} new-side lines with no partner")
        for t in list((a - b).elements())[:3] + list((b - a).elements())[:3]: print('   ', t[:200])
    elif e['rise']:
        old = {e['pair'].sub('#', t): int(e['rise'].search(t)[1]) for t in e['lines']}
        low = [t for t in w['lines'] if int(e['rise'].search(t)[1]) <= old[e['pair'].sub('#', t)]]
        if low: ok = False; print(f"  NOT HIGHER [{e['n']}]: {len(low)} new-side lines whose count is not above the old side's; the first: {low[0][:200]}")
if bad:
    print(f"  {len(bad)} differing lines no entry covers; the first:")
    for l in bad[:20]: print('   ', l[:260])
sys.exit(0 if ok else 1)
PY
[ $GATE = 1 ] || echo "=== NOT THE GATE: SANF, ONLY or FAULTS is not at its default, or GATE_SELFTEST is set, so nothing below is the gate's result"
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
  TR=${SELFTEST_TR:-/mnt/media/meshcore-firmware-tmp/10a-3/tr}; LIST=$SD/../test/repeater/noc_trace/expected-diffs.txt
  if [ -s $TR/old.txt ] && [ -s $TR/e.txt ] && [ -s $TR/diff.txt ] && [ -s $LIST ]; then
    python3 $B/expected.py s01 $LIST $TR/old.txt $TR/e.txt < $TR/diff.txt > $B/st.out; got=$?
    [ $got = 0 ] && echo "  selftest reader the real 10a-3b diffs: ok ($(grep -c '^  listed' $B/st.out) entries, counts exact)" || { echo "  selftest reader the real 10a-3b diffs: WRONG (exit $got)"; head -5 $B/st.out; SELFBAD=1; }
    grep -v '^> .* heard=1$' $TR/diff.txt | python3 $B/expected.py s01 $LIST $TR/old.txt $TR/e.txt > /dev/null; got=$?
    [ $got = 1 ] && echo "  selftest reader the real diffs with new-side packet lines dropped: ok (refused)" || { echo "  selftest reader the real diffs with new-side packet lines dropped: WRONG (exit $got)"; SELFBAD=1; }
  else echo "  selftest reader the real 10a-3b diffs: not checked ($TR has no old.txt, e.txt, diff.txt)"; fi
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

tree() {   # tree <name>: a worktree at its sha; an old one gets the driver under test
  local n=$1; rm -rf $B/w-$n; git -C $B/MeshCore worktree prune
  git -C $B/MeshCore worktree add -q --detach $B/w-$n ${SHA[$n]} || { echo "TREE FAILED $n"; return 1; }
  case $n in
    *-old) rm -rf $B/w-$n/test/repeater/noc_trace; git -C $B/w-$n checkout -q $DRV -- test/repeater/noc_trace;;
    *-new) git -C $B/MeshCore diff --quiet $DRV ${SHA[$n]} -- test/repeater/noc_trace ||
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
  fault n1  s01 $NR 's/return !((slot.match.shadowFresh || slot.match.onlyNewNames) \&\& !_host->storesChannel(\*channel));/return true;/' -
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
  fault n12 s02 $S2 's/if (part.current) protectRelay/if (part.fresh) protectRelay/' \
    "test_noc_filter RelayProtection.ACurrentPartIsProtectedButOnlyAFreshOneOpensThePause"
  fault n13 s02 $S1 's/if (part.fresh) _filter.allowAuthenticatedManagementForward(packet);/_filter.allowAuthenticatedManagementForward(packet);/' -
  fault n14 s02 $NF 's/if ((fresh || current) \&\& _rules) {/if (fresh \&\& _rules) {/' \
    "test_noc_filter RelayProtection.ACurrentPartIsProtectedButOnlyAFreshOneOpensThePause"
  fault n3b s02 $NH '/^    _exempt = 0;$/d' -
}

for t in s01 s02 bbn; do
  [[ " $ONLY " == *" $t "* ]] || continue
  echo "=== $t: old against new"
  pair $t
  echo "=== $t: planted faults"
  case $t in s01) [ -n "$SELFTEST" ] && probes_s01; faults_s01;; s02) faults_s02;; esac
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
