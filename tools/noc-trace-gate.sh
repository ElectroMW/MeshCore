#!/bin/bash
# noc-trace-gate.sh: the stage gate of plan 10a (design 6.3, card 10a-1c). Builds the noc_trace
# driver into an old and a new tree of each of schema-01, schema-02 and BBN Brew, with ASan and
# UBSan, and compares the two traces: they must be byte-identical, with no sanitizer report. Then
# it plants each known fault in the new tree and checks that something sees it: the trace, or
# the unit test named for it. A fault that nothing sees fails the gate.
#
# The old trees are given the driver of $DRV (the one under test), so both sides run the same one.
# Native g++ only, no PlatformIO; the flags and sources come from the suites' platformio.ini.
#
# Usage: S01_OLD=<sha> S01_NEW=<sha> S02_OLD=<sha> S02_NEW=<sha> BBN_OLD=<sha> BBN_NEW=<sha> \
#        DRV=<sha> [B=<work dir>] [J=<jobs>] [ONLY="s01 s02 bbn"] [FAULTS="m1 n13 ..."] \
#        tools/noc-trace-gate.sh 2>&1 | tee <work dir>/report.txt
# Exit status: 0 if every pair is identical and clean and every fault is caught.
set -u
B=${B:-$PWD/noc-trace-gate}; REPO=${REPO:-https://github.com/ElectroMW/MeshCore}; J=${J:-2}
ONLY=${ONLY:-"s01 s02 bbn"}; FAULTS=${FAULTS:-all}
for v in S01_OLD S01_NEW S02_OLD S02_NEW BBN_OLD BBN_NEW DRV; do
  [ -n "${!v:-}" ] || { echo "set $v"; exit 2; }
done
declare -A SHA=([s01-old]=$S01_OLD [s01-new]=$S01_NEW [s02-old]=$S02_OLD [s02-new]=$S02_NEW [bbn-old]=$BBN_OLD [bbn-new]=$BBN_NEW)
mkdir -p $B/o $B/traces; cd $B || exit 2
FAILED=0
G=$B/gtest
[ -d $G ] || git clone -q --depth 1 -b v1.14.0 https://github.com/google/googletest $G
[ -d $B/MeshCore ] || git clone -q $REPO $B/MeshCore
git -C $B/MeshCore fetch -q origin
[ -e $G/gtest-all.o ] || nice -n 19 g++ -std=c++17 -O1 -w -DGTEST_HAS_POSIX_RE=0 -I$G/googletest/include -I$G/googletest -c $G/googletest/src/gtest-all.cc -o $G/gtest-all.o
[ -e $G/gtest_main.o ] || nice -n 19 g++ -std=c++17 -O1 -w -DGTEST_HAS_POSIX_RE=0 -I$G/googletest/include -c $G/googletest/src/gtest_main.cc -o $G/gtest_main.o
SANF=${SANF-"-fsanitize=address,undefined -fno-omit-frame-pointer"}   # SANF= for a quick look only: not the gate

tree() {   # tree <name>: a worktree at its sha; an old one gets the driver under test
  local n=$1; rm -rf $B/w-$n; git -C $B/MeshCore worktree prune
  git -C $B/MeshCore worktree add -q --detach $B/w-$n ${SHA[$n]} || { echo "TREE FAILED $n"; return 1; }
  case $n in *-old) rm -rf $B/w-$n/test/repeater/noc_trace; git -C $B/w-$n checkout -q $DRV -- test/repeater/noc_trace;; esac
}

# build <worktree> <suite> <outdir> [base outdir]: objects, then $O/run. With a base outdir, an
# object is copied from it unless its source is $CHANGED or (for a changed header) includes it.
build() {
  local W=$1 S=$2 f; O=$3; BASE=${4:-}; mkdir -p $O; cd $W || return 1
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
    eval nice -n 19 g++ $F -c $f -o $o || echo "COMPILE FAILED $f"' < $O/list
  for f in lib/ed25519/*.c; do local o=$O/$(basename $f).o; [ -e $o ] || nice -n 19 gcc -O1 -w -c $f -o $o; done
  local M=$G/gtest_main.o; grep -qs 'int main' test/repeater/$S/*.cpp && M=
  nice -n 19 g++ ${SANF:+-fsanitize=address,undefined} $(while read f; do echo $O/$(echo $f | tr / _).o; done < $O/list) $O/*.c.o \
    $G/gtest-all.o $M -lpthread -o $O/run || { echo "LINK FAILED $O"; cd $B; return 1; }
  cd $B
}

trace() {   # trace <name> <binary>: the full trace, and its sanitizer reports
  local s=$(date +%s) rc
  NOC_TRACE_OUT=$B/traces/$1.txt UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 nice -n 19 $2 > $B/traces/$1.log 2>&1
  rc=$?
  SAN=$(grep -c 'runtime error\|ERROR: AddressSanitizer\|ERROR: LeakSanitizer' $B/traces/$1.log)
  echo "$1 exit=$rc seconds=$(( $(date +%s) - s )) lines=$(wc -l < $B/traces/$1.txt) sha256=$(sha256sum < $B/traces/$1.txt | cut -c1-16) sanitizer_reports=$SAN"
  [ $rc = 0 ] && [ $SAN = 0 ]
}

pair() {   # pair <s01|s02|bbn>: old against new
  local t=$1 v ok=1
  for v in old new; do
    CHANGED=; tree $t-$v && build $B/w-$t-$v noc_trace $B/o/$t-$v && trace $t-$v $B/o/$t-$v/run || ok=0
  done
  if [ $ok = 1 ] && cmp -s traces/$t-old.txt traces/$t-new.txt; then echo "GATE $t: IDENTICAL, no sanitizer reports"
  else
    FAILED=1; echo "GATE $t: FAILED"
    [ -e traces/$t-old.txt ] && [ -e traces/$t-new.txt ] && diff traces/$t-old.txt traces/$t-new.txt | head -30 | cut -c1-260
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
  rm -rf $B/w-$n; cp -a $B/w-$t-new $B/w-$n
  sed -i "$e" $B/w-$n/$f
  if cmp -s $B/w-$n/$f $B/w-$t-new/$f; then echo "$n PATCH DID NOT APPLY"; RESULT[$n]="NOT APPLIED"; FAILED=1; rm -rf $B/w-$n; return; fi
  CHANGED=$f
  if build $B/w-$n noc_trace $B/o/$n $B/o/$t-new; then
    if ! trace $n $B/o/$n/run > /dev/null; then
      RESULT[$n]="trace (exit status or sanitizer report)"; echo "$n ($t, $f) CAUGHT: ${RESULT[$n]}"
    elif ! cmp -s traces/$n.txt traces/$t-new.txt; then
      RESULT[$n]="trace ($(diff traces/$t-new.txt traces/$n.txt | grep -c '^>') lines)"
      echo "$n ($t, $f) CAUGHT by the trace: ${RESULT[$n]}; first: $(diff traces/$t-new.txt traces/$n.txt | sed -n 2p | cut -c1-200)"
    fi
  else
    RESULT[$n]="build"; echo "$n ($t, $f) does not build"
  fi
  if [ -z "${RESULT[$n]:-}" ]; then
    case "$u" in
      -) RESULT[$n]="NOT CAUGHT"; FAILED=1; echo "$n ($t, $f) NOT CAUGHT by the trace, and no unit test is named"
         [ -n "${SCAN:-}" ] && scan $n $t;;
      harmless:*) RESULT[$n]="allowed (${u#harmless: })"; echo "$n ($t, $f) not seen, as expected: ${u#harmless: }";;
      *) set -- $u
         if unit $n $t $1 "$2"; then RESULT[$n]="unit $1 $2"; echo "$n ($t, $f) CAUGHT by unit test $1 $2"
         else RESULT[$n]="NOT CAUGHT"; FAILED=1; echo "$n ($t, $f) NOT CAUGHT by the trace or by $1 $2"; fi;;
    esac
  fi
  rm -rf $B/o/$n $B/o/$n-u traces/$n.txt traces/$n.log $B/w-$n
}

NR=examples/simple_repeater/NocRules.cpp NH=examples/simple_repeater/NocRules.h PF=examples/simple_repeater/PacketFilter.cpp
SL=examples/simple_repeater/NocSpamLeases.cpp S1=examples/simple_repeater/NocSchema1Adapter.h
S2=examples/simple_repeater/NocSchema2Adapter.cpp NF=examples/simple_repeater/NocFeature.cpp

faults_s01() {
  # Card 10a-1b's six, and M7 in two halves.
  fault m1  s01 $NR '/if (_exempt & _publisherBits\[number\]) return false;/d' -
  fault m2  s01 $NR '/if (_partIsCurrent || (_verified/d' -
  fault m3  s01 $NR '/if (match.hasOrigin \&\& !(origin/d; /if (origin \&\& admitsAdvert(number, origin, now)) return NocVerdict::Pass;/d' -
  fault m4  s01 $NR '/if (slot.channelTag \&\& !_channelHash) return NocVerdict::Pass;/d' -
  fault m5  s01 $PF 's/if (!rule_decided \&\& rule_source) {/if (rule_source) {/' -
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
  fault n16 s01 $PF 's/if (!r || !r->enabled || ruleIsDeferred(r) || !rule_source->mayMatch(i, nullptr)) continue;/if (!r || !r->enabled || ruleIsDeferred(r)) continue;/' \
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
  case $t in s01) faults_s01;; s02) faults_s02;; esac
  rm -rf $B/w-$t-new $B/o/$t-new $B/o/$t-new-u-*; git -C $B/MeshCore worktree prune
done

echo "=== planted faults"
for n in $(printf '%s\n' "${!RESULT[@]}" | sort -V); do printf '%-4s %s\n' $n "${RESULT[$n]}"; done
echo "=== gate: $([ $FAILED = 0 ] && echo PASSED || echo FAILED)"
exit $FAILED
