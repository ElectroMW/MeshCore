#!/bin/bash
# BBN Brew has the same packet filter as schema-02, file for file. It only adds
# the dead-pair backoff and the rssi= readings, in files of their own.
#
# Compares with the last schema-02 commit merged into this one, so it needs the
# full history. Usage: check_same_filter.sh [commit to compare with]
set -euo pipefail
BRANCH=origin/repeater-filter-noc-schema-02
DIR=examples/simple_repeater

# Shared code that other BBN features change too. Everything else that schema-02
# has in $DIR must be the same here.
SHARED="$DIR/MyMesh.cpp $DIR/MyMesh.h $DIR/RepeaterFeatureList.cpp $DIR/PersistUtil.h $DIR/ForkConfig.cpp"
# main.cpp must be jhubert_core's, which schema-02 gets it from: core is ahead,
# with the start-up code that moves a stock board's settings.
CORE=origin/jhubert_core
# The only added files that may use the filter.
ADDED="$DIR/DeadPairFeature.cpp $DIR/DeadPairFilter.cpp $DIR/DeadPairFilter.h"
# Tests of the filter, which must be the same too.
TESTS="test/repeater/test_packet_filter test/repeater/test_spam_scorer test/repeater/test_flow_guard
       test/repeater/test_qos_shadow test/repeater/test_request_scorer test/repeater/test_noc_filter"

base="${1:-$(git merge-base "$BRANCH" HEAD)}"
bad=0
fail() { echo "::error::$1"; bad=1; }

count=0
for f in $(git ls-tree -r --name-only "$base" -- $DIR $TESTS); do
  case " $SHARED " in *" $f "*) continue;; esac
  if [ "$f" = "$DIR/main.cpp" ]; then
    core=$(git merge-base "$CORE" HEAD)
    [ "$(git hash-object "$f")" = "$(git rev-parse "$core:$f")" ] || fail "$f differs from jhubert_core"
    continue
  fi
  count=$((count + 1))
  [ -f "$f" ] || { fail "$f is in schema-02 and missing here"; continue; }
  [ "$(git hash-object "$f")" = "$(git rev-parse "$base:$f")" ] || fail "$f differs from schema-02"
done
[ "$count" -ge 60 ] || fail "only $count files compared: the list is wrong"

for f in $(git ls-files -- $DIR examples/mqtt_observer src); do
  git cat-file -e "$base:$f" 2>/dev/null && continue
  case " $ADDED " in *" $f "*) continue;; esac
  if sed 's,//.*,,' "$f" | grep -E 'filterRules\(|FilterRules|PacketFilter\.h|FilterFeature\.h' >/dev/null; then
    fail "$f is not in schema-02 and uses the packet filter"
  fi
done
for f in $ADDED; do [ -f "$f" ] || fail "$f is missing"; done

[ $bad = 0 ] || exit 1
echo "Packet filter: $count files are the same as schema-02 at $(git rev-parse --short "$base")."
if [ -z "${1:-}" ] && [ "$(git rev-parse "$BRANCH")" != "$base" ]; then
  echo "::warning::schema-02 has moved on since the last merge."
fi
