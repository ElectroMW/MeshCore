#!/bin/bash
# Fails when a suite that a release branch must run did not run in full.
# A suite that skips itself still makes "pio test" say PASSED, so the gtest
# summary in the log is read instead.
#   require-suite.sh <log file> <minimum number of tests> <name for the message>
log="$1"; min="$2"; name="$3"
passed=$(grep -oE '\[  PASSED  \] [0-9]+ tests?' "$log" | tail -n 1 | grep -oE '[0-9]+')
if [ -z "$passed" ]; then
  echo "::error::$name: no gtest result in the log. The suite did not run."; exit 1
fi
# Plus (schema 02) has no FORK_HAS_SAVE_REPORT (fix/settings-damage is BBN only), so these two,
# and only these, may skip. Each is shown with its reason; any other skip fails.
allowed_skips="LearnedFiles.NamesAreRemovedWhenTheSettingsCannotBeSaved LearnedFiles.EverySettleChecksNoSaveIsPending"
# BBN Brew has fix/settings-damage, so there they must run: no skip is allowed.
if grep -q '^#define FORK_HAS_SAVE_REPORT 1' examples/simple_repeater/ForkConfig.h 2>/dev/null; then allowed_skips=""; fi
skipped=$(grep -oE '^\[  SKIPPED \] [A-Za-z0-9_]+\.[A-Za-z0-9_/]+' "$log" | awk '{print $NF}' | sort -u)
for t in $skipped; do
  case " $allowed_skips " in
    *" $t "*) echo "$name: skipped $t (needs FORK_HAS_SAVE_REPORT, BBN only)" ;;
    *) echo "::error::$name: a test was skipped: $t"; exit 1 ;;
  esac
done
if grep '\[  SKIPPED \]' "$log" | grep -qvE '^\[  SKIPPED \] ([A-Za-z0-9_]+\.[A-Za-z0-9_/]+|[0-9]+ tests?, listed below:)'; then
  echo "::error::$name: a skip line this check can't read."; grep '\[  SKIPPED \]' "$log"; exit 1
fi
if grep -q '\[  FAILED  \]' "$log"; then
  echo "::error::$name: a test failed."; exit 1
fi
if [ "$passed" -lt "$min" ]; then
  echo "::error::$name: only $passed tests ran, at least $min expected."; exit 1
fi
echo "$name: $passed tests passed, no other test skipped."
