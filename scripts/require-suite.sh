#!/bin/bash
# Fails when a suite that a release branch must run did not run in full.
# Copy of .github/scripts/require-suite.sh on the release branches, kept here so the release
# workflow (on main) can check a suite on any branch.
# A suite that skips itself still makes "pio test" say PASSED, so the gtest
# summary in the log is read instead.
#   require-suite.sh <log file> <minimum number of tests> <name for the message>
log="$1"; min="$2"; name="$3"
passed=$(grep -oE '\[  PASSED  \] [0-9]+ tests?' "$log" | tail -n 1 | grep -oE '[0-9]+')
if [ -z "$passed" ]; then
  echo "::error::$name: no gtest result in the log. The suite did not run."; exit 1
fi
if grep -q '\[  SKIPPED \]' "$log"; then
  echo "::error::$name: a test was skipped."; grep '\[  SKIPPED \]' "$log"; exit 1
fi
if grep -q '\[  FAILED  \]' "$log"; then
  echo "::error::$name: a test failed."; exit 1
fi
if [ "$passed" -lt "$min" ]; then
  echo "::error::$name: only $passed tests ran, at least $min expected."; exit 1
fi
echo "$name: $passed tests passed, none skipped."
