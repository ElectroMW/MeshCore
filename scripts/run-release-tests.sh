#!/usr/bin/env bash
# The release workflow's own tests, run on the tagged source (run from its root).
#   run-release-tests.sh <pio config json> <release-tools dir>
#
# Runs every native test environment that exists in the tagged source, so BBN Brew,
# schema-01 and schema-02 each get their own set, and a branch that lacks an
# environment is not failed for it. Then, where the branch has them:
#   - the NOC and filter suites, which must run in full (a skipped suite still says
#     PASSED), as in run-unit-tests.yml (scripts/require-suite.sh, a copy of the branch's)
#   - the flash layout check: .github/scripts/check_flash_layout.py
# (The image size check runs inside every build as a PlatformIO post step.)
# A pipe ends with tee's status, so pipefail is on: a leak or a failed test fails the run.
set -euo pipefail
config="$1"; tools="$2"
NOC_FILTER_MIN_TESTS="${NOC_FILTER_MIN_TESTS:-86}"   # keep equal to run-unit-tests.yml
log_dir="${RELEASE_TEST_LOGS:-$(mktemp -d)}"

envs_text=$(python3 "$tools/scripts/release_boards.py" native-envs --pio-config "$config")
mapfile -t all <<< "$envs_text"
generic=(); strict=()
for env in "${all[@]}"; do
  case "$env" in
    native_noc_filter|native_noc_filter_san)
      if [[ -f examples/simple_repeater/FilterFeature.h ]]; then strict+=("$env"); else generic+=("$env"); fi ;;
    *) generic+=("$env") ;;
  esac
done
echo "Native test environments: ${#all[@]} (${#strict[@]} need to run in full)"

if (( ${#generic[@]} )); then
  args=(); for env in "${generic[@]}"; do args+=(-e "$env"); done
  pio test "${args[@]}" -vv 2>&1 | tee "$log_dir/native.log"
fi
for env in "${strict[@]}"; do
  pio test -e "$env" -vv 2>&1 | tee "$log_dir/$env.log"
  bash "$tools/scripts/require-suite.sh" "$log_dir/$env.log" "$NOC_FILTER_MIN_TESTS" "$env"
done

if [[ -f .github/scripts/check_flash_layout.py ]]; then
  python3 .github/scripts/check_flash_layout.py
else
  echo "No flash layout check in this source: nothing to run."
fi
