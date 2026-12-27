#!/bin/bash
# This branch must not contain the watchdog, or anything else that starts one:
# a watchdog that resets the board in the middle of an update can leave it dead.
set -euo pipefail
bad=0
fail() { echo "::error::$1"; bad=1; }

# The feature's own files and names.
f=$(git ls-files -- src examples variants lib test arch boards | grep -iE '(resetguard|reset_guard|nrfwatchdog|watchdog)[^/]*(/|\.|$)' | grep -vx 'src/helpers/ExternalWatchdogManager.h' || true)
[ -z "$f" ] || fail "watchdog files: $f"

# Any call or register that starts one, on every chip we build for. Words in a
# reset-reason switch (ESP_RST_TASK_WDT) are not a start.
START='ResetGuard|resetGuard|NrfWatchdog|NRF_WDT|nrf_wdt_|nrfx_wdt_|esp_task_wdt_(init|add|reconfigure)|esp_int_wdt_init|rtc_wdt_|wdt_hal_|enableLoopWDT|enableCore[01]WDT|watchdog_enable|rp2040\.wdt_begin|wdt_begin|IWatchdog|HAL_IWDG|HAL_WWDG|TIMERG[01]\.wdt|0x40010000'
f=$(git grep -nIE "$START" -- src examples variants lib arch boards platformio.ini '*.py' '*.ini' || true)
[ -z "$f" ] || fail "code that starts a watchdog:
$f"

# Upstream's Heltec Mesh Solar and Tower V2 have a watchdog chip on the board, which
# runs whether or not the firmware feeds it. Feeding it is upstream's code, unchanged
# since v1.19.0. No other board may use it.
f=$(git grep -lE 'HAS_EXTERNAL_WATCHDOG' -- variants boards platformio.ini | grep -vE '^variants/heltec_(mesh_solar|tower_v2)/' || true)
[ -z "$f" ] || fail "external watchdog switched on in: $f"

# The watchdog branch's own commit must not be in the history either.
if git cat-file -e 725275d0 2>/dev/null && git merge-base --is-ancestor 725275d0 HEAD; then
  fail "the watchdog branch is merged"
fi

[ $bad = 0 ] || exit 1
echo "No watchdog is started by this code."
