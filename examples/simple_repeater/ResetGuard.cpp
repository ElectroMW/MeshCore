// ResetGuard.cpp - see ResetGuard.h for the design overview.

#include "ResetGuard.h"
#include "CliUtil.h"

const char* resetCauseName(ResetCause cause) {
  switch (cause) {
    case RESET_CAUSE_WATCHDOG: return "watchdog";
    case RESET_CAUSE_FAULT:    return "fault";
    case RESET_CAUSE_LOCKUP:   return "lockup";
    default:                   return "normal";
  }
}

ResetLog::ResetLog() : boot_cause(RESET_CAUSE_NORMAL) {
  memset(counts, 0, sizeof(counts));
}

void ResetLog::begin(FILESYSTEM* fs, ResetCause cause) {
  memset(counts, 0, sizeof(counts));
  save_flag.reset();
  boot_cause = cause < RESET_CAUSE_COUNT ? cause : RESET_CAUSE_NORMAL;

  // A missing, short or corrupt file is simply zero counts: this is telemetry,
  // and nothing depends on it.
  if (fs->exists(RESET_LOG_FILE)) {
    File f = fsOpenRead(fs, RESET_LOG_FILE);
    if (f) {
      uint8_t rec[RESET_LOG_BYTES];
      size_t n = f.read(rec, sizeof(rec));
      f.close();
      uint16_t stored = (uint16_t)rec[6] | ((uint16_t)rec[7] << 8);
      if (n == sizeof(rec) && rec[0] == 'R' && rec[1] == 'L' && rec[2] == RESET_LOG_VERSION &&
          crc16_ccitt(rec, 6) == stored) {
        for (int c = RESET_CAUSE_WATCHDOG; c < RESET_CAUSE_COUNT; c++) {
          counts[c] = rec[2 + c] > RESET_COUNT_MAX ? RESET_COUNT_MAX : rec[2 + c];
        }
      }
    }
  }

  // Saturating, and a saturated counter costs no write: a node stuck in a
  // reset loop stops touching flash once the count is full.
  if (boot_cause != RESET_CAUSE_NORMAL && counts[boot_cause] < RESET_COUNT_MAX) {
    counts[boot_cause]++;
    save(fs);   // one attempt; a full filesystem only loses the count
  }
}

void ResetLog::loop(FILESYSTEM* fs) {
  if (!save_flag.due()) return;
  if (save(fs)) save_flag.clear();
  else save_flag.retryLater();
}

void ResetLog::clear() {
  memset(counts, 0, sizeof(counts));
  save_flag.markDirty();
}

bool ResetLog::save(FILESYSTEM* fs) {
  uint8_t rec[RESET_LOG_BYTES];
  rec[0] = 'R';
  rec[1] = 'L';
  rec[2] = RESET_LOG_VERSION;
  for (int c = RESET_CAUSE_WATCHDOG; c < RESET_CAUSE_COUNT; c++) rec[2 + c] = counts[c];
  uint16_t crc = crc16_ccitt(rec, 6);
  rec[6] = (uint8_t)(crc & 0xFF);
  rec[7] = (uint8_t)(crc >> 8);

  File f = fsOpenWrite(fs, RESET_LOG_FILE);
  if (!f) return false;
  size_t n = f.write(rec, sizeof(rec));
  f.flush();
  f.close();
  return n == sizeof(rec);
}

void resetLogCLI(ResetLog& log, const char* command, char* reply) {
  char scratch[16];
  if (!cliPrepare(command, scratch, sizeof(scratch), reply)) return;
  char* p = scratch;
  char* cmd = nextToken(&p);
  if (cmd == NULL) {
    snprintf(reply, CLI_REPLY_MAX, "resets: boot=%s wdt=%u fault=%u lockup=%u",
             resetCauseName(log.bootCause()), (unsigned)log.count(RESET_CAUSE_WATCHDOG),
             (unsigned)log.count(RESET_CAUSE_FAULT), (unsigned)log.count(RESET_CAUSE_LOCKUP));
  } else if (strcmp(cmd, "clear") == 0) {
    if (!cliNoExtra(p, reply, RESET_USAGE)) return;
    log.clear();   // marks dirty only: loop() writes the file
    snprintf(reply, CLI_REPLY_MAX, "OK - reset counters cleared");
  } else {
    snprintf(reply, CLI_REPLY_MAX, "%s", RESET_USAGE);
  }
}

// ------------------------------------------------------------ platform glue

#if defined(NRF52_PLATFORM)

#include <nrf.h>
#include <target.h>   // board
#include "NrfWatchdog.h"

// Overrides the framework's weak `b .` handler. Every configurable fault
// escalates here because none of them is enabled separately. The marker is
// what tells this reset from an operator's `reboot`.
extern "C" void HardFault_Handler(void) {
  NRF_POWER->GPREGRET2 = RESET_FAULT_MARKER;
  NVIC_SystemReset();
}

ResetCause resetGuardCause() {
  // A board with power management has copied GPREGRET2 and cleared it by now.
  const bool marked = NRF_POWER->GPREGRET2 == RESET_FAULT_MARKER;
  if (marked) NRF_POWER->GPREGRET2 = 0;
  // readResetReason() is the copy the core took before it cleared RESETREAS.
  return resetCauseNrf52(readResetReason(), marked ? RESET_FAULT_MARKER : board.getShutdownReason());
}

void resetGuardStart() { nrf_wdt::wdtStart(); }   // does nothing when a previous boot left it running
void resetGuardFeed() { nrf_wdt::wdtFeed(); }

// It can't be stopped. The update waits in the main loop, which keeps feeding
// it. Once the bootloader takes over, the bootloader has to.
void resetGuardUpdateStarting() {}

#elif defined(ESP32)

#include <esp_system.h>
#include <esp_timer.h>

#define RESET_GUARD_MAGIC 0x52475744UL   // "RGWD"
#define RESET_GUARD_TICK_US 5000000ULL

// RTC memory a panic reset does not clear: how the next boot knows the panic
// was this watchdog and not a crash.
RTC_NOINIT_ATTR static uint32_t s_wdt_marker;
static volatile uint32_t s_last_feed_ms = 0;
static esp_timer_handle_t s_timer = NULL;

// Runs in the esp_timer task, so it still runs when loop() is stuck. abort()
// rather than esp_restart(): the restart path runs shutdown handlers that can
// block on whatever the stuck loop is holding.
static void resetGuardTick(void*) {
  if ((uint32_t)(millis() - s_last_feed_ms) > RESET_GUARD_ESP32_TIMEOUT_MS) {
    s_wdt_marker = RESET_GUARD_MAGIC;
    abort();
  }
}

ResetCause resetGuardCause() {
  const esp_reset_reason_t r = esp_reset_reason();
  const bool marked = (s_wdt_marker == RESET_GUARD_MAGIC);
  s_wdt_marker = 0;
  if (marked || r == ESP_RST_TASK_WDT || r == ESP_RST_INT_WDT || r == ESP_RST_WDT) return RESET_CAUSE_WATCHDOG;
  return r == ESP_RST_PANIC ? RESET_CAUSE_FAULT : RESET_CAUSE_NORMAL;
}

void resetGuardStart() {
  s_last_feed_ms = millis();
  esp_timer_create_args_t args = {};
  args.callback = resetGuardTick;
  args.name = "rstguard";
  // One attempt: without the timer the node runs as before.
  if (esp_timer_create(&args, &s_timer) == ESP_OK) esp_timer_start_periodic(s_timer, RESET_GUARD_TICK_US);
}

void resetGuardFeed() { s_last_feed_ms = millis(); }

void resetGuardUpdateStarting() {
  if (s_timer) esp_timer_stop(s_timer);
}

#endif
