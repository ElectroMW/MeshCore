// ResetGuard.h: a watchdog, a reset on a crash, and a count of both. By Dale Ruane.
//
// NOT FOR RELEASE. A watchdog can break a firmware update: on the nRF52 it
// can't be stopped, and it keeps running in the bootloader that receives the
// update. It stays out of every release until the owner has seen, on hardware,
// that updates always work with it.
//
// An unattended repeater must recover from a hang or a crash by itself, and the
// operator must be able to see remotely that it did. Three parts:
//
//   1. A watchdog, fed once per pass of the main loop.
//      nRF52: the hardware WDT (NrfWatchdog.h). It pauses while the CPU
//      sleeps, so a powersaving or RXPS node that sleeps for long stretches cannot trip it;
//      the cost is that a task blocked forever with the CPU asleep is not
//      caught. A soft reset leaves it running, and it cannot be stopped.
//      ESP32: a periodic esp_timer that panics when the loop has not fed it.
//      The stock task watchdog only covers the idle tasks, so a stuck loop()
//      on a dual-core part was never noticed. `start ota` stops it until the
//      next boot, so it can't cut off an upload.
//   2. nRF52 HardFault resets instead of spinning in the framework's `b .`.
//   3. /rst_log counts the boots that followed a watchdog, fault or CPU lockup
//      reset. `resets` reads it, `resets clear` zeroes it.
//
// The counters saturate at RESET_COUNT_MAX and a saturated counter is not
// rewritten, so a crash-looping node stops wearing flash after a bounded
// number of writes. The file is 8 bytes, written plain (no .tmp, no .bak).

#ifndef _RESET_GUARD_H
#define _RESET_GUARD_H

#include <Arduino.h>
#include <helpers/IdentityStore.h>   // FILESYSTEM typedef

#include "PersistUtil.h"

enum ResetCause : uint8_t {
  RESET_CAUSE_NORMAL = 0,   // power on, pin, soft reset, wake: not counted
  RESET_CAUSE_WATCHDOG = 1,
  RESET_CAUSE_FAULT = 2,
  RESET_CAUSE_LOCKUP = 3,
};
#define RESET_CAUSE_COUNT 4

#define RESET_LOG_FILE "/rst_log"
#define RESET_LOG_BYTES 8            // 'R' 'L' version wdt fault lockup crc16
#define RESET_LOG_VERSION 1
#define RESET_COUNT_MAX 99
#define RESET_USAGE "Usage: resets [clear]"

// Written to GPREGRET2 by the nRF52 HardFault handler, read back at boot. The
// register survives a soft reset. Distinct from the SHUTDOWN_REASON_* codes
// NRF52Board keeps in the same register.
#define RESET_FAULT_MARKER 0x46      // 'F'

// ESP32 loop watchdog timeout. Generous: a long flash erase or filesystem
// format can keep the loop from running for a while.
#ifndef RESET_GUARD_ESP32_TIMEOUT_MS
  #define RESET_GUARD_ESP32_TIMEOUT_MS 120000UL
#endif

// Classify an nRF52 boot from POWER.RESETREAS and the fault marker. Pure. The
// marker wins: a fault handler resets through SREQ, which looks like a reboot.
inline ResetCause resetCauseNrf52(uint32_t resetreas, uint8_t gpregret2) {
  if (gpregret2 == RESET_FAULT_MARKER) return RESET_CAUSE_FAULT;
  if (resetreas & 0x02u) return RESET_CAUSE_WATCHDOG;   // DOG
  if (resetreas & 0x08u) return RESET_CAUSE_LOCKUP;     // LOCKUP
  return RESET_CAUSE_NORMAL;
}

const char* resetCauseName(ResetCause cause);

class ResetLog {
  uint8_t counts[RESET_CAUSE_COUNT];   // index RESET_CAUSE_NORMAL is unused
  ResetCause boot_cause;
  LazySave save_flag;

public:
  ResetLog();

  // Load the counters, count this boot's cause and write the file when a
  // counter moved. Called once at start-up, never from a handler.
  void begin(FILESYSTEM* fs, ResetCause cause);
  void loop(FILESYSTEM* fs);   // lazy save after `resets clear`

  ResetCause bootCause() const { return boot_cause; }
  uint8_t count(ResetCause cause) const { return counts[cause]; }
  void clear();

  bool save(FILESYSTEM* fs);
};

// CLI handler: everything after the "resets" verb.
void resetLogCLI(ResetLog& log, const char* command, char* reply);

// Platform glue, called by ResetGuardFeature.cpp. resetGuardCause() is called
// once, at start-up. resetGuardStart() comes after the settings are loaded, so
// a slow first format isn't timed (unless an nRF52's watchdog is still running
// from before a restart). resetGuardFeed() runs every loop pass.
// resetGuardUpdateStarting() is called when `start ota` arrives.
#if defined(NRF52_PLATFORM) || defined(ESP32) || defined(RESET_GUARD_TEST)
ResetCause resetGuardCause();
void resetGuardStart();
void resetGuardFeed();
void resetGuardUpdateStarting();
#else
inline ResetCause resetGuardCause() { return RESET_CAUSE_NORMAL; }
inline void resetGuardStart() {}
inline void resetGuardFeed() {}
inline void resetGuardUpdateStarting() {}
#endif

#endif // _RESET_GUARD_H
