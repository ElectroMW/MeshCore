// NrfWatchdog.h - the nRF52 hardware watchdog (WDT at 0x40010000) used by
// ResetGuard. Register-level, no Arduino headers.
//
// The app starts it in setup() on every boot and feeds it from loop(). A
// running watchdog cannot be reconfigured, so start is a no-op when it is
// already running (a soft reset leaves it running). It pauses while the CPU
// sleeps, so event-driven sleep cannot trip it, and catches a spinning hang.
// A power-on, brownout, pin or watchdog reset clears it.
#ifndef _NRF_WATCHDOG_H
#define _NRF_WATCHDOG_H

#include <stdint.h>

namespace nrf_wdt {

constexpr uint32_t kWdtBase = 0x40010000;
constexpr uint32_t kWdtTimeoutS = 60;
inline volatile uint32_t& wdtReg(uint32_t off) { return *(volatile uint32_t*)(kWdtBase + off); }
inline bool wdtRunning() { return (wdtReg(0x400) & 1u) != 0; }
inline void wdtStart() {
  if (wdtRunning()) return;
  wdtReg(0x50C) = 0;                          // CONFIG: pause in sleep and debug halt
  wdtReg(0x504) = kWdtTimeoutS * 32768u - 1;  // CRV, 32.768 kHz ticks
  wdtReg(0x508) = 1;                          // RREN: RR[0]
  wdtReg(0x000) = 1;                          // TASKS_START
}
inline void wdtFeed() {
  if (wdtRunning()) wdtReg(0x600) = 0x6E524635u;
}

}  // namespace nrf_wdt

#endif  // _NRF_WATCHDOG_H
