#pragma once

#if defined(BBN_BOOT_TIMING) && BBN_BOOT_TIMING
#include <Arduino.h>

inline void bootTimingLog(const char* stage, const char* event, unsigned long now,
                          unsigned long elapsed = 0) {
  Serial.print("[boot] t=");
  Serial.print(now);
  Serial.print(" ms ");
  Serial.print(event);
  Serial.print(' ');
  Serial.print(stage);
  if (event[0] == 'e') {
    Serial.print(" elapsed=");
    Serial.print(elapsed);
    Serial.print(" ms");
  }
  Serial.println();
}

#define BBN_BOOT_MARK(stage) bootTimingLog(stage, "mark", millis())
#define BBN_BOOT_TIME(stage, ...) do {                                        \
  bootTimingLog(stage, "begin", millis());                                   \
  const unsigned long bootTimingStart = millis();                            \
  __VA_ARGS__;                                                                \
  const unsigned long bootTimingEnd = millis();                              \
  bootTimingLog(stage, "end", bootTimingEnd, bootTimingEnd - bootTimingStart); \
} while (0)
#else
#define BBN_BOOT_MARK(stage) do {} while (0)
#define BBN_BOOT_TIME(stage, ...) do { __VA_ARGS__; } while (0)
#endif
