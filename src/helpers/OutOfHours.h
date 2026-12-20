#pragma once

#include <stdint.h>
#include <Stream.h>

namespace mesh { class RNG; }

struct OutOfHours {
  uint8_t begin = 0;
  uint8_t end = 0;
  uint8_t auto_set = 1;

  bool loadSettings(Stream& stream);
  bool saveSettings(Stream& stream) const;
  bool setFromPosition(double latitude, double longitude);
  uint32_t delayMillis(uint32_t utc_seconds, uint32_t delay_ms, mesh::RNG& rng) const;
  static uint32_t deadline(uint32_t now_ms, uint32_t delay_ms);
  static bool parseSetting(const char* text, uint8_t maximum, uint8_t& value);
};
