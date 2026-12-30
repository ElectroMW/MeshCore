#include "OutOfHours.h"
#include <Utils.h>
#include <cstdio>
#include <cstring>

namespace {
constexpr uint32_t SECONDS_PER_HOUR = 3600;
constexpr uint32_t SECONDS_PER_DAY = 24 * SECONDS_PER_HOUR;
constexpr uint32_t CLOCK_FLOOR = 1767225600;  // 2026-01-01 UTC

constexpr char FORMAT[] = "{\"version\":1,\"begin\":%u,\"end\":%u,\"auto_set\":%u}";
constexpr size_t BUFFER_SIZE = 64;

// Reads "<label><one or two digits>" and moves past it. Used instead of sscanf, which adds
// about 10 KB to an ESP32 build. The caller checks the whole text again afterwards.
bool readNumber(const char*& text, const char* label, unsigned max, unsigned& value) {
  const size_t length = strlen(label);
  if (strncmp(text, label, length) != 0) return false;
  text += length;
  if (*text < '0' || *text > '9') return false;
  value = *text++ - '0';
  if (*text >= '0' && *text <= '9') value = value * 10 + (*text++ - '0');
  return value <= max;
}
}

bool OutOfHours::loadSettings(Stream& stream) {
  char data[BUFFER_SIZE];
  const int size = stream.available();
  if (size <= 0 || static_cast<size_t>(size) >= sizeof(data) ||
      stream.readBytes(data, size) != static_cast<size_t>(size)) return false;
  data[size] = 0;

  unsigned start, stop, automatic;
  const char* text = data;
  if (!readNumber(text, "{\"version\":1,\"begin\":", 23, start) ||
      !readNumber(text, ",\"end\":", 23, stop) ||
      !readNumber(text, ",\"auto_set\":", 1, automatic)) return false;
  char expected[BUFFER_SIZE];
  if (snprintf(expected, sizeof(expected), FORMAT, start, stop, automatic) != size ||
      memcmp(data, expected, size) != 0) return false;
  begin = start;
  end = stop;
  auto_set = automatic;
  return true;
}

bool OutOfHours::saveSettings(Stream& stream) const {
  char data[BUFFER_SIZE];
  const int size = snprintf(data, sizeof(data), FORMAT, unsigned(begin), unsigned(end), unsigned(auto_set));
  return size > 0 && static_cast<size_t>(size) < sizeof(data) &&
    stream.write(reinterpret_cast<const uint8_t*>(data), size) == static_cast<size_t>(size);
}

bool OutOfHours::matchesStored(Stream& stored) const {
  OutOfHours on_flash;
  return on_flash.loadSettings(stored) && on_flash.begin == begin && on_flash.end == end &&
         on_flash.auto_set == auto_set;
}

bool OutOfHours::setFromPosition(double latitude, double longitude) {
  if (!auto_set || (latitude == 0 && longitude == 0) ||
      !(latitude >= -90 && latitude <= 90 && longitude >= -180 && longitude <= 180)) {
    return false;
  }

  // Estimate a whole-hour offset from longitude. The default local window is midnight to 06:00.
  const int offset = static_cast<int>(longitude / 15);
  const uint8_t start = (24 - offset) % 24;
  const uint8_t stop = (30 - offset) % 24;
  if (begin == start && end == stop) return false;
  begin = start;
  end = stop;
  return true;
}

uint32_t OutOfHours::delayMillis(uint32_t utc_seconds, uint32_t delay_ms, mesh::RNG& rng) const {
  if (utc_seconds < CLOCK_FLOOR || begin == end || begin > 23 || end > 23) return delay_ms;

  const uint32_t start = begin * SECONDS_PER_HOUR;
  const uint32_t length = ((end + 24 - begin) % 24) * SECONDS_PER_HOUR;
  const uint32_t due = (utc_seconds % SECONDS_PER_DAY + delay_ms / 1000) % SECONDS_PER_DAY;
  const uint32_t since_start = (due + SECONDS_PER_DAY - start) % SECONDS_PER_DAY;
  if (since_start < length) return delay_ms;

  const uint32_t defer_seconds = SECONDS_PER_DAY - since_start + rng.nextInt(0, length);
  return delay_ms - delay_ms % 1000 + defer_seconds * 1000;
}

uint32_t OutOfHours::deadline(uint32_t now_ms, uint32_t delay_ms) {
  const uint32_t due = now_ms + delay_ms;
  return due == 0 ? 1 : due;  // Zero disables the periodic timer.
}

bool OutOfHours::parseSetting(const char* text, uint8_t maximum, uint8_t& value) {
  if (*text == '\0') return false;
  unsigned number = 0;
  for (; *text; ++text) {
    if (*text < '0' || *text > '9') return false;
    number = number * 10 + (*text - '0');
    if (number > maximum) return false;
  }
  value = number;
  return true;
}
