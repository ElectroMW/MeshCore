#pragma once

#include <ctype.h>
#include <stdint.h>
#include <stdlib.h>

inline bool parseTxPower(const char* text, int8_t maximum, int8_t& power) {
  char* end;
  const long value = strtol(text, &end, 10);
  if (end == text || value < -9 || value > maximum) return false;
  while (isspace(static_cast<unsigned char>(*end))) ++end;
  if (*end) return false;
  power = static_cast<int8_t>(value);
  return true;
}
