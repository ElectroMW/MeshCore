#pragma once
#include <stdint.h>
struct DateTime {
  DateTime(uint32_t) {}
  int hour() const { return 0; } int minute() const { return 0; } int second() const { return 0; }
  int day() const { return 1; } int month() const { return 1; } int year() const { return 2026; }
};
