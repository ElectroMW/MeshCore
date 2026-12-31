#pragma once

// The time this firmware was built, as UTC Unix seconds. The NOC clock check treats
// a repeater clock earlier than this as unset. GitHub's build machines run in UTC,
// so release and bench builds are exact. A local build made east of UTC reads late
// by that offset, so its clock check opens that many hours after the build.

#include <stdint.h>
#include <string.h>

// 26 December 2026, 00:00 UTC. Used if the compiler gives no usable date, or an
// earlier one because the build machine's own clock was wrong.
constexpr uint32_t NocSourceTime = 1798243200;

// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm). The NOC's own copy, so
// that noc_base needs nothing of Jason's code (card 10a-9).
inline int64_t nocDaysFromCivil(int y, int m, int d) {
  y -= m <= 2;
  const int64_t era = (y >= 0 ? y : y - 399) / 400;
  const unsigned yoe = (unsigned)(y - era * 400);
  const unsigned doy = (unsigned)((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1);
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + (int64_t)doe - 719468;
}

// date is __DATE__ ("Dec 26 2026", day padded with a space) and time is __TIME__.
inline uint32_t nocBuildTime(const char* date, const char* time) {
  static const char Months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
  if (strlen(date) != 11 || strlen(time) != 8) return NocSourceTime;
  int month = 0;
  while (month < 12 && memcmp(Months + 3 * month, date, 3) != 0) ++month;
  const auto number = [](const char* text, int digits) {
    int value = 0;
    for (int i = 0; i < digits; ++i) {
      if (text[i] < '0' || text[i] > '9') return -1;
      value = value * 10 + (text[i] - '0');
    }
    return value;
  };
  const int day = date[4] == ' ' ? number(date + 5, 1) : number(date + 4, 2);
  const int year = number(date + 7, 4);
  const int hour = number(time, 2), minute = number(time + 3, 2), second = number(time + 6, 2);
  if (month == 12 || day < 1 || day > 31 || year < 2026 || year > 2099 ||
      hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 60) return NocSourceTime;
  const uint32_t built = uint32_t(nocDaysFromCivil(year, month + 1, day) * 86400 +
                                  hour * 3600 + minute * 60 + second);
  return built > NocSourceTime ? built : NocSourceTime;
}
