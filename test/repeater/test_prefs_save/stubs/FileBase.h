// FileBase.h: what both stand-in File classes share. The mock Print writes no
// numbers, and prefs.json is mostly numbers.
#pragma once
#ifdef __cplusplus   // force-included, in LittleFS's C files too
#include <Arduino.h>
#include <stdio.h>
#include <algorithm>
#ifndef constrain
  #define constrain(v, lo, hi) ((v) < (lo) ? (lo) : (v) > (hi) ? (hi) : (v))
#endif
using std::min;
using std::max;
inline char* ltoa(long v, char* s, int) { sprintf(s, "%ld", v); return s; }

class FileBase : public Stream {
  size_t num(const char* fmt, long long v) { char b[32]; snprintf(b, sizeof(b), fmt, v); return Print::print((const char*)b); }
public:
  using Print::print;
  size_t print(unsigned char v, int = DEC) override { return num("%lld", v); }
  size_t print(int v, int = DEC) override { return num("%lld", v); }
  size_t print(unsigned int v, int = DEC) override { return num("%lld", v); }
  size_t print(long v, int = DEC) override { return num("%lld", v); }
  size_t print(unsigned long v, int = DEC) override { return num("%lld", (long long)v); }
  size_t print(double v, int p = 2) override { char b[48]; snprintf(b, sizeof(b), "%.*f", p, v); return Print::print((const char*)b); }
};
#define ATOMIC_STREAM_BASE FileBase   // so that AtomicFile.h's comparer prints numbers too
#endif
