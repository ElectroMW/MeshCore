// Stands in for MyMesh.h: the real saved preferences, and a processor clock
// the test can watch.
#pragma once

#include <Arduino.h>
#include "helpers/CommonCLI.h"
#include "RepeaterFeatures.h"

inline uint32_t g_cpu_mhz = 160;
inline bool g_cpu_refuses = false;
inline bool g_power_build_needs_80 = false;   // an observer or ESP-NOW bridge build
inline uint32_t getCpuFrequencyMhz() { return g_cpu_mhz; }
inline bool setCpuFrequencyMhz(uint32_t mhz) {
  if (g_cpu_refuses) return false;
  g_cpu_mhz = mhz;
  return true;
}
struct FakeSerial { void begin(long) { } };
inline FakeSerial Serial;

class MyMesh {
public:
  NodePrefs prefs;
  int saves = 0;
  NodePrefs* getNodePrefs() { return &prefs; }
  bool save_fails = false;
  bool trySavePrefs() { saves++; return !save_fails; }
};
