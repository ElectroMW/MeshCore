// Stands in for MyMesh.h.
#pragma once
#include <Arduino.h>
#include <Mesh.h>
#include "RepeaterFeatures.h"
#include "ForkConfig.h"

struct FakePrefs { uint8_t powersaving_enabled = 0; };
class MyMesh {
public:
  FakePrefs prefs;
  bool pending = false;
  FakePrefs* getNodePrefs() { return &prefs; }
  bool hasPendingWork() const { return pending; }
  bool millisHasNowPassed(unsigned long t) const { return millis() > t; }
};
#ifdef SYS_TEST_ESP32
struct FakeEsp {
  uint32_t v = 0xFFFFFFFF;
  uint32_t getFreeHeap() { return v; }
  uint32_t getMinFreeHeap() { return v; }
  uint32_t getHeapSize() { return v; }
};
extern FakeEsp ESP;
inline uint32_t uxTaskGetStackHighWaterMark(void*) { return ESP.v; }
#endif
