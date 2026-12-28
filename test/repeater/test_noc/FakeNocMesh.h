// FakeNocMesh.h: stands in for MyMesh.h when NocFeature.cpp is built by the unit
// tests (-DNOC_FEATURE_HOST_HEADER), and FilterFeature.cpp in the build with both.
// It has only what those files call.
#pragma once

#include <Arduino.h>
#include <Mesh.h>
#include "ForkConfig.h"
#include "NocFilterLink.h"
#include "RepeaterFeature.h"
#include "RepeaterFeatures.h"
#if NOC_HAS_FILTER
#include <helpers/RegionMap.h>
#endif

class FakeClock : public mesh::RTCClock {
public:
  uint32_t now = 0;
  uint32_t getCurrentTime() override { return now; }
  void setCurrentTime(uint32_t time) override { now = time; }
};

// Different bytes at every start, the same in every run.
class FakeRNG : public mesh::RNG {
public:
  size_t drawn = 0;   // bytes handed out
  void random(uint8_t* dest, size_t size) override {
    drawn += size;
    static uint32_t state = 0x9E3779B9u;   // one for all the starts in a run
    for (size_t i = 0; i < size; i++) {
      state ^= state << 13;
      state ^= state >> 17;
      state ^= state << 5;
      dest[i] = uint8_t(state);
    }
  }
};

class MyMesh {
public:
  mesh::Identity self_id;
  FakeClock clock;
  FakeRNG rng;
  mesh::RTCClock* getRTCClock() { return &clock; }
  mesh::RNG* getRNG() { return &rng; }

#if NOC_HAS_FILTER
private:
  TransportKeyStore _keys;
  RegionMap _regions{_keys};
public:
  RegionMap& getRegionMap() { return _regions; }
  RegionEntry* getRecvRegion() const { return nullptr; }
  uint32_t airtime_ms = 100;
  uint32_t getEstAirtimeFor(const mesh::Packet*) { return airtime_ms; }
  RepeaterFeatures* features = nullptr;
  bool relayProtected(const mesh::Packet* packet) { return features && features->relayProtected(packet); }
#endif
};
