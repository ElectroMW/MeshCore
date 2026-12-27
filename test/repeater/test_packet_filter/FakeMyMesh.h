// FakeMyMesh.h: stands in for MyMesh.h when FilterFeature.cpp is built by the
// unit tests (-DFILTER_FEATURE_HOST_HEADER). It has only what that file calls.
#pragma once

#include <Arduino.h>
#include <Mesh.h>
#include <helpers/RegionMap.h>
#include "RepeaterFeature.h"
#include "ForkConfig.h"

class MyMesh {
  TransportKeyStore _keys;
  RegionMap _regions;
public:
  RegionEntry* recv_region = nullptr;
  uint32_t airtime_ms = 100;
  struct {
    uint8_t pub_key[PUB_KEY_SIZE] = { 0x5E, 0x1F };
    bool isHashMatch(const uint8_t* hash, uint8_t len) const { return memcmp(hash, pub_key, len) == 0; }
  } self_id;
  bool protect = false;
  bool relayProtected(const mesh::Packet*) { return protect; }
  MyMesh() : _regions(_keys) {}
  RegionMap& getRegionMap() { return _regions; }
  RegionEntry* getRecvRegion() const { return recv_region; }
  uint32_t getEstAirtimeFor(const mesh::Packet*) { return airtime_ms; }
};
