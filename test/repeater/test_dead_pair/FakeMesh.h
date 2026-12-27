// Stands in for MyMesh.h.
#pragma once

#include <Arduino.h>
#include <Mesh.h>
#include <helpers/RegionMap.h>
#include "RepeaterFeatures.h"
#include "ForkConfig.h"

struct FakeId { uint8_t pub_key[PUB_KEY_SIZE] = { 0x42 }; };

class MyMesh {
  FakeId _id;
public:
  FakeId& getSelfId() { return _id; }
#ifdef DEAD_PAIR_WITH_FILTER   // the filter's own needs
  TransportKeyStore keys;
  RegionMap regions{keys};
  RegionMap& getRegionMap() { return regions; }
  RegionEntry* getRecvRegion() const { return nullptr; }
  bool relayProtected(const mesh::Packet*) { return false; }
#endif
  uint32_t getEstAirtimeFor(const mesh::Packet*) { return 250; }
};
