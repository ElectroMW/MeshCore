// Stands in for MyMesh.h: a radio whose power the test reads, and adverts
// it counts.
#pragma once

#include <Arduino.h>
#include "RepeaterFeatures.h"

#define ADVERT_LOC_NONE   0
#define ADVERT_LOC_PREFS  2

struct NodePrefs {
  char node_name[32] = "N0CALL hill";
  uint8_t advert_loc_policy = ADVERT_LOC_PREFS;
  int8_t tx_power_dbm = 10;
};

struct FakeRadio {
  int dbm = 10;
  bool ok = true;
  int refuse_above = 127;   // a radio that cannot do more than this
  bool refused = false;
  int writes = 0;
  void setTxPower(int8_t to) {
    writes++;
    refused = to > refuse_above;
    if (ok && !refused) dbm = to;
  }
  bool lastTxPowerOk() const { return ok && !refused; }
};
extern FakeRadio radio_driver;

class MyMesh {
public:
  NodePrefs prefs;
  RepeaterFeature* feature = nullptr;
  int adverts = 0;
  NodePrefs* getNodePrefs() { return &prefs; }
  void sendSelfAdvertisement(int, bool) { adverts++; feature->onSelfAdvert(); }
};
