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
  int dbm = 10;             // LORA_TX_POWER, where begin() leaves the radio
  bool ok = true;           // false: it reports a failure whatever it is asked
  int refuse_below = -128, refuse_above = 127;
  bool gap = false;         // an SX1276 does up to 17, and 20
  bool sending = false;     // and cannot change its power while it sends
  bool refused = false;
  int writes = 0;
  bool accepts(int p) const {
    return p >= refuse_below && p <= refuse_above && !(gap && (p == 18 || p == 19));
  }
  void setTxPower(int8_t to) {
    writes++;
    refused = sending || !accepts(to);
    if (ok && !refused) dbm = to;
  }
  bool lastTxPowerOk() const { return ok && !refused; }
  bool txPowerBusy() const { return sending; }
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
