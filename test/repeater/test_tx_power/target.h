// Stands in for a variant's target.h: a radio that accepts only some powers.
#pragma once

#include <Arduino.h>
#include <stdint.h>

#ifndef constrain
  #define constrain(v, lo, hi) ((v) < (lo) ? (lo) : (v) > (hi) ? (hi) : (v))
#endif

struct FakeTxRadio {
  int lowest = -9, highest = 22;
  bool gap = false;      // an SX1276 does up to 17, and 20, but not 18 or 19
  bool sending = false;
  bool broken = false;   // reports a failure whatever it is asked
  int dbm = 22;          // what it really sends at
  bool ok = false;
  bool accepts(int p) const { return !broken && p >= lowest && p <= highest && !(gap && (p == 18 || p == 19)); }
  void setTxPower(int8_t p) {
    ok = !sending && accepts(p);
    if (ok) dbm = p;
  }
  bool lastTxPowerOk() const { return ok; }
  bool txPowerBusy() const { return sending; }
  bool setRxBoostedGainMode(bool) { return true; }
};
extern FakeTxRadio radio_driver;
