// Stands in for FilterFeature.h in a branch without the packet filter: the
// functions the dead-pair feature calls, and nothing behind them.
#pragma once

#include <Mesh.h>

typedef bool (*FilterRssiFn)(const mesh::Packet*, int16_t&);

struct FilterRules {
  bool enabled = true, dead_pair = false, needs_rssi = false;
  FilterRssiFn rssi = nullptr;
  uint64_t air_saved = 0;
  bool isEnabled() const { return enabled; }
  void setEnabled(bool on) { enabled = on; }
  bool deadPairEnabled() const { return dead_pair; }
  void setDeadPairEnabled(bool on) { dead_pair = on; }
  void setRssiSource(FilterRssiFn fn) { rssi = fn; }
  bool needsRssi() const { return needs_rssi; }
  uint64_t uptimeMillis(uint32_t now) { return now; }
  void addAirSaved(uint32_t ms) { air_saved += ms; }
  uint64_t getAirSavedMs() const { return air_saved; }
};

inline FilterRules& filterRules() { static FilterRules f; return f; }
