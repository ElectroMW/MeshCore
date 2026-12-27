// BatteryFeature.cpp: connects the battery gate (BatteryGate.h) to the repeater.

#include "BatteryFeature.h"
#include "BatteryGate.h"
#include "CliUtil.h"

#ifndef BATTERY_FEATURE_HOST_HEADER
  #define BATTERY_FEATURE_HOST_HEADER "MyMesh.h"
#endif
#include BATTERY_FEATURE_HOST_HEADER

class BatteryFeature : public RepeaterFeature {
  BatteryGate _gate;
public:
  bool (*exempt)(const mesh::Packet*) = NULL;
  void (*alert)(bool, uint16_t) = NULL;

  void setup(MyMesh&, ForkConfig& store) override { store.addFeature(FORK_FIELD_BATTERY, _gate); }

  // Before the mesh runs, so the first packet already meets a fresh reading.
  void beforeLoop(FILESYSTEM* fs) override {
    _gate.loop(fs, board);
    bool suspended;
    uint16_t mV;
    if (_gate.takeStateChange(&suspended, &mV) && alert) alert(suspended, mV);
  }

  bool allowForward(const mesh::Packet* packet) override {
    return (exempt && exempt(packet)) || _gate.checkForward();
  }

  // A repeater that isn't relaying doesn't judge or answer group messages.
  bool onGroupData(mesh::Packet*, uint8_t, const mesh::GroupChannel&, uint8_t*, size_t) override {
    return !_gate.isSuspended();
  }

  bool handleCommand(uint32_t, char* command, char* reply, const ClientInfo*, Stream*) override {
    const char* sub = cliCommandValue(command, "battery");
    if (!sub) return false;
    batteryCLI(_gate, board, sub, reply);
    return true;
  }
};

static BatteryFeature& theBatteryFeature() { static BatteryFeature f; return f; }
RepeaterFeature& batteryFeature() { return theBatteryFeature(); }

void setBatteryExemption(bool (*exempt)(const mesh::Packet*)) { theBatteryFeature().exempt = exempt; }
void setBatteryAlert(void (*alert)(bool, uint16_t)) { theBatteryFeature().alert = alert; }
