// FleetBattery.cpp: where fleet management and the battery gate meet. A node
// low on battery is one the owner needs to reach, so it still relays fleet
// messages, and it says so on the fleet channel when it stops and starts.
//
// Take this file and its line in RepeaterFeatureList.cpp out if either is gone.
//
// By Jason Huebert, from his MeshCore fork.

#include "BatteryFeature.h"
#include "FleetFeature.h"
#include "FleetManager.h"
#include "RepeaterFeature.h"

class FleetBattery : public RepeaterFeature {
public:
  void setup(MyMesh&, ForkConfig&) override {
    setBatteryExemption([](const mesh::Packet* packet) { return !fleetManager().checkForward(packet); });
    // sendAlert() does nothing unless fleet is on and has a channel.
    setBatteryAlert([](bool suspended, uint16_t mV) {
      char body[48];
      snprintf(body, sizeof(body), "BATT %s %umV", suspended ? "SUSPEND" : "RESUME", (unsigned)mV);
      fleetManager().sendAlert(body);
    });
  }
};

RepeaterFeature& fleetBattery() { static FleetBattery f; return f; }
