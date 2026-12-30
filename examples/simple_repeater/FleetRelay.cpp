// FleetRelay.cpp: every fleet message waiting to be relayed is kept from airtime
// control, not only the newest one, which is all FleetFeature itself remembers.
// See RelayProtection.h for the limits.

#include "BuildEpoch.h"
#include "FleetConfig.h"
#include "FleetFeature.h"
#include "FleetManager.h"
#include "RelayProtection.h"
#include "RepeaterFeature.h"

#ifndef FLEET_FEATURE_HOST_HEADER
  #define FLEET_FEATURE_HOST_HEADER "MyMesh.h"
#endif
#include FLEET_FEATURE_HOST_HEADER

class FleetRelay : public RepeaterFeature {
  MyMesh* _mesh = NULL;
public:
  void setup(MyMesh& mesh, ForkConfig&) override { _mesh = &mesh; }

  // Runs after FleetFeature, which has just checked the packet.
  bool onGroupData(mesh::Packet* packet, uint8_t, const mesh::GroupChannel&, uint8_t* data, size_t len) override {
    if (len < 4 || fleetManager().checkForward(packet)) return true;
    uint32_t sent;
    memcpy(&sent, data, 4);
    const uint32_t now = _mesh->getRTCClock()->getCurrentTime();
    // Only what is sent now: a recording could use up the allowance. That can't
    // be told until the clock is set.
    if (now < meshclock::buildEpoch() || (int64_t)now - (int64_t)sent > FLEET_JOB_STALE_SECS) return true;
    protectRelay(packet, RELAY_FLEET, data, len);
    return true;
  }
};

RepeaterFeature& fleetRelay() { static FleetRelay f; return f; }
