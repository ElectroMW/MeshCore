#pragma once
// The few calls the trace makes that differ between trees. Step A changes none of the surfaces
// the driver uses (the feature hooks, the `noc` and `filter` commands, checkPacket and
// checkContent), so this one shim serves the old trees and the new. Step B adds checkPacket's
// and checkContent's rssi argument here.
#include "FilterFeature.h"

inline uint8_t traceCheckPacket(FilterRules& filter, const mesh::Packet* packet, uint32_t now) {
  return filter.checkPacket(packet, now, nullptr, 10);
}
inline uint8_t traceCheckContent(FilterRules& filter, mesh::Packet* packet, const mesh::GroupChannel& channel,
                                 const uint8_t* data, size_t len) {
  return filter.checkContent(packet, PAYLOAD_TYPE_GRP_TXT, channel, data, len, nullptr, 10);
}
