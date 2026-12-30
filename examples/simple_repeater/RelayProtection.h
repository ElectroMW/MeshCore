// RelayProtection.h: relays that must get through.
//
// Airtime control, the flow guard and request limits save airtime by delaying,
// dropping or cancelling relays. They would do that to network control's own
// messages too, and most readily on a busy mesh, which is when those matter most.
// So a feature that has checked a message's signature reports the packet here, and
// until it has been sent MyMesh::relayProtected() says to leave it alone.
//
// Protection is not a way round the limits:
//  - only a correctly signed, fresh message from a sender the owner trusts gets it;
//  - the feature that reports it keeps out old recordings, or they could use up the
//    allowance (for network control parts, mesh::noc::Receiver::lastWasCurrent());
//  - each signed message gets it once, however often or in whatever wrapping it
//    is sent again;
//  - each kind of message has an allowance: RELAY_PROTECT_BURST at once, then one
//    more every RELAY_PROTECT_REFILL_MS. So 46 in any hour at the very most.
// Past that a message is ordinary traffic. It isn't dropped for that reason.
//
// The owner's own filter rules, duty cycle and hop limits apply all the same.
#pragma once

#include <Mesh.h>

#define RELAY_PROTECT_BURST      16        // the most parts one network control update can have
#define RELAY_PROTECT_REFILL_MS  120000UL  // one more every 2 minutes: 30 an hour

// How many can wait to be sent together: the allowances of every source in the build.
// The fleet's own header shows that it's there.
#if __has_include("FleetConfig.h")
  #define RELAY_WAITING (2 * RELAY_PROTECT_BURST)
#else
  #define RELAY_WAITING RELAY_PROTECT_BURST
#endif

enum RelaySource : uint8_t {
  RELAY_NOC = 0,     // a network control part
  RELAY_FLEET = 1,   // a fleet management message, in builds that have it
  RELAY_SOURCES
};

// Call from onGroupData() or later in the same receive, once `packet` is known to be
// genuine. `signed_bytes` is what the signature covers, without the signature: the
// same message must always give the same bytes. False: seen before, or over the limit.
bool protectRelay(const mesh::Packet* packet, RelaySource source, const uint8_t* signed_bytes, size_t len);
