#pragma once

#include "NocFeedRules.h"
#include <Mesh.h>

// Joins the NOC feed to the packet filter in a build that has both, and does nothing
// in a build without the filter. It looks for the filter's own header, so merging the
// two branches is all it takes.
#if defined(NOC_WITHOUT_FILTER)   // for the unit tests of a build without the filter
  #define NOC_HAS_FILTER 0
#elif __has_include("FilterFeature.h")
  #define NOC_HAS_FILTER 1
#elif __has_include("PacketFilter.h")
  // Without this, the repeater would quietly ignore every feed rule.
  #error "This build has a packet filter but no FilterFeature.h, so the NOC can't use it"
#else
  #define NOC_HAS_FILTER 0
#endif

// Attaches feed rules to the repeater's filter. Null if there's no filter.
NocFeedRules* nocFilterAttach();
// Does the owner let the feed set the spam scorer (`filter spam feed on`)?
bool nocFilterSpamFeed();
// Passes on the owner's `noc chanhash` setting.
void nocFilterSetChannelHash(bool on);
// This packet holds a fresh, signed part from a trusted publisher. Feed rules and the
// forwarding pause let it through. The filter forgets it before and after each packet.
void nocFilterAllowPart(const mesh::Packet* packet);
