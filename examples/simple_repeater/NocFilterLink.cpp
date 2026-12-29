#include "NocFilterLink.h"

#if NOC_HAS_FILTER
#include "FilterFeature.h"
#include "NocFilterSchema.h"

namespace {
NocFilterSchema& schema() {
  static NocFilterSchema schema(filterRules());
  return schema;
}
}  // namespace

NocFeedRules* nocFilterAttach() {
  schema().begin();
  return &schema();
}
NocHost* nocHost() { return &schema().adapter(); }
// Does the owner let the feed set the spam scorer (`filter spam feed on`)? Asked of the host.
bool nocFilterSpamFeed() { return schema().adapter().spamFeedAllowed(); }
// The core keeps the setting and passes it on to the host.
void nocFilterSetChannelHash(bool on) { schema().setChannelHash(on); }
// The core lets it through every feed rule, and the host's forwarding pause too.
void nocFilterAllowPart(const mesh::Packet* packet) { schema().partVerified(packet); }

#else

NocFeedRules* nocFilterAttach() { return nullptr; }
bool nocFilterSpamFeed() { return false; }
void nocFilterSetChannelHash(bool) {}
void nocFilterAllowPart(const mesh::Packet*) {}

#endif
