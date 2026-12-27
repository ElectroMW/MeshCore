#include "NocFilterLink.h"

#if NOC_HAS_FILTER
#include "FilterFeature.h"
#include "NocFilterSchema.h"

NocFeedRules* nocFilterAttach() {
  static NocFilterSchema schema(filterRules());
  schema.begin();
  return &schema;
}
bool nocFilterSpamFeed() { return filterRules().spamFeedEnabled(); }
void nocFilterSetChannelHash(bool on) { filterRules().setNocChannelHashEnabled(on); }
void nocFilterAllowPart(const mesh::Packet* packet) { filterRules().allowAuthenticatedManagementForward(packet); }

#else

NocFeedRules* nocFilterAttach() { return nullptr; }
bool nocFilterSpamFeed() { return false; }
void nocFilterSetChannelHash(bool) {}
void nocFilterAllowPart(const mesh::Packet*) {}

#endif
