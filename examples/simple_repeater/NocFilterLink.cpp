#include "NocFilterLink.h"

#if NOC_HAS_FILTER
#include "FilterFeature.h"
#include "NocFilterSchema.h"

NocFeedRules* nocFilterAttach() {
  static NocFilterSchema schema(filterRules());
  schema.begin();
  return &schema;
}
void nocFilterSetChannelHash(bool on) { filterRules().setNocChannelHashEnabled(on); }
void nocFilterAllowPart(const mesh::Packet* packet) { filterRules().allowAuthenticatedManagementForward(packet); }

#else

NocFeedRules* nocFilterAttach() { return nullptr; }
void nocFilterSetChannelHash(bool) {}
void nocFilterAllowPart(const mesh::Packet*) {}

#endif
