// The NOC's host for Jason's packet filter, as the build's one host. The rules are in NocRules.cpp
// (the core) and NocSchema1Adapter.cpp (the adapter); NocFilterSchema.h joins the two.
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
// The core keeps the setting and applies it itself.
void nocFilterSetChannelHash(bool on) { schema().setChannelHash(on); }

#endif  // NOC_HAS_FILTER
