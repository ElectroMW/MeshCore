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

#else

NocFeedRules* nocFilterAttach() { return nullptr; }
void nocFilterSetChannelHash(bool) {}

#endif
