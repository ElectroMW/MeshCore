#include "NocFilterLink.h"

// In a build with the packet filter, its adapter defines these (NocFilterSchema.cpp, on
// noc_schema1). Without one, there is no host: the feed is still relayed and no rule applies.
#if !NOC_HAS_FILTER

NocFeedRules* nocFilterAttach() { return nullptr; }
void nocFilterSetChannelHash(bool) {}

#endif
