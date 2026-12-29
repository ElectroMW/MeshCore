#include "NocFilterLink.h"
#if NOC_HAS_FILTER   // the adapter is written in the packet filter's own types
#include "PacketFilter.h"
#ifdef FILTER_EXT_PEER   // Dale's filtering is merged in
#include "NocSchema2Adapter.h"
#include "RelayProtection.h"
#include <string.h>

uint32_t NocSchema2Adapter::kinds() const {
  return NocSchema1Adapter::kinds() | 1u << NK_NODE_LIST_NATIVE | 1u << NK_LOOKALIKE_NAME |
         1u << NK_SPAM_POLICY | 1u << NK_SCHEMA2;
}

NocHost::Field NocSchema2Adapter::hostField(uint8_t tag, const uint8_t* fields, size_t length) {
  FilterRule& rule = trial();
  switch (tag) {
    case 0x12: {
      char name[32];
      if (!NocRules::wireText(name, sizeof(name), fields, length)) return Field::Skip;
      const size_t folded = SpamScorer::fold(name, length, rule.sender);
      if (!folded) return Field::Skip;
      rule.sender[folded] = 0;
      rule.ext |= FILTER_EXT_SRCNAME;
      return Field::Accept;
    }
    case 0x13: {
      if (length < 3 || !fields[0] || fields[0] > 3) return Field::Skip;
      size_t i = 1;
      uint8_t count = 0;
      while (i < length) {
        const uint8_t n = fields[i++];
        if (count == 8 || !n || n > 4 || n > length - i) return Field::Skip;
        rule.peer[count][0] = n;
        memcpy(rule.peer[count] + 1, fields + i, n);
        ++count;
        i += n;
      }
      rule.peer_n = count;
      rule.ext |= (fields[0] & 1 ? FILTER_EXT_SRC : 0) | (fields[0] & 2 ? FILTER_EXT_DST : 0);
      return Field::Accept;
    }
    default:
      return NocSchema1Adapter::hostField(tag, fields, length);
  }
}

bool NocSchema2Adapter::sameRule(const FilterRule& a, const FilterRule& b) const {
  if (a.ext != b.ext || a.peer_n != b.peer_n || memcmp(a.peer, b.peer, sizeof(a.peer))) return false;
  return NocSchema1Adapter::sameRule(a, b);
}

// A current part's relay is protected from Dale's filtering, after the forwarding pause has had
// its say about a fresh one.
void NocSchema2Adapter::passVerified(const mesh::Packet* packet, const NocCheckedPart& part) {
  NocSchema1Adapter::passVerified(packet, part);
  if (part.current) protectRelay(packet, RELAY_NOC, part.signedBytes, part.len);
}
#endif  // FILTER_EXT_PEER
#endif  // NOC_HAS_FILTER
