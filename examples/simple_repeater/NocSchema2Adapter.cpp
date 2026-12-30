#include "NocFilterLink.h"
#if NOC_HAS_FILTER   // the adapter is written in the packet filter's own types
#include "PacketFilter.h"
#include "NocSchema2Adapter.h"
#include "RelayProtection.h"
#include <string.h>

uint32_t NocSchema2Adapter::kinds() const {
  return NocSchema1Adapter::kinds() | 1u << NK_CHAN_UNSTORED | 1u << NK_UNFAMILIAR |
         1u << NK_PATTERN_NOCASE /* in full: 9b's case=any */ | 1u << NK_NODE_LIST_NATIVE |
         1u << NK_LOOKALIKE_NAME | 1u << NK_SPAM_POLICY | 1u << NK_SCHEMA2;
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
    case 0x15:
      return Field::NotMine;   // the core runs it, asking unfamiliarName()
    default:
      return NocSchema1Adapter::hostField(tag, fields, length);
  }
}

// Schema 1's checks, less the two it makes only because Jason's filter can't do more:
// - 1E on 02/03 sets 9b's case=any on the rule instead of expanding letters, so classes and long
//   patterns are fine. As on the command line, a pattern under it is written in lowercase
//   (one with a capital could never match): otherwise the rule is left out;
// - a # channel the owner hasn't added is read by its derived key (extraKey), so a let-through
//   there is accepted, and it needs no watching: the key stays if the owner removes the channel.
bool NocSchema2Adapter::hostFinish(const NocRuleMatch& match) {
  NocRuleMatch schema1 = match;
  schema1.ignoreCaps = 0;
  if (schema1.hasName && schema1.data[0] == '#') schema1.hasName = 0;
  if (!NocSchema1Adapter::hostFinish(schema1)) return false;
  FilterRule& rule = trial();
  if (match.ignoreCaps && (rule.sender[0] || rule.text[0])) {
    if (!patternLowercase(rule.sender) || !patternLowercase(rule.text)) return false;
    rule.match_flags |= FILTER_MATCH_NOCASE;
  }
  return true;
}

bool NocSchema2Adapter::sameRule(const FilterRule& a, const FilterRule& b) const {
  if (a.ext != b.ext || a.peer_n != b.peer_n || memcmp(a.peer, b.peer, sizeof(a.peer)) ||
      a.match_flags != b.match_flags) return false;
  return NocSchema1Adapter::sameRule(a, b);
}

// As Schema 1's, from the first stored channel core didn't try for the packet being received.
int NocSchema2Adapter::storedKeys(uint8_t tag, mesh::GroupChannel out[], int max, int from) const {
  int n = 0;
  for (int i = _filter.firstUntriedChannel(); i < _filter.getNumChannels() && n < max; ++i) {
    const FilterChannel& stored = *_filter.getChannel(i);
    if (!stored.name[0] || stored.hash != tag) continue;
    if (from > 0) {
      --from;
      continue;
    }
    memset(&out[n], 0, sizeof(out[n]));
    memcpy(out[n].secret, stored.secret, sizeof(out[n].secret) < sizeof(stored.secret) ? sizeof(out[n].secret) : sizeof(stored.secret));
    out[n].hash[0] = stored.hash;
    ++n;
  }
  return n;
}

// A current part's relay is protected from Dale's filtering: airtime control, the flow guard and
// request limits leave it alone, and the spam scorer doesn't score it (relay_protection).
void NocSchema2Adapter::passVerified(const mesh::Packet* packet, const NocCheckedPart& part) {
  NocSchema1Adapter::passVerified(packet, part);
  if (part.current) protectRelay(packet, RELAY_NOC, part.signedBytes, part.len);
}
#endif  // NOC_HAS_FILTER
