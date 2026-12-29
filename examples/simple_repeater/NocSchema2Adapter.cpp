#include "NocFilterLink.h"
#if NOC_HAS_FILTER   // the adapter is written in the packet filter's own types
#include "PacketFilter.h"
#ifdef FILTER_EXT_PEER   // Dale's filtering is merged in
#include "NocSchema2Adapter.h"
#include <string.h>

namespace {
constexpr uint8_t SpamControl = 0xE1;
constexpr uint8_t Keep = 0xFF;   // in a spam setting: leave this half as it is
}  // namespace

uint32_t NocSchema2Adapter::kinds() const {
  return NocSchema1Adapter::kinds() | 1u << NK_NODE_LIST_NATIVE | 1u << NK_LOOKALIKE_NAME |
         1u << NK_SPAM_POLICY | 1u << NK_SCHEMA2;
}

NocHost::Field NocSchema2Adapter::hostField(uint8_t slot, uint8_t tag, const uint8_t* fields, size_t length) {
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
      return NocSchema1Adapter::hostField(slot, tag, fields, length);
  }
}

bool NocSchema2Adapter::sameRule(const FilterRule& a, const FilterRule& b) const {
  if (a.ext != b.ext || a.peer_n != b.peer_n || memcmp(a.peer, b.peer, sizeof(a.peer))) return false;
  return NocSchema1Adapter::sameRule(a, b);
}

NocHost::Field NocSchema2Adapter::hostRecord(uint8_t encoding, const uint8_t* publisher, const uint8_t* value,
                                             size_t len, bool commit) {
  if (encoding != SpamControl || len != 2) return Field::NotMine;
  if (!commit) {
    _spamSlot = nullptr;
    if ((value[0] > 2 && value[0] != Keep) || (value[1] > 100 && value[1] != Keep)) return Field::Invalid;
    // With the spam feed off, only this record is left out, not the rest of the part.
    if (!_filter.spamFeedEnabled()) return Field::Skip;
    _spamNow = uptimeMillis();
    for (SpamLease& lease : _spam) {
      if (!lease.active(_spamNow)) {
        if (!_spamSlot) _spamSlot = &lease;
      } else if (memcmp(lease.publisher, publisher, sizeof(lease.publisher)) == 0) {
        _spamSlot = &lease;
        break;
      }
    }
    return _spamSlot ? Field::Accept : Field::Invalid;
  }
  if (!_spamSlot) return Field::Invalid;
  const uint64_t now = _spamNow, expires = now + mesh::noc::LeaseMillis;
  SpamLease& lease = *_spamSlot;
  _spamSlot = nullptr;
  if (!lease.active(now)) lease = SpamLease{};
  memcpy(lease.publisher, publisher, sizeof(lease.publisher));
  if (value[0] != Keep) {
    lease.mode.value = value[0];
    lease.mode.expires = value[0] ? expires : 0;
  }
  if (value[1] != Keep) {
    lease.threshold.value = value[1];
    lease.threshold.expires = value[1] ? expires : 0;
  }
  return Field::Accept;
}

void NocSchema2Adapter::hostPublisherRemoved(const uint8_t* publisher) {
  for (SpamLease& lease : _spam) {
    if ((lease.mode.expires || lease.threshold.expires) &&
        memcmp(lease.publisher, publisher, sizeof(lease.publisher)) == 0) lease = SpamLease{};
  }
}

void NocSchema2Adapter::applySpamPolicy(uint64_t now, uint8_t& mode, uint8_t& threshold) const {
  const uint8_t localMode = mode, localThreshold = threshold;
  for (const SpamLease& lease : _spam) {
    const uint8_t requestedMode = lease.mode.active(now);
    const uint8_t requestedThreshold = lease.threshold.active(now);
    if (!requestedMode && !requestedThreshold) continue;
    const uint8_t candidateMode = requestedMode ? requestedMode : localMode;
    const uint8_t candidateThreshold = requestedThreshold ? requestedThreshold : localThreshold;
    if (candidateMode > mode) {
      mode = candidateMode;
      threshold = candidateThreshold;
    } else if (candidateMode == mode && candidateThreshold < threshold) {
      threshold = candidateThreshold;
    }
  }
}

void NocSchema2Adapter::clearSpamPolicy() {
  for (SpamLease& lease : _spam) lease = SpamLease{};
}
#endif  // FILTER_EXT_PEER
#endif  // NOC_HAS_FILTER
