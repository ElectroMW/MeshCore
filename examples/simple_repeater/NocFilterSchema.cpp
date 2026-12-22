#include "NocFilterSchema.h"
#include <string.h>
#include <helpers/UTF8Helpers.h>

namespace {
constexpr uint8_t FloodRequests = 0x12;
constexpr uint8_t FloodAdverts = 0x13;
constexpr uint8_t ExtendedDrop = 0xE0;
constexpr uint8_t SpamControl = 0xE1;
constexpr uint8_t Keep = 0xFF;
constexpr uint8_t ClearRule = 0xE2;
constexpr uint8_t PacketDrop = 0xE3;
constexpr uint8_t EntryRelay = 0x0B;
constexpr const char* ChannelAliases[] = {
  "Public", "#test", "#wardriving", "#ping", "#bot", "#testing", "#weather"
};
constexpr size_t AliasCount = sizeof(ChannelAliases) / sizeof(ChannelAliases[0]);

bool fixedRule(uint8_t id) { return id == FloodRequests || id == FloodAdverts; }
bool extendedId(uint8_t id) { return id && id < ExtendedDrop && !fixedRule(id); }

template <size_t N>
bool copyPattern(char (&pattern)[N], const uint8_t* bytes, size_t size) {
  if (!size || size >= N || memchr(bytes, 0, size)) return false;
  memcpy(pattern, bytes, size);
  pattern[size] = 0;
  char reason[PATTERN_ERR_MAX];
  return patternValid(pattern, reason, sizeof(reason));
}

bool decodeRule(uint8_t encoding, const uint8_t* fields, size_t size,
                FilterRule& rule, NocRuleMatch& match) {
  rule = FilterRule{};
  match = NocRuleMatch{};
  rule.enabled = true;
  rule.action = FILTER_ACT_DROP;
  if (fixedRule(encoding)) {
    rule.route_mask = FILTER_ROUTE_FLOOD;
    rule.type_mask = encoding == FloodAdverts ? FILTER_TYPE_ADVERT : FILTER_TYPE_REQ | FILTER_TYPE_ANON_REQ;
    return true;
  }

  const bool packetRule = encoding == PacketDrop;
  rule.type_mask = packetRule ? 0 : FILTER_TYPE_GRP_TXT;
  if (packetRule) rule.route_mask = FILTER_ROUTE_FLOOD;
  uint16_t tags = 0;
  while (size >= 2) {
    const uint8_t tag = fields[0];
    const size_t length = fields[1];
    fields += 2;
    size -= 2;
    if (tag == 0 || tag > EntryRelay || (tags & (1u << tag)) || length > size) return false;
    if (tag != EntryRelay && (packetRule ? (tag < 4 || tag == 7) : tag > 7)) return false;
    tags |= 1u << tag;

    switch (tag) {
      case 1:
        if (!length || length > AliasCount) return false;
        for (size_t i = 0; i < length; ++i) {
          const uint8_t alias = fields[i];
          if (!alias || alias > AliasCount || (rule.chan_mask & (1u << (alias - 1)))) return false;
          rule.chan_mask |= 1u << (alias - 1);
        }
        rule.chan_flags |= FILTER_CHANFLG_MASK_SET;
        break;
      case 2:
        if (!copyPattern(rule.sender, fields, length)) return false;
        break;
      case 3:
        if (!copyPattern(rule.text, fields, length)) return false;
        break;
      case 4:
        if (length != 2) return false;
        rule.throttle = uint16_t(fields[0]) | uint16_t(fields[1]) << 8;
        if (!rule.throttle) return false;
        break;
      case 5:
        if (length != 2 || fields[0] > MAX_PATH_SIZE ||
            (fields[1] != 0xFF && (fields[1] < fields[0] || fields[1] > MAX_PATH_SIZE))) return false;
        rule.hops = {fields[0], fields[1], static_cast<uint8_t>(FILTER_IV_LO_INC |
                    (fields[1] == 0xFF ? FILTER_IV_HI_ANY : FILTER_IV_HI_INC))};
        break;
      case 6:
        if (length != 1) return false;
        rule.chan_hash = fields[0];
        rule.chan_flags |= FILTER_CHANFLG_HASH_SET;
        rule.route_mask = FILTER_ROUTE_FLOOD;
        break;
      case 7:
        if (!length || length >= sizeof(match.channel)) return false;
        for (size_t i = 0; i < length; ++i) {
          if (fields[i] < 0x20 || fields[i] == 0x7F) return false;
        }
        memcpy(match.channel, fields, length);
        if (mesh::validUtf8PrefixLength(match.channel, length) != length) return false;
        rule.chan_flags |= FILTER_CHANFLG_MASK_SET;
        break;
      case 8:
        if (length != 2 || !(fields[0] | fields[1])) return false;
        rule.type_mask = fields[0];
        rule.type_mask_hi = fields[1];
        break;
      case 9: {
        const uint8_t zero[sizeof(match.origin)] = {};
        if (length != sizeof(match.origin) || memcmp(fields, zero, sizeof(zero)) == 0) return false;
        memcpy(match.origin, fields, sizeof(match.origin));
        match.hasOrigin = true;
        break;
      }
      case 10:
        if (length != 0) return false;
        break;
      case EntryRelay:
        if (length < 1 || length > 3) return false;
        memcpy(rule.path.bytes[0], fields, length);
        rule.path.len[0] = length;
        rule.path.count = 1;
        rule.path.pos = FILTER_PATH_FIRST;
        // Require enough on-air bytes to compare the whole prefix.
        rule.hash_size_mask = (0x0Fu << (length - 1)) & 0x0F;
        rule.route_mask = FILTER_ROUTE_FLOOD;
        break;
    }
    size -= length;
    fields += length;
  }

  if (size) return false;
  const uint16_t types = rule.type_mask | uint16_t(rule.type_mask_hi) << 8;
  const bool hash = (rule.chan_flags & FILTER_CHANFLG_HASH_SET) != 0;
  if (packetRule) {
    if (!types || (match.hasOrigin && types != FILTER_TYPE_ADVERT)) return false;
    if (tags & (1u << 10)) {
      if (types != FILTER_TYPE_ADVERT || match.hasOrigin || !rule.throttle) return false;
      match.originThrottleSeconds = rule.throttle;
      rule.throttle = 0;
    }
    return !hash || !(types & ~(FILTER_TYPE_GRP_TXT | FILTER_TYPE_GRP_DATA));
  }
  const bool alias = rule.chan_mask != 0, named = match.channel[0] != 0;
  if ((unsigned)alias + (unsigned)named + (unsigned)hash != 1) return false;
  return hash || rule.sender[0] || rule.text[0] || rule.throttle || rule.hops.flags || rule.path.count;
}

struct Update {
  const uint8_t* fields;
  uint8_t id;
  uint8_t encoding;
  uint8_t size;
  int8_t slot;
};

bool sameRule(const FilterRule& a, const FilterRule& b) {
  return a.type_mask == b.type_mask && a.type_mask_hi == b.type_mask_hi &&
         a.route_mask == b.route_mask && a.chan_flags == b.chan_flags && a.chan_hash == b.chan_hash &&
         a.chan_mask == b.chan_mask && a.throttle == b.throttle &&
         a.hops.lo == b.hops.lo && a.hops.hi == b.hops.hi && a.hops.flags == b.hops.flags &&
         a.hash_size_mask == b.hash_size_mask && a.path.count == b.path.count && a.path.pos == b.path.pos &&
         memcmp(a.path.len, b.path.len, sizeof(a.path.len)) == 0 &&
         memcmp(a.path.bytes, b.path.bytes, sizeof(a.path.bytes)) == 0 &&
         strcmp(a.sender, b.sender) == 0 && strcmp(a.text, b.text) == 0;
}
}  // namespace

void NocFilterSchema::begin() {
  _filter.setRuleOverlay(*this);
}

bool NocFilterSchema::supports(uint8_t schema, uint8_t version) const { return (schema == 1 || schema == 2) && version == 1; }

bool NocFilterSchema::apply(const mesh::noc::Part& part) {
  const uint64_t now = _filter.uptimeMillis(millis());
  const uint64_t expires = now + mesh::noc::LeaseMillis;

  Update updates[MaxRules * 2];
  size_t count = 0, offset = 0;
  const uint8_t* spam = nullptr;
  SpamLease* spamSlot = nullptr;
  FilterRule decoded;
  NocRuleMatch match;
  mesh::noc::TargetBlock block;
  while (part.nextTarget(offset, block)) {
    const uint8_t* bytes = block.rules;
    const uint8_t* end = bytes + block.rulesSize;
    while (bytes < end) {
      const uint8_t encoding = *bytes++;
      if (encoding == SpamControl) {
        if (part.schema != 2 || !_filter.spamFeedEnabled() || spam ||
            end - bytes < 3 || bytes[0] != 2 ||
            (bytes[1] > 2 && bytes[1] != Keep) ||
            (bytes[2] > 100 && bytes[2] != Keep)) return false;
        spam = bytes + 1;
        bytes += 3;
        continue;
      }
      if (count == MaxRules * 2) return false;
      uint8_t id = encoding, fieldCount = 0;
      if (!fixedRule(encoding)) {
        if ((encoding != ExtendedDrop && encoding != PacketDrop && encoding != ClearRule) || bytes == end) return false;
        const uint8_t length = *bytes++;
        if (!length || length > end - bytes) return false;
        id = *bytes++;
        fieldCount = length - 1;
        if (encoding != ClearRule ? !extendedId(id) : (fieldCount || (!fixedRule(id) && !extendedId(id)))) return false;
      }
      if (encoding != ClearRule &&
          (!decodeRule(encoding, bytes, fieldCount, decoded, match) ||
           ((decoded.chan_flags & FILTER_CHANFLG_HASH_SET) && !_filter.nocChannelHashEnabled()))) return false;
      for (size_t i = 0; i < count; ++i) if (updates[i].id == id) return false;
      updates[count++] = {bytes, id, encoding, fieldCount, -1};
      bytes += fieldCount;
    }
  }

  if (spam) {
    for (SpamLease& lease : _spam) {
      if (!lease.active(now)) {
        if (!spamSlot) spamSlot = &lease;
      } else if (memcmp(lease.publisher, part.publisher, sizeof(lease.publisher)) == 0) {
        spamSlot = &lease;
        break;
      }
    }
    if (!spamSlot) return false;
  }

  bool available[MaxRules];
  for (size_t i = 0; i < MaxRules; ++i) {
    const Slot& slot = _slots[i];
    available[i] = slot.expires <= now;
    if (available[i] || slot.schema != part.schema || memcmp(slot.publisher, part.publisher, sizeof(slot.publisher))) continue;
    for (size_t j = 0; j < count; ++j) {
      if (updates[j].id != slot.id) continue;
      updates[j].slot = i;
      available[i] = updates[j].encoding == ClearRule;
      break;
    }
  }
  for (size_t i = 0; i < count; ++i) {
    Update& entry = updates[i];
    if (entry.slot >= 0 || entry.encoding == ClearRule) continue;
    size_t slot = 0;
    while (slot < MaxRules && !available[slot]) ++slot;
    if (slot == MaxRules) return false;
    available[slot] = false;
    entry.slot = slot;
  }

  if (!part.checkpoint()) return false;

  for (size_t i = 0; i < count; ++i) {
    const Update& entry = updates[i];
    if (entry.encoding == ClearRule && entry.slot >= 0) {
      _slots[entry.slot].expires = 0;
      clearAdvertBudgets(entry.slot);
    }
  }
  for (size_t i = 0; i < count; ++i) {
    const Update& entry = updates[i];
    if (entry.encoding == ClearRule) continue;
    Slot& slot = _slots[entry.slot];
    decodeRule(entry.encoding, entry.fields, entry.size, decoded, match);
    if (slot.expires <= now || !sameRule(slot.rule, decoded) ||
        strcmp(slot.match.channel, match.channel) != 0 ||
        slot.match.hasOrigin != match.hasOrigin ||
        slot.match.originThrottleSeconds != match.originThrottleSeconds ||
        memcmp(slot.match.origin, match.origin, sizeof(match.origin)) != 0) {
      clearAdvertBudgets(entry.slot);
      slot.rule = decoded;
      slot.match = match;
    }
    memcpy(slot.publisher, part.publisher, sizeof(slot.publisher));
    slot.schema = part.schema;
    slot.id = entry.id;
    slot.expires = expires;
  }
  if (spamSlot) {
    if (!spamSlot->active(now)) *spamSlot = SpamLease{};
    memcpy(spamSlot->publisher, part.publisher, sizeof(spamSlot->publisher));
    if (spam[0] != Keep) {
      spamSlot->mode.value = spam[0];
      spamSlot->mode.expires = spam[0] ? expires : 0;
    }
    if (spam[1] != Keep) {
      spamSlot->threshold.value = spam[1];
      spamSlot->threshold.expires = spam[1] ? expires : 0;
    }
  }
  updateExpiry(now);
  return true;
}

void NocFilterSchema::updateExpiry(uint64_t now) {
  _nextExpiry = UINT64_MAX;
  _ruleCount = 0;
  for (size_t i = 0; i < MaxRules; ++i) {
    Slot& slot = _slots[i];
    if (slot.expires && slot.expires <= now) {
      clearAdvertBudgets(i);
      slot.expires = 0;
    }
    if (slot.expires) {
      if (slot.expires < _nextExpiry) _nextExpiry = slot.expires;
      _ruleCount = i + 1;
    }
  }
}

int NocFilterSchema::ruleCount(uint64_t now) {
  if (now >= _nextExpiry) updateExpiry(now);
  return _ruleCount;
}

FilterRule* NocFilterSchema::ruleAt(int index) {
  return _slots[index].expires ? &_slots[index].rule : nullptr;
}

bool NocFilterSchema::matchesVerifiedOrigin(int index, const uint8_t* advertKey) const {
  const Slot& slot = _slots[index];
  if ((slot.rule.chan_flags & FILTER_CHANFLG_HASH_SET) && !_filter.nocChannelHashEnabled()) return false;
  if (slot.match.originThrottleSeconds && !advertKey) return false;
  return !slot.match.hasOrigin ||
         (advertKey && memcmp(slot.match.origin, advertKey, sizeof(slot.match.origin)) == 0);
}

void NocFilterSchema::clearAdvertBudgets(size_t slot) {
  for (AdvertBudget& entry : _advertBudgets) {
    if (entry.until && entry.slot == slot) entry.until = 0;
  }
}

bool NocFilterSchema::admitsAdvert(int index, const uint8_t* advertKey, uint64_t now) {
  const auto seconds = _slots[index].match.originThrottleSeconds;
  if (!seconds) return false;
  AdvertBudget* available = nullptr;
  for (AdvertBudget& entry : _advertBudgets) {
    if (entry.until <= now) {
      if (!available) available = &entry;
    } else if (entry.slot == index && memcmp(entry.key, advertKey, sizeof(entry.key)) == 0) {
      return false;
    }
  }
  if (!available) return false;
  memcpy(available->key, advertKey, sizeof(available->key));
  available->slot = index;
  available->until = now + uint64_t(seconds) * 1000;
  return true;
}

bool NocFilterSchema::matchesChannel(int index, const mesh::GroupChannel& channel) {
  const Slot& slot = _slots[index];
  if (slot.match.channel[0]) {
    const auto* local = _filter.findChannel(slot.match.channel);
    return local && memcmp(local->secret, channel.secret, sizeof(channel.secret)) == 0;
  }

  const uint32_t aliases = slot.rule.chan_mask;
  for (size_t i = 0; i < AliasCount; ++i) {
    if (!(aliases & (1u << i))) continue;
    const FilterChannel* local = _filter.findChannel(ChannelAliases[i]);
    if (local && memcmp(local->secret, channel.secret, sizeof(channel.secret)) == 0) return true;
  }
  return false;
}

void NocFilterSchema::applySpamPolicy(uint64_t now, uint8_t& mode, uint8_t& threshold) const {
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

void NocFilterSchema::clearSpamPolicy() {
  for (SpamLease& lease : _spam) lease = SpamLease{};
}

void NocFilterSchema::publisherRemoved(const uint8_t* publisher) {
  for (SpamLease& lease : _spam) {
    if ((lease.mode.expires || lease.threshold.expires) &&
        memcmp(lease.publisher, publisher, sizeof(lease.publisher)) == 0) lease = SpamLease{};
  }
  for (size_t i = 0; i < MaxRules; ++i) {
    Slot& slot = _slots[i];
    if (slot.expires && memcmp(slot.publisher, publisher, sizeof(slot.publisher)) == 0) {
      clearAdvertBudgets(i);
      slot.expires = 0;
    }
  }
  updateExpiry(_filter.uptimeMillis(millis()));
}
