#include "NocFilterLink.h"
#if NOC_HAS_FILTER   // the adapter is written in the packet filter's own types
#include "NocSchema1Adapter.h"
#include <string.h>

namespace {
constexpr uint8_t FloodRequests = 0x12;
constexpr uint8_t FloodAdverts = 0x13;
constexpr uint8_t PacketDrop = 0xE3;
constexpr uint8_t EntryRelay = 0x0B;

template <size_t N>
bool copyPattern(char (&pattern)[N], const uint8_t* bytes, size_t size) {
  if (!size || size >= N || memchr(bytes, 0, size)) return false;
  memcpy(pattern, bytes, size);
  pattern[size] = 0;
  char reason[PATTERN_ERR_MAX];
  return patternValid(pattern, reason, sizeof(reason));
}

// The core's view of the packet the filter is checking, with the filter's own cached hash.
class HashView final : public NocPacketHash {
  PacketHashCache& _cache;
public:
  explicit HashView(PacketHashCache& cache) : _cache(cache) {}
  const mesh::Packet& packet() const override { return _cache.packet(); }
  const uint8_t* hash() override { return _cache.get(); }
};
}  // namespace

uint32_t NocSchema1Adapter::kinds() const {
  constexpr uint32_t Kinds = 1u << NK_TYPES | 1u << NK_ROUTE_FLOOD | 1u << NK_ROUTE_DIRECT | 1u << NK_HOPS |
                             1u << NK_LEN | 1u << NK_CHAN_TAG | 1u << NK_CHAN_STORED | 1u << NK_CHAN_UNSTORED |
                             1u << NK_SENDER_PATTERN | 1u << NK_TEXT_PATTERN | 1u << NK_FIRST_REPEATER |
                             1u << NK_THROTTLE | 1u << NK_LET_THROUGH | 1u << NK_UNFAMILIAR;
  return Kinds;
}

// Jason's FilterRule holds these fields. Tag 0 starts a rule.
NocHost::Field NocSchema1Adapter::hostField(uint8_t, uint8_t tag, const uint8_t* fields, size_t length) {
  FilterRule& rule = _trial;
  switch (tag) {
    case 0: {
      const uint8_t encoding = fields[0];
      rule = FilterRule{};
      rule.enabled = true;
      rule.action = FILTER_ACT_DROP;
      _encoding = encoding;
      _minimumWidth = 0;
      if (encoding == FloodRequests || encoding == FloodAdverts) {
        rule.route_mask = FILTER_ROUTE_FLOOD;
        rule.type_mask = encoding == FloodAdverts ? FILTER_TYPE_ADVERT : FILTER_TYPE_REQ | FILTER_TYPE_ANON_REQ;
        return Field::Accept;
      }
      const bool packetRule = encoding == PacketDrop;
      rule.type_mask = packetRule ? 0 : FILTER_TYPE_GRP_TXT;
      if (packetRule) rule.route_mask = FILTER_ROUTE_FLOOD;
      return Field::Accept;
    }
    case 2:
      return copyPattern(rule.sender, fields, length) ? Field::Accept : Field::Skip;
    case 3:
      return copyPattern(rule.text, fields, length) ? Field::Accept : Field::Skip;
    case 4:
      if (length != 2) return Field::Skip;
      rule.throttle = uint16_t(fields[0]) | uint16_t(fields[1]) << 8;
      return rule.throttle ? Field::Accept : Field::Skip;
    case 5:
      if (length != 2 || fields[0] > MAX_PATH_SIZE ||
          (fields[1] != 0xFF && (fields[1] < fields[0] || fields[1] > MAX_PATH_SIZE))) return Field::Skip;
      rule.hops = {fields[0], fields[1], static_cast<uint8_t>(FILTER_IV_LO_INC |
                  (fields[1] == 0xFF ? FILTER_IV_HI_ANY : FILTER_IV_HI_INC))};
      return Field::Accept;
    case 6:
      if (length != 1) return Field::Skip;
      rule.chan_hash = fields[0];
      rule.chan_flags |= FILTER_CHANFLG_HASH_SET;
      rule.route_mask = FILTER_ROUTE_FLOOD;
      return Field::Accept;
    case 7:
      // The core matches the name. The owner can't store a name over 15 bytes, so it has to be
      // one whose key can be worked out.
      return length >= FILTER_CHAN_NAME_LEN && fields[0] != '#' ? Field::Skip : Field::NotMine;
    case 8:
      if (length != 2 || !(fields[0] | fields[1])) return Field::Skip;
      rule.type_mask = fields[0];
      rule.type_mask_hi = fields[1];
      return Field::Accept;
    case EntryRelay:
      if (length < 1 || length > 3) return Field::Skip;
      memcpy(rule.path.bytes[0], fields, length);
      rule.path.len[0] = length;
      rule.path.count = 1;
      rule.path.pos = FILTER_PATH_FIRST;
      _minimumWidth = length;
      rule.route_mask = FILTER_ROUTE_FLOOD;
      return Field::Accept;
    case 0x0C:
      if (length != 1 || fields[0] > 1) return Field::Skip;
      if (fields[0] == 1) rule.action = FILTER_ACT_FORWARD;
      return Field::Accept;
    case 0x0E: {
      if (length < 3 || (fields[0] & ~0x03)) return Field::Skip;
      rule.path.pos = fields[0];
      size_t i = 1;
      while (i < length) {
        const uint8_t n = fields[i++];
        if (rule.path.count == FILTER_PATH_HASH_SLOTS || !n || n > 3 || n > length - i) return Field::Skip;
        const uint8_t entry = rule.path.count++;
        rule.path.len[entry] = n;
        memcpy(rule.path.bytes[entry], fields + i, n);
        if (_minimumWidth < n) _minimumWidth = n;
        i += n;
      }
      rule.route_mask = FILTER_ROUTE_FLOOD;
      return Field::Accept;
    }
    case 0x0F:
      if (length != 2 || fields[1] < fields[0]) return Field::Skip;
      rule.len = {fields[0], fields[1], static_cast<uint8_t>(FILTER_IV_LO_INC |
                  (fields[1] == 0xFF ? FILTER_IV_HI_ANY : FILTER_IV_HI_INC))};
      return Field::Accept;
    case 0x10:
      if (!NocRules::wireText(rule.regions, sizeof(rule.regions), fields, length) || fields[0] == ',' ||
          fields[length - 1] == ',' || strstr(rule.regions, ",,")) return Field::Skip;
      return Field::Accept;
    case 0x11:
      if (length != 1 || !fields[0] || (fields[0] & ~0x07)) return Field::Skip;
      rule.hash_size_mask = fields[0];
      rule.route_mask = FILTER_ROUTE_FLOOD;
      return Field::Accept;
    default:
      return Field::NotMine;
  }
}

bool NocSchema1Adapter::hostFinish(uint8_t, const NocRuleMatch& match) {
  if (_encoding == FloodRequests || _encoding == FloodAdverts) return true;
  FilterRule& rule = _trial;
  if (match.route) rule.route_mask = match.route;
  // The core slows these with an allowance (04 with 1B, 1C or 1D) or by origin (0A) instead.
  if (match.slowSeconds || match.originThrottleSeconds) rule.throttle = 0;
  if (_minimumWidth) {
    // Never let the local path matcher compare only part of a wire prefix.
    const uint8_t wideEnough = (0x0Fu << (_minimumWidth - 1)) & 0x0F;
    rule.hash_size_mask = rule.hash_size_mask ? rule.hash_size_mask & wideEnough : wideEnough;
    if (!rule.hash_size_mask) return false;
  }
  return true;
}

bool NocSchema1Adapter::sameRule(const FilterRule& a, const FilterRule& b) const {
  return a.action == b.action && a.len.lo == b.len.lo && a.len.hi == b.len.hi && a.len.flags == b.len.flags &&
         strcmp(a.regions, b.regions) == 0 && a.type_mask == b.type_mask && a.type_mask_hi == b.type_mask_hi &&
         a.route_mask == b.route_mask && a.chan_flags == b.chan_flags && a.chan_hash == b.chan_hash &&
         a.chan_mask == b.chan_mask && a.throttle == b.throttle &&
         a.hops.lo == b.hops.lo && a.hops.hi == b.hops.hi && a.hops.flags == b.hops.flags &&
         a.hash_size_mask == b.hash_size_mask && a.path.count == b.path.count && a.path.pos == b.path.pos &&
         memcmp(a.path.len, b.path.len, sizeof(a.path.len)) == 0 &&
         memcmp(a.path.bytes, b.path.bytes, sizeof(a.path.bytes)) == 0 &&
         strcmp(a.sender, b.sender) == 0 && strcmp(a.text, b.text) == 0;
}

bool NocSchema1Adapter::hostInstall(uint8_t slot, bool fresh) {
  if (slot >= NocRules::MaxRules) return fresh;
  if (!fresh && sameRule(_rules[slot], _trial)) return false;   // its counts and throttle go on
  _rules[slot] = _trial;
  return true;
}

bool NocSchema1Adapter::storedChannelByName(const char* name, mesh::GroupChannel& out) const {
  const FilterChannel* stored = _filter.findChannel(name);
  if (!stored) return false;
  memset(&out, 0, sizeof(out));
  memcpy(out.secret, stored->secret, sizeof(out.secret) < sizeof(stored->secret) ? sizeof(out.secret) : sizeof(stored->secret));
  out.hash[0] = stored->hash;
  return true;
}

int NocSchema1Adapter::storedKeys(uint8_t tag, mesh::GroupChannel out[], int max, int from) const {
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

int NocSchema1Adapter::count(uint64_t now) {
  _exempt = 0;   // a new pass: no let-through has matched yet
  return _core.ruleCount(now);
}

// Everything the filter knows of the rule fits. The let-through state is this pass's only, so a
// later packet, even in the same buffer, starts without it.
bool NocSchema1Adapter::alsoMatches(int index, PacketHashCache& hash, const FilterMessage* msg, uint64_t now) {
  const uint16_t publisher = _core.publisherBit(index);
  if (_exempt & publisher) return false;   // its publisher let this packet through
  // Only a trusted management signature can exempt this exact packet from feed rules.
  if (_filter.isVerifiedManagement(&hash.packet())) return false;
  HashView view(hash);
  const uint8_t slot = _core.slotAt(index);
  switch (_core.check(slot, view, msg ? msg->sender : nullptr, msg ? msg->text : nullptr,
                      msg ? msg->channel : nullptr, now)) {
    case NocVerdict::Match:
      return true;
    case NocVerdict::LetThrough:
      // A feed let-through exempts only its own publisher's later rules. The owner's stay in force.
      _exempt |= publisher;
      _core.letThroughHit(slot);
      return false;
    default:
      return false;
  }
}
#endif  // NOC_HAS_FILTER
