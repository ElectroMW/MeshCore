#include "NocFilterLink.h"
#if NOC_HAS_FILTER   // the rules are written in the packet filter's own types
#include "NocFilterSchema.h"
#include "CliUtil.h"
#include "KeyedChannel.h"
#include "CpuProfile.h"
#include <string.h>
#include <SHA256.h>
#include <helpers/UTF8Helpers.h>

namespace {
// Several rule fields as one mask.
constexpr uint32_t these() { return 0; }
template <typename... Rest>
constexpr uint32_t these(uint8_t field, Rest... rest) { return uint32_t(1) << field | these(rest...); }

constexpr uint8_t FloodRequests = 0x12;
constexpr uint8_t FloodAdverts = 0x13;
constexpr uint8_t ExtendedDrop = 0xE0;
constexpr uint8_t SpamControl = 0xE1;   // schema 02 only
constexpr uint8_t Keep = 0xFF;          // in a spam setting: leave this half as it is
constexpr uint8_t ClearRule = 0xE2;
constexpr uint8_t PacketDrop = 0xE3;
constexpr uint8_t EntryRelay = 0x0B;
constexpr uint8_t ShadowFresh = 0x15;
constexpr uint8_t LiteralText = 0x16;
constexpr uint8_t ExactNames = 0x17;
constexpr uint8_t RenewOnDrop = 0x18;
constexpr uint8_t RepeatedBlock = 0x19;
constexpr uint8_t Unreadable = 0x1A;
constexpr uint8_t Allowance = 0x1B;
constexpr uint8_t Route = 0x1C;
constexpr uint8_t CountOnly = 0x1D;
constexpr uint8_t LastField = CountOnly;
constexpr uint32_t LeaseUnitMillis = 15 * 60 * 1000;
constexpr size_t MaxUpdates =
    (mesh::noc::MaxPayloadSize - mesh::noc::SignatureSize - mesh::noc::HeaderSize) / 3 + 2;

enum class Decode { Invalid, Skip, Apply };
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

template <size_t N>
bool wireText(char (&out)[N], const uint8_t* bytes, size_t size) {
  if (!size || size >= N) return false;
  for (size_t i = 0; i < size; ++i) if (bytes[i] < 0x20 || bytes[i] == 0x7F) return false;
  memcpy(out, bytes, size);
  out[size] = 0;
  return mesh::validUtf8PrefixLength(out, size) == size;
}

// A display name on the wire: no control characters, valid UTF-8 (the same rule as tag 12).
bool wireName(const uint8_t* bytes, size_t size) {
  char name[32];
  return size < sizeof(name) && wireText(name, bytes, size);
}

// The key of a public # channel, worked out from its name as `filter chan add #name`
// does: from its exact bytes. That includes names the owner's store won't take, which are
// longer or have a comma, '=' or quote in them. False for any other name: a private
// channel's key can't come from its name.
bool hashtagKey(const char* name, uint8_t* key, uint8_t& tag) {
  memset(key, 0, CIPHER_KEY_SIZE);
  if (name[0] != '#' || !name[1]) return false;
  deriveChannelKey(name, key, &tag);
  return true;
}

// Field 1A: [1], then up to four # names, each after its length, 64 bytes at most. Their keys
// are worked out once, here.
bool readSpared(const uint8_t* fields, size_t length, NocRuleMatch& match) {
  if (!length || length > 64 || fields[0] != 1) return false;
  match.unreadable = true;
  for (size_t at = 1; at < length;) {
    const uint8_t n = fields[at++];
    char name[NocRuleMatch::MaxName + 1];
    if (match.spared == sizeof(match.sparedTags) || n > length - at || !wireText(name, fields + at, n)) return false;
    at += n;
    uint8_t* key = match.data + match.spared * CIPHER_KEY_SIZE;
    if (!hashtagKey(name, key, match.sparedTags[match.spared])) return false;
    for (uint8_t i = 0; i < match.spared; ++i) {   // the same name twice
      if (memcmp(match.data + i * CIPHER_KEY_SIZE, key, CIPHER_KEY_SIZE) == 0) return false;
    }
    match.spared++;
  }
  return true;
}

// Invalid: the bytes can't be told apart, so the whole part is refused. Skip: this build
// doesn't accept the rule, which is left out while the rest of the part applies.
Decode decodeRule(uint8_t encoding, const uint8_t* fields, size_t size,
                FilterRule& rule, NocRuleMatch& match) {
  rule = FilterRule{};
  match = NocRuleMatch{};
  rule.enabled = true;
  rule.action = FILTER_ACT_DROP;
  if (fixedRule(encoding)) {
    rule.route_mask = FILTER_ROUTE_FLOOD;
    rule.type_mask = encoding == FloodAdverts ? FILTER_TYPE_ADVERT : FILTER_TYPE_REQ | FILTER_TYPE_ANON_REQ;
    return Decode::Apply;
  }

  const bool packetRule = encoding == PacketDrop;
  rule.type_mask = packetRule ? 0 : FILTER_TYPE_GRP_TXT;
  if (packetRule) rule.route_mask = FILTER_ROUTE_FLOOD;
  uint32_t seen[8] = {};
  for (size_t at = 0; at < size;) {
    if (size - at < 2) return Decode::Invalid;
    const uint8_t tag = fields[at];
    const uint32_t bit = uint32_t(1) << (tag % 32);
    if (!tag || (seen[tag / 32] & bit) || fields[at + 1] > size - at - 2) return Decode::Invalid;
    seen[tag / 32] |= bit;
    at += 2 + fields[at + 1];
  }

  // The fields can be told apart. Whatever this build doesn't accept in them leaves out
  // the whole rule, never one field: a rule that lost a field would match more than was signed.
  uint8_t minimumWidth = 0;
  while (size) {
    const uint8_t tag = fields[0];
    const size_t length = fields[1];
    fields += 2;
    size -= 2;
    if (packetRule && (tag < 4 || tag == 7 || tag == 0x12 || (tag >= ShadowFresh && tag <= ExactNames))) return Decode::Skip;
    if (!packetRule && ((tag >= 8 && tag <= 10) || tag == 0x13 || tag == Route)) return Decode::Skip;

    switch (tag) {
      case 1:
        if (!length || length > AliasCount) return Decode::Skip;
        for (size_t i = 0; i < length; ++i) {
          const uint8_t alias = fields[i];
          if (!alias || alias > AliasCount || (rule.chan_mask & (1u << (alias - 1)))) return Decode::Skip;
          rule.chan_mask |= 1u << (alias - 1);
        }
        rule.chan_flags |= FILTER_CHANFLG_MASK_SET;
        break;
      case 2:
        if (!copyPattern(rule.sender, fields, length)) return Decode::Skip;
        break;
      case 3:
        if (!copyPattern(rule.text, fields, length)) return Decode::Skip;
        break;
      case 4:
        if (length != 2) return Decode::Skip;
        rule.throttle = uint16_t(fields[0]) | uint16_t(fields[1]) << 8;
        if (!rule.throttle) return Decode::Skip;
        break;
      case 5:
        if (length != 2 || fields[0] > MAX_PATH_SIZE ||
            (fields[1] != 0xFF && (fields[1] < fields[0] || fields[1] > MAX_PATH_SIZE))) return Decode::Skip;
        rule.hops = {fields[0], fields[1], static_cast<uint8_t>(FILTER_IV_LO_INC |
                    (fields[1] == 0xFF ? FILTER_IV_HI_ANY : FILTER_IV_HI_INC))};
        break;
      case 6:
        if (length != 1) return Decode::Skip;
        rule.chan_hash = fields[0];
        rule.chan_flags |= FILTER_CHANFLG_HASH_SET;
        rule.route_mask = FILTER_ROUTE_FLOOD;
        break;
      case 7:
        // The owner can't store a name over 15 bytes, so it has to be one whose key can be worked out.
        if ((length >= FILTER_CHAN_NAME_LEN && fields[0] != '#') ||
            !wireText(reinterpret_cast<char (&)[NocRuleMatch::MaxName + 1]>(match.data), fields, length)) return Decode::Skip;
        match.hasName = true;
        rule.chan_flags |= FILTER_CHANFLG_MASK_SET;
        break;
      case 8:
        if (length != 2 || !(fields[0] | fields[1])) return Decode::Skip;
        rule.type_mask = fields[0];
        rule.type_mask_hi = fields[1];
        break;
      case 9: {
        const uint8_t zero[mesh::noc::PublicKeySize] = {};
        if (length != sizeof(zero) || memcmp(fields, zero, sizeof(zero)) == 0) return Decode::Skip;
        memcpy(match.data, fields, sizeof(zero));
        match.hasOrigin = true;
        break;
      }
      case 10:
        if (length != 0) return Decode::Skip;
        break;
      case EntryRelay:
        if (length < 1 || length > 3) return Decode::Skip;
        memcpy(rule.path.bytes[0], fields, length);
        rule.path.len[0] = length;
        rule.path.count = 1;
        rule.path.pos = FILTER_PATH_FIRST;
        minimumWidth = length;
        rule.route_mask = FILTER_ROUTE_FLOOD;
        break;
      case 0x0C:
        if (length != 1) return Decode::Skip;
        if (fields[0] > 1) return Decode::Skip;
        if (fields[0] == 1) rule.action = FILTER_ACT_FORWARD;
        break;
      case 0x0D:
        if (length != 1) return Decode::Skip;
        match.order = fields[0];
        break;
      case 0x0E: {
        if (length < 3 || (fields[0] & ~0x03)) return Decode::Skip;
        rule.path.pos = fields[0];
        size_t i = 1;
        while (i < length) {
          const uint8_t n = fields[i++];
          if (rule.path.count == FILTER_PATH_HASH_SLOTS || !n || n > 3 || n > length - i) {
            return Decode::Skip;
          }
          const uint8_t entry = rule.path.count++;
          rule.path.len[entry] = n;
          memcpy(rule.path.bytes[entry], fields + i, n);
          if (minimumWidth < n) minimumWidth = n;
          i += n;
        }
        rule.route_mask = FILTER_ROUTE_FLOOD;
        break;
      }
      case 0x0F:
        if (length != 2 || fields[1] < fields[0]) return Decode::Skip;
        rule.len = {fields[0], fields[1], static_cast<uint8_t>(FILTER_IV_LO_INC |
                    (fields[1] == 0xFF ? FILTER_IV_HI_ANY : FILTER_IV_HI_INC))};
        break;
      case 0x10:
        if (!wireText(rule.regions, fields, length) || fields[0] == ',' || fields[length - 1] == ',' ||
            strstr(rule.regions, ",,")) return Decode::Skip;
        break;
      case 0x11:
        if (length != 1 || !fields[0] || (fields[0] & ~0x07)) return Decode::Skip;
        rule.hash_size_mask = fields[0];
        rule.route_mask = FILTER_ROUTE_FLOOD;
        break;
      case 0x12: {
        char name[32];
        if (!wireText(name, fields, length)) return Decode::Skip;
#ifdef FILTER_EXT_SRCNAME
        const size_t folded = SpamScorer::fold(name, length, rule.sender);
        if (!folded) return Decode::Skip;
        rule.sender[folded] = 0;
        rule.ext |= FILTER_EXT_SRCNAME;
#else
        return Decode::Skip;
#endif
        break;
      }
      case 0x13: {
        if (length < 3 || !fields[0] || fields[0] > 3) return Decode::Skip;
        size_t i = 1;
        uint8_t count = 0;
        while (i < length) {
          const uint8_t n = fields[i++];
          if (count == 8 || !n || n > 4 || n > length - i) return Decode::Skip;
#ifdef FILTER_EXT_PEER
          rule.peer[count][0] = n;
          memcpy(rule.peer[count] + 1, fields + i, n);
#else
          memcpy(match.data + NocRuleMatch::NodesAt + 4 * count, fields + i, n);
          match.nodeWidths[count / 4] |= (n - 1) << (2 * (count % 4));
#endif
          ++count;
          i += n;
        }
#ifdef FILTER_EXT_PEER
        rule.peer_n = count;
        rule.ext |= (fields[0] & 1 ? FILTER_EXT_SRC : 0) | (fields[0] & 2 ? FILTER_EXT_DST : 0);
#else
        match.nodeCount = count;
        match.nodeRoles = fields[0];
#endif
        break;
      }
      case 0x14:
        if (length != 1 || !fields[0] || fields[0] > 0x60) return Decode::Skip;
        match.leaseUnits = fields[0];
        break;
      case ShadowFresh:
        if (length != 0) return Decode::Skip;
        match.shadowFresh = true;
        break;
      case LiteralText:
        if (length < 2 || length > sizeof(rule.text) || fields[0] < 1 ||
            fields[0] > 2 || memchr(fields + 1, 0, length - 1)) return Decode::Skip;
        match.literalMode = fields[0];
        memcpy(rule.text, fields + 1, length - 1);
        break;
      case ExactNames: {
        if (!length || length >= sizeof(rule.sender)) return Decode::Skip;
        unsigned names = 0;
        for (size_t offset = 0; offset < length;) {
          const uint8_t n = fields[offset++];
          if (!n || n > length - offset || ++names > 4 ||
              !wireName(fields + offset, n)) return Decode::Skip;
          offset += n;
        }
        match.nameBytes = length;
        memcpy(rule.sender, fields, length);
        break;
      }
      case RenewOnDrop:
        if (length != 2 || !fields[0] || fields[1] > 0x60 ||
            fields[0] > fields[1]) return Decode::Skip;
        match.renewUnits = fields[0];
        match.maxUnits = fields[1];
        break;
      case RepeatedBlock:
        if (length < 5 || length > 61 || fields[0] < 4 || fields[0] > 8 || (length - 1) % fields[0]) return Decode::Skip;
        match.blockWidth = fields[0];
        match.blockBytes = length - 1;
        memcpy(match.data, fields + 1, length - 1);
        break;
      case Unreadable:
        if (!readSpared(fields, length, match)) return Decode::Skip;
        break;
      case Allowance:
        if (length != 3 || fields[0] > 1 || fields[1] > 1 || !fields[2] || fields[2] > 15) return Decode::Skip;
        match.onlyNewNames = fields[0];
        match.perRepeater = fields[1];
        match.allowance = fields[2];
        break;
      case Route:
        if (length != 1 || !fields[0] || fields[0] > 3) return Decode::Skip;
        match.route = fields[0];
        break;
      case CountOnly:
        if (length != 0) return Decode::Skip;
        match.countOnly = true;
        break;
      default:
        return Decode::Skip;
    }
    size -= length;
    fields += length;
  }

  const uint32_t tags = seen[0];
  const auto has = [tags](unsigned tag) { return (tags & (uint32_t(1) << tag)) != 0; };
  const auto any = [tags](uint32_t fields) { return (tags & fields) != 0; };
  const bool stops = rule.action == FILTER_ACT_DROP;
  if (has(CountOnly) && (!stops || has(ShadowFresh) || has(RenewOnDrop))) return Decode::Skip;
  // What rules on encrypted messages can't be combined with: anything that needs them read.
  constexpr uint32_t NeedsReading = these(1, 2, 3, 7, 9, 10, 0x12, 0x13, ShadowFresh, LiteralText, ExactNames);
  if (has(RepeatedBlock) && (!stops || !has(6) || match.onlyNewNames || any(NeedsReading | these(Unreadable)))) return Decode::Skip;
  if (has(Unreadable)) {
    const bool fromHere = has(5) && !rule.hops.lo && !rule.hops.hi && !(rule.hops.flags & FILTER_IV_HI_ANY);   // 05 = 00 00
    if (!stops || match.onlyNewNames || any(NeedsReading) ||
        !(has(6) || (packetRule && (fromHere || any(these(EntryRelay, 0x0E)))))) return Decode::Skip;
    for (uint8_t i = 0; has(6) && i < match.spared; ++i) if (match.sparedTags[i] != rule.chan_hash) return Decode::Skip;
  }
  if (has(Allowance)) {
    if (!stops || !has(4) || any(these(10, ShadowFresh, RenewOnDrop))) return Decode::Skip;
    if (match.onlyNewNames && (packetRule || any(these(2, 6, 0x12, LiteralText, ExactNames)))) return Decode::Skip;
  }
  if ((has(EntryRelay) && has(0x0E)) || (has(2) && has(0x12)) ||
      (has(6) && has(0x13)) || (rule.action == FILTER_ACT_FORWARD && (has(4) || has(10)))) {
    return Decode::Skip;
  }
  if ((has(3) && match.literalMode) ||
      ((has(2) || has(0x12)) && match.nameBytes) ||
      (match.shadowFresh && (rule.action != FILTER_ACT_DROP || rule.throttle || rule.prob || match.renewUnits)) ||
      (match.renewUnits && (rule.action != FILTER_ACT_DROP || match.leaseUnits > match.maxUnits))) {
    return Decode::Skip;
  }
  const bool routed = match.route & FILTER_ROUTE_DIRECT;
  if (match.route) rule.route_mask = match.route;
  if (rule.throttle && !has(10) && (has(Allowance) || match.countOnly || routed)) {
    // The filter's own throttle can't do this. Without 1B it's the same as an allowance of one.
    if (!match.allowance) match.allowance = 1;
    match.slowSeconds = rule.throttle;
    rule.throttle = 0;
  }
  if (minimumWidth) {
    // Never let the local path matcher compare only part of a wire prefix.
    const uint8_t wideEnough = (0x0Fu << (minimumWidth - 1)) & 0x0F;
    rule.hash_size_mask = has(0x11) ? rule.hash_size_mask & wideEnough : wideEnough;
    if (!rule.hash_size_mask) return Decode::Skip;
  }
  const uint16_t types = rule.type_mask | uint16_t(rule.type_mask_hi) << 8;
  const bool hash = (rule.chan_flags & FILTER_CHANFLG_HASH_SET) != 0;
  if (packetRule) {
    if (!types || (match.hasOrigin && types != FILTER_TYPE_ADVERT)) return Decode::Skip;
    if (has(10)) {
      if (types != FILTER_TYPE_ADVERT || match.hasOrigin || !rule.throttle) return Decode::Skip;
      match.originThrottleSeconds = rule.throttle;
      rule.throttle = 0;
    }
    // Routed text and traces only, slowed or counted but never blocked. A routed packet's path
    // is the road ahead, so nothing here may look at who relayed it.
    if (routed && ((types & ~(FILTER_TYPE_TXT_MSG | FILTER_TYPE_TRACE)) || !(has(4) || has(CountOnly)) ||
                   any(these(5, 6, 9, 10, EntryRelay, 0x0E, 0x10, 0x11, RenewOnDrop, RepeatedBlock, Unreadable)) || !stops ||
                   match.perRepeater || (has(0x13) && types != FILTER_TYPE_TXT_MSG))) return Decode::Skip;
    if ((hash || match.unreadable) && (types & ~(FILTER_TYPE_GRP_TXT | FILTER_TYPE_GRP_DATA))) return Decode::Skip;
  } else {
    const bool alias = rule.chan_mask != 0, named = match.hasName;
    if ((unsigned)alias + (unsigned)named + (unsigned)hash != 1) return Decode::Skip;
    if (!hash && !rule.sender[0] && !rule.text[0] && !has(4) && !rule.hops.flags &&
        !rule.path.count && !rule.len.flags && !rule.regions[0] && !has(0x11) &&
        !has(0x12) && !match.shadowFresh && !match.countOnly) return Decode::Skip;
  }
  return Decode::Apply;
}

// A group message is a channel tag (1 byte), a check (2) and encrypted blocks of 16. Returns
// where the blocks start, or 0 if they aren't whole or there are none: no key can read that.
size_t encryptedBlocks(const mesh::Packet& packet) {
  constexpr size_t First = 1 + CIPHER_MAC_SIZE;
  return packet.payload_len > First && (packet.payload_len - First) % CIPHER_BLOCK_SIZE == 0 ? First : 0;
}

// The first block holds the time, so what a sender repeats shows in the ones after it.
bool holdsBlock(const NocRuleMatch& match, const mesh::Packet& packet) {
  const size_t first = encryptedBlocks(packet);
  if (!first) return false;
  for (size_t at = first + CIPHER_BLOCK_SIZE; at < packet.payload_len; at += CIPHER_BLOCK_SIZE) {
    for (size_t i = 0; i < match.blockBytes; i += match.blockWidth) {
      if (memcmp(packet.payload + at, match.data + i, match.blockWidth) == 0) return true;
    }
  }
  return false;
}

// A let-through narrows a block, so leaving one out would let the block reach further than was
// signed. Any action but 00 counts, known or not. The fields can already be told apart.
bool mayLetThrough(const uint8_t* fields, size_t size) {
  for (size_t at = 0; at < size; at += 2 + fields[at + 1]) {
    if (fields[at] == 0x0C) return fields[at + 1] != 1 || fields[at + 2] != 0;
  }
  return false;
}

// Does `noc chanhash off` turn the rule off? 1A counts even without a tag, because it too acts
// on channels nobody here can read.
bool usesChannelTag(const FilterRule& rule, const NocRuleMatch& match) {
  return (rule.chan_flags & FILTER_CHANFLG_HASH_SET) || match.unreadable;
}

// Does the key fit the message? Only its check is worked out: the message isn't decrypted, so
// there is nothing here for another rule or feature to see.
bool keyFits(const uint8_t* secret, const mesh::Packet& packet) {
  const size_t first = encryptedBlocks(packet);
  uint8_t check[CIPHER_MAC_SIZE];
  SHA256 sha;
  sha.resetHMAC(secret, PUB_KEY_SIZE);
  sha.update(packet.payload + first, packet.payload_len - first);
  sha.finalizeHMAC(secret, PUB_KEY_SIZE, check, sizeof(check));
  return memcmp(check, packet.payload + 1, sizeof(check)) == 0;
}

struct Update {
  const uint8_t* fields;
  uint8_t id;
  uint8_t encoding;
  uint8_t size;
  int8_t slot;
};

#ifndef FILTER_EXT_PEER
// Field 13: is one of the rule's nodes the packet's sender or recipient? Most packets carry one
// byte of each, so a longer node is compared by its first byte. An advert and an anonymous
// request carry the sender's whole key. An advert has no recipient.
bool namesNode(const NocRuleMatch& match, const uint8_t* sender, uint8_t onAir, const uint8_t* recipient) {
  for (uint8_t i = 0; i < match.nodeCount; ++i) {
    const uint8_t* node = match.data + NocRuleMatch::NodesAt + 4 * i;
    const uint8_t width = (match.nodeWidths[i / 4] >> (2 * (i % 4)) & 3) + 1;
    if ((match.nodeRoles & 1) && memcmp(sender, node, width < onAir ? width : onAir) == 0) return true;
    if ((match.nodeRoles & 2) && recipient && *recipient == node[0]) return true;
  }
  return false;
}

bool namesNode(const NocRuleMatch& match, const mesh::Packet& packet) {
  const uint8_t type = packet.getPayloadType();
  constexpr uint16_t Named = FILTER_TYPE_REQ | FILTER_TYPE_RESPONSE | FILTER_TYPE_TXT_MSG | FILTER_TYPE_PATH |
                             FILTER_TYPE_ANON_REQ | FILTER_TYPE_ADVERT;
  if (!(Named >> type & 1) || packet.payload_len < 5) return false;
  const bool advert = type == PAYLOAD_TYPE_ADVERT;
  const uint8_t* sender = packet.payload + (advert ? 0 : 1);
  const uint8_t onAir = advert || type == PAYLOAD_TYPE_ANON_REQ ? 4 : 1;
  return namesNode(match, sender, onAir, advert ? nullptr : packet.payload);
}
#endif

bool sameRule(const FilterRule& a, const FilterRule& b) {
#ifdef FILTER_EXT_PEER
  if (a.ext != b.ext || a.peer_n != b.peer_n || memcmp(a.peer, b.peer, sizeof(a.peer))) return false;
#endif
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
}  // namespace

// ---------------------------------------------------------------- names heard

void NocNameMemory::start(mesh::RNG* rng, uint32_t now) {
  memset(this, 0, sizeof(*this));
  _startedAt = now;
  if (rng) rng->random(_key, sizeof(_key));
}

uint32_t NocNameMemory::hashOf(const char* name) const {
  const size_t length = strlen(name);
  if (length < sizeof(_lastName) && _lastName[0] && strcmp(name, _lastName) == 0) return _lastHash;
  uint8_t digest[4];
  mesh::Utils::sha256(digest, sizeof(digest), _key, sizeof(_key), reinterpret_cast<const uint8_t*>(name), length);
  uint32_t hash;
  memcpy(&hash, digest, sizeof(hash));
  if (length < sizeof(_lastName)) {
    memcpy(_lastName, name, length + 1);
    _lastHash = hash;
  }
  return hash;
}

int NocNameMemory::find(uint32_t hash) const {
  for (int i = 0; i < Places; i++) {
    if (_at[i] && _hash[i] == hash) return i;
  }
  return -1;
}

void NocNameMemory::heard(const char* name, const mesh::Packet& packet, uint32_t now) {
  if (!name[0]) return;
  const uint32_t hash = hashOf(name), at = (now + 1) & Time;
  const int known = find(hash);
  if (known >= 0) {
    if (_at[known] & IsEstablished) _at[known] = IsEstablished | at;
    else if (at - (_at[known] & Time) >= PromoteAfter) promote(known, now);
    return;
  }
  const bool direct = !packet.isRouteFlood() || !packet.getPathHashCount();
  const uint32_t from = direct ? CameDirect : 0;
  const uint8_t repeater = direct ? 0 : packet.path[0];
  int place = -1, oldest = -1, oldestHere = -1, here = 0;
  for (int i = 0; i < Places && place < 0; i++) {
    if (!_at[i]) place = i;
    else if (!(_at[i] & IsEstablished)) {
      if (oldest < 0 || (_at[i] & Time) < (_at[oldest] & Time)) oldest = i;
      if ((_at[i] & CameDirect) == from && _repeater[i] == repeater) {
        here++;
        if (oldestHere < 0 || (_at[i] & Time) < (_at[oldestHere] & Time)) oldestHere = i;
      }
    }
  }
  // With no place free, a first repeater with its share filled replaces its own oldest, so one
  // flooding repeater can't push out a name that came by another.
  if (place < 0) place = here >= PerRepeater ? oldestHere : oldest;
  _hash[place] = hash;
  _at[place] = from | at;
  _repeater[place] = repeater;
}

void NocNameMemory::promote(int place, uint32_t now) {
  if (_established >= MostEstablished) {
    if (!_evicted || now - _hourFrom >= 3600) {
      _hourFrom = now;
      _evicted = 0;
    }
    if (_evicted >= EvictionsAnHour) return;   // stays on probation
    int longest = -1;
    for (int i = 0; i < Places; i++) {
      if ((_at[i] & IsEstablished) && (longest < 0 || (_at[i] & Time) < (_at[longest] & Time))) longest = i;
    }
    _at[longest] = 0;   // the one heard longest ago
    _established--;
    _evicted++;
  }
  _at[place] = IsEstablished | ((now + 1) & Time);
  _established++;
}

bool NocNameMemory::known(const char* name, uint32_t now) const {
  const int place = find(hashOf(name));
  if (place < 0) return false;
  return (_at[place] & IsEstablished) || ((now + 1) & Time) - (_at[place] & Time) >= HeardAfter;
}

void NocFilterSchema::heardName(const mesh::Packet& packet, const char* sender, uint64_t now) {
  _names.heard(sender, packet, now / 1000);
}

void NocFilterSchema::begin() {
  _filter.setRuleOverlay(*this);
}

bool NocFilterSchema::supports(uint8_t schema, uint8_t version) const {
  // A schema ID fixes record semantics. Later nonzero versions only add records or TLVs.
  return (schema == 1 || schema == 2) && version != 0;
}

bool NocFilterSchema::apply(const mesh::noc::Part& part) {
  const uint64_t now = _filter.uptimeMillis(millis());
  Update updates[MaxUpdates];
  size_t count = 0, offset = 0;
  unsigned skipped = 0;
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
      if (encoding >= 0xE4 && encoding <= 0xEF) {
        if (bytes == end) return false;
        const uint8_t length = *bytes++;
        if (length > end - bytes) return false;
        bytes += length;
        continue;
      }
      if (encoding == SpamControl) {
        if (part.schema != 2 || spam || end - bytes < 3 || bytes[0] != 2 ||
            (bytes[1] > 2 && bytes[1] != Keep) ||
            (bytes[2] > 100 && bytes[2] != Keep)) return false;
        spam = bytes + 1;
        bytes += 3;
        continue;
      }
      if (count == MaxUpdates) return false;
      uint8_t id = encoding, fieldCount = 0;
      if (!fixedRule(encoding)) {
        if ((encoding != ExtendedDrop && encoding != PacketDrop && encoding != ClearRule) || bytes == end) return false;
        const uint8_t length = *bytes++;
        if (!length || length > end - bytes) return false;
        id = *bytes++;
        fieldCount = length - 1;
        if (encoding != ClearRule ? !extendedId(id) : (fieldCount || (!fixedRule(id) && !extendedId(id)))) return false;
      }
      uint8_t operation = encoding;
      if (encoding != ClearRule) {
        const Decode result = decodeRule(encoding, bytes, fieldCount, decoded, match);
        if (result == Decode::Invalid) return false;
        // The owner's chanhash setting turns off channel-tag rules only. The rest
        // of the part still applies.
        const bool tagOff = usesChannelTag(decoded, match) && !_filter.nocChannelHashEnabled();
        if (result == Decode::Skip || tagOff) {
          if (mayLetThrough(bytes, fieldCount)) return false;
          operation = ClearRule;
          ++skipped;
        }
      }
      for (size_t i = 0; i < count; ++i) if (updates[i].id == id) return false;
      updates[count++] = {bytes, id, operation, fieldCount, -1};
      bytes += fieldCount;
    }
  }

  // With the spam feed off, only this record is left out, not the rest of the part.
  if (spam && !_filter.spamFeedEnabled()) {
    spam = nullptr;
    ++skipped;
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

  if (part.revision != _skipRevision || memcmp(part.publisher, _skipPublisher, sizeof(_skipPublisher))) {
    _skipRevision = part.revision;
    memcpy(_skipPublisher, part.publisher, sizeof(_skipPublisher));
    _skipped = 0;
  }
  _skipped = _skipped + skipped < 99 ? _skipped + skipped : 99;

  for (size_t i = 0; i < count; ++i) {
    const Update& entry = updates[i];
    if (entry.encoding == ClearRule && entry.slot >= 0) endRule(entry.slot);
  }
  for (size_t i = 0; i < count; ++i) {
    const Update& entry = updates[i];
    if (entry.encoding == ClearRule) continue;
    Slot& slot = _slots[entry.slot];
    decodeRule(entry.encoding, entry.fields, entry.size, decoded, match);
    const bool changed = slot.expires <= now || !sameRule(slot.rule, decoded) || !slot.match.sameAs(match);
    // A refresh of an unchanged, live, renewing rule must not shorten a lease
    // that drops have already extended.
    const uint64_t keptExpiry = (!changed && match.renewUnits) ? slot.expires : 0;
    if (changed) {
      clearCounts(entry.slot);
      slot.rule = decoded;
      slot.match = match;
      slot.hasKey = hashtagKey(match.channel(), slot.key, slot.keyTag);
    }
    memcpy(slot.publisher, part.publisher, sizeof(slot.publisher));
    slot.schema = part.schema;
    slot.id = entry.id;
    slot.match.order = match.order;
    slot.expires = now + uint64_t(match.leaseUnits) * LeaseUnitMillis;
    slot.renewalDeadline = match.renewUnits ? now + uint64_t(match.maxUnits) * LeaseUnitMillis : 0;
    if (keptExpiry > slot.expires) slot.expires = keptExpiry < slot.renewalDeadline ? keptExpiry : slot.renewalDeadline;
  }
  if (spamSlot) {
    const uint64_t expires = now + mesh::noc::LeaseMillis;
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

uint8_t NocFilterSchema::lastRuleField() { return LastField; }

void NocFilterSchema::endRule(size_t index) {
  Slot& slot = _slots[index];
  clearCounts(index);
  slot.expires = 0;
  slot.hasKey = false;
  memset(slot.key, 0, sizeof(slot.key));
}

void NocFilterSchema::updateExpiry(uint64_t now) {
  _nextExpiry = UINT64_MAX;
  _ruleCount = 0;
  for (size_t i = 0; i < MaxRules; ++i) {
    Slot& slot = _slots[i];
    if (slot.expires && slot.expires <= now) endRule(i);
    if (slot.expires) {
      if (slot.expires < _nextExpiry) _nextExpiry = slot.expires;
      _publisherBits[i] = uint16_t(1u << i);
      for (int j = 0; j < _ruleCount; ++j) {
        const uint8_t other = _ordered[j];
        if (!memcmp(slot.publisher, _slots[other].publisher, sizeof(slot.publisher))) {
          _publisherBits[i] = _publisherBits[other];
          break;
        }
      }
      int j = _ruleCount++;
      for (; j > 0; --j) {
        const Slot& before = _slots[_ordered[j - 1]];
        if (before.match.order < slot.match.order) break;
        if (before.match.order == slot.match.order) {
          if (before.id < slot.id) break;
          if (before.id == slot.id) {
            const int publisher = memcmp(before.publisher, slot.publisher, sizeof(slot.publisher));
            if (publisher < 0 || (!publisher && before.schema < slot.schema)) break;
          }
        }
        _ordered[j] = _ordered[j - 1];
      }
      _ordered[j] = i;
    }
  }
}

int NocFilterSchema::ruleCount(uint64_t now) {
  if (now >= _nextExpiry) updateExpiry(now);
  return _ruleCount;
}

FilterRule* NocFilterSchema::ruleAt(int index) {
  return &_slots[_ordered[index]].rule;
}

uint16_t NocFilterSchema::publisherBit(int index) const {
  return _publisherBits[_ordered[index]];
}

// Names are learned only on channels the owner stores (the scorer's for 15, the NOC's own
// for 1B). Anywhere else every name would be new, so these rules match nothing there.
bool NocFilterSchema::storedChannelsOnly(int index) const {
  const NocRuleMatch& match = _slots[_ordered[index]].match;
  return match.shadowFresh || match.onlyNewNames;
}

bool NocFilterSchema::contentOnly(int index) const {
  const NocRuleMatch& match = _slots[_ordered[index]].match;
  return match.nameBytes || match.literalMode || match.shadowFresh || match.onlyNewNames;
}

bool NocFilterSchema::customSender(int index) const {
  return _slots[_ordered[index]].match.nameBytes != 0;
}

bool NocFilterSchema::customText(int index) const {
  return _slots[_ordered[index]].match.literalMode != 0;
}

bool NocFilterSchema::matchesContent(int index, const char* sender, const char* text,
                                    uint64_t now) const {
  const Slot& slot = _slots[_ordered[index]];
  const NocRuleMatch& match = slot.match;
  if (match.nameBytes) {
    if (!sender) return false;
    const size_t length = strlen(sender);
    bool found = false;
    for (size_t offset = 0; offset < match.nameBytes;) {
      const uint8_t n = slot.rule.sender[offset++];
      if (length == n && memcmp(sender, slot.rule.sender + offset, n) == 0) {
        found = true;
        break;
      }
      offset += n;
    }
    if (!found) return false;
  }
  if (match.literalMode) {
    if (!text) return false;
    if (match.literalMode == 1 && !strstr(text, slot.rule.text)) return false;
    if (match.literalMode == 2 && strncmp(text, slot.rule.text, strlen(slot.rule.text)) != 0) return false;
  }
  if (match.onlyNewNames) {
    const uint32_t seconds = now / 1000;
    return sender && !_names.warming(seconds) && !_names.known(sender, seconds);
  }
  return !match.shadowFresh || (sender && _filter.isUnfamiliarName(sender, now / 1000));
}

bool NocFilterSchema::shadowMatch(int index) {
  Slot& slot = _slots[_ordered[index]];
  if (!slot.match.shadowFresh) return false;
  slot.rule.hits++;
  return true;
}

void NocFilterSchema::recordDrop(int index, uint64_t now) {
  Slot& slot = _slots[_ordered[index]];
  if (!slot.match.renewUnits) return;
  uint64_t extended = now + uint64_t(slot.match.renewUnits) * LeaseUnitMillis;
  if (extended > slot.renewalDeadline) extended = slot.renewalDeadline;
  if (extended > slot.expires) slot.expires = extended;
}

// The allowance this packet counts against, as the time it's full again. Each one let through
// moves that on by one step (field 04), so the allowance refills by one a step.
// A flood of made-up repeaters can fill the table. It can't push out one still in use, and
// whoever finds the table full shares the rule's own allowance.
uint64_t& NocFilterSchema::allowanceFor(size_t slot, const mesh::Packet& packet, uint64_t now) {
  Slot& rule = _slots[slot];
  if (!rule.match.perRepeater || !packet.isRouteFlood() || !packet.getPathHashCount()) return rule.allowanceFull;
  const uint8_t width = packet.getPathHashSize();
  RepeaterAllowance* unused = nullptr;
  for (RepeaterAllowance& entry : _repeaters) {
    if (entry.full <= now) {
      if (!unused) unused = &entry;
    } else if (entry.slot == slot && entry.width == width && memcmp(entry.repeater, packet.path, width) == 0) {
      return entry.full;
    }
  }
  if (!unused) return rule.allowanceFull;
  memcpy(unused->repeater, packet.path, width);
  unused->width = width;
  unused->slot = slot;
  return unused->full;
}

// Can a channel this repeater stores, one the rule spares, or one another feature has saved,
// read the message? The keys core has tried are answered by packetRead(). What's left is any
// it had no room for, and those of features turned off.
// Not inlined: a hash and a key would otherwise be on the stack for every rule.
__attribute__((noinline)) bool NocFilterSchema::readable(const NocRuleMatch& match, const mesh::Packet& packet) const {
  if (_read == &packet) return true;
  const uint8_t tag = packet.payload[0];
  for (int i = _filter.firstUntriedChannel(); i < _filter.getNumChannels(); ++i) {
    const FilterChannel& stored = *_filter.getChannel(i);
    if (stored.name[0] && stored.hash == tag && keyFits(stored.secret, packet)) return true;
  }
  for (uint8_t i = 0; i < match.spared; ++i) {
    if (match.sparedTags[i] != tag) continue;
    mesh::GroupChannel channel{};
    memcpy(channel.secret, match.data + i * CIPHER_KEY_SIZE, CIPHER_KEY_SIZE);
    if (!_filter.storesChannel(channel) && keyFits(channel.secret, packet)) return true;   // a stored key has had its turn
  }
  // Keys other features have saved: the bot and the fleet keep theirs while turned off, and
  // core may not have had room for them while on.
  mesh::GroupChannel saved[4];
  const int count = _savedKeys ? _savedKeys(_savedContext, tag, saved, 4) : 0;
  for (int i = 0; i < count; ++i) {
    if (saved[i].hash[0] == tag && keyFits(saved[i].secret, packet)) return true;
  }
  return false;
}

bool NocFilterSchema::passedBefore(size_t slot, PacketHashCache& hash, uint64_t now) const {
  for (const Passed& entry : _passed) {
    if ((entry.slots >> slot & 1) && uint32_t(now / 1000) - entry.at < PassedSeconds &&
        memcmp(entry.hash, hash.get(), MAX_HASH_SIZE) == 0) return true;
  }
  return false;
}

void NocFilterSchema::notePassed(size_t slot, PacketHashCache& hash, uint64_t now) {
  const uint32_t at = now / 1000;
  Passed* entry = nullptr;
  for (Passed& other : _passed) {   // another rule has just let this packet through
    if (other.slots && other.at == at && memcmp(other.hash, hash.get(), MAX_HASH_SIZE) == 0) entry = &other;
  }
  if (!entry) {
    entry = &_passed[_nextPassed];
    _nextPassed = (_nextPassed + 1) % (sizeof(_passed) / sizeof(_passed[0]));
    memcpy(entry->hash, hash.get(), MAX_HASH_SIZE);
    entry->at = at;
    entry->slots = 0;
  }
  entry->slots |= 1u << slot;
}

// The rest of a rule fits the packet. Is there a reason to leave the packet alone after all?
bool NocFilterSchema::skips(int index, PacketHashCache& hash, uint64_t now) {
  CPUPROF_PROBE(P_NOC_CHECK);
  const size_t number = _ordered[index];
  Slot& slot = _slots[number];
  const NocRuleMatch& match = slot.match;
  if (_partIsCurrent) return true;   // the feed itself always gets through
  const mesh::Packet& packet = hash.packet();
  if (match.blockWidth && !holdsBlock(match, packet)) return true;
#ifndef FILTER_EXT_PEER
  if (match.nodeRoles && !namesNode(match, packet)) return true;
#endif
  if (match.unreadable && (!encryptedBlocks(packet) || readable(match, packet))) return true;
  const bool routed = match.route & FILTER_ROUTE_DIRECT;
  if (routed && passedBefore(number, hash, now)) return true;
  if (match.allowance) {
    const uint64_t step = uint64_t(match.slowSeconds) * 1000;
    uint64_t& full = allowanceFor(number, packet, now);
    if (full < now) full = now;
    if (full - now <= step * (match.allowance - 1)) {
      full += step;
      if (routed) notePassed(number, hash, now);
      return true;
    }
  }
  if (!match.countOnly) return false;
  slot.rule.hits++;   // what it would have stopped
  if (routed) notePassed(number, hash, now);
  return true;
}

void NocFilterSchema::formatRuleStatus(const char* arg, char* reply) {
  const uint64_t now = _filter.uptimeMillis(millis());
  const int count = ruleCount(now);
  long page = 1;
  if (!count) {
    strcpy(reply, "NOC has no active rules");
  } else if (*arg && (!allDigits(arg) || !parseIntRange(arg, 1, count, &page))) {
    snprintf(reply, CLI_REPLY_MAX, "Err - use noc rules <1-%d>", count);
  } else {
    const Slot& slot = _slots[_ordered[page - 1]];
    char key[2 * mesh::noc::PublicKeySize + 1];
    mesh::Utils::toHex(key, slot.publisher, sizeof(slot.publisher));
    const char* counter = slot.match.shadowFresh || slot.match.countOnly ? "shadow" :
                          slot.rule.action == FILTER_ACT_DROP ? "drops" : "forwards";
    snprintf(reply, CLI_REPLY_MAX, "%ld/%d schema=%02X id=%02X %s=%lu left=%lus key=%s%s",
             page, count, slot.schema, slot.id, counter, (unsigned long)slot.rule.hits,
             (unsigned long)((slot.expires - now + 999) / 1000), key,
             lacksChannel(slot) ? " channel=not-added" : "");
  }
}

bool NocFilterSchema::matchesVerifiedOrigin(int index, const uint8_t* advertKey) const {
  CPUPROF_PROBE(P_NOC_MAY);
  const Slot& slot = _slots[_ordered[index]];
  if (usesChannelTag(slot.rule, slot.match) && !_filter.nocChannelHashEnabled()) return false;
  if (slot.match.originThrottleSeconds && !advertKey) return false;
  return !slot.match.hasOrigin ||
         (advertKey && memcmp(slot.match.data, advertKey, mesh::noc::PublicKeySize) == 0);
}

void NocFilterSchema::clearCounts(size_t slot) {
  for (AdvertBudget& entry : _advertBudgets) {
    if (entry.until && entry.slot == slot) entry.until = 0;
  }
  for (RepeaterAllowance& entry : _repeaters) if (entry.slot == slot) entry.full = 0;
  for (Passed& entry : _passed) entry.slots &= ~(1u << slot);
  _slots[slot].allowanceFull = 0;
}

bool NocFilterSchema::admitsAdvert(int index, const uint8_t* advertKey, uint64_t now) {
  CPUPROF_PROBE(P_NOC_ADVERT);
  const uint8_t slot = _ordered[index];
  const auto seconds = _slots[slot].match.originThrottleSeconds;
  if (!seconds) return false;
#ifndef FILTER_EXT_PEER
  if (_slots[slot].match.nodeRoles && !namesNode(_slots[slot].match, advertKey, 4, nullptr)) return false;
#endif
  AdvertBudget* available = nullptr;
  for (AdvertBudget& entry : _advertBudgets) {
    if (entry.until <= now) {
      if (!available) available = &entry;
    } else if (entry.slot == slot && memcmp(entry.key, advertKey, sizeof(entry.key)) == 0) {
      return false;
    }
  }
  if (!available) return false;
  memcpy(available->key, advertKey, sizeof(available->key));
  available->slot = slot;
  available->until = now + uint64_t(seconds) * 1000;
  return true;
}

// The channel a rule names, while the owner hasn't stored one of that name. Once the
// owner does, theirs is used.
bool NocFilterSchema::derivedChannel(const Slot& slot, mesh::GroupChannel& channel) const {
  if (!slot.hasKey || _filter.findChannel(slot.match.channel())) return false;
  memset(channel.secret, 0, sizeof(channel.secret));
  memcpy(channel.secret, slot.key, sizeof(slot.key));
  channel.hash[0] = slot.keyTag;
  return true;
}

bool NocFilterSchema::unstoredChannel(int index, uint8_t tag, mesh::GroupChannel& channel) const {
  const Slot& slot = _slots[_ordered[index]];
  return slot.hasKey && slot.keyTag == tag && derivedChannel(slot, channel);
}

// The rule can't match anything until the owner adds a channel it names.
bool NocFilterSchema::lacksChannel(const Slot& slot) const {
  if (!(slot.rule.chan_flags & FILTER_CHANFLG_MASK_SET)) return false;
  if (slot.match.hasName) {
    if (!slot.hasKey) return !_filter.findChannel(slot.match.channel());
    if (!slot.match.shadowFresh && !slot.match.onlyNewNames) return false;
    mesh::GroupChannel channel{};   // a rule that learns names learns them only where they're stored
    memcpy(channel.secret, slot.key, sizeof(slot.key));
    channel.hash[0] = slot.keyTag;
    return !_filter.storesChannel(channel);
  }
  for (size_t i = 0; i < AliasCount; ++i) {
    if ((slot.rule.chan_mask & (1u << i)) && _filter.findChannel(ChannelAliases[i])) return false;
  }
  return true;
}

bool NocFilterSchema::matchesChannel(int index, const mesh::GroupChannel& channel) {
  const Slot& slot = _slots[_ordered[index]];
  if (slot.match.hasName) {
    // Another feature, such as the bot, can hold the key of a channel the owner hasn't stored.
    mesh::GroupChannel derived;
    if (derivedChannel(slot, derived)) return memcmp(derived.secret, channel.secret, sizeof(channel.secret)) == 0;
    const auto* local = _filter.findChannel(slot.match.channel());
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

// Of several publishers' policies the strictest one applies.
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
  if (!memcmp(_skipPublisher, publisher, sizeof(_skipPublisher))) _skipped = 0;
  for (size_t i = 0; i < MaxRules; ++i) {
    Slot& slot = _slots[i];
    if (slot.expires && memcmp(slot.publisher, publisher, sizeof(slot.publisher)) == 0) endRule(i);
  }
  updateExpiry(_filter.uptimeMillis(millis()));
}
#endif  // NOC_HAS_FILTER
