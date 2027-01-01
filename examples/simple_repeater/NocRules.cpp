#include "NocRules.h"
#include "CliUtil.h"
#include "KeyedChannel.h"
#include <string.h>
#include <SHA256.h>
#include <helpers/UTF8Helpers.h>

// The core is filter-neutral: it must build, and mean the same, without any packet filter.
#if defined(FILTER_ACT_DROP) || defined(FILTER_MAX_RULES) || defined(NOC_HAS_FILTER)
#error "NocRules.cpp must not see the packet filter: it talks to it only through NocHost"
#endif

// The build's host, if no adapter supplies one.
__attribute__((weak)) NocHost* nocHost() { return nullptr; }

namespace {
// Several rule fields as one mask.
constexpr uint32_t these() { return 0; }
template <typename... Rest>
constexpr uint32_t these(uint8_t field, Rest... rest) { return uint32_t(1) << field | these(rest...); }

constexpr uint8_t FloodRequests = 0x12;
constexpr uint8_t FloodAdverts = 0x13;
constexpr uint8_t ExtendedDrop = 0xE0;
constexpr uint8_t SpamControl = 0xE1;   // schema 02 only, kept by the build's record module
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
constexpr uint8_t IgnoreCaps = 0x1E;
constexpr uint8_t LastField = IgnoreCaps;
constexpr uint32_t LeaseUnitMillis = 15 * 60 * 1000;
constexpr uint64_t ProvisionalLeaseMillis = uint64_t(mesh::noc::ProvisionalLeaseSeconds) * 1000;
constexpr size_t MaxUpdates =
    (mesh::noc::MaxPayloadSize - mesh::noc::SignatureSize - mesh::noc::HeaderSize) / 3 + 2;

// The wire's route bits, 1C's: 1 flooded, 2 routed.
constexpr uint8_t RouteDirect = 0x02;
// Payload types as one mask, the way 08 sends them.
constexpr uint16_t typeBit(uint8_t type) { return uint16_t(1) << type; }
constexpr uint16_t AdvertType = typeBit(PAYLOAD_TYPE_ADVERT);
constexpr uint16_t GroupTextType = typeBit(PAYLOAD_TYPE_GRP_TXT);
constexpr uint16_t GroupDataType = typeBit(PAYLOAD_TYPE_GRP_DATA);
constexpr uint16_t TextType = typeBit(PAYLOAD_TYPE_TXT_MSG);
constexpr uint16_t TraceType = typeBit(PAYLOAD_TYPE_TRACE);

constexpr const char* ChannelAliases[] = {
  "Public", "#test", "#wardriving", "#ping", "#bot", "#testing", "#weather"
};
constexpr size_t AliasCount = sizeof(ChannelAliases) / sizeof(ChannelAliases[0]);

// The key and on-air tag of each alias, in the same order, kept in flash and not in a Slot. Public's
// is MESHCORE_PUBLIC_PSK_HEX; the six # names' are what deriveChannelKey() gives (a unit test
// checks every row against known answers: the native build's SHA-256 is a stand-in). The seven tags differ, so a tag names one alias.
struct AliasKey { uint8_t key[16]; uint8_t tag; };
constexpr AliasKey AliasKeys[AliasCount] = {
  {{0x8b,0x33,0x87,0xe9,0xc5,0xcd,0xea,0x6a,0xc9,0xe5,0xed,0xba,0xa1,0x15,0xcd,0x72}, 0x11},
  {{0x9c,0xd8,0xfc,0xf2,0x2a,0x47,0x33,0x3b,0x59,0x1d,0x96,0xa2,0xb8,0x48,0xb7,0x3f}, 0xd9},
  {{0xe3,0xc2,0x64,0x91,0xe9,0xcd,0x32,0x1e,0x3a,0x6b,0xe5,0x0d,0x57,0xd5,0x4a,0xcf}, 0x81},
  {{0x3c,0xae,0x16,0xfd,0x06,0x7b,0xa9,0xc3,0x2a,0x98,0xbe,0x22,0xe9,0xb9,0x85,0x25}, 0x28},
  {{0xeb,0x50,0xa1,0xbc,0xb3,0xe4,0xe5,0xd7,0xbf,0x69,0xa5,0x7c,0x9d,0xad,0xa2,0x11}, 0xca},
  {{0xcd,0xe5,0xe8,0x2c,0xf5,0x15,0x64,0x7d,0xcb,0x54,0x7a,0x79,0xa4,0xf0,0x65,0xd1}, 0x59},
  {{0x88,0xf5,0x02,0x55,0x4f,0xee,0x92,0xa1,0x62,0x5c,0xfb,0x31,0x15,0x46,0xe7,0xcb}, 0x03},
};

bool fixedRule(uint8_t id) { return id == FloodRequests || id == FloodAdverts; }
bool extendedId(uint8_t id) { return id && id < ExtendedDrop && !fixedRule(id); }

// A display name on the wire: no control characters, valid UTF-8 (the same rule as tag 12).
bool wireName(const uint8_t* bytes, size_t size) {
  char name[32];
  return NocRules::wireText(name, sizeof(name), bytes, size);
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
    if (match.spared == sizeof(match.sparedTags) || n > length - at ||
        !NocRules::wireText(name, sizeof(name), fields + at, n)) return false;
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

// Keys other features have saved: the bot and the fleet keep theirs while turned off, and core
// may not have had room for them while on. Apart from readable(), as the callback hands out four.
__attribute__((noinline)) bool savedKeyFits(NocFeedRules::SavedKeys ask, const void* context, uint8_t tag,
                                            const mesh::Packet& packet) {
  mesh::GroupChannel keys[4];
  const int count = ask(context, tag, keys, 4);
  for (int i = 0; i < count; ++i) {
    if (keys[i].hash[0] == tag && keyFits(keys[i].secret, packet)) return true;
  }
  return false;
}

struct Update {
  const uint8_t* fields;
  uint8_t id;
  uint8_t encoding;
  uint8_t size;
  int8_t slot;
};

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
  constexpr uint16_t Named = typeBit(PAYLOAD_TYPE_REQ) | typeBit(PAYLOAD_TYPE_RESPONSE) | TextType |
                             typeBit(PAYLOAD_TYPE_PATH) | typeBit(PAYLOAD_TYPE_ANON_REQ) | AdvertType;
  if (!(Named >> type & 1) || packet.payload_len < 5) return false;
  const bool advert = type == PAYLOAD_TYPE_ADVERT;
  const uint8_t* sender = packet.payload + (advert ? 0 : 1);
  const uint8_t onAir = advert || type == PAYLOAD_TYPE_ANON_REQ ? 4 : 1;
  return namesNode(match, sender, onAir, advert ? nullptr : packet.payload);
}
}  // namespace

bool NocRules::wireText(char* out, size_t cap, const uint8_t* bytes, size_t size) {
  if (!size || size >= cap) return false;
  for (size_t i = 0; i < size; ++i) if (bytes[i] < 0x20 || bytes[i] == 0x7F) return false;
  memcpy(out, bytes, size);
  out[size] = 0;
  return mesh::validUtf8PrefixLength(out, size) == size;
}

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

void NocRules::heardName(const mesh::Packet& packet, const char* sender, uint64_t now) {
  _names.heard(sender, packet, now / 1000);
}

void NocRules::startNames(mesh::RNG* rng) {
  _names.start(rng, _host ? _host->uptimeMillis() / 1000 : 0);
}

// ---------------------------------------------------------------- decoding

// A field the core runs. False: this build doesn't accept it, so the rule is left out.
bool NocRules::decodeField(uint8_t tag, const uint8_t* fields, size_t length, NocRuleMatch& match,
                           NocRuleContent& content) {
  switch (tag) {
    case 1:
      if (!length || length > AliasCount) return false;
      for (size_t i = 0; i < length; ++i) {
        const uint8_t alias = fields[i];
        if (!alias || alias > AliasCount || (content.aliases & (1u << (alias - 1)))) return false;
        content.aliases |= 1u << (alias - 1);
      }
      return true;
    case 7:
      if (!wireText(reinterpret_cast<char*>(match.data), NocRuleMatch::MaxName + 1, fields, length)) return false;
      match.hasName = true;
      return true;
    case 9: {
      const uint8_t zero[mesh::noc::PublicKeySize] = {};
      if (length != sizeof(zero) || memcmp(fields, zero, sizeof(zero)) == 0) return false;
      memcpy(match.data, fields, sizeof(zero));
      match.hasOrigin = true;
      return true;
    }
    case 10:
      return length == 0;
    case 0x0D:
      if (length != 1) return false;
      match.order = fields[0];
      return true;
    case 0x13: {
      if (length < 3 || !fields[0] || fields[0] > 3) return false;
      size_t i = 1;
      uint8_t count = 0;
      while (i < length) {
        const uint8_t n = fields[i++];
        if (count == 8 || !n || n > 4 || n > length - i) return false;
        memcpy(match.data + NocRuleMatch::NodesAt + 4 * count, fields + i, n);
        match.nodeWidths[count / 4] |= (n - 1) << (2 * (count % 4));
        ++count;
        i += n;
      }
      match.nodeCount = count;
      match.nodeRoles = fields[0];
      return true;
    }
    case 0x14:
      if (length != 1 || !fields[0] || fields[0] > 0x60) return false;
      match.leaseUnits = fields[0];
      return true;
    case ShadowFresh:
      if (length != 0) return false;
      match.shadowFresh = true;
      return true;
    case LiteralText:
      if (length < 2 || length > sizeof(content.literal) || fields[0] < 1 ||
          fields[0] > 3 || memchr(fields + 1, 0, length - 1)) return false;
      match.literalMode = fields[0];
      memcpy(content.literal, fields + 1, length - 1);
      return true;
    case ExactNames: {
      if (!length || length > NocRuleMatch::MaxNameBytes) return false;
      unsigned names = 0;
      for (size_t offset = 0; offset < length;) {
        const uint8_t n = fields[offset++];
        if (!n || n > length - offset || ++names > 4 || !wireName(fields + offset, n)) return false;
        offset += n;
      }
      match.nameBytes = length;
      memcpy(match.data + NocRuleMatch::NamesAt, fields, length);
      return true;
    }
    case RenewOnDrop:
      if (length != 2 || !fields[0] || fields[1] > 0x60 || fields[0] > fields[1]) return false;
      match.renewUnits = fields[0];
      match.maxUnits = fields[1];
      return true;
    case RepeatedBlock:
      if (length < 5 || length > 61 || fields[0] < 4 || fields[0] > 8 || (length - 1) % fields[0]) return false;
      match.blockWidth = fields[0];
      match.blockBytes = length - 1;
      memcpy(match.data, fields + 1, length - 1);
      return true;
    case Unreadable:
      return readSpared(fields, length, match);
    case Allowance:
      if (length != 3 || fields[0] > 1 || fields[1] > 1 || !fields[2] || fields[2] > 15) return false;
      match.onlyNewNames = fields[0];
      match.perRepeater = fields[1];
      match.allowance = fields[2];
      return true;
    case Route:
      if (length != 1 || !fields[0] || fields[0] > 3) return false;
      match.route = fields[0];
      return true;
    case CountOnly:
      if (length != 0) return false;
      match.countOnly = true;
      return true;
    case IgnoreCaps:
      if (length != 0) return false;
      match.ignoreCaps = true;
      return true;
    default:
      return false;
  }
}

// Invalid: the bytes can't be told apart, so the whole part is refused. Skip: this build
// doesn't accept the rule, which is left out while the rest of the part applies.
// The host decodes its half of the rule into its trial rule as it goes.
NocRules::Decode NocRules::decodeRule(uint8_t encoding, const uint8_t* fields, size_t size,
                                      NocRuleMatch& match, NocRuleContent& content, Facts& facts) {
  match.clear();
  memset(&content, 0, sizeof(content));
  facts = Facts{};
  if (_host->hostField(0, &encoding, 1) != NocHost::Field::Accept) return Decode::Skip;
  if (fixedRule(encoding)) return _host->hostFinish(match) ? Decode::Apply : Decode::Skip;

  const bool packetRule = encoding == PacketDrop;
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
  // The host is asked about every field. It runs its own and may refuse one of the core's.
  const uint8_t* throttleBytes = nullptr;   // 04, 05, 06, 08 and 0C, as the host accepted them
  const uint8_t* hopBytes = nullptr;
  const uint8_t* tagByte = nullptr;
  const uint8_t* typeBytes = nullptr;
  while (size) {
    const uint8_t tag = fields[0];
    const size_t length = fields[1];
    fields += 2;
    size -= 2;
    if (packetRule && (tag < 4 || tag == 7 || tag == 0x12 || (tag >= ShadowFresh && tag <= ExactNames) || tag == IgnoreCaps)) return Decode::Skip;
    if (!packetRule && ((tag >= 8 && tag <= 10) || tag == 0x13 || tag == Route)) return Decode::Skip;
    const NocHost::Field host = _host->hostField(tag, fields, length);
    if (host == NocHost::Field::Invalid) return Decode::Invalid;
    if (host == NocHost::Field::Skip) return Decode::Skip;
    if (host == NocHost::Field::NotMine && !decodeField(tag, fields, length, match, content)) return Decode::Skip;
    switch (tag) {
      case 4: throttleBytes = fields; break;
      case 5: hopBytes = fields; break;
      case 6: tagByte = fields; break;
      case 8: typeBytes = fields; break;
      case 0x0C: facts.letThrough = fields[0] == 1; break;
    }
    size -= length;
    fields += length;
  }

  const uint32_t tags = seen[0];
  const auto has = [tags](unsigned tag) { return (tags & (uint32_t(1) << tag)) != 0; };
  const auto any = [tags](uint32_t fields) { return (tags & fields) != 0; };
  const bool stops = !facts.letThrough;
  const uint16_t throttle = throttleBytes ? uint16_t(throttleBytes[0] | throttleBytes[1] << 8) : 0;
  if (has(CountOnly) && (!stops || has(ShadowFresh) || has(RenewOnDrop))) return Decode::Skip;
  // What rules on encrypted messages can't be combined with: anything that needs them read.
  constexpr uint32_t NeedsReading = these(1, 2, 3, 7, 9, 10, 0x12, 0x13, ShadowFresh, LiteralText, ExactNames, IgnoreCaps);
  if (has(RepeatedBlock) && (!stops || !has(6) || match.onlyNewNames || any(NeedsReading | these(Unreadable)))) return Decode::Skip;
  if (has(Unreadable)) {
    const bool fromHere = hopBytes && !hopBytes[0] && !hopBytes[1];   // 05 = 00 00
    if (!stops || match.onlyNewNames || any(NeedsReading) ||
        !(has(6) || (packetRule && (fromHere || any(these(EntryRelay, 0x0E)))))) return Decode::Skip;
    for (uint8_t i = 0; tagByte && i < match.spared; ++i) if (match.sparedTags[i] != tagByte[0]) return Decode::Skip;
  }
  if (has(Allowance)) {
    if (!stops || !has(4) || any(these(10, ShadowFresh, RenewOnDrop))) return Decode::Skip;
    if (match.onlyNewNames && (packetRule || any(these(2, 6, 0x12, LiteralText, ExactNames, IgnoreCaps)))) return Decode::Skip;
  }
  if ((has(EntryRelay) && has(0x0E)) || (has(2) && has(0x12)) ||
      (has(6) && has(0x13)) || (!stops && (has(4) || has(10)))) {
    return Decode::Skip;
  }
  // 1E folds the text conditions of the rule: the core's own (16, 17) always, and the host's
  // patterns (02, 03) only where the host says it can fold them. Never 12.
  if (has(IgnoreCaps) && (!any(these(2, 3, LiteralText, ExactNames)) || has(0x12) ||
                          (any(these(2, 3)) && !(_host->kinds() >> NK_PATTERN_NOCASE & 1)))) return Decode::Skip;
  if ((has(3) && match.literalMode) ||
      ((has(2) || has(0x12)) && match.nameBytes) ||
      (match.shadowFresh && (!stops || throttle || match.renewUnits)) ||
      (match.renewUnits && (!stops || match.leaseUnits > match.maxUnits))) {
    return Decode::Skip;
  }
  const bool routed = match.route & RouteDirect;
  if (throttle && !has(10) && (has(Allowance) || match.countOnly || routed)) {
    // The host's own throttle can't do this. Without 1B it's the same as an allowance of one.
    if (!match.allowance) match.allowance = 1;
    match.slowSeconds = throttle;
  }
  const uint16_t types = typeBytes ? uint16_t(typeBytes[0] | typeBytes[1] << 8) : packetRule ? 0 : GroupTextType;
  const bool hash = has(6);
  if (packetRule) {
    if (!types || (match.hasOrigin && types != AdvertType)) return Decode::Skip;
    if (has(10)) {
      if (types != AdvertType || match.hasOrigin || !throttle) return Decode::Skip;
      match.originThrottleSeconds = throttle;
    }
    // Routed text and traces only, slowed or counted but never blocked. A routed packet's path
    // is the road ahead, so nothing here may look at who relayed it.
    if (routed && ((types & ~(TextType | TraceType)) || !(has(4) || has(CountOnly)) ||
                   any(these(5, 6, 9, 10, EntryRelay, 0x0E, 0x10, 0x11, RenewOnDrop, RepeatedBlock, Unreadable)) || !stops ||
                   match.perRepeater || (has(0x13) && types != TextType))) return Decode::Skip;
    if ((hash || match.unreadable) && (types & ~(GroupTextType | GroupDataType))) return Decode::Skip;
  } else {
    const bool alias = content.aliases != 0, named = match.hasName;
    if ((unsigned)alias + (unsigned)named + (unsigned)hash != 1) return Decode::Skip;
    // Something beyond the channel to match on.
    if (!hash && !any(these(2, 3, 4, 5, EntryRelay, 0x0E, 0x0F, 0x10, 0x11, 0x12, LiteralText, ExactNames)) &&
        !match.shadowFresh && !match.countOnly) return Decode::Skip;
  }
  facts.channelTag = hash || match.unreadable;
  // A let-through on a channel this build can't read would match nothing, while the blocks
  // signed beside it go on and stop what it lets through. So it is left out, and with it its
  // whole part (card 10a-F6).
  if (facts.letThrough && !readsChannelOf(match, content)) return Decode::Skip;
  return _host->hostFinish(match) ? Decode::Apply : Decode::Skip;
}

// ---------------------------------------------------------------- applying a part

bool NocRules::supports(uint8_t schema, uint8_t version) const {
  // A schema ID fixes record semantics. Later nonzero versions only add records or TLVs.
  if (!_host || !version) return false;
  return schema == 1 || (schema == 2 && (_host->kinds() >> NK_SCHEMA2 & 1));
}

bool NocRules::apply(const mesh::noc::Part& part) {
  if (!_host) return false;
  const uint64_t now = _host->uptimeMillis();
  Update updates[MaxUpdates];
  size_t count = 0, offset = 0;
  unsigned skipped = 0;
  const uint8_t* spam = nullptr;
  NocRuleMatch match;
  NocRuleContent content;
  Facts facts;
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
      if (_module && encoding == SpamControl) {
        if (part.schema != 2 || spam || end - bytes < 3 || bytes[0] != 2) return false;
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
        const Decode result = decodeRule(encoding, bytes, fieldCount, match, content, facts);
        if (result == Decode::Invalid) return false;
        // Under the feed time floor a part's age is unknown, so it may only narrow: one holding a
        // let-through, or an action this build doesn't know, is refused whole (card 10a-9, (a)).
        if (part.provisional && mayLetThrough(bytes, fieldCount)) return false;
        // The owner's chanhash setting turns off channel-tag rules only. The rest
        // of the part still applies.
        const bool tagOff = facts.channelTag && !_channelHash;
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

  // E1 is judged before anything is applied. Skip leaves out only it.
  if (spam) {
    const NocHost::Field check = _module->checkRecord(part.publisher, spam);
    if (check == NocHost::Field::Skip) {
      spam = nullptr;
      ++skipped;
    } else if (check != NocHost::Field::Accept) {
      return false;
    }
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
  _host->hostPart(part.revision, part.index);
  for (size_t i = 0; i < count; ++i) {
    const Update& entry = updates[i];
    if (entry.encoding == ClearRule) continue;
    Slot& slot = _slots[entry.slot];
    decodeRule(entry.encoding, entry.fields, entry.size, match, content, facts);
    const bool fresh = slot.expires <= now || !slot.match.sameAs(match) || !slot.content.same(content);
    const bool changed = _host->hostInstall(entry.slot, fresh) || fresh;
    // A refresh of an unchanged, live, renewing rule must not shorten a lease
    // that drops have already extended.
    // Under the feed time floor a lease is at most ProvisionalLeaseSeconds and 18 doesn't renew it.
    const bool renews = match.renewUnits && !part.provisional;
    const uint64_t keptExpiry = (!changed && renews) ? slot.expires : 0;
    if (changed) {
      clearCounts(entry.slot);
      slot.match = match;
      slot.content = content;
      slot.letThrough = facts.letThrough;
      slot.channelTag = facts.channelTag;
      slot.hits = 0;
      slot.hasKey = hashtagKey(match.channel(), slot.key, slot.keyTag);
    }
    memcpy(slot.publisher, part.publisher, sizeof(slot.publisher));
    slot.schema = part.schema;
    slot.id = entry.id;
    slot.match.order = match.order;
    uint64_t lease = uint64_t(match.leaseUnits) * LeaseUnitMillis;
    if (part.provisional && lease > ProvisionalLeaseMillis) lease = ProvisionalLeaseMillis;
    slot.expires = now + lease;
    slot.renewalDeadline = renews ? now + uint64_t(match.maxUnits) * LeaseUnitMillis : 0;
    if (keptExpiry > slot.expires) slot.expires = keptExpiry < slot.renewalDeadline ? keptExpiry : slot.renewalDeadline;
  }
  if (spam) _module->commitRecord(part.publisher, spam, part.provisional);
  updateExpiry(now);
  return true;
}

uint8_t NocRules::lastRuleField() { return LastField; }

void NocRules::endRule(size_t index) {
  Slot& slot = _slots[index];
  clearCounts(index);
  slot.expires = 0;
  slot.hasKey = false;
  memset(slot.key, 0, sizeof(slot.key));
  if (_host) _host->hostDrop(index);
}

void NocRules::updateExpiry(uint64_t now) {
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

bool NocRules::samePublisher(uint8_t a, uint8_t b) const {
  if (a >= MaxRules || b >= MaxRules) return false;
  return _slots[a].schema == _slots[b].schema &&
         memcmp(_slots[a].publisher, _slots[b].publisher, sizeof(_slots[a].publisher)) == 0;
}

void NocRules::endNow(uint8_t slot, uint64_t now) {
  if (slot >= MaxRules || !_slots[slot].expires) return;
  endRule(slot);
  updateExpiry(now);
}

int NocRules::ruleCount(uint64_t now) {
  if (now >= _nextExpiry) updateExpiry(now);
  return _ruleCount;
}

void NocRules::publisherRemoved(const uint8_t* publisher) {
  if (_module) _module->publisherRemoved(publisher);
  if (!memcmp(_skipPublisher, publisher, sizeof(_skipPublisher))) _skipped = 0;
  for (size_t i = 0; i < MaxRules; ++i) {
    Slot& slot = _slots[i];
    if (slot.expires && memcmp(slot.publisher, publisher, sizeof(slot.publisher)) == 0) endRule(i);
  }
  updateExpiry(_host ? _host->uptimeMillis() : 0);
}

// A fresh part is let through every feed rule for the rest of this receive, by its hash, so a
// later packet in the same buffer isn't. The host is told of every checked part.
void NocRules::partChecked(const mesh::Packet* packet, const NocCheckedPart& part) {
  if (part.fresh) {
    packet->calculatePacketHash(_verifiedHash);
    _verified = true;
  }
  if (_host) _host->passVerified(packet, part);
}

// The advert's key is its first bytes. Kept for this receive only: receiving() forgets it, so
// a later packet in the same buffer can't inherit it.
void NocRules::advertVerified(const mesh::Packet* packet) {
  if (packet->getPayloadType() == PAYLOAD_TYPE_ADVERT && packet->payload_len >= PUB_KEY_SIZE) _advert = packet;
}

// 1B who = 1 learns every sender on a channel the owner stores, while the host is on, whether or
// not a rule is active. The message is the one the host is about to read.
void NocRules::groupText(const mesh::Packet& packet, const mesh::GroupChannel& channel, const uint8_t* data,
                         size_t len) {
  if (!_host || !_host->hostEnabled() || !_host->storesChannel(channel)) return;
  char sender[MAX_PACKET_PAYLOAD + 1];
  char text[1];   // not needed
  bool hasText = false, hasSender = false;
  parseGroupText(data, len, sender, sizeof(sender), text, sizeof(text), &hasText, &hasSender);
  if (hasSender) heardName(packet, sender, _host->uptimeMillis());
}

// ---------------------------------------------------------------- matching

NocVerdict NocRules::check(uint8_t number, NocPacketHash& hash, const char* sender, const char* text,
                           const mesh::GroupChannel* channel, uint64_t now) {
  if (!_host || !_host->hostEnabled() || number >= MaxRules) return NocVerdict::Pass;
  // The feed itself always gets through: a current part (repeats included) and a fresh
  // verified one, known by its hash so that a later packet in the same buffer isn't.
  if (_partIsCurrent || (_verified && memcmp(_verifiedHash, hash.hash(), MAX_HASH_SIZE) == 0)) return NocVerdict::Pass;
  if (!mayMatch(number, channel)) return NocVerdict::Pass;
  Slot& slot = _slots[number];
  const NocRuleMatch& match = slot.match;
  const mesh::Packet& packet = hash.packet();
  const uint8_t* origin = _advert == &packet ? packet.payload : nullptr;
  if (slot.channelTag && !_channelHash) return NocVerdict::Pass;
  if (match.originThrottleSeconds && !origin) return NocVerdict::Pass;
  if (match.hasOrigin && !(origin && memcmp(match.data, origin, mesh::noc::PublicKeySize) == 0)) return NocVerdict::Pass;
  const bool named = match.hasName || slot.content.aliases;
  const bool contentOnly = match.nameBytes || match.literalMode || match.shadowFresh || match.onlyNewNames;
  if (!channel) {
    // The packet pass: a rule that needs the message read waits for it.
    if (named || contentOnly) return NocVerdict::Pass;
    if (origin && admitsAdvert(number, origin, now)) return NocVerdict::Pass;
  } else {
    // mayMatch() has checked the channel.
    if (contentOnly) {
      if (!matchesContent(slot, sender, text, now)) return NocVerdict::Pass;
      if (match.shadowFresh) {
        slot.hits++;   // what it would have stopped
        return NocVerdict::Pass;
      }
    }
  }
  if (skips(number, hash, now)) return NocVerdict::Pass;
  if (!slot.letThrough) return NocVerdict::Match;
  // A feed let-through exempts only its own publisher's later rules. The owner's stay in force.
  // The host never tells its own rules of it, so it's counted here.
  _exempt |= _publisherBits[number];
  slot.hits++;
  return NocVerdict::LetThrough;
}

bool NocRules::mayMatch(uint8_t number, const mesh::GroupChannel* channel) const {
  if (!_host || number >= MaxRules) return false;
  if (_exempt & _publisherBits[number]) return false;   // its publisher let this packet through
  if (!channel) return true;
  const Slot& slot = _slots[number];
  if ((slot.match.hasName || slot.content.aliases) && !matchesChannel(slot, *channel)) return false;
  // Names are learned only on channels the owner stores (the scorer's for 15, the NOC's own
  // for 1B). Anywhere else every name would be new, so these rules match nothing there.
  return !((slot.match.shadowFresh || slot.match.onlyNewNames) && !_host->storesChannel(*channel));
}

void NocRules::applied(uint8_t number, uint8_t action, uint64_t now) {
  if (number >= MaxRules) return;
  Slot& slot = _slots[number];
  slot.hits++;
  if (action != Dropped || !slot.match.renewUnits) return;
  uint64_t extended = now + uint64_t(slot.match.renewUnits) * LeaseUnitMillis;
  if (extended > slot.renewalDeadline) extended = slot.renewalDeadline;
  if (extended > slot.expires) slot.expires = extended;
}

namespace {
// ASCII only: A-Z equal a-z, every other byte (UTF-8 included) must be equal as it is.
inline uint8_t foldAscii(uint8_t c) { return (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c; }
bool sameBytes(const char* a, const char* b, size_t n, bool fold) {
  if (!fold) return memcmp(a, b, n) == 0;
  for (size_t i = 0; i < n; ++i) if (foldAscii(a[i]) != foldAscii(b[i])) return false;
  return true;
}
bool containsBytes(const char* text, const char* needle, bool fold) {
  if (!fold) return strstr(text, needle) != nullptr;
  const size_t n = strlen(needle);
  for (size_t at = 0, left = strlen(text); n <= left; ++at, --left) {
    if (sameBytes(text + at, needle, n, true)) return true;
  }
  return false;
}
}  // namespace

bool NocRules::matchesContent(const Slot& slot, const char* sender, const char* text, uint64_t now) const {
  const NocRuleMatch& match = slot.match;
  const bool fold = match.ignoreCaps;
  if (match.nameBytes) {
    if (!sender) return false;
    const size_t length = strlen(sender);
    bool found = false;
    for (size_t offset = 0; offset < match.nameBytes;) {
      const uint8_t n = match.names()[offset++];
      if (length == n && sameBytes(sender, reinterpret_cast<const char*>(match.names()) + offset, n, fold)) {
        found = true;
        break;
      }
      offset += n;
    }
    if (!found) return false;
  }
  if (match.literalMode) {
    if (!text) return false;
    const char* literal = slot.content.literal;
    const size_t wanted = strlen(literal);
    if (match.literalMode == 1 && !containsBytes(text, literal, fold)) return false;
    if (match.literalMode == 2 && (strlen(text) < wanted || !sameBytes(text, literal, wanted, fold))) return false;
    if (match.literalMode == 3 && (strlen(text) != wanted || !sameBytes(text, literal, wanted, fold))) return false;
  }
  if (match.onlyNewNames) {
    const uint32_t seconds = now / 1000;
    return sender && !_names.warming(seconds) && !_names.known(sender, seconds);
  }
  return !match.shadowFresh || (sender && _host->unfamiliarName(sender, now / 1000));
}

// The allowance this packet counts against, as the time it's full again. Each one let through
// moves that on by one step (field 04), so the allowance refills by one a step.
// A flood of made-up repeaters can fill the table. It can't push out one still in use, and
// whoever finds the table full shares the rule's own allowance.
uint64_t& NocRules::allowanceFor(size_t slot, const mesh::Packet& packet, uint64_t now) {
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
// Not inlined: a hash and a key would otherwise be on the stack for every rule. Stored and spared
// keys are tried one at a time, so only one is ever on the stack.
__attribute__((noinline)) bool NocRules::readable(const NocRuleMatch& match, const mesh::Packet& packet) const {
  if (_read == &packet) return true;
  const uint8_t tag = packet.payload[0];
  mesh::GroupChannel key;
  for (int from = 0; _host->storedKeys(tag, &key, 1, from) == 1; ++from) {
    if (keyFits(key.secret, packet)) return true;
  }
  for (uint8_t i = 0; i < match.spared; ++i) {
    if (match.sparedTags[i] != tag) continue;
    memset(&key, 0, sizeof(key));
    memcpy(key.secret, match.data + i * CIPHER_KEY_SIZE, CIPHER_KEY_SIZE);
    if (!_host->storesChannel(key) && keyFits(key.secret, packet)) return true;   // a stored key has had its turn
  }
  return _savedKeys && savedKeyFits(_savedKeys, _savedContext, tag, packet);
}

bool NocRules::passedBefore(size_t slot, NocPacketHash& hash, uint64_t now) const {
  for (const Passed& entry : _passed) {
    if ((entry.slots >> slot & 1) && uint32_t(now / 1000) - entry.at < PassedSeconds &&
        memcmp(entry.hash, hash.hash(), MAX_HASH_SIZE) == 0) return true;
  }
  return false;
}

void NocRules::notePassed(size_t slot, NocPacketHash& hash, uint64_t now) {
  const uint32_t at = now / 1000;
  Passed* entry = nullptr;
  for (Passed& other : _passed) {   // another rule has just let this packet through
    if (other.slots && other.at == at && memcmp(other.hash, hash.hash(), MAX_HASH_SIZE) == 0) entry = &other;
  }
  if (!entry) {
    entry = &_passed[_nextPassed];
    _nextPassed = (_nextPassed + 1) % (sizeof(_passed) / sizeof(_passed[0]));
    memcpy(entry->hash, hash.hash(), MAX_HASH_SIZE);
    entry->at = at;
    entry->slots = 0;
  }
  entry->slots |= 1u << slot;
}

// The rest of a rule fits the packet. Is there a reason to leave the packet alone after all?
bool NocRules::skips(size_t number, NocPacketHash& hash, uint64_t now) {
  Slot& slot = _slots[number];
  const NocRuleMatch& match = slot.match;
  const mesh::Packet& packet = hash.packet();
  if (match.blockWidth && !holdsBlock(match, packet)) return true;
  if (match.nodeRoles && !namesNode(match, packet)) return true;
  if (match.unreadable && (!encryptedBlocks(packet) || readable(match, packet))) return true;
  const bool routed = match.route & RouteDirect;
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
  slot.hits++;   // what it would have stopped
  if (routed) notePassed(number, hash, now);
  return true;
}

void NocRules::formatRuleStatus(const char* arg, char* reply) {
  const uint64_t now = _host ? _host->uptimeMillis() : 0;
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
                          !slot.letThrough ? "drops" : "forwards";
    snprintf(reply, CLI_REPLY_MAX, "%ld/%d schema=%02X id=%02X %s=%lu left=%lus key=%s%s",
             page, count, slot.schema, slot.id, counter, (unsigned long)slot.hits,
             (unsigned long)((slot.expires - now + 999) / 1000), key,
             lacksChannel(slot) ? " channel=not-added" : "");
  }
}

void NocRules::clearCounts(size_t slot) {
  for (AdvertBudget& entry : _advertBudgets) {
    if (entry.until && entry.slot == slot) entry.until = 0;
  }
  for (RepeaterAllowance& entry : _repeaters) if (entry.slot == slot) entry.full = 0;
  for (Passed& entry : _passed) entry.slots &= ~(1u << slot);
  _slots[slot].allowanceFull = 0;
}

bool NocRules::admitsAdvert(uint8_t slot, const uint8_t* advertKey, uint64_t now) {
  const auto seconds = _slots[slot].match.originThrottleSeconds;
  if (!seconds) return false;
  if (_slots[slot].match.nodeRoles && !namesNode(_slots[slot].match, advertKey, 4, nullptr)) return false;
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
bool NocRules::derivedChannel(const Slot& slot, mesh::GroupChannel& channel) const {
  mesh::GroupChannel stored;
  if (!slot.hasKey || !readsUnstored() || _host->storedChannelByName(slot.match.channel(), stored)) return false;
  memset(channel.secret, 0, sizeof(channel.secret));
  memcpy(channel.secret, slot.key, sizeof(slot.key));
  channel.hash[0] = slot.keyTag;
  return true;
}

bool NocRules::unstoredChannel(int index, uint8_t tag, mesh::GroupChannel& channel) const {
  const Slot& slot = _slots[_ordered[index]];
  if (slot.hasKey) return slot.keyTag == tag && derivedChannel(slot, channel);
  // An alias rule: the key of the alias with this tag, if the owner hasn't stored that alias.
  // Tags differ between aliases, so one answer is all there is to give.
  for (size_t i = 0; i < AliasCount; ++i) {
    if ((slot.content.aliases & (1u << i)) && AliasKeys[i].tag == tag) return aliasUnstored(i, channel);
  }
  return false;
}

// Can this build read the channel the rule names (true if it names none)? Read: a channel the
// owner stores by that name, or, where the host reads unstored channels (Plus and BBN Brew), a #
// name or a built-in alias. A private name (no #) needs the owner's entry on every build. Every
// alias the rule names must be read.
bool NocRules::readsChannelOf(const NocRuleMatch& match, const NocRuleContent& content) const {
  mesh::GroupChannel stored;
  const bool reads = readsUnstored();
  if (match.hasName && !(reads && match.data[0] == '#' && match.data[1]) &&
      !_host->storedChannelByName(match.channel(), stored)) return false;
  for (size_t i = 0; i < AliasCount; ++i) {
    if ((content.aliases >> i & 1) && !reads && !_host->storedChannelByName(ChannelAliases[i], stored)) return false;
  }
  return true;
}

bool NocRules::letThroughUnread(uint8_t slot) const {
  if (slot >= MaxRules || !_slots[slot].expires || !_slots[slot].letThrough) return false;
  return !readsChannelOf(_slots[slot].match, _slots[slot].content);
}

// The key of alias `i` as a channel, while the owner hasn't stored a channel of that name and
// the host reads unstored channels (Plus and BBN). Once the owner does, theirs is used.
bool NocRules::aliasUnstored(size_t i, mesh::GroupChannel& channel) const {
  mesh::GroupChannel stored;
  if (!readsUnstored() || _host->storedChannelByName(ChannelAliases[i], stored)) return false;
  memset(channel.secret, 0, sizeof(channel.secret));
  memcpy(channel.secret, AliasKeys[i].key, sizeof(AliasKeys[i].key));
  channel.hash[0] = AliasKeys[i].tag;
  return true;
}

// The rule can't match anything until the owner adds a channel it names.
bool NocRules::lacksChannel(const Slot& slot) const {
  if (!slot.match.hasName && !slot.content.aliases) return false;
  mesh::GroupChannel stored;
  if (slot.match.hasName) {
    if (!slot.hasKey || !readsUnstored()) return !_host->storedChannelByName(slot.match.channel(), stored);
    if (!slot.match.shadowFresh && !slot.match.onlyNewNames) return false;
    mesh::GroupChannel channel{};   // a rule that learns names learns them only where they're stored
    memcpy(channel.secret, slot.key, sizeof(slot.key));
    channel.hash[0] = slot.keyTag;
    return !_host->storesChannel(channel);
  }
  for (size_t i = 0; i < AliasCount; ++i) {
    if (!(slot.content.aliases & (1u << i))) continue;
    if (readsUnstored() || _host->storedChannelByName(ChannelAliases[i], stored)) return false;   // read, or stored
  }
  return true;
}

bool NocRules::matchesChannel(const Slot& slot, const mesh::GroupChannel& channel) const {
  mesh::GroupChannel stored;
  if (slot.match.hasName) {
    // Another feature, such as the bot, can hold the key of a channel the owner hasn't stored. Only
    // a host that reads such channels (NK_CHAN_UNSTORED) matches there (derivedChannel()):
    // elsewhere the rule matches nothing until the owner adds the channel.
    if (derivedChannel(slot, stored)) return memcmp(stored.secret, channel.secret, sizeof(channel.secret)) == 0;
    return _host->storedChannelByName(slot.match.channel(), stored) &&
           memcmp(stored.secret, channel.secret, sizeof(channel.secret)) == 0;
  }
  for (size_t i = 0; i < AliasCount; ++i) {
    if (!(slot.content.aliases & (1u << i))) continue;
    if (_host->storedChannelByName(ChannelAliases[i], stored)) {
      if (memcmp(stored.secret, channel.secret, sizeof(channel.secret)) == 0) return true;
    } else if (aliasUnstored(i, stored) && memcmp(stored.secret, channel.secret, sizeof(channel.secret)) == 0) {
      return true;
    }
  }
  return false;
}
