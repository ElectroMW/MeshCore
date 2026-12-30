#pragma once

// NocHost.h: the plug-in point between the NOC feed's rules and a packet filter.
//
// The NOC core (NocRules) decodes the feed, keeps the rules, their leases and their order, and
// runs every condition that is plain bytes or text. A host is the filter the rules are applied
// through: it runs the conditions it knows natively and says which those are. The core holds no
// filter types, so a host can be any filter. Each build has at most one host, nocHost(); with
// none, no rule applies and the feed is still relayed.
//
// What the core enforces, whatever a host does:
// - a current part of a trusted feed (repeats included) and a fresh verified part always pass;
// - a rule is never wider than signed: a host says Accept only for a field it runs in full, a
//   Skip leaves out the whole rule, and a let-through that can't be accepted refuses the part;
// - the owner's settings: with hostEnabled() false no rule runs, and `noc chanhash off` turns
//   channel-tag rules off.

#include <Mesh.h>
#include <Packet.h>
#include <stddef.h>
#include <string.h>

// What a rule asks for beyond the host's own rule. Everything up to `order` is compared byte by
// byte to tell a renewed rule from a changed one, so there is no padding in between, and nothing
// here is read as a string unless it is one. No member has an initialiser, so a table of them
// starts as zeros at no cost; clear() gives a rule's starting values.
struct NocRuleMatch {
  // The fields that share the space never meet in one rule that is kept (the decoder skips any
  // rule with two of them that overlap):
  uint8_t data[64];                // 07: the channel's name (hasName), up to 31 bytes and a zero, in [0, 32)
                                   // 09: the advert's public key (hasOrigin), in [0, 32)
                                   // 17: the names (nameBytes), each after its length, in [NamesAt, 64)
                                   // 19: the starts of encrypted blocks, raw (blockWidth)
                                   // 1A: the keys of the channels to spare (unreadable)
                                   // 13: after an origin, from NodesAt: 8 nodes of 4 bytes (nodeRoles)
  uint16_t originThrottleSeconds;  // 0A
  uint16_t slowSeconds;            // 04, when the allowance below is used in place of the host's throttle
  uint8_t allowance;               // 1B: messages let through before slowing starts
  uint8_t perRepeater;             //     each first repeater has an allowance of its own
  uint8_t onlyNewNames;            //     only names not heard before are slowed
  uint8_t hasName;
  uint8_t hasOrigin;
  uint8_t literalMode;             // 16
  uint8_t nameBytes;               // 17
  uint8_t shadowFresh;             // 15
  uint8_t renewUnits;              // 18
  uint8_t maxUnits;
  uint8_t blockWidth;              // 19: bytes of each
  uint8_t blockBytes;              //     and of all of them
  uint8_t unreadable;              // 1A: only messages no stored or spared channel can read
  uint8_t spared;                  //     how many keys are in `data`
  uint8_t sparedTags[4];           //     and the channel tag of each
  uint8_t route;                   // 1C: 1 flooded, 2 routed, 3 both. The same bits as the filter's routes
  // 13, sender or recipient. Used only where the host can't run it natively.
  uint8_t nodeRoles;               //     1 sender, 2 recipient, 3 either
  uint8_t nodeCount;
  uint8_t nodeWidths[2];           //     two bits for each node: its bytes, less one
  // 1D and 1E share one byte, so a slot costs no more RAM. clear() zeroes both, and sameAs()
  // compares the whole byte with the rest.
  uint8_t countOnly : 1;           // 1D
  uint8_t ignoreCaps : 1;          // 1E: the rule's text conditions ignore A-Z against a-z
  uint8_t unusedBits : 6;
  uint8_t order;                   // 0D. From here on a change doesn't start the rule afresh
  uint8_t leaseUnits;              // 14

  static constexpr size_t MaxName = 31;
  static constexpr size_t NodesAt = 32;
  static constexpr size_t NamesAt = 32;
  static constexpr size_t MaxNameBytes = sizeof(data) - NamesAt - 1;   // 17's length is below 32
  // A rule's starting values: no conditions, order 0x80 and a lease of four units.
  void clear() {
    memset(this, 0, sizeof(*this));
    order = 0x80;
    leaseUnits = 4;
  }
  // The name of the channel the rule is for, "" if it has none.
  const char* channel() const { return hasName ? reinterpret_cast<const char*>(data) : ""; }
  const uint8_t* names() const { return data + NamesAt; }
  bool sameAs(const NocRuleMatch& other) const {
    return memcmp(this, &other, offsetof(NocRuleMatch, order)) == 0;
  }
};
static_assert(offsetof(NocRuleMatch, order) == 64 + 2 * 2 + 24, "NocRuleMatch::sameAs() compares padding");
static_assert(NocRuleMatch::MaxName + 1 <= NocRuleMatch::NamesAt, "07's name and 17's names overlap");

// Field 16's literal and field 01's aliases. Kept by the core, so the rule a host is handed never
// carries them: a host's own matcher would read a literal as a pattern.
struct NocRuleContent {
  char literal[64];    // 16: the text, zero-filled
  uint8_t aliases;     // 01: bit n for ChannelAliases[n]
  bool same(const NocRuleContent& other) const { return memcmp(this, &other, sizeof(*this)) == 0; }
};

// Bit n of NocHost::kinds(): the condition kinds the host runs natively.
enum NocKind : uint8_t {
  NK_TYPES, NK_ROUTE_FLOOD, NK_ROUTE_DIRECT, NK_HOPS, NK_LEN, NK_CHAN_TAG, NK_CHAN_STORED,
  NK_CHAN_UNSTORED,          // # channel the owner hasn't added (8a)
  NK_SENDER_PATTERN, NK_TEXT_PATTERN,
  NK_PATTERN_NOCASE,         // 1E on 02/03. jh1: partial (letter expansion, 3.2); jh2: full (9b)
  NK_FIRST_REPEATER, NK_THROTTLE, NK_LET_THROUGH,
  NK_NODE_LIST_NATIVE, NK_LOOKALIKE_NAME /*12*/, NK_UNFAMILIAR /*15*/,
  NK_SPAM_POLICY /*E1*/, NK_SCHEMA2,
  NK_COUNT
};                           // no NK_PROB: no NOC field sets a probability
static_assert(NK_COUNT <= 32, "NocHost::kinds() is 32 bits");

// The packet a check is about, and its hash, worked out the first time it's asked for.
class NocPacketHash {
public:
  virtual const mesh::Packet& packet() const = 0;
  virtual const uint8_t* hash() = 0;   // MAX_HASH_SIZE bytes
protected:
  ~NocPacketHash() = default;
};

// A feed part the NOC receiver has checked, in the packet being received. `fresh`: it passed the
// replay and age checks, so the core lets it through every feed rule. `current`: it is up to date
// (a repeat of the latest included), so a host may protect its relay.
struct NocCheckedPart {
  const uint8_t* signedBytes;   // application id, length, then the signed bytes
  size_t len;
  bool fresh;
  bool current;
};

class NocHost {
public:
  enum class Field { Accept, Skip, Invalid, NotMine };

  // One field of a rule being decoded, in wire order, for the host's trial rule. Tag 0 starts a
  // rule: `value` is its one-byte encoding. Accept: the host runs the field in full. Skip: the
  // rule is left out. Invalid: the whole part is refused. NotMine: the host has nothing to do
  // with it, and the core runs it if it can.
  virtual Field hostField(uint8_t tag, const uint8_t* value, size_t len) = 0;
  // Every field has been given. `match` is the core's final half. False: the rule is left out.
  virtual bool hostFinish(const NocRuleMatch& match) = 0;
  // Put the trial rule in `slot`. `fresh`: the core starts the rule afresh, so must the host.
  // Otherwise the host keeps the rule it has, and its counts, if it's the same one. True if the
  // host's rule changed.
  virtual bool hostInstall(uint8_t slot, bool fresh) = 0;
  // The part whose rules the next hostInstall() calls put in place: its revision and its index.
  virtual void hostPart(uint32_t revision, uint8_t index) {}
  virtual void hostDrop(uint8_t slot) = 0;
  // The NOC receiver has checked a part in this packet (see NocCheckedPart). The core has already
  // let a fresh one through its own rules; this is for the host's own, such as a forwarding pause.
  virtual void passVerified(const mesh::Packet* packet, const NocCheckedPart& part) {}
  virtual uint32_t kinds() const = 0;          // a jh1 partial kind sets its bit and is listed in docs
  virtual const char* hostName() const = 0;    // "jh1", "jh2"
  virtual bool hostEnabled() const = 0;
  virtual bool storesChannel(const mesh::GroupChannel& ch) const = 0;
  virtual bool storedChannelByName(const char* name, mesh::GroupChannel& out) const = 0;
  // The keys of stored channels on `tag` that core didn't try for the packet being received,
  // from the `from`-th of them on.
  virtual int storedKeys(uint8_t tag, mesh::GroupChannel out[], int max, int from = 0) const = 0;
  virtual uint64_t uptimeMillis() const = 0;
  // With NK_SPAM_POLICY: does the owner let the feed set the spam scorer? Off: E1 is left out.
  virtual bool spamFeedAllowed() const { return false; }
  // 15: a sender the host's scorer hasn't heard on stored channels. Only with NK_UNFAMILIAR.
  virtual bool unfamiliarName(const char* sender, uint32_t nowSeconds) { return false; }

protected:
  ~NocHost() = default;
};

// The build's host. Null: no rules apply and the feed is still relayed.
NocHost* nocHost();

enum class NocVerdict { Pass, Match, LetThrough };
