#pragma once

#include "PacketFilter.h"
#include "NocFeedRules.h"

// What a rule asks for beyond the filter's own FilterRule. Everything up to `order` is
// compared byte by byte to tell a renewed rule from a changed one, so there is no padding
// in between, and nothing here is read as a string unless it is one.
struct NocRuleMatch {
  // One rule never has two of these, so they share the space:
  uint8_t data[64] = {};               // 07: the channel's name (hasName), up to 31 bytes and a zero
                                       // 09: the advert's public key (hasOrigin)
                                       // 19: the starts of encrypted blocks, raw (blockWidth)
                                       // 1A: the keys of the channels to spare (unreadable)
                                       // 13: after an origin, from NodesAt: 8 nodes of 4 bytes (nodeRoles)
  uint16_t originThrottleSeconds = 0;  // 0A
  uint16_t slowSeconds = 0;            // 04, when the allowance below is used in place of FilterRule::throttle
  uint8_t allowance = 0;               // 1B: messages let through before slowing starts
  uint8_t perRepeater = 0;             //     each first repeater has an allowance of its own
  uint8_t onlyNewNames = 0;            //     only names not heard before are slowed
  uint8_t hasName = 0;
  uint8_t hasOrigin = 0;
  uint8_t literalMode = 0;             // 16
  uint8_t nameBytes = 0;               // 17
  uint8_t shadowFresh = 0;             // 15
  uint8_t renewUnits = 0;              // 18
  uint8_t maxUnits = 0;
  uint8_t blockWidth = 0;              // 19: bytes of each
  uint8_t blockBytes = 0;              //     and of all of them
  uint8_t unreadable = 0;              // 1A: only messages no stored or spared channel can read
  uint8_t spared = 0;                  //     how many keys are in `data`
  uint8_t sparedTags[4] = {};          //     and the channel tag of each
  uint8_t route = 0;                   // 1C: 1 flooded, 2 routed, 3 both. The same bits as FILTER_ROUTE_*
  // 13, sender or recipient. Used only where the filter's own rules can't hold it.
  uint8_t nodeRoles = 0;               //     1 sender, 2 recipient, 3 either
  uint8_t nodeCount = 0;
  uint8_t nodeWidths[2] = {};          //     two bits for each node: its bytes, less one
  uint8_t countOnly = 0;               // 1D
  uint8_t order = 0x80;                // 0D. From here on a change doesn't start the rule afresh
  uint8_t leaseUnits = 4;              // 14

  static constexpr size_t MaxName = 31;
  static constexpr size_t NodesAt = 32;
  // The name of the channel the rule is for, "" if it has none.
  const char* channel() const { return hasName ? reinterpret_cast<const char*>(data) : ""; }
  bool sameAs(const NocRuleMatch& other) const {
    return memcmp(this, &other, offsetof(NocRuleMatch, order)) == 0;
  }
};
static_assert(offsetof(NocRuleMatch, order) == 64 + 2 * 2 + 24, "NocRuleMatch::sameAs() compares padding");

// Names heard on channels the owner stores, for 1B's who = 1. RAM only: empty after a restart.
// A name is established once heard twice at least PromoteAfter apart, and until then it is on
// probation. A new name takes a free place or the oldest on probation, never an established
// one, so a flood of invented names can't push out the regulars. Names are kept as hashes keyed
// with a value chosen at each start.
class NocNameMemory {
public:
  static constexpr int Places = 112;
  static constexpr int MostEstablished = 96;       // so at least 16 places are always for probation
  static constexpr int PerRepeater = 4;            // with no place free, a first repeater holding this
                                                   // many on probation replaces its own oldest
  static constexpr uint32_t PromoteAfter = 180;    // seconds between the two times
  static constexpr uint32_t HeardAfter = 120;      // on probation this long, a name counts as heard
  static constexpr uint8_t EvictionsAnHour = 8;    // promotions that push out an established name
  static constexpr uint32_t WarmUp = 3600;         // no name counts as new for this long after a start

  // `now` is uptime in seconds, from the filter's 64-bit clock.
  void start(mesh::RNG* rng, uint32_t now);
  bool warming(uint32_t now) const { return now - _startedAt < WarmUp; }
  void heard(const char* name, const mesh::Packet& packet, uint32_t now);
  bool known(const char* name, uint32_t now) const;
  int established() const { return _established; }

private:
  static constexpr uint32_t IsEstablished = 0x80000000u;
  static constexpr uint32_t CameDirect = 0x40000000u;
  static constexpr uint32_t Time = 0x3FFFFFFFu;
  uint32_t _hash[Places];
  uint32_t _at[Places];         // the uptime plus 1, 0 for a free place: last heard if established,
                                // first heard on probation. And the two flags above
  uint8_t _repeater[Places];    // on probation: the first byte of the first repeater
  uint8_t _key[16];
  uint8_t _established;
  uint8_t _evicted;
  uint32_t _startedAt;
  uint32_t _hourFrom;
  mutable char _lastName[32];   // the hash of the name asked for last, as one message has many rules
  mutable uint32_t _lastHash;

  uint32_t hashOf(const char* name) const;
  int find(uint32_t hash) const;
  void promote(int place, uint32_t now);
};

class NocFilterSchema final : public NocFeedRules, public FilterRuleOverlay {
public:
  static constexpr size_t MaxRules = 16;
  explicit NocFilterSchema(FilterRules& filter) : _filter(filter) {}
  void begin();
  // Highest rule field this build understands; a rule with a higher one is skipped whole.
  static uint8_t lastRuleField();
  uint8_t highestRuleField() const override { return lastRuleField(); }
  // Rules left out of the latest applied update, over all its parts: ones this
  // build doesn't accept, channel-tag rules while chanhash is off, or a spam setting while the
  // owner has the spam feed off. Stops at 99.
  unsigned skippedRules() const override { return _skipped; }
  void formatRuleStatus(const char* arg, char* reply) override;
  bool storedChannelsOnly(int index) const override;
  bool contentOnly(int index) const override;
  bool customSender(int index) const override;
  bool customText(int index) const override;
  bool matchesContent(int index, const char* sender, const char* text,
                      uint64_t now) const override;
  bool shadowMatch(int index) override;
  void recordDrop(int index, uint64_t now) override;
  bool skips(int index, PacketHashCache& hash, uint64_t now) override;
  bool supports(uint8_t schema, uint8_t version) const override;
  bool apply(const mesh::noc::Part& part) override;
  void publisherRemoved(const uint8_t* publisher) override;
  void partIsCurrent() override { _partIsCurrent = _receiving; }
  void receiving(bool on) override { _receiving = on; _partIsCurrent = false; _read = nullptr; }
  void packetRead(const mesh::Packet* packet) override { _read = packet; }
  void savedKeysFrom(SavedKeys ask, const void* context) override {
    _savedKeys = ask;
    _savedContext = context;
  }
  void startNames(mesh::RNG* rng) override { _names.start(rng, _filter.uptimeMillis(millis()) / 1000); }
  void heardName(const mesh::Packet& packet, const char* sender, uint64_t now) override;
  const NocNameMemory& names() const { return _names; }
  int ruleCount(uint64_t now) override;
  FilterRule* ruleAt(int index) override;
  uint16_t publisherBit(int index) const override;
  bool matchesChannel(int index, const mesh::GroupChannel& channel) override;
  bool unstoredChannel(int index, uint8_t tag, mesh::GroupChannel& channel) const override;
  bool matchesVerifiedOrigin(int index, const uint8_t* advertKey) const override;
  bool admitsAdvert(int index, const uint8_t* advertKey, uint64_t now) override;
  // What the feed asks of the spam scorer. FilterRules decides what comes of it:
  // the owner's own choice always wins.
  void applySpamPolicy(uint64_t now, uint8_t& mode, uint8_t& threshold) const override;
  void clearSpamPolicy() override;

private:
  struct Slot {
    uint64_t expires = 0;
    uint64_t renewalDeadline = 0;
    uint8_t publisher[mesh::noc::PublicKeySize];
    uint8_t schema;
    uint8_t id;
    FilterRule rule;
    NocRuleMatch match;
    // The key of the # channel the rule names, held for as long as the rule. RAM only.
    uint8_t key[CIPHER_KEY_SIZE];
    uint8_t keyTag;
    bool hasKey = false;
    uint64_t allowanceFull = 0;   // when the rule's own allowance is full again
  };

  // What is left of one first repeater's allowance under one rule. Free once it's full again.
  struct RepeaterAllowance {
    uint64_t full = 0;
    uint8_t repeater[4] = {};
    uint8_t width = 0;
    uint8_t slot = 0;
  };

  struct AdvertBudget {
    uint64_t until = 0;
    uint8_t key[mesh::noc::PublicKeySize];
    uint8_t slot;
  };

  struct SpamField {
    uint64_t expires = 0;
    uint8_t value = 0;
    uint8_t active(uint64_t now) const { return expires > now ? value : 0; }
  };
  struct SpamLease {
    uint8_t publisher[mesh::noc::PublicKeySize];
    SpamField mode;
    SpamField threshold;
    bool active(uint64_t now) const { return mode.active(now) || threshold.active(now); }
  };

  // A routed packet that rules have let through. The filter sees routed packets before the
  // mesh knows them for repeats, so an identical one sent again must not count twice. One
  // that was stopped isn't kept: the mesh hasn't noted it as seen either, and it may get
  // through the next time.
  struct Passed {
    uint8_t hash[MAX_HASH_SIZE] = {};
    uint32_t at = 0;          // uptime in seconds
    uint16_t slots = 0;       // the rules that let it through
  };
  static constexpr uint32_t PassedSeconds = 60;

  FilterRules& _filter;
  uint64_t _nextExpiry = UINT64_MAX;
  Slot _slots[MaxRules];
  SpamLease _spam[mesh::noc::MaxPublishers];
  int _ruleCount = 0;
  uint8_t _ordered[MaxRules];
  uint16_t _publisherBits[MaxRules];
  AdvertBudget _advertBudgets[16];
  RepeaterAllowance _repeaters[16];
  Passed _passed[16];
  uint8_t _nextPassed = 0;
  NocNameMemory _names;
  SavedKeys _savedKeys = nullptr;
  const void* _savedContext = nullptr;
  const mesh::Packet* _read = nullptr;   // the packet being received, once a stored key has read it
  bool _receiving = false;
  bool _partIsCurrent = false;   // the packet being received is a current part of a trusted feed
  uint32_t _skipRevision = 0;
  uint8_t _skipPublisher[mesh::noc::PublicKeySize] = {};
  uint8_t _skipped = 0;

  void clearCounts(size_t slot);
  bool readable(const NocRuleMatch& match, const mesh::Packet& packet) const;
  bool passedBefore(size_t slot, PacketHashCache& hash, uint64_t now) const;
  void notePassed(size_t slot, PacketHashCache& hash, uint64_t now);
  uint64_t& allowanceFor(size_t slot, const mesh::Packet& packet, uint64_t now);
  void endRule(size_t index);
  bool derivedChannel(const Slot& slot, mesh::GroupChannel& channel) const;
  bool lacksChannel(const Slot& slot) const;

  void updateExpiry(uint64_t now);
};
