#pragma once

// NocRules.h: the NOC core's rules. Decodes the feed's rule records, keeps the rules in 16
// slots with their leases and order, and runs every condition that is plain bytes or text. It
// applies them through the build's NocHost (NocHost.h), and holds no filter types.

#include "NocHost.h"
#include "NocFeedRules.h"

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

  // `now` is uptime in seconds, from the host's 64-bit clock.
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

class NocRules : public NocFeedRules {
public:
  static constexpr size_t MaxRules = 16;
  static constexpr uint8_t Dropped = 1;   // applied(): the rule stopped the packet

  // The host the rules are applied through. Without one, the core takes no part.
  void attach(NocHost* host) { _host = host; }
  NocHost* host() const { return _host; }

  // Highest rule field this build understands; a rule with a higher one is skipped whole.
  static uint8_t lastRuleField();
  uint8_t highestRuleField() const override { return lastRuleField(); }
  // Rules left out of the latest applied update, over all its parts: ones this
  // build doesn't accept, channel-tag rules while chanhash is off, or a record the host
  // leaves out (such as a spam setting while the owner has the spam feed off). Stops at 99.
  unsigned skippedRules() const override { return _skipped; }
  void formatRuleStatus(const char* arg, char* reply) override;
  bool supports(uint8_t schema, uint8_t version) const override;
  bool apply(const mesh::noc::Part& part) override;
  void publisherRemoved(const uint8_t* publisher) override;
  void partIsCurrent() override { _partIsCurrent = _receiving; }
  void receiving(bool on) override {
    _receiving = on;
    _partIsCurrent = false;
    _verified = false;
    _read = nullptr;
  }
  void packetRead(const mesh::Packet* packet) override { _read = packet; }
  void savedKeysFrom(SavedKeys ask, const void* context) override {
    _savedKeys = ask;
    _savedContext = context;
  }
  void startNames(mesh::RNG* rng) override;
  const NocNameMemory& names() const { return _names; }

  // This packet holds a fresh, signed part from a trusted publisher: the core lets it through
  // every feed rule for the rest of this receive, by its hash, and tells the host.
  void partVerified(const mesh::Packet* packet);
  // The owner's `noc chanhash`. Off: channel-tag rules are left out.
  void setChannelHash(bool on);
  bool channelHashEnabled() const { return _channelHash; }

  // ---- for the host
  // The start of one evaluation pass: how many rules are live, in the order they run.
  int ruleCount(uint64_t now);
  uint8_t slotAt(int index) const { return _ordered[index]; }
  // The same bit for every rule from one publisher.
  uint16_t publisherBit(int index) const { return _publisherBits[_ordered[index]]; }
  // What the rule at `index` has done: drops, forwards, or what it would have stopped.
  uint32_t hitsAt(int index) const { return _slots[_ordered[index]].hits; }
  // The rule in `slot` once everything the host knows of it fits the packet. `channel` is null
  // in the packet pass, before the message is read; `sender` and `text` are null if it has none.
  NocVerdict check(uint8_t slot, NocPacketHash& hash, const char* sender, const char* text,
                   const mesh::GroupChannel* channel, uint64_t now);
  // The rule decided the packet. `action` is Dropped or not.
  void applied(uint8_t slot, uint8_t action, uint64_t now);
  // check() said LetThrough: the host never tells its own rules of that, so it's counted here.
  void letThroughHit(uint8_t slot);
  // The key of the # channel the rule at `index` names, if the owner hasn't stored one of that
  // name and its tag is `tag`.
  bool unstoredChannel(int index, uint8_t tag, mesh::GroupChannel& channel) const;
  void heardName(const mesh::Packet& packet, const char* sender, uint64_t now);

  // A wire string: no control characters, valid UTF-8, shorter than `cap`.
  static bool wireText(char* out, size_t cap, const uint8_t* bytes, size_t size);

private:
  enum class Decode { Invalid, Skip, Apply };

  struct Slot {
    uint64_t expires = 0;
    uint64_t renewalDeadline = 0;
    uint8_t publisher[mesh::noc::PublicKeySize];
    uint8_t schema;
    uint8_t id;
    NocRuleMatch match;
    NocRuleContent content;
    // The key of the # channel the rule names, held for as long as the rule. RAM only.
    uint8_t key[CIPHER_KEY_SIZE];
    uint8_t keyTag;
    bool hasKey = false;
    bool letThrough = false;     // 0C = 1
    bool channelTag = false;     // 06 or 1A: `noc chanhash off` turns it off
    uint32_t hits = 0;           // drops, forwards, or what it would have stopped
    uint64_t allowanceFull = 0;  // when the rule's own allowance is full again
  };

  // What decodeRule() found beyond the match and content.
  struct Facts {
    bool letThrough = false;
    bool channelTag = false;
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

  NocHost* _host = nullptr;
  uint64_t _nextExpiry = UINT64_MAX;
  Slot _slots[MaxRules];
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
  bool _verified = false;        // and this is the hash of the fresh, verified part in it
  uint8_t _verifiedHash[MAX_HASH_SIZE] = {};
  bool _channelHash = true;      // the NOC receiver's saved default
  uint32_t _skipRevision = 0;
  uint8_t _skipPublisher[mesh::noc::PublicKeySize] = {};
  uint8_t _skipped = 0;

  Decode decodeRule(uint8_t encoding, const uint8_t* fields, size_t size, uint8_t slot,
                    NocRuleMatch& match, NocRuleContent& content, Facts& facts);
  bool decodeField(uint8_t tag, const uint8_t* fields, size_t length, NocRuleMatch& match,
                   NocRuleContent& content);
  void clearCounts(size_t slot);
  bool readable(const NocRuleMatch& match, const mesh::Packet& packet) const;
  bool passedBefore(size_t slot, NocPacketHash& hash, uint64_t now) const;
  void notePassed(size_t slot, NocPacketHash& hash, uint64_t now);
  uint64_t& allowanceFor(size_t slot, const mesh::Packet& packet, uint64_t now);
  bool skips(size_t slot, NocPacketHash& hash, uint64_t now);
  bool matchesContent(const Slot& slot, const char* sender, const char* text, uint64_t now) const;
  bool matchesChannel(const Slot& slot, const mesh::GroupChannel& channel) const;
  bool admitsAdvert(uint8_t slot, const uint8_t* advertKey, uint64_t now);
  void endRule(size_t index);
  bool derivedChannel(const Slot& slot, mesh::GroupChannel& channel) const;
  bool lacksChannel(const Slot& slot) const;
  void updateExpiry(uint64_t now);
};
