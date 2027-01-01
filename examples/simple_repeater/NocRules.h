#pragma once

// NocRules.h: the NOC core's rules. Decodes the feed's rule records, keeps the rules in 16
// slots with their leases and order, and runs every condition that is plain bytes or text. It
// applies them through the build's NocHost (NocHost.h), and holds no filter types.

#include "NocHost.h"
#include "NocFeedRules.h"

// A record the core leaves to a module of the build: E1, the spam setting, which only schema 02's
// side has (NocSpamLeases). The core finds it in a part, at most one a part, and keeps nothing of
// it. Without a module the record isn't known, and the part is refused as before.
class NocRecordModule {
public:
  // Before anything in the part is applied. `value` is the record's two bytes. Accept, Skip (only
  // this record is left out) or Invalid (the whole part is refused). Nothing is kept yet.
  virtual NocHost::Field checkRecord(const uint8_t* publisher, const uint8_t* value) = 0;
  // The part has been applied: keep what checkRecord() accepted last.
  virtual void commitRecord(const uint8_t* publisher, const uint8_t* value) = 0;
  // The same, told whether the part was applied under the feed time floor (provisional): a module's
  // lease should then be at most ProvisionalLeaseSeconds, as a rule's is (card 10a-12b). The core
  // calls this one. By default it ignores `provisional`, so a module that doesn't care builds as is.
  virtual void commitRecord(const uint8_t* publisher, const uint8_t* value, bool provisional) {
    (void)provisional;
    commitRecord(publisher, value);
  }
  // The publisher is no longer trusted.
  virtual void publisherRemoved(const uint8_t* publisher) = 0;

protected:
  ~NocRecordModule() = default;
};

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

// The core's state. No member has an initialiser, so the table starts as zeros in one go
// (NocRules' constructor value-initialises it) and only two members need setting afterwards.
class NocRulesState {
protected:
  static constexpr size_t MaxRules = 16;

  struct Slot {
    uint64_t expires;
    uint64_t renewalDeadline;
    uint8_t publisher[mesh::noc::PublicKeySize];
    uint8_t schema;
    uint8_t id;
    NocRuleMatch match;
    NocRuleContent content;
    // The key of the # channel the rule names, held for as long as the rule. RAM only.
    uint8_t key[CIPHER_KEY_SIZE];
    uint8_t keyTag;
    uint8_t hasKey : 1;
    uint8_t letThrough : 1;      // 0C = 1
    uint8_t channelTag : 1;      // 06 or 1A: `noc chanhash off` turns it off
    uint32_t hits;               // drops, forwards, or what it would have stopped
    uint64_t allowanceFull;      // when the rule's own allowance is full again
  };

  // What is left of one first repeater's allowance under one rule. Free once it's full again.
  struct RepeaterAllowance {
    uint64_t full;
    uint8_t repeater[4];
    uint8_t width;
    uint8_t slot;
  };

  struct AdvertBudget {
    uint64_t until;
    uint8_t key[mesh::noc::PublicKeySize];
    uint8_t slot;
  };

  // A routed packet that rules have let through. The filter sees routed packets before the
  // mesh knows them for repeats, so an identical one sent again must not count twice. One
  // that was stopped isn't kept: the mesh hasn't noted it as seen either, and it may get
  // through the next time.
  struct Passed {
    uint8_t hash[MAX_HASH_SIZE];
    uint32_t at;              // uptime in seconds
    uint16_t slots;           // the rules that let it through
  };

  NocHost* _host;
  NocRecordModule* _module;      // E1's, on schema 02's side
  uint64_t _nextExpiry;          // UINT64_MAX with no rule
  Slot _slots[MaxRules];
  int _ruleCount;
  uint8_t _ordered[MaxRules];
  uint16_t _publisherBits[MaxRules];
  uint16_t _exempt;              // publishers whose let-through has matched in this pass
  AdvertBudget _advertBudgets[16];
  RepeaterAllowance _repeaters[16];
  Passed _passed[16];
  uint8_t _nextPassed;
  NocNameMemory _names;
  NocFeedRules::SavedKeys _savedKeys;
  const void* _savedContext;
  const mesh::Packet* _read;     // the packet being received, once a stored key has read it
  const mesh::Packet* _advert;   // and once the mesh has verified its advert's signature
  bool _receiving;
  bool _partIsCurrent;           // the packet being received is a current part of a trusted feed
  bool _verified;                // and this is the hash of the fresh, verified part in it
  uint8_t _verifiedHash[MAX_HASH_SIZE];
  bool _channelHash;             // the owner's `noc chanhash`
  uint32_t _skipRevision;
  uint8_t _skipPublisher[mesh::noc::PublicKeySize];
  uint8_t _skipped;
};

class NocRules : public NocFeedRules, private NocRulesState {
public:
  using NocRulesState::MaxRules;
  static constexpr uint8_t Dropped = 1;   // applied(): the rule stopped the packet

  NocRules() : NocRulesState() {
    _nextExpiry = UINT64_MAX;
    _channelHash = true;         // the NOC receiver's saved default
  }

  // The host the rules are applied through. Without one, the core takes no part.
  void attach(NocHost* host) { _host = host; }
  // The module that keeps E1's spam settings, if the build has one.
  void attachModule(NocRecordModule* module) { _module = module; }
  NocHost* host() const { return _host; }

  // Highest rule field this build understands; a rule with a higher one is skipped whole.
  static uint8_t lastRuleField();
  uint8_t highestRuleField() const override { return lastRuleField(); }
  const char* hostName() const override { return _host ? _host->hostName() : nullptr; }
  uint32_t hostKinds() const override { return _host ? _host->kinds() : 0; }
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
    _advert = nullptr;
  }
  void packetRead(const mesh::Packet* packet) override { _read = packet; }
  void advertVerified(const mesh::Packet* packet) override;
  void partChecked(const mesh::Packet* packet, const NocCheckedPart& part) override;
  void groupText(const mesh::Packet& packet, const mesh::GroupChannel& channel, const uint8_t* data,
                 size_t len) override;
  void savedKeysFrom(SavedKeys ask, const void* context) override {
    _savedKeys = ask;
    _savedContext = context;
  }
  void startNames(mesh::RNG* rng) override;
  const NocNameMemory& names() const { return _names; }

  // The owner's `noc chanhash`. Off: channel-tag rules are left out.
  void setChannelHash(bool on) { _channelHash = on; }
  bool channelHashEnabled() const { return _channelHash; }

  // ---- for the host
  // The start of one evaluation pass: how many rules are live, in the order they run. No
  // let-through has matched yet.
  int passStart(uint64_t now) {
    _exempt = 0;
    return ruleCount(now);
  }
  int ruleCount(uint64_t now);
  uint8_t slotAt(int index) const { return _ordered[index]; }
  // What the rule at `index` has done: drops, forwards, or what it would have stopped.
  uint32_t hitsAt(int index) const { return _slots[_ordered[index]].hits; }
  // A cheap first look, before the host runs any condition of its own: false if the rule in
  // `slot` can't match. In the packet pass `channel` is null. check() asks the same itself.
  bool mayMatch(uint8_t slot, const mesh::GroupChannel* channel) const;
  // The rule in `slot` once everything the host knows of it fits the packet. `channel` is null
  // in the packet pass, before the message is read; `sender` and `text` are null if it has none.
  // A let-through is counted here, and exempts its publisher's later rules for the rest of the
  // pass; the host lets the packet go on to the next rule.
  NocVerdict check(uint8_t slot, NocPacketHash& hash, const char* sender, const char* text,
                   const mesh::GroupChannel* channel, uint64_t now);
  // The rule decided the packet. `action` is Dropped or not.
  void applied(uint8_t slot, uint8_t action, uint64_t now);
  // The key of the channel the rule at `index` names (a # name, or an alias: Public and the six
  // # ones), if the owner hasn't stored one of that name and its tag is `tag`.
  bool unstoredChannel(int index, uint8_t tag, mesh::GroupChannel& channel) const;
  void heardName(const mesh::Packet& packet, const char* sender, uint64_t now);
  // The name of the channel the rule in `slot` names (07), "" if none.
  const char* channelOf(uint8_t slot) const { return slot < MaxRules ? _slots[slot].match.channel() : ""; }
  bool isLive(uint8_t slot) const { return slot < MaxRules && _slots[slot].expires; }
  // The let-through in `slot` names a channel this build can no longer read, because the owner
  // removed one it needs (card 10a-F6). Its blocks would then stop what it lets through: the host
  // ends its part.
  bool letThroughUnread(uint8_t slot) const;
  // Did the rules in `a` and `b` come from the same publisher and schema?
  bool samePublisher(uint8_t a, uint8_t b) const;
  // End the rule in `slot` now, as if its lease had run out.
  void endNow(uint8_t slot, uint64_t now);

  // A wire string: no control characters, valid UTF-8, shorter than `cap`.
  static bool wireText(char* out, size_t cap, const uint8_t* bytes, size_t size);

private:
  enum class Decode { Invalid, Skip, Apply };

  // What decodeRule() found beyond the match and content.
  struct Facts {
    bool letThrough = false;
    bool channelTag = false;
  };

  static constexpr uint32_t PassedSeconds = 60;

  Decode decodeRule(uint8_t encoding, const uint8_t* fields, size_t size,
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
  bool aliasUnstored(size_t i, mesh::GroupChannel& channel) const;
  bool lacksChannel(const Slot& slot) const;
  bool readsChannelOf(const NocRuleMatch& match, const NocRuleContent& content) const;
  bool readsUnstored() const { return _host && (_host->kinds() >> NK_CHAN_UNSTORED & 1); }
  void updateExpiry(uint64_t now);
};
