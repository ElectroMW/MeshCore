#pragma once

#include "PacketFilter.h"
#include "NocFeedRules.h"

struct NocRuleMatch {
  char channel[FILTER_CHAN_NAME_LEN] = {};
  uint8_t origin[mesh::noc::PublicKeySize] = {};
  uint16_t originThrottleSeconds = 0;
  bool hasOrigin = false;
  uint8_t order = 0x80;
  uint8_t leaseUnits = 4;
  uint8_t literalMode = 0;
  uint8_t nameBytes = 0;
  bool shadowFresh = false;
  uint8_t renewUnits = 0;
  uint8_t maxUnits = 0;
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
  bool supports(uint8_t schema, uint8_t version) const override;
  bool apply(const mesh::noc::Part& part) override;
  void publisherRemoved(const uint8_t* publisher) override;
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

  FilterRules& _filter;
  uint64_t _nextExpiry = UINT64_MAX;
  Slot _slots[MaxRules];
  SpamLease _spam[mesh::noc::MaxPublishers];
  int _ruleCount = 0;
  uint8_t _ordered[MaxRules];
  uint16_t _publisherBits[MaxRules];
  AdvertBudget _advertBudgets[16];
  uint32_t _skipRevision = 0;
  uint8_t _skipPublisher[mesh::noc::PublicKeySize] = {};
  uint8_t _skipped = 0;

  void clearAdvertBudgets(size_t slot);
  void endRule(size_t index);
  bool derivedChannel(const Slot& slot, mesh::GroupChannel& channel) const;
  bool lacksChannel(const Slot& slot) const;

  void updateExpiry(uint64_t now);
};
