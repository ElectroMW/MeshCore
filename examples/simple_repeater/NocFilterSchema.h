#pragma once

#include "PacketFilter.h"
#include <helpers/NocReceiver.h>

struct NocRuleMatch {
  char channel[FILTER_CHAN_NAME_LEN] = {};
  uint8_t origin[mesh::noc::PublicKeySize] = {};
  uint16_t originThrottleSeconds = 0;
  bool hasOrigin = false;
};

class NocFilterSchema final : public mesh::noc::Handler, public FilterRuleOverlay {
public:
  static constexpr size_t MaxRules = 16;
  explicit NocFilterSchema(FilterRules& filter) : _filter(filter) {}
  void begin(mesh::RTCClock& clock, uint32_t minimumEpoch);
  bool supports(uint8_t schema, uint8_t version) const override;
  bool apply(const mesh::noc::Part& part) override;
  void publisherRemoved(const uint8_t* publisher) override;
  int ruleCount(uint64_t now) override;
  FilterRule* ruleAt(int index) override;
  void applySpamPolicy(uint64_t now, uint8_t& mode, uint8_t& threshold) const override;
  void clearSpamPolicy() override;
  bool matchesChannel(int index, const mesh::GroupChannel& channel) override;
  bool matchesVerifiedOrigin(int index, const uint8_t* advertKey) const override;
  bool admitsAdvert(int index, const uint8_t* advertKey, uint64_t now) override;

private:
  struct Slot {
    uint64_t expires = 0;
    uint8_t publisher[mesh::noc::PublicKeySize];
    uint8_t schema;
    uint8_t id;
    FilterRule rule;
    NocRuleMatch match;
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

  struct AdvertBudget {
    uint64_t until = 0;
    uint8_t key[mesh::noc::PublicKeySize];
    uint8_t slot;
  };

  FilterRules& _filter;
  mesh::RTCClock* _clock = nullptr;
  uint32_t _minimumEpoch = 0;
  uint64_t _nextExpiry = UINT64_MAX;
  Slot _slots[MaxRules];
  SpamLease _spam[mesh::noc::MaxPublishers];
  int _ruleCount = 0;
  AdvertBudget _advertBudgets[16];

  void clearAdvertBudgets(size_t slot);

  void updateExpiry(uint64_t now);
};
