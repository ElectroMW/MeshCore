#pragma once

#include "PacketFilter.h"
#include <helpers/NocReceiver.h>

class NocFilterSchema final : public mesh::noc::Handler, public FilterRuleOverlay {
public:
  static constexpr size_t MaxRules = 8;
  explicit NocFilterSchema(FilterRules& filter) : _filter(filter) {}
  void begin(mesh::RTCClock& clock, uint32_t minimumEpoch);
  bool supports(uint8_t schema, uint8_t version) const override;
  bool apply(const mesh::noc::Part& part) override;
  void publisherRemoved(const uint8_t* publisher) override;
  int ruleCount(uint64_t now) override;
  FilterRule* ruleAt(int index) override;
  bool matchesChannel(uint32_t aliases, const mesh::GroupChannel& channel) override;

private:
  struct Slot {
    uint64_t expires = 0;
    uint8_t publisher[mesh::noc::PublicKeySize];
    uint8_t schema;
    uint8_t id;
    FilterRule rule;
  };

  FilterRules& _filter;
  mesh::RTCClock* _clock = nullptr;
  uint32_t _minimumEpoch = 0;
  uint64_t _nextExpiry = UINT64_MAX;
  Slot _slots[MaxRules];
  int _ruleCount = 0;

  void updateExpiry(uint64_t now);
};
