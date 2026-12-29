#pragma once

// NocSchema2Adapter.h: the NOC's host for our filter with Dale's filtering merged in. Everything
// NocSchema1Adapter does, and: fields 12 and 13 run natively (FILTER_EXT_SRCNAME, FILTER_EXT_PEER),
// schema 02, and its E1 spam settings, through the filter's FilterPolicySource, where the
// owner's own choice still wins.

#include "NocSchema1Adapter.h"

class NocSchema2Adapter final : public NocSchema1Adapter, public FilterPolicySource {
public:
  NocSchema2Adapter(FilterRules& filter, NocRules& core) : NocSchema1Adapter(filter, core) {}
  void begin() {
    NocSchema1Adapter::begin();
    _filter.setPolicySource(this);
  }

  // ---- NocHost
  Field hostField(uint8_t slot, uint8_t tag, const uint8_t* value, size_t len) override;
  Field hostRecord(uint8_t encoding, const uint8_t* publisher, const uint8_t* value, size_t len,
                   bool commit) override;
  void hostPublisherRemoved(const uint8_t* publisher) override;
  uint32_t kinds() const override;
  const char* hostName() const override { return "dale"; }
  bool spamFeedAllowed() const override { return _filter.spamFeedEnabled(); }

  // ---- FilterPolicySource. Of several publishers' policies the strictest one applies.
  void applySpamPolicy(uint64_t now, uint8_t& mode, uint8_t& threshold) const override;
  void clearSpamPolicy() override;

protected:
  bool sameRule(const FilterRule& a, const FilterRule& b) const override;

private:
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
  SpamLease _spam[mesh::noc::MaxPublishers];
  SpamLease* _spamSlot = nullptr;   // where the part being applied puts its setting
  uint64_t _spamNow = 0;            // and the time it was checked at
};
