#pragma once

// NocSchema2Adapter.h: the NOC's host for our filter with Dale's filtering merged in (jh2).
// Everything NocSchema1Adapter does, and: fields 12 and 13 run natively (FILTER_EXT_SRCNAME,
// FILTER_EXT_PEER), schema 02, its E1 spam settings (kept by NocSpamLeases, this side's module)
// through the filter's FilterPolicySource, where the owner's own choice still wins, and relay
// protection for the feed's current parts.

#include "NocSchema1Adapter.h"
#include "NocSpamLeases.h"

class NocSchema2Adapter final : public NocSchema1Adapter, public FilterPolicySource {
public:
  NocSchema2Adapter(FilterRules& filter, NocRules& core) : NocSchema1Adapter(filter, core), _leases(*this) {
    core.attachModule(&_leases);
  }
  void begin() {
    NocSchema1Adapter::begin();
    _filter.setPolicySource(this);
  }

  // ---- NocHost
  Field hostField(uint8_t tag, const uint8_t* value, size_t len) override;
  void passVerified(const mesh::Packet* packet, const NocCheckedPart& part) override;
  uint32_t kinds() const override;
  const char* hostName() const override { return "jh2"; }
  bool spamFeedAllowed() const override { return _filter.spamFeedEnabled(); }

  // ---- FilterPolicySource. Of several publishers' policies the strictest one applies.
  void applySpamPolicy(uint64_t now, uint8_t& mode, uint8_t& threshold) const override {
    _leases.applySpamPolicy(now, mode, threshold);
  }
  void clearSpamPolicy() override { _leases.clear(); }

protected:
  bool sameRule(const FilterRule& a, const FilterRule& b) const override;

private:
  NocSpamLeases _leases;
};
