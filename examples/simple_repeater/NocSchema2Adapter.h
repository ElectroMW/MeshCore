#pragma once

// NocSchema2Adapter.h: the NOC's host for our filter with Dale's filtering merged in (jh2), the
// Schema 2 build. Everything NocSchema1Adapter does, and (design 10a §3.3):
// - from jhubert_custom: # channels the owner hasn't added are read for the feed's rules only
//   (extraKey), the store is offered from the first channel core didn't try, 15 runs through
//   isUnfamiliarName, and 1E on 02/03 runs through 9b's case=any in full (no letter expansion);
// - from Dale's filtering: 12 and 13 run natively (FILTER_EXT_SRCNAME, FILTER_EXT_PEER), schema
//   02, and E1's spam settings (kept by NocSpamLeases, this side's module) reach the filter
//   through its FilterPolicySource, where the owner's own choice still wins;
// - from relay_protection: a current part's relay is protected (passVerified).
// NocFilterSchema.h picks this host when this file is in the build.

#include "NocSchema1Adapter.h"
#include "NocSpamLeases.h"

class NocSchema2Adapter : public NocSchema1Adapter, public FilterPolicySource {   // BBN: not final, NocBbnAdapter.h
public:
  NocSchema2Adapter(FilterRules& filter, NocRules& core)
      : NocSchema1Adapter(filter, core), _source(*this, NocSchema1Adapter::source()), _leases(*this) {
    core.attachModule(&_leases);
  }
  void begin() {
    NocSchema1Adapter::begin();
    _filter.setRuleSource(&_source);
    _filter.setPolicySource(this);
  }
  // What the filter is handed (for the tests).
  FilterRuleSource& source() { return _source; }

  // ---- NocHost
  Field hostField(uint8_t tag, const uint8_t* value, size_t len) override;
  bool hostFinish(const NocRuleMatch& match) override;
  void passVerified(const mesh::Packet* packet, const NocCheckedPart& part) override;
  uint32_t kinds() const override;
  const char* hostName() const override { return "jh2"; }
  int storedKeys(uint8_t tag, mesh::GroupChannel out[], int max, int from = 0) const override;
  bool spamFeedAllowed() const override { return _filter.spamFeedEnabled(); }
  bool unfamiliarName(const char* sender, uint32_t nowSeconds) override {
    return _filter.isUnfamiliarName(sender, nowSeconds);
  }

  // ---- FilterPolicySource. Of several publishers' policies the strictest one applies.
  void applySpamPolicy(uint64_t now, uint8_t& mode, uint8_t& threshold) const override {
    _leases.applySpamPolicy(now, mode, threshold);
  }
  void clearSpamPolicy() override { _leases.clear(); }

protected:
  bool sameRule(const FilterRule& a, const FilterRule& b) const override;

private:
  // Schema 1's source, and the key of a # channel a rule names that the owner hasn't added.
  class Source final : public FilterRuleSource {
    NocSchema2Adapter& _host;
    FilterRuleSource& _rules;
  public:
    Source(NocSchema2Adapter& host, FilterRuleSource& rules) : _host(host), _rules(rules) {}
    int count(uint64_t now) override { return _rules.count(now); }
    FilterRule* at(int index) override { return _rules.at(index); }
    bool mayMatch(int index, const FilterMessage* msg) override { return _rules.mayMatch(index, msg); }
    bool alsoMatches(int index, PacketHashCache& hash, const FilterMessage* msg, uint64_t now) override {
      return _rules.alsoMatches(index, hash, msg, now);
    }
    void applied(int index, const mesh::Packet* packet, uint8_t action, uint64_t now) override {
      _rules.applied(index, packet, action, now);
    }
    bool extraKey(int index, uint8_t tag, mesh::GroupChannel& channel) const override {
      return _host._core.unstoredChannel(index, tag, channel);
    }
  };

  Source _source;
  NocSpamLeases _leases;
};
