#pragma once

// NocSchema1Adapter.h: the NOC's host for Jason's packet filter (jh1). It turns the fields his
// FilterRule runs natively into one, hands the filter the live rules through its rule-source
// hook, and asks the NOC core (NocRules) about everything else.

#include "PacketFilter.h"
#include "NocRules.h"

class NocSchema1Adapter : public NocHost, public FilterRuleSource {
public:
  NocSchema1Adapter(FilterRules& filter, NocRules& core) : _filter(filter), _core(core) {}
  void begin() { _filter.setRuleSource(this); }

  // ---- NocHost
  Field hostField(uint8_t slot, uint8_t tag, const uint8_t* value, size_t len) override;
  bool hostFinish(uint8_t slot, const NocRuleMatch& match) override;
  bool hostInstall(uint8_t slot, bool fresh) override;
  void hostDrop(uint8_t) override {}
  void passVerified(const mesh::Packet* packet, const uint8_t*, size_t) override {
    _filter.allowAuthenticatedManagementForward(packet);   // the forwarding pause lets it through
  }
  uint32_t kinds() const override;
  const char* hostName() const override { return "jh1"; }
  bool hostEnabled() const override { return _filter.isEnabled(); }
  bool storesChannel(const mesh::GroupChannel& ch) const override { return _filter.storesChannel(ch); }
  bool storedChannelByName(const char* name, mesh::GroupChannel& out) const override;
  int storedKeys(uint8_t tag, mesh::GroupChannel out[], int max, int from = 0) const override;
  uint64_t uptimeMillis() const override { return _filter.uptimeMillis(millis()); }
  void setChannelHash(bool on) override { _filter.setNocChannelHashEnabled(on); }
  const uint8_t* verifiedOrigin(const mesh::Packet& packet) const override {
    return _filter.isVerifiedAdvert(&packet) ? packet.payload : nullptr;
  }
  bool unfamiliarName(const char* sender, uint32_t nowSeconds) override {
    return _filter.isUnfamiliarName(sender, nowSeconds);
  }

  // ---- FilterRuleSource
  int count(uint64_t now) override;
  FilterRule* at(int index) override { return &_rules[_core.slotAt(index)]; }
  bool alsoMatches(int index, PacketHashCache& hash, const FilterMessage* msg, uint64_t now) override;
  void applied(int index, const mesh::Packet*, uint8_t action, uint64_t now) override {
    _core.applied(_core.slotAt(index), action == FILTER_ACT_DROP ? NocRules::Dropped : 0, now);
  }
  bool extraKey(int index, uint8_t tag, mesh::GroupChannel& channel) const override {
    return _core.unstoredChannel(index, tag, channel);
  }
  void heardName(const mesh::Packet& packet, const char* sender, uint64_t now) override {
    _core.heardName(packet, sender, now);
  }

protected:
  FilterRules& _filter;
  NocRules& _core;
  // Whether two of the filter's rules are the same one. A host with more conditions adds its own.
  virtual bool sameRule(const FilterRule& a, const FilterRule& b) const;
  FilterRule& trial() { return _trial; }

private:
  FilterRule _rules[NocRules::MaxRules];
  FilterRule _trial;              // the rule being decoded
  uint8_t _encoding = 0;          // and its record
  uint8_t _minimumWidth = 0;      // the widest path entry it names
  uint16_t _exempt = 0;           // publishers whose let-through has matched in this pass
};
