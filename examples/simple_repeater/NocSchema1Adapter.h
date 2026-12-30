#pragma once

// NocSchema1Adapter.h: the NOC's host for Jason's packet filter (jh1). It turns the fields his
// FilterRule runs natively into one, hands the filter the live rules through its rule-source
// hook, and asks the NOC core (NocRules) about everything else.

#include "PacketFilter.h"
#include "NocRules.h"

// 1E on 02/03 (design 10a §3.2): `src` with each lowercase letter as [xX], into `dst` (which may
// be `src`). False where it can't be done without changing the pattern; see the .cpp.
bool foldPatternForJason(char* dst, size_t size, const char* src);

class NocSchema1Adapter : public NocHost {
public:
  NocSchema1Adapter(FilterRules& filter, NocRules& core) : _filter(filter), _core(core), _source(*this) {}
  void begin() { _filter.setRuleSource(&_source); }
  // What the filter is handed (for the tests).
  FilterRuleSource& source() { return _source; }

  // ---- NocHost
  Field hostField(uint8_t tag, const uint8_t* value, size_t len) override;
  bool hostFinish(const NocRuleMatch& match) override;
  bool hostInstall(uint8_t slot, bool fresh) override;
  void hostPart(uint32_t revision, uint8_t index) override { _part = {revision, index}; }
  void hostDrop(uint8_t) override {}
  uint32_t kinds() const override;
  const char* hostName() const override { return "jh1"; }
  bool hostEnabled() const override { return _filter.isEnabled(); }
  bool storesChannel(const mesh::GroupChannel& ch) const override;
  bool storedChannelByName(const char* name, mesh::GroupChannel& out) const override;
  int storedKeys(uint8_t tag, mesh::GroupChannel out[], int max, int from = 0) const override;
  uint64_t uptimeMillis() const override { return _filter.uptimeMillis(millis()); }

protected:
  FilterRules& _filter;
  NocRules& _core;
  // Whether two of the filter's rules are the same one. A host with more conditions adds its own.
  virtual bool sameRule(const FilterRule& a, const FilterRule& b) const;
  FilterRule& trial() { return _trial; }

private:
  // What the filter is handed: the live rules, through its rule-source hook. Everything the
  // filter doesn't run is the core's.
  class Source final : public FilterRuleSource {
    NocSchema1Adapter& _host;
  public:
    explicit Source(NocSchema1Adapter& host) : _host(host) {}
    int count(uint64_t now) override {
      _host.endPartsWithoutTheirChannel(now);
      return _host._core.passStart(now);
    }
    FilterRule* at(int index) override { return &_host._rules[_host._core.slotAt(index)]; }
    bool mayMatch(int index, const FilterMessage* msg) override {
      return _host._core.mayMatch(_host._core.slotAt(index), msg ? msg->channel : nullptr);
    }
    bool alsoMatches(int index, PacketHashCache& hash, const FilterMessage* msg, uint64_t now) override;
    void applied(int index, const mesh::Packet*, uint8_t action, uint64_t now) override {
      _host._core.applied(_host._core.slotAt(index), action == FILTER_ACT_DROP ? NocRules::Dropped : 0, now);
    }
  };

  // The part each rule came from (8 bytes a slot with padding: 128 B for 16 slots, plus 8 for `_part`). A let-through on a channel the owner stores
  // by name (07) is watched: if the owner removes the channel, the let-through can't match, and
  // the blocks signed beside it would then stop what it lets through. So the whole part ends.
  struct Part {
    uint32_t revision;
    uint8_t index;   // below 16; Watched is added for a let-through on a stored channel
  };
  static constexpr uint8_t Watched = 0x80;
  void endPartsWithoutTheirChannel(uint64_t now);

  Source _source;
  FilterRule _rules[NocRules::MaxRules];
  Part _parts[NocRules::MaxRules] = {};
  Part _part = {};                // the part being applied
  FilterRule _trial;              // the rule being decoded
  uint8_t _encoding = 0;          // and its record
  uint8_t _minimumWidth = 0;      // the widest path entry it names
  bool _letThrough = false;       // it has 0C = 1 (and, once finished, a channel by name)
};
