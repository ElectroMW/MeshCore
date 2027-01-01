#pragma once

// NocSpamLeases.h: E1, the feed's spam setting (schema 02). Each publisher's setting, each half
// with a lease of its own, is kept here and not in the NOC core, so a build without Dale's
// filtering carries none of it (Sam, 29 Dec). The core finds the record in a part and hands it
// over (NocRecordModule); the filter asks for the strictest setting through the adapter's
// FilterPolicySource, where the owner's own choice still wins.

#include "NocRules.h"

class NocSpamLeases final : public NocRecordModule {
public:
  explicit NocSpamLeases(NocHost& host) : _host(host), _leases(), _checkedAt(0), _slot(-1) {}

  // ---- NocRecordModule
  NocHost::Field checkRecord(const uint8_t* publisher, const uint8_t* value) override;
  void commitRecord(const uint8_t* publisher, const uint8_t* value) override { commitRecord(publisher, value, false); }
  void commitRecord(const uint8_t* publisher, const uint8_t* value, bool provisional) override;
  void publisherRemoved(const uint8_t* publisher) override;

  // Of the publishers' spam settings, the strictest applies over the owner's own.
  void applySpamPolicy(uint64_t now, uint8_t& mode, uint8_t& threshold) const;
  void clear() { memset(_leases, 0, sizeof(_leases)); }

private:
  // One publisher's spam setting, each half with a lease of its own.
  struct Lease {
    uint64_t modeExpires;
    uint64_t thresholdExpires;
    uint8_t publisher[mesh::noc::PublicKeySize];
    uint8_t mode;
    uint8_t threshold;
    uint8_t modeAt(uint64_t now) const { return modeExpires > now ? mode : 0; }
    uint8_t thresholdAt(uint64_t now) const { return thresholdExpires > now ? threshold : 0; }
    bool active(uint64_t now) const { return modeAt(now) || thresholdAt(now); }
  };

  NocHost& _host;
  Lease _leases[mesh::noc::MaxPublishers];
  uint64_t _checkedAt;   // when checkRecord() accepted a setting last
  int8_t _slot;          // and where it goes
};
