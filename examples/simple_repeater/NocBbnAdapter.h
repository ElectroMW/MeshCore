#pragma once

// NocBbnAdapter.h: BBN Brew's NOC host. Everything NocSchema2Adapter does (Plus), and a fresh feed
// part passes the forwarding pause (`filter pause`, BBN Brew only; Sam, 30 Dec: "keep on bbn only").
// In 0.7.0 NocFeature did this itself (nocFilterAllowPart); the NOC core leaves a host's own rules
// to passVerified(). The pause lets each part through once (card 10a-7b, absorbs 10a-P).
// NocFilterSchema.h picks this host when this file is in the build.

#include "NocSchema2Adapter.h"
#include <Arduino.h>

class NocBbnAdapter final : public NocSchema2Adapter {
public:
  using NocSchema2Adapter::NocSchema2Adapter;

  void passVerified(const mesh::Packet* packet, const NocCheckedPart& part) override {
    NocSchema2Adapter::passVerified(packet, part);   // a current part's relay is protected
    if (part.fresh) _filter.allowVerifiedFeedPart(packet, part.signedBytes, part.len, millis());
  }
};
