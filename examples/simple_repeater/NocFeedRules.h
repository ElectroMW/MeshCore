#pragma once

#include <helpers/NocReceiver.h>
#include <Packet.h>
#include <Mesh.h>   // GroupChannel

// What the `noc` commands ask of the code that applies feed rules. NocFilterSchema
// implements it. The rest of the NOC code knows the packet filter only through this
// and NocFilterLink.h, so it also builds without a filter.
class NocFeedRules : public mesh::noc::Handler {
public:
  // Highest rule field this build understands.
  virtual uint8_t highestRuleField() const = 0;
  // Rules left out of the latest applied update.
  virtual unsigned skippedRules() const = 0;
  // The repeater starts (true) or has finished (false) handling a received packet.
  virtual void receiving(bool on) = 0;
  // It has read that packet with a key it holds, whichever feature the key belongs to.
  virtual void packetRead(const mesh::Packet* packet) = 0;
  // Where to ask for the keys other features have saved, turned on or off.
  typedef int (*SavedKeys)(const void* context, uint8_t tag, mesh::GroupChannel channels[], int max);
  virtual void savedKeysFrom(SavedKeys ask, const void* context) = 0;
  // The repeater has started: anything learned since the last start is gone.
  virtual void startNames(mesh::RNG* rng) = 0;
  virtual void formatRuleStatus(const char* arg, char* reply) = 0;
};
