#include "NocFilterLink.h"
#if NOC_HAS_FILTER   // schema 02's side only: noc_schema2, which has Dale's filtering
#include "PacketFilter.h"
#include "NocSpamLeases.h"
#include <string.h>

namespace {
constexpr uint8_t Keep = 0xFF;   // in a spam setting: leave this half as it is
}

// Accept, Invalid (the part is refused) or Skip (only this record is left out). Notes where the
// setting goes and the time it was checked at, for commitRecord().
NocHost::Field NocSpamLeases::checkRecord(const uint8_t* publisher, const uint8_t* value) {
  _slot = -1;
  if ((value[0] > 2 && value[0] != Keep) || (value[1] > 100 && value[1] != Keep)) return NocHost::Field::Invalid;
  // With the spam feed off, only this record is left out, not the rest of the part.
  if (!_host.spamFeedAllowed()) return NocHost::Field::Skip;
  const uint64_t now = _host.uptimeMillis();
  int slot = -1;
  for (size_t i = 0; i < sizeof(_leases) / sizeof(_leases[0]); ++i) {
    const Lease& lease = _leases[i];
    if (!lease.active(now)) {
      if (slot < 0) slot = i;
    } else if (memcmp(lease.publisher, publisher, sizeof(lease.publisher)) == 0) {
      slot = i;
      break;
    }
  }
  if (slot < 0) return NocHost::Field::Invalid;
  _slot = slot;
  _checkedAt = now;
  return NocHost::Field::Accept;
}

void NocSpamLeases::commitRecord(const uint8_t* publisher, const uint8_t* value, bool provisional) {
  if (_slot < 0) return;
  const uint64_t now = _checkedAt;
  // Under the feed time floor the lease is at most ProvisionalLeaseSeconds, like a rule's. E1 has no
  // renewal (field 18): a repeat starts the lease afresh from its own time, and is capped again.
  uint64_t length = mesh::noc::LeaseMillis;
  const uint64_t cap = uint64_t(mesh::noc::ProvisionalLeaseSeconds) * 1000;
  if (provisional && length > cap) length = cap;
  const uint64_t expires = now + length;
  Lease& lease = _leases[_slot];
  _slot = -1;
  if (!lease.active(now)) memset(&lease, 0, sizeof(lease));
  memcpy(lease.publisher, publisher, sizeof(lease.publisher));
  if (value[0] != Keep) {
    lease.mode = value[0];
    lease.modeExpires = value[0] ? expires : 0;
  }
  if (value[1] != Keep) {
    lease.threshold = value[1];
    lease.thresholdExpires = value[1] ? expires : 0;
  }
}

void NocSpamLeases::publisherRemoved(const uint8_t* publisher) {
  for (Lease& lease : _leases) {
    if ((lease.modeExpires || lease.thresholdExpires) &&
        memcmp(lease.publisher, publisher, sizeof(lease.publisher)) == 0) memset(&lease, 0, sizeof(lease));
  }
}

void NocSpamLeases::applySpamPolicy(uint64_t now, uint8_t& mode, uint8_t& threshold) const {
  const uint8_t localMode = mode, localThreshold = threshold;
  for (const Lease& lease : _leases) {
    const uint8_t requestedMode = lease.modeAt(now);
    const uint8_t requestedThreshold = lease.thresholdAt(now);
    if (!requestedMode && !requestedThreshold) continue;
    const uint8_t candidateMode = requestedMode ? requestedMode : localMode;
    const uint8_t candidateThreshold = requestedThreshold ? requestedThreshold : localThreshold;
    if (candidateMode > mode) {
      mode = candidateMode;
      threshold = candidateThreshold;
    } else if (candidateMode == mode && candidateThreshold < threshold) {
      threshold = candidateThreshold;
    }
  }
}
#endif  // NOC_HAS_FILTER
