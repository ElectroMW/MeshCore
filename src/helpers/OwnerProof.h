#pragma once

#include <MeshCore.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace mesh {
namespace ownerProof {

constexpr size_t MaxChallengeSize = 64;
constexpr size_t MessageSize = 128;
constexpr char Domain[] = "MeshCore owner proof v1";

static_assert(sizeof(Domain) + 1 + MaxChallengeSize <= MessageSize,
              "Owner proof challenge must fit its fixed envelope");
static_assert(MessageSize > PUB_KEY_SIZE + sizeof(uint32_t) + MAX_ADVERT_DATA_SIZE,
              "Owner proofs and adverts must have disjoint signed lengths");

inline bool encode(uint8_t (&message)[MessageSize], const uint8_t* challenge, size_t length) {
  if (!challenge || length == 0 || length > MaxChallengeSize) return false;
  memset(message, 0, sizeof(message));
  memcpy(message, Domain, sizeof(Domain));  // The terminating NUL is part of the domain.
  message[sizeof(Domain)] = static_cast<uint8_t>(length);
  memcpy(message + sizeof(Domain) + 1, challenge, length);
  return true;
}

}
}
