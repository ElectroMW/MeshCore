// OwnerProof.h: the message `identity sign` signs with a node's own key.
//
// Always 128 bytes, longer than anything an advert signs, so neither signature passes for the other.
//
//   bytes     v1, from the USB console          v2, over the mesh
//   0-23      "MeshCore owner proof v1" + NUL   "MeshCore owner proof v2" + NUL
//   24        challenge length, 1 to 64         the same
//   25-88     challenge, then zeros             the same
//   89        0                                 1: asked over the mesh
//   90-97     0                                 first 8 bytes of the asking admin's public key
//   98-127    0                                 0
//
// v1 shows that someone had the node on a USB cable. v2 shows only that an admin asked, and which
// one: not that they own it. test/.../owner_proof_vectors.json has examples of both.

#pragma once

#include <MeshCore.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace mesh {
namespace ownerProof {

constexpr size_t MaxChallengeSize = 64;
constexpr size_t MessageSize = 128;
constexpr size_t MeshFlagOffset = 89;
constexpr size_t AdminKeyOffset = 90;
constexpr size_t AdminKeySize = 8;
constexpr char Domain[] = "MeshCore owner proof v1";

static_assert(sizeof(Domain) + 1 + MaxChallengeSize <= MessageSize,
              "Owner proof challenge must fit its fixed envelope");
static_assert(sizeof(Domain) + 1 + MaxChallengeSize == MeshFlagOffset,
              "The mesh fields start right after the challenge");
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

// The v2 message, for a proof an admin asked for over the mesh.
inline bool encodeMesh(uint8_t (&message)[MessageSize], const uint8_t* challenge, size_t length,
                       const uint8_t* admin_key) {
  if (!encode(message, challenge, length)) return false;
  message[sizeof(Domain) - 2] = '2';
  message[MeshFlagOffset] = 1;
  memcpy(message + AdminKeyOffset, admin_key, AdminKeySize);
  return true;
}

}
}
