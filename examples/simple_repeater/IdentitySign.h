// IdentitySign.h: `identity sign <data_hex>`, the owner-proof command.
//
// It signs a challenge with the repeater's own key so an owner can prove they hold it. That
// makes it a command that must never be reachable from the air: a signature from this key is
// worth exactly as much as the key. It runs only from the interactive USB serial console
// (usb != NULL, client == NULL). A remote admin over the radio, a fleet job, the Ethernet
// console and a feed from the NOC never get it.
//
// What is signed is never the challenge itself. It is a fixed 128-byte message (OwnerProof.h):
// a domain text, the challenge length, the challenge, and zero padding. The only other thing
// this key signs in a MeshCore packet is an advert, whose signed bytes are at most
// 32 + 4 + MAX_ADVERT_DATA_SIZE long, so a signature made here is never one a packet accepts.

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <helpers/OwnerProof.h>
#include "CliUtil.h"

// Who may use it. MyMesh::handleCommand() is given `usb` only for a line typed at the USB serial
// port (main.cpp), and `client` only for a remote admin's command over the radio. A fleet job,
// the Ethernet console and anything else that calls it get neither.
inline bool identitySignAllowed(bool has_usb, bool has_client) { return has_usb && !has_client; }

// True when `command` is the identity sign command, with the answer in `reply` (at most
// CLI_REPLY_MAX bytes): then it has been dealt with, signed or refused. `Id` has
// sign(uint8_t* signature, const uint8_t* message, int length), as mesh::LocalIdentity does.
template <class Id>
bool identitySignCommand(const char* command, char* reply, bool interactive_serial, Id& id) {
  const char* hex = cliCommandValue(command, "identity sign");
  if (hex == NULL) return false;

  if (!interactive_serial) {
    strcpy(reply, "Error: identity sign works only from the USB serial console");
    return true;
  }
  if (*hex == 0) {
    strcpy(reply, "Usage: identity sign <data_hex>");
    return true;
  }
  uint8_t challenge[mesh::ownerProof::MaxChallengeSize];
  uint8_t message[mesh::ownerProof::MessageSize];
  const int length = cliDecodeHex(hex, strlen(hex), challenge, sizeof(challenge));
  if (length <= 0 || !mesh::ownerProof::encode(message, challenge, (size_t)length)) {
    strcpy(reply, "Error: data must be 1-64 bytes hex");
    return true;
  }
  uint8_t signature[SIGNATURE_SIZE];
  id.sign(signature, message, (int)sizeof(message));
  strcpy(reply, "> ");
  static const char digits[] = "0123456789abcdef";
  for (int i = 0; i < SIGNATURE_SIZE; i++) {
    reply[2 + 2 * i] = digits[signature[i] >> 4];
    reply[3 + 2 * i] = digits[signature[i] & 15];
  }
  reply[2 + 2 * SIGNATURE_SIZE] = 0;
  return true;
}
