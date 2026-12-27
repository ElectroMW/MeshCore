// IdentitySign.h: `identity sign <data_hex>`, the owner-proof command.
//
// It signs a challenge with the repeater's own key, to show that whoever asked controls the
// repeater. Who may use it:
//
// - The USB serial console: `usb` set, no `client`. It signs a v1 message.
// - A logged-in admin over the mesh: `client` set, and an admin. It signs a v2 message, which says
//   it was asked over the mesh and by which admin, and the reply ends with that admin's key prefix.
//   Refused while the admin password is still the default or empty, because then anyone can be
//   that admin.
// - Nobody else: not a guest, a read-only or a read-write client, and nothing that has neither
//   `usb` nor `client`, which is the Ethernet console, a fleet job or a script.
//
// What is signed is never the challenge itself, but a fixed 128-byte message (OwnerProof.h). The
// only other thing this key signs in a MeshCore packet is an advert, whose signed bytes are at most
// 32 + 4 + MAX_ADVERT_DATA_SIZE long, so a signature made here is never one a packet accepts.

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <Utils.h>
#include <helpers/ClientACL.h>
#include <helpers/OwnerProof.h>

// `size` is that of the buffer the password is kept in, which may have cut the default short.
inline bool identitySignWeakPassword(const char* password, const char* default_password, size_t size) {
  return password[0] == 0 || strncmp(password, default_password, size - 1) == 0;
}

inline char* identitySignHex(char* out, const uint8_t* data, size_t length) {   // lower case
  static const char digits[] = "0123456789abcdef";
  for (size_t i = 0; i < length; i++) {
    *out++ = digits[data[i] >> 4];
    *out++ = digits[data[i] & 15];
  }
  *out = 0;
  return out;
}

// True when `command` is the identity sign command, with the answer in `reply` (at most 147
// characters): then it has been dealt with, signed or refused. `Id` has
// sign(uint8_t* signature, const uint8_t* message, int length), as mesh::LocalIdentity does.
template <class Id>
bool identitySignCommand(const char* command, char* reply, bool usb, const ClientInfo* client,
                         bool weak_password, Id& id) {
  if (strncmp(command, "identity sign", 13) != 0 || (command[13] && command[13] != ' ')) return false;
  const char* hex = command + 13;
  while (*hex == ' ') hex++;

  if (client ? !client->isAdmin() : !usb) {
    strcpy(reply, "Error: identity sign is only for the USB serial console or an admin over the mesh");
    return true;
  }
  if (client && weak_password) {
    strcpy(reply, "Error: the admin password is still the default or empty. Change it first: password <new password>");
    return true;
  }
  if (*hex == 0) {
    strcpy(reply, "Usage: identity sign <data_hex>");
    return true;
  }
  uint8_t challenge[mesh::ownerProof::MaxChallengeSize];
  uint8_t message[mesh::ownerProof::MessageSize];
  const size_t digits = strlen(hex);
  bool good = digits % 2 == 0 && digits / 2 <= sizeof(challenge);
  for (size_t i = 0; good && i < digits; i++) good = mesh::Utils::isHexChar(hex[i]);
  good = good && mesh::Utils::fromHex(challenge, digits / 2, hex) &&
         (client ? mesh::ownerProof::encodeMesh(message, challenge, digits / 2, client->id.pub_key)
                 : mesh::ownerProof::encode(message, challenge, digits / 2));
  if (!good) {
    strcpy(reply, "Error: data must be 1-64 bytes hex");
    return true;
  }
  uint8_t signature[SIGNATURE_SIZE];
  id.sign(signature, message, (int)sizeof(message));
  strcpy(reply, "> ");
  char* end = identitySignHex(reply + 2, signature, SIGNATURE_SIZE);
  if (client) {
    *end++ = ' ';
    identitySignHex(end, client->id.pub_key, mesh::ownerProof::AdminKeySize);
  }
  return true;
}
