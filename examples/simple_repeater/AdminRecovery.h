#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

// Pending commands and their authorizations are volatile and expire on uptime.
class AdminRecovery {
public:
  static constexpr size_t TOKEN_SIZE = 16;
  static constexpr size_t COMMAND_SIZE = 161;
  static constexpr uint64_t LIFETIME_MS = 120000;

  enum class Action { Normal, Prepare, Confirm };

  static Action classify(const char* command) {
    if (strncmp(command, "admin prepare ", 14) == 0) return Action::Prepare;
    if (strncmp(command, "admin confirm ", 14) == 0) return Action::Confirm;
    return Action::Normal;
  }

  const uint8_t* prepare(const uint8_t* owner, const char* command, uint64_t now,
                         const uint8_t (&token)[TOKEN_SIZE]) {
    if (!*command || strlen(command) >= COMMAND_SIZE || classify(command) != Action::Normal) return nullptr;
    Entry* available = nullptr;
    for (auto& entry : entries) {
      if (!isLive(entry, now)) {
        if (!available) available = &entry;
      } else if (memcmp(entry.owner, owner, sizeof(entry.owner)) == 0) {
        // Resending a prepare returns the same code without extending its expiry.
        if (strcmp(entry.command, command) == 0) return entry.token;
        available = &entry;
        break;
      }
    }
    if (!available) return nullptr;
    memcpy(available->owner, owner, sizeof(available->owner));
    memcpy(available->token, token, TOKEN_SIZE);
    strcpy(available->command, command);
    available->expires = now + LIFETIME_MS;
    return available->token;
  }

  bool consume(const uint8_t* owner, const uint8_t (&token)[TOKEN_SIZE], uint64_t now,
               char (&command)[COMMAND_SIZE]) {
    for (auto& entry : entries) {
      if (isLive(entry, now) && memcmp(entry.owner, owner, sizeof(entry.owner)) == 0 &&
          memcmp(entry.token, token, TOKEN_SIZE) == 0) {
        strcpy(command, entry.command);
        entry.expires = 0;
        return true;
      }
    }
    return false;
  }

private:
  struct Entry {
    uint8_t owner[32];  // Full MeshCore public key.
    uint8_t token[TOKEN_SIZE];
    char command[COMMAND_SIZE];
    uint64_t expires;
  };

  static bool isLive(const Entry& entry, uint64_t now) { return now < entry.expires; }

  Entry entries[4]{};
};
