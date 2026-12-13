#pragma once

#include <Packet.h>
#include <stdio.h>
#include <string.h>

class CliTrace {
public:
  enum class TxState : uint8_t { NotQueued, Queued, Sent, Failed };

  struct Entry {
    const mesh::Packet* response = nullptr;
    uint8_t hash[MAX_HASH_SIZE];
    uint8_t id;
    TxState state;
    bool valid;
  };

  Entry* handle(const char* command, char* reply) {
    if (strcmp(command, "reset") == 0) {
      for (auto& entry : _entries) {
        entry.valid = false;
        entry.response = nullptr;
      }
      _next = 0;
      strcpy(reply, "OK - trace reset");
      return nullptr;
    }

    const bool probe = strncmp(command, "probe ", 6) == 0;
    const bool get = strncmp(command, "get ", 4) == 0;
    const char* id_text = command + (probe ? 6 : get ? 4 : 0);
    uint8_t id = 0;
    if ((!probe && !get) || !parseId(id_text, id)) {
      strcpy(reply, "Usage: cli.trace probe|get <1-2 hex digits>, or cli.trace reset");
      return nullptr;
    }

    if (get) {
      const Entry* entry = find(id);
      if (!entry) {
        strcpy(reply, "Not found (missed, overwritten or cleared)");
      } else {
        snprintf(reply, 80, "%lx rx=yes tx=%s", (unsigned long)id, stateName(entry->state));
      }
      return nullptr;
    }

    snprintf(reply, 80, "%lx rx=yes", (unsigned long)id);
    Entry* entry = &_entries[_next];
    _next = (_next + 1) % COUNT;
    entry->valid = true;
    entry->id = id;
    entry->state = TxState::NotQueued;
    entry->response = nullptr;
    return entry;
  }

  void queued(Entry& entry, const mesh::Packet* packet) {
    entry.response = packet;
    packet->calculatePacketHash(entry.hash);
    entry.state = TxState::Queued;
  }

  void complete(const mesh::Packet* packet, bool sent) {
    for (auto& entry : _entries) {
      if (entry.response != packet) continue;

      // A freed pool slot can be reused. Verify the reply before recording TX.
      uint8_t hash[MAX_HASH_SIZE];
      packet->calculatePacketHash(hash);
      if (memcmp(hash, entry.hash, sizeof(hash)) != 0) continue;

      entry.state = sent ? TxState::Sent : TxState::Failed;
      entry.response = nullptr;
      return;
    }
  }

private:
  static constexpr unsigned COUNT = 63;
  Entry _entries[COUNT]{};
  unsigned _next = 0;

  const Entry* find(uint8_t id) const {
    for (unsigned offset = 1; offset <= COUNT; ++offset) {
      const auto& entry = _entries[(_next + COUNT - offset) % COUNT];
      if (entry.valid && entry.id == id) return &entry;
    }
    return nullptr;
  }

  static bool parseId(const char* text, uint8_t& id) {
    const size_t length = strlen(text);
    if (length == 0 || length > 2) return false;
    for (size_t i = 0; i < length; ++i) {
      const char c = text[i];
      const char lower = static_cast<char>(c | 0x20);
      unsigned digit;
      if (c >= '0' && c <= '9') digit = c - '0';
      else if (lower >= 'a' && lower <= 'f') digit = lower - 'a' + 10;
      else return false;
      id = (id << 4) | digit;
    }
    return true;
  }

  static const char* stateName(TxState state) {
    switch (state) {
      case TxState::NotQueued: return "not_queued";
      case TxState::Queued: return "queued";
      case TxState::Sent: return "sent";
      case TxState::Failed: return "failed";
    }
    return "unknown";
  }
};

static_assert(sizeof(void*) != 4 || sizeof(CliTrace) <= 1024,
              "Remote CLI trace must fit in 1 KiB on repeater targets");
