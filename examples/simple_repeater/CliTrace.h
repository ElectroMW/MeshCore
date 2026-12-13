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
    uint8_t peer[PUB_KEY_SIZE];
    uint32_t received;
    uint32_t finished;
    uint8_t id;
    TxState state;
    bool valid;
  };

  Entry* handle(const uint8_t* peer, const char* command, char* reply, uint32_t now) {
    if (strcmp(command, "reset") == 0) {
      for (auto& entry : _entries) {
        if (entry.valid && memcmp(entry.peer, peer, PUB_KEY_SIZE) == 0) {
          entry.valid = false;
          entry.response = nullptr;
        }
      }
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
      const Entry* entry = find(peer, id);
      if (!entry) {
        strcpy(reply, "Not found (missed, overwritten or cleared)");
      } else {
        const char* state = stateName(entry->state);
        if (entry->state == TxState::Sent || entry->state == TxState::Failed) {
          snprintf(reply, 80, "%lx rx=yes tx=%s elapsed_ms=%lu", (unsigned long)id, state,
                   (unsigned long)(entry->finished - entry->received));
        } else {
          snprintf(reply, 80, "%lx rx=yes tx=%s age_ms=%lu", (unsigned long)id, state,
                   (unsigned long)(now - entry->received));
        }
      }
      return nullptr;
    }

    snprintf(reply, 80, "%lx rx=yes", (unsigned long)id);
    Entry* entry = &_entries[_next];
    _next = (_next + 1) % COUNT;
    entry->valid = true;
    memcpy(entry->peer, peer, PUB_KEY_SIZE);
    entry->id = id;
    entry->received = now;
    entry->state = TxState::NotQueued;
    entry->response = nullptr;
    return entry;
  }

  void queued(Entry& entry, const mesh::Packet* packet) {
    entry.response = packet;
    packet->calculatePacketHash(entry.hash);
    entry.state = TxState::Queued;
  }

  void complete(const mesh::Packet* packet, bool sent, uint32_t now) {
    for (auto& entry : _entries) {
      if (entry.response != packet) continue;

      // A freed pool slot can be reused. Verify the reply before recording TX.
      uint8_t hash[MAX_HASH_SIZE];
      packet->calculatePacketHash(hash);
      if (memcmp(hash, entry.hash, sizeof(hash)) != 0) continue;

      entry.state = sent ? TxState::Sent : TxState::Failed;
      entry.finished = now;
      entry.response = nullptr;
      return;
    }
  }

private:
  static constexpr unsigned COUNT = 18;
  Entry _entries[COUNT]{};
  unsigned _next = 0;

  const Entry* find(const uint8_t* peer, uint8_t id) const {
    for (unsigned offset = 1; offset <= COUNT; ++offset) {
      const auto& entry = _entries[(_next + COUNT - offset) % COUNT];
      if (entry.valid && entry.id == id && memcmp(entry.peer, peer, PUB_KEY_SIZE) == 0) return &entry;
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
