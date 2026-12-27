#include "RelayProtection.h"
#include "CliUtil.h"
#include "RepeaterFeature.h"
#include <Utils.h>

#define RELAY_REMEMBER  32   // signed messages that have had their turn

class RelayProtection : public RepeaterFeature {
  struct Waiting {
    const mesh::Packet* packet = nullptr;
    uint8_t hash[MAX_HASH_SIZE];   // the packet pool reuses its objects
  };
  struct Allowance {
    uint8_t left = RELAY_PROTECT_BURST;
    uint32_t since = 0;            // when the next one started to build up
    uint32_t protected_n = 0, over_n = 0;
  };
  Waiting _waiting[RELAY_WAITING];   // not sent yet, oldest first
  uint8_t _seen[RELAY_REMEMBER][8] = {};
  uint8_t _next_seen = 0, _seen_n = 0;
  Allowance _allowance[RELAY_SOURCES];

  void refill() {
    const uint32_t now = millis();
    for (Allowance& a : _allowance) {
      while (a.left < RELAY_PROTECT_BURST && now - a.since >= RELAY_PROTECT_REFILL_MS) {
        a.left++;
        a.since += RELAY_PROTECT_REFILL_MS;
      }
      if (a.left == RELAY_PROTECT_BURST) a.since = now;
    }
  }
  void forget(const mesh::Packet* packet) {
    for (Waiting& w : _waiting) if (w.packet == packet) w.packet = nullptr;
  }

public:
  bool protect(const mesh::Packet* packet, RelaySource source, const uint8_t* bytes, size_t len) {
    uint8_t id[8];
    mesh::Utils::sha256(id, sizeof(id), bytes, len);
    for (uint8_t i = 0; i < _seen_n; i++) if (memcmp(_seen[i], id, sizeof(id)) == 0) return false;
    refill();
    Allowance& a = _allowance[source];
    if (a.left == 0) { a.over_n++; return false; }
    a.left--;
    a.protected_n++;
    memcpy(_seen[_next_seen], id, sizeof(id));
    _next_seen = (_next_seen + 1) % RELAY_REMEMBER;
    if (_seen_n < RELAY_REMEMBER) _seen_n++;
    forget(packet);
    size_t gone = 0;                   // a free place, or the one that has waited longest
    while (gone < RELAY_WAITING && _waiting[gone].packet) gone++;
    for (gone %= RELAY_WAITING; gone + 1 < RELAY_WAITING; gone++) _waiting[gone] = _waiting[gone + 1];
    Waiting& w = _waiting[RELAY_WAITING - 1];
    w.packet = packet;
    packet->calculatePacketHash(w.hash);
    return true;
  }

  bool protectsRelay(const mesh::Packet* packet) override {
    for (const Waiting& w : _waiting) {
      if (w.packet != packet || !packet) continue;
      uint8_t hash[MAX_HASH_SIZE];
      packet->calculatePacketHash(hash);
      return memcmp(hash, w.hash, sizeof(hash)) == 0;
    }
    return false;
  }

  void beforeReceive(mesh::Packet* packet) override { if (packet) forget(packet); }   // a new packet in an old place
  void onSent(const mesh::Packet* packet, int) override { if (packet) forget(packet); }
  void loop(FILESYSTEM*) override { refill(); }

  bool handleCommand(uint32_t, char* command, char* reply, const ClientInfo*, Stream*) override {
    if (strcmp(command, "relay protection") != 0) return false;
    refill();
    const Allowance &n = _allowance[RELAY_NOC], &f = _allowance[RELAY_FLEET];
    snprintf(reply, CLI_REPLY_MAX, "noc protected %lu; over limit %lu; left %u | fleet protected %lu; over limit %lu; left %u",
             (unsigned long)n.protected_n, (unsigned long)n.over_n, n.left,
             (unsigned long)f.protected_n, (unsigned long)f.over_n, f.left);
    return true;
  }
};

static RelayProtection& theRelayProtection() { static RelayProtection f; return f; }
RepeaterFeature& relayProtection() { return theRelayProtection(); }
bool protectRelay(const mesh::Packet* packet, RelaySource source, const uint8_t* signed_bytes, size_t len) {
  return theRelayProtection().protect(packet, source, signed_bytes, len);
}
