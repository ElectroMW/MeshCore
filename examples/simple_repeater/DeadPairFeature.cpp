// DeadPairFeature.cpp: dead-pair backoff (`filter deadpair`) and the signal
// strength for the filter's rssi= rules. Both work through the packet filter,
// so without it this file is empty: merging the two branches is all it takes.
//
// It must be listed above the filter: it answers `filter deadpair` itself.
//
// By Jason Huebert, from his MeshCore fork.

#ifndef DEAD_PAIR_FILTER_HEADER       // the unit tests name a small fake
  #define DEAD_PAIR_FILTER_HEADER "FilterFeature.h"
#endif

#if __has_include(DEAD_PAIR_FILTER_HEADER)

#ifndef DEAD_PAIR_FEATURE_HOST_HEADER
  #define DEAD_PAIR_FEATURE_HOST_HEADER "MyMesh.h"
#endif
#include DEAD_PAIR_FEATURE_HOST_HEADER
#include DEAD_PAIR_FILTER_HEADER
#include "CliUtil.h"
#include "DeadPairFilter.h"
#include <math.h>
#include <string.h>

// What each waiting packet was received at. A flood packet can wait while the
// radio reads others, so the radio's latest reading is no good by then.
class RxRssi {
  const mesh::Packet* _packets[FILTER_RSSI_SLOTS] = {};   // null: free
  int16_t _dbm[FILTER_RSSI_SLOTS] = {};

public:
  void note(const mesh::Packet* packet, float rssi) {
    int slot = -1;
    for (int i = 0; i < FILTER_RSSI_SLOTS; i++) {
      if (_packets[i] == packet) { slot = i; break; }
      if (slot < 0 && !_packets[i]) slot = i;
    }
    if (slot < 0) slot = 0;   // as many slots as packets, so only an old entry can be lost
    _packets[slot] = packet;
    const long dbm = lroundf(rssi);
    _dbm[slot] = dbm < -32768 ? -32768 : dbm > 32767 ? 32767 : (int16_t)dbm;
  }
  void forget(const mesh::Packet* packet) {
    for (int i = 0; i < FILTER_RSSI_SLOTS; i++) if (_packets[i] == packet) _packets[i] = nullptr;
  }
  bool get(const mesh::Packet* packet, int16_t& dbm) const {
    for (int i = 0; packet && i < FILTER_RSSI_SLOTS; i++)
      if (_packets[i] == packet) { dbm = _dbm[i]; return true; }
    return false;
  }
};

static RxRssi rx_rssi;
static bool rssiOf(const mesh::Packet* packet, int16_t& dbm) { return rx_rssi.get(packet, dbm); }

class DeadPairFeature : public RepeaterFeature {
  MyMesh* _mesh = nullptr;
  DeadPairFilter _pairs;
  float _last_rssi = 0;

  // The switch is saved with the filter's settings, and `filter off` stops it too.
  bool active() {
    _pairs.setEnabled(filterRules().deadPairEnabled());
    return _pairs.isEnabled() && filterRules().isEnabled();
  }
  uint64_t now() { return filterRules().uptimeMillis(millis()); }

  void deadPairCLI(CliCursor& args, char* reply) {
    char* cmd = args.next();
    bool on = false;
    if (cmd == nullptr || strcmp(cmd, "status") == 0) {
      if (!args.noExtra(reply, cliErrUsage)) return;
      CliBuf buf(reply, CLI_REPLY_MAX);
      buf.add("%s; pairs %d/%d; dead %d; refused req %lu anon %lu; probes %lu; timed out %lu",
              filterRules().deadPairEnabled() ? "on" : "off", _pairs.numUsed(),
              DeadPairFilter::SLOTS, _pairs.numDead(), (unsigned long)_pairs.refusedReq(),
              (unsigned long)_pairs.refusedAnon(), (unsigned long)_pairs.probes(),
              (unsigned long)_pairs.timedOut());
    } else if (cliOnOff(cmd, on)) {
      if (!args.noExtra(reply, cliErrUsage)) return;
      filterRules().setDeadPairEnabled(on);
      snprintf(reply, CLI_REPLY_MAX, "OK - deadpair %s", on ? "on" : "off");
    } else if (strcmp(cmd, "clear") == 0) {
      if (!args.noExtra(reply, cliErrUsage)) return;
      _pairs.clear();
      strcpy(reply, "OK - deadpair cleared");
    } else {
      strcpy(reply, cliErrUsage);
    }
  }

public:
  void setup(MyMesh& mesh, ForkConfig&) override {
    _mesh = &mesh;
    filterRules().setRssiSource(rssiOf);
  }

  void loop(FILESYSTEM*) override { if (active()) _pairs.loop(now()); }

  bool handleCommand(uint32_t, char* command, char* reply, const ClientInfo*, Stream*) override {
    const char* sub = cliCommandValue(command, "filter");
    char scratch[MAX_PACKET_PAYLOAD + 1], unused[CLI_REPLY_MAX];
    if (!sub || !cliPrepare(sub, scratch, sizeof(scratch), unused)) return false;
    CliCursor args(scratch);
    char* cmd = args.next();
    if (!cmd) return false;
    if (strcmp(cmd, "deadpair") == 0) { deadPairCLI(args, reply); return true; }
    if (strcmp(cmd, "stats") == 0) {   // `filter stats reset` clears these counters too
      cmd = args.next();
      if (cmd && strcmp(cmd, "reset") == 0 && !args.next()) _pairs.resetCounters();
    }
    return false;   // the filter answers
  }

  void onHeardRaw(float, float rssi, const uint8_t*, int) override { _last_rssi = rssi; }
  void onHeard(const mesh::Packet* packet, int) override {
    if (filterRules().needsRssi()) rx_rssi.note(packet, _last_rssi);
  }

  // A reply brings its pair back, whether or not this repeater relays it.
  void beforeReceive(mesh::Packet* packet) override {
    if (active()) _pairs.noteReply(packet, now());
  }
  void afterReceive(mesh::Packet* packet) override { rx_rssi.forget(packet); }

  // Only requests that pass every other check count towards a dead pair.
  bool confirmForward(const mesh::Packet* packet) override {
    if (!active() || !_pairs.checkRequest(packet, now(), _mesh->getSelfId().pub_key[0])) return true;
    filterRules().addAirSaved(_mesh->getEstAirtimeFor(packet));
    return false;
  }
};

RepeaterFeature& deadPairFeature() { static DeadPairFeature f; return f; }

#endif
