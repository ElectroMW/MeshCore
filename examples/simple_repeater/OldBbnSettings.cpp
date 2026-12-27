// OldBbnSettings.cpp: takes over the spam filter, airtime control and request limit
// settings of BBN Brew 0.3.2 and 0.3.3. They kept them in two files of their own:
//   /spam_cfg  1, mode, threshold
//   /qos_cfg   1, qos mode, req mode, req threshold, req budget (u16 LE)
// The modes and the 0-100 scores mean the same now. Everything else those releases
// saved is read by the feature it belongs to. /model_cfg, the settings of the spam
// model updates over LoRa, is left alone: that feature is gone.
//
// It runs once: its group in the settings file says that it has. Settings that
// are already there, because the board ran another build in between, win.

#include <Arduino.h>
#include "CliUtil.h"
#include "ForkConfig.h"
#include "PersistUtil.h"
#include "RepeaterFeature.h"

#define FORK_FIELD_OLD_BBN 0x8011
static const char SPAM_FILE[] = "/spam_cfg";
static const char TRAFFIC_FILE[] = "/qos_cfg";
static const char* const SPAM_MODES[] = { "off", "shadow", "drop" };    // `req` has the same
static const char* const QOS_MODES[] = { "off", "shadow", "active" };

RepeaterFeature& filterFeature();
RepeaterFeature& trafficFeature();

static bool spamFileValid(File& f, void* rec) {
  uint8_t* r = (uint8_t*)rec;
  return f.read(r, 3) == 3 && r[0] == 1 && r[1] <= 2 && r[2] >= 1 && r[2] <= 100;
}
static bool trafficFileValid(File& f, void* rec) {
  uint8_t* r = (uint8_t*)rec;
  return f.read(r, 6) == 6 && r[0] == 1 && r[1] <= 2 && r[2] <= 2 && r[3] <= 101 && (r[4] | r[5] << 8) <= 1000;
}

class OldBbnSettings : public RepeaterFeature {
  // The owner's own commands, so there's one way to change each setting.
  static bool run(RepeaterFeature& feature, const char* fmt, const char* word, unsigned n, const char* expect = "OK") {
    char command[40], reply[CLI_REPLY_MAX] = "";
    snprintf(command, sizeof(command), fmt, word, n);
    feature.handleCommand(0, command, reply, NULL, NULL);
    return strncmp(reply, expect, strlen(expect)) == 0;
  }

public:
  void setup(MyMesh&, ForkConfig& store) override { store.addFeature(FORK_FIELD_OLD_BBN, *this); }

  void forkImportLegacy(FILESYSTEM* fs) {
    char path[64];
    uint8_t r[6];
    if (chooseConfigToLoad(fs, SPAM_FILE, spamFileValid, r, path, sizeof(path)) != PERSIST_LOAD_NONE &&
        run(filterFeature(), "filter spam", "", 0, "spam off; threshold 90;")) {
      run(filterFeature(), "filter spam %s", SPAM_MODES[r[1]], 0);
      run(filterFeature(), "filter spam %s %u", "threshold", r[2]);
    }
    if (chooseConfigToLoad(fs, TRAFFIC_FILE, trafficFileValid, r, path, sizeof(path)) != PERSIST_LOAD_NONE &&
        run(trafficFeature(), "qos", "", 0, "qos off") && run(trafficFeature(), "req", "", 0, "req off; threshold 90;")) {
      run(trafficFeature(), "qos %s", QOS_MODES[r[1]], 0);
      run(trafficFeature(), "req %s %u", "threshold", r[3] > 100 ? 100 : r[3]);
      run(trafficFeature(), "req %s %u", "budget", r[4] | r[5] << 8);
      run(trafficFeature(), "req %s", SPAM_MODES[r[2]], 0);
    }
  }
  void forkRemoveLegacy(FILESYSTEM* fs) {
    forkLegacyRemove(fs, SPAM_FILE);
    forkLegacyRemove(fs, TRAFFIC_FILE);
  }

  bool forkWrite(ForkWriter& out) { return out.boolf(1, true); }   // done
  bool forkRead(ForkReader& in, uint32_t end, bool) {
    uint16_t id, len;
    while (in.nextField(end, id, len)) if (!in.skip(len)) return false;
    return !in.failed();
  }
  void forkReset() { }
  bool forkDirty() const { return false; }
  void forkClearDirty() { }
  void setForkManaged(bool) { }
};

RepeaterFeature& oldBbnSettings() { static OldBbnSettings f; return f; }
