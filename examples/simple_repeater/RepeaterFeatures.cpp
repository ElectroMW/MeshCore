#include "RepeaterFeatures.h"
#include "CliUtil.h"
#include "CpuProfile.h"

bool RepeaterFeatures::add(RepeaterFeature& feature) {
  if (_num >= MAX_FEATURES) {
    _refused++;
    return false;
  }
  _items[_num++] = &feature;
  feature.joined(*this);
  return true;
}

void RepeaterFeatures::begin(MyMesh& mesh, FILESYSTEM* fs) {
  _fs = fs;
  addRepeaterFeatures(*this);
  for (int i = 0; i < _num; i++) _items[i]->setup(mesh, _store);
  _store.begin(fs);
  for (int i = 0; i < _num; i++) _items[i]->begin(fs);
}

void RepeaterFeatures::beforeLoop(FILESYSTEM* fs) {
  for (int i = 0; i < _num; i++) ITEM(i, K_LOOP)->beforeLoop(fs);
}

void RepeaterFeatures::loop(FILESYSTEM* fs) {
  for (int i = 0; i < _num; i++) ITEM(i, K_LOOP)->loop(fs);
  _store.loop(fs);
  CPUPROF_ROLL();
}

bool RepeaterFeatures::handleCommand(uint32_t sender_timestamp, char* command, char* reply,
                                     const ClientInfo* client, Stream* usb) {
  for (int i = 0; i < _num; i++) {
    if (ITEM(i, K_CMD)->handleCommand(sender_timestamp, command, reply, client, usb)) return true;
  }
  if (_num == 0) return false;   // no features: stock commands only
  if (strcmp(command, "settings") == 0) {
    showSettings(reply);
    return true;
  }
  // Stock carries these out without coming back, so this is the last chance to
  // write settings that are only in memory.
  if (cliStartsWith(command, "reboot") || cliStartsWith(command, "clkreboot") ||
      cliStartsWith(command, "poweroff") || cliStartsWith(command, "shutdown")) {
    _store.flush(_fs);
    for (int i = 0; i < _num; i++) _items[i]->beforeReboot(_fs);
  }
  return false;
}

// Whether settings are being saved, and anything that went wrong at start-up.
// "saved" is said only when nothing is waiting, no save has failed since the
// last good one, and every feature's settings are in the store. A reply that
// would be too long is cut and ends in "...", so the worst news comes first.
void RepeaterFeatures::showSettings(char* reply) const {
  char text[400];
  CliBuf out(text, sizeof(text));
  if (_store.failedSaves() > 0) {
    out.add("> NOT SAVED: %d failed, next try in %lu s", _store.failedSaves(),
            (unsigned long)((_store.msToNextTry() + 999) / 1000));
  } else if (_store.savePending()) {
    out.addStr("> saving soon");
  } else if (_store.featuresRefused() > 0 || _store.badValuesInFile()) {
    // Not "saved": a feature outside the store can't be checked, and a group
    // that was refused is still in the file as it was.
    out.addStr("> nothing waiting to save");
  } else {
    out.addStr("> saved");
  }
  switch (_store.loadState()) {
    case FORK_LOAD_OK: break;
    case FORK_LOAD_BACKUP: out.addStr("; file was damaged, used the older copy"); break;
    case FORK_LOAD_PARTIAL: out.addStr("; file was damaged"); break;
    case FORK_LOAD_UNREADABLE: out.addStr("; file was unreadable, all reset"); break;
  }
  if (_store.featuresFromBackup() > 0) {
    out.add("; %d restored from the older copy", _store.featuresFromBackup());
  }
  if (_store.featuresLost() > 0) out.add("; %d reset", _store.featuresLost());
  if (_store.featuresBadValues() > 0) out.add("; %d had bad values, reset", _store.featuresBadValues());
  if (_store.badValuesInFile()) out.addStr(" (file not rewritten)");
  if (_store.unknownsLost() > 0) out.add("; %d for other builds LOST", _store.unknownsLost());
  const int refused = _refused + _store.featuresRefused();
  if (refused > 0) out.add("; %d features NOT ADDED", refused);
  if (_store.unknownsKept() > 0) out.add("; %d for other builds kept", _store.unknownsKept());
  cliCutReply(reply, CLI_REPLY_MAX, text);
}

int RepeaterFeatures::addChannels(const uint8_t* hash, mesh::GroupChannel channels[], int max) {
  int count = 0;
  for (int i = 0; i < _num && count < max; i++) count = ITEM(i, K_PKT)->addChannels(hash, channels, max, count);
  return count;
}

int RepeaterFeatures::savedKeys(uint8_t tag, mesh::GroupChannel channels[], int max) const {
  int count = 0;
  for (int i = 0; i < _num && count < max; i++) count = ITEM(i, K_PKT)->savedKeys(tag, channels, max, count);
  return count;
}

void RepeaterFeatures::onGroupData(mesh::Packet* packet, uint8_t type, const mesh::GroupChannel& channel,
                                   uint8_t* data, size_t len) {
  for (int i = 0; i < _num; i++) {
    if (!ITEM(i, K_PKT)->onGroupData(packet, type, channel, data, len)) return;
  }
}

void RepeaterFeatures::onAdvert(mesh::Packet* packet, const mesh::Identity& id, uint32_t timestamp) {
  for (int i = 0; i < _num; i++) ITEM(i, K_PKT)->onAdvert(packet, id, timestamp);
}

void RepeaterFeatures::onHeardRaw(float snr, float rssi, const uint8_t* raw, int len) {
  for (int i = 0; i < _num; i++) ITEM(i, K_PKT)->onHeardRaw(snr, rssi, raw, len);
}

void RepeaterFeatures::onTxPower(int8_t dbm) {
  for (int i = 0; i < _num; i++) ITEM(i, K_PKT)->onTxPower(dbm);
}

void RepeaterFeatures::onSelfAdvert() {
  for (int i = 0; i < _num; i++) ITEM(i, K_PKT)->onSelfAdvert();
}

void RepeaterFeatures::beforeReceive(mesh::Packet* packet) {
  for (int i = 0; i < _num; i++) ITEM(i, K_PKT)->beforeReceive(packet);
}

void RepeaterFeatures::afterReceive(mesh::Packet* packet) {
  for (int i = 0; i < _num; i++) ITEM(i, K_PKT)->afterReceive(packet);
}

bool RepeaterFeatures::allowForward(const mesh::Packet* packet) {
  for (int i = 0; i < _num; i++) {
    if (!ITEM(i, K_PKT)->allowForward(packet)) return false;
  }
  return true;
}

bool RepeaterFeatures::confirmForward(const mesh::Packet* packet) {
  for (int i = 0; i < _num; i++) {
    if (!ITEM(i, K_PKT)->confirmForward(packet)) return false;
  }
  return true;
}

void RepeaterFeatures::onRadioParams(uint8_t sf, float bw) {
  for (int i = 0; i < _num; i++) ITEM(i, K_PKT)->onRadioParams(sf, bw);
}

bool RepeaterFeatures::needsAwake() const {
  for (int i = 0; i < _num; i++) {
    if (ITEM(i, K_LOOP)->needsAwake()) return true;
  }
  return false;
}

bool RepeaterFeatures::relayProtected(const mesh::Packet* packet) {
  for (int i = 0; i < _num; i++) {
    if (ITEM(i, K_PKT)->protectsRelay(packet)) return true;
  }
  return false;
}

uint8_t RepeaterFeatures::relayDelayFactor(const mesh::Packet* packet) {
  uint8_t factor = 1;
  for (int i = 0; i < _num; i++) {
    const uint8_t wanted = ITEM(i, K_PKT)->relayDelayFactor(packet);
    if (wanted > factor) factor = wanted;
  }
  return factor;
}

bool RepeaterFeatures::beforeTransmit(mesh::Packet* packet) {
  for (int i = 0; i < _num; i++) {
    if (!ITEM(i, K_PKT)->beforeTransmit(packet)) return false;
  }
  return true;
}

void RepeaterFeatures::onHeard(const mesh::Packet* packet, int len) {
  for (int i = 0; i < _num; i++) ITEM(i, K_PKT)->onHeard(packet, len);
}

void RepeaterFeatures::onSent(const mesh::Packet* packet, int len) {
  for (int i = 0; i < _num; i++) ITEM(i, K_PKT)->onSent(packet, len);
}
