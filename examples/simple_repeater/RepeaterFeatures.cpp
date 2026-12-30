#include "RepeaterFeatures.h"
#include "CliUtil.h"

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

void RepeaterFeatures::loop(FILESYSTEM* fs) {
  for (int i = 0; i < _num; i++) _items[i]->loop(fs);
  _store.loop(fs);
}

bool RepeaterFeatures::handleCommand(uint32_t sender_timestamp, char* command, char* reply,
                                     const ClientInfo* client, Stream* usb) {
  for (int i = 0; i < _num; i++) {
    if (_items[i]->handleCommand(sender_timestamp, command, reply, client, usb)) return true;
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
void RepeaterFeatures::showSettings(char* reply) const {
  CliBuf out(reply, CLI_REPLY_MAX);
  if (_store.failedSaves() > 0) {
    out.add("> NOT SAVED: %d failed, next try in %lu s", _store.failedSaves(),
            (unsigned long)((_store.msToNextTry() + 999) / 1000));
  } else {
    out.addStr(_store.savePending() ? "> saving soon" : "> saved");
  }
  switch (_store.loadState()) {
    case FORK_LOAD_OK: break;
    case FORK_LOAD_BACKUP: out.addStr("; started from the backup copy"); break;
    case FORK_LOAD_PARTIAL: out.addStr("; file was damaged, some settings reset"); break;
    case FORK_LOAD_UNREADABLE: out.addStr("; file was unreadable, all reset"); break;
  }
  if (_store.unknownsKept() > 0) out.add("; %d unused kept", _store.unknownsKept());
  if (_store.unknownsLost() > 0) out.add("; %d unused LOST", _store.unknownsLost());
  const int refused = _refused + _store.featuresRefused();
  if (refused > 0) out.add("; %d features NOT ADDED", refused);
}

int RepeaterFeatures::addChannels(const uint8_t* hash, mesh::GroupChannel channels[], int max) {
  int count = 0;
  for (int i = 0; i < _num && count < max; i++) count = _items[i]->addChannels(hash, channels, max, count);
  return count;
}

int RepeaterFeatures::savedKeys(uint8_t tag, mesh::GroupChannel channels[], int max) const {
  int count = 0;
  for (int i = 0; i < _num && count < max; i++) count = _items[i]->savedKeys(tag, channels, max, count);
  return count;
}

void RepeaterFeatures::onGroupData(mesh::Packet* packet, uint8_t type, const mesh::GroupChannel& channel,
                                   uint8_t* data, size_t len) {
  for (int i = 0; i < _num; i++) {
    if (!_items[i]->onGroupData(packet, type, channel, data, len)) return;
  }
}

void RepeaterFeatures::onAdvert(mesh::Packet* packet, const mesh::Identity& id, uint32_t timestamp) {
  for (int i = 0; i < _num; i++) _items[i]->onAdvert(packet, id, timestamp);
}

void RepeaterFeatures::beforeReceive(mesh::Packet* packet) {
  for (int i = 0; i < _num; i++) _items[i]->beforeReceive(packet);
}

void RepeaterFeatures::afterReceive(mesh::Packet* packet) {
  for (int i = 0; i < _num; i++) _items[i]->afterReceive(packet);
}

bool RepeaterFeatures::allowForward(const mesh::Packet* packet) {
  for (int i = 0; i < _num; i++) {
    if (!_items[i]->allowForward(packet)) return false;
  }
  return true;
}

bool RepeaterFeatures::confirmForward(const mesh::Packet* packet) {
  for (int i = 0; i < _num; i++) {
    if (!_items[i]->confirmForward(packet)) return false;
  }
  return true;
}
