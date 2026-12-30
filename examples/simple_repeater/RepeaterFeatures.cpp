#include "RepeaterFeatures.h"

bool RepeaterFeatures::add(RepeaterFeature& feature) {
  if (_num >= MAX_FEATURES) return false;
  _items[_num++] = &feature;
  feature.joined(*this);
  return true;
}

void RepeaterFeatures::begin(MyMesh& mesh, FILESYSTEM* fs) {
  addRepeaterFeatures(*this);
  for (int i = 0; i < _num; i++) _items[i]->setup(mesh, _store);
  _store.begin(fs);
  for (int i = 0; i < _num; i++) _items[i]->begin(fs);
}

void RepeaterFeatures::beforeLoop(FILESYSTEM* fs) {
  for (int i = 0; i < _num; i++) _items[i]->beforeLoop(fs);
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
  return false;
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

void RepeaterFeatures::onHeardRaw(float snr, float rssi, const uint8_t* raw, int len) {
  for (int i = 0; i < _num; i++) _items[i]->onHeardRaw(snr, rssi, raw, len);
}

void RepeaterFeatures::onTxPower(int8_t dbm) {
  for (int i = 0; i < _num; i++) _items[i]->onTxPower(dbm);
}

void RepeaterFeatures::onSelfAdvert() {
  for (int i = 0; i < _num; i++) _items[i]->onSelfAdvert();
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

void RepeaterFeatures::onRadioParams(uint8_t sf, float bw) {
  for (int i = 0; i < _num; i++) _items[i]->onRadioParams(sf, bw);
}

bool RepeaterFeatures::needsAwake() const {
  for (int i = 0; i < _num; i++) {
    if (_items[i]->needsAwake()) return true;
  }
  return false;
}

bool RepeaterFeatures::relayProtected(const mesh::Packet* packet) {
  for (int i = 0; i < _num; i++) {
    if (_items[i]->protectsRelay(packet)) return true;
  }
  return false;
}

uint8_t RepeaterFeatures::relayDelayFactor(const mesh::Packet* packet) {
  uint8_t factor = 1;
  for (int i = 0; i < _num; i++) {
    const uint8_t wanted = _items[i]->relayDelayFactor(packet);
    if (wanted > factor) factor = wanted;
  }
  return factor;
}

bool RepeaterFeatures::beforeTransmit(mesh::Packet* packet) {
  for (int i = 0; i < _num; i++) {
    if (!_items[i]->beforeTransmit(packet)) return false;
  }
  return true;
}

void RepeaterFeatures::onHeard(const mesh::Packet* packet, int len) {
  for (int i = 0; i < _num; i++) _items[i]->onHeard(packet, len);
}

void RepeaterFeatures::onSent(const mesh::Packet* packet, int len) {
  for (int i = 0; i < _num; i++) _items[i]->onSent(packet, len);
}
