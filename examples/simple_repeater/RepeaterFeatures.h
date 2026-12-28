// RepeaterFeatures.h: the features in this build and their settings store.
// MyMesh owns one of these and calls it from its own hooks.

#pragma once

#include "ForkConfig.h"
#include "RepeaterFeature.h"

class RepeaterFeatures {
  static const int MAX_FEATURES = 24;
  RepeaterFeature* _items[MAX_FEATURES];
  int _num = 0;
  int _refused = 0;   // features that didn't fit
  FILESYSTEM* _fs = NULL;
  ForkConfig _store;

  void showSettings(char* reply) const;

public:
  // Returns false when the list is full. The `settings` command then says so.
  bool add(RepeaterFeature& feature);

  // Sets up every feature, loads the saved settings, then starts every feature.
  void begin(MyMesh& mesh, FILESYSTEM* fs);
  void beforeLoop(FILESYSTEM* fs);
  void loop(FILESYSTEM* fs);

  bool handleCommand(uint32_t sender_timestamp, char* command, char* reply,
                     const ClientInfo* client, Stream* usb);
  int addChannels(const uint8_t* hash, mesh::GroupChannel channels[], int max);
  int savedKeys(uint8_t tag, mesh::GroupChannel channels[], int max) const;
  void onGroupData(mesh::Packet* packet, uint8_t type, const mesh::GroupChannel& channel,
                   uint8_t* data, size_t len);
  void onAdvert(mesh::Packet* packet, const mesh::Identity& id, uint32_t timestamp);
  void onHeardRaw(float snr, float rssi, const uint8_t* raw, int len);
  void onTxPower(int8_t dbm);
  void onSelfAdvert();
  void beforeReceive(mesh::Packet* packet);
  void afterReceive(mesh::Packet* packet);
  bool allowForward(const mesh::Packet* packet);
  bool confirmForward(const mesh::Packet* packet);
  void onRadioParams(uint8_t sf, float bw);
  bool needsAwake() const;
  bool relayProtected(const mesh::Packet* packet);
  uint8_t relayDelayFactor(const mesh::Packet* packet);
  bool beforeTransmit(mesh::Packet* packet);
  void onHeard(const mesh::Packet* packet, int len);
  void onSent(const mesh::Packet* packet, int len);
};

// Adds this build's features, in order. Defined in RepeaterFeatureList.cpp.
void addRepeaterFeatures(RepeaterFeatures& features);
