#pragma once

#ifndef WITH_NOC_RECEIVER
#define WITH_NOC_RECEIVER 1
#endif

#if WITH_NOC_RECEIVER

#include <Mesh.h>
#include <helpers/IdentityStore.h>
#include <helpers/NocReceiver.h>
#include <helpers/NocVersion.h>

struct ClientInfo;

class NocFeedRules;

class NocRepeater {
  static constexpr size_t ChannelNameSize = 32;
  // `noc clockgate`. On judges parts by the feed time floor while the clock is unset (card 10a-9);
  // strict applies nothing then.
  static constexpr uint8_t ClockGateOff = 0, ClockGateOn = 1, ClockGateStrict = 2;
  struct Config {
    uint8_t version = 4;
    uint8_t publishers = 0;
    uint8_t groups = 0;
    uint8_t keys[mesh::noc::MaxPublishers][mesh::noc::PublicKeySize] = {};
    char names[mesh::noc::MaxGroups][mesh::noc::MaxGroupNameSize + 1] = {};
    char channel[ChannelNameSize] = "#noc";
    // Files from before version 3 lack this and get the default. A stored value always
    // stays, because an owner's "off" looks the same as the old default.
    uint8_t channelHash = 1;
    // Written by v1.0.0 only. This build keeps the replay floor in RAM and carries
    // these bytes through unchanged, so that a return to v1.0.0 finds its own values.
    uint8_t revisions[mesh::noc::MaxPublishers][sizeof(uint32_t)] = {};
    // Not part of the version 4 record: see write(). ClockGateOff, ClockGateOn or ClockGateStrict.
    uint8_t clockGate = 1;
  };

  FILESYSTEM* _fs = nullptr;
  mesh::noc::Receiver _receiver{verify};
  mesh::GroupChannel _channel;
  Config _config;
  // A change is in force, but the file still holds the settings from before it.
  bool _unsaved = false;
  // Result of the most recent feed part, shown by `noc caps`. Not persisted.
  bool _haveLast = false;
  mesh::noc::Result _lastResult = mesh::noc::Result::Invalid;
  uint32_t _lastRevision = 0;
  uint32_t _lastAtMillis = 0;
  bool _current = false;

  static bool verify(const uint8_t*, const uint8_t*, const uint8_t*, size_t);
  static bool read(File& file, Config& config);
  static bool write(File& file, void* config);
  static bool usable(File& file, void*);
  static bool written(File& file, void* expected);
  bool writeConfig(Config& config);
  static void carryRevisions(Config& next, const Config& current);
  void apply(const Config& config);
  void updateChannel();
  void updateConfig(const char* command, char* reply);
  void retrySave(char* reply);
  static const char* resultName(mesh::noc::Result result);

public:
  void begin(FILESYSTEM* fs, const uint8_t* localKey);
  // The repeater's UTC clock. Without one, the clock check refuses every part.
  // A clock earlier than buildTime() counts as unset.
  void setClock(mesh::noc::ReadClock clock, void* context);
  static uint32_t buildTime();
  bool handleCommand(const char* command, char* reply, const ClientInfo* client, Stream* usb = nullptr,
                     bool spamFeedEnabled = false, NocFeedRules* filter = nullptr);
  int appendChannels(const uint8_t* hash, mesh::GroupChannel* channels, int limit, int count) const;
  uint32_t onGroupData(const mesh::GroupChannel& channel, const uint8_t* data, size_t len);
  // Was the packet just given to onGroupData() an up-to-date part? See Receiver::lastWasCurrent().
  bool lastWasCurrent() const { return _current; }
  bool clockGateEnabled() const { return _config.clockGate != 0; }
  bool channelHashEnabled() const { return _config.channelHash != 0; }
  bool addHandler(mesh::noc::Handler& handler) { return _receiver.addHandler(handler); }
};
#endif
