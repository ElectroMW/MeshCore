#pragma once

#ifndef WITH_NOC_RECEIVER
#define WITH_NOC_RECEIVER 1
#endif

#if WITH_NOC_RECEIVER

#include <Mesh.h>
#include <helpers/IdentityStore.h>
#include <helpers/NocReceiver.h>
#include <helpers/BbnBrewVersion.h>

struct ClientInfo;

class NocFilterSchema;

class NocRepeater {
  static constexpr size_t ChannelNameSize = 32;
  struct Config {
    uint8_t version = 4;
    uint8_t publishers = 0;
    uint8_t groups = 0;
    uint8_t keys[mesh::noc::MaxPublishers][mesh::noc::PublicKeySize] = {};
    char names[mesh::noc::MaxGroups][mesh::noc::MaxGroupNameSize + 1] = {};
    char channel[ChannelNameSize] = "#noc";
    uint8_t channelHash = 0;
    uint8_t revisions[mesh::noc::MaxPublishers][sizeof(uint32_t)] = {};
  };

  FILESYSTEM* _fs = nullptr;
  mesh::noc::Receiver _receiver{verify, saveRevision, this};
  mesh::GroupChannel _channel;
  Config _config;
  // Result of the most recent feed part, shown by `noc caps`. Not persisted.
  bool _haveLast = false;
  mesh::noc::Result _lastResult = mesh::noc::Result::Invalid;
  uint32_t _lastRevision = 0;
  uint32_t _lastAtMillis = 0;

  static bool verify(const uint8_t*, const uint8_t*, const uint8_t*, size_t);
  static bool read(File& file, Config& config);
  static bool write(File& file, void* config);
  static bool usable(File& file, void*);
  static bool written(File& file, void* expected);
  static bool saveRevision(void* context, const uint8_t* key, uint32_t revision);
  bool writeConfig(Config& config);
  bool save(Config& config);
  void updateChannel();
  void updateConfig(const char* command, char* reply);
  static const char* resultName(mesh::noc::Result result);

public:
  void begin(FILESYSTEM* fs, const uint8_t* localKey);
  bool handleCommand(const char* command, char* reply, const ClientInfo* client, Stream* usb = nullptr,
                     bool spamFeedEnabled = false, NocFilterSchema* filter = nullptr);
  int appendChannels(const uint8_t* hash, mesh::GroupChannel* channels, int limit, int count) const;
  uint32_t onGroupData(const mesh::GroupChannel& channel, const uint8_t* data, size_t len);
  bool channelHashEnabled() const { return _config.channelHash != 0; }
  bool addHandler(mesh::noc::Handler& handler) { return _receiver.addHandler(handler); }
};
#endif
