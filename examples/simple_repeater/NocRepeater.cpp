#include "NocRepeater.h"
#if WITH_NOC_RECEIVER
#include "CliUtil.h"
#include "PersistUtil.h"
#include <helpers/UTF8Helpers.h>

namespace {
constexpr char ConfigPath[] = "/noc_cfg";
constexpr size_t CheckSize = 8;

bool validText(const char* name, size_t cap, bool hashtag) {
  size_t len = 0;
  while (len < cap && name[len]) {
    const auto c = static_cast<uint8_t>(name[len++]);
    if (c < (hashtag ? 0x21 : 0x20) || c == 0x7F) return false;
  }
  if (!len || len == cap || (hashtag && (len == 1 || name[0] != '#'))) return false;
  return mesh::validUtf8PrefixLength(name, len) == len;
}

template <typename Entry, size_t N>
size_t findEntry(const Entry (&entries)[N], size_t count, const Entry& key) {
  for (size_t i = 0; i < count; ++i) if (memcmp(entries[i], key, sizeof(key)) == 0) return i;
  return count;
}

template <typename Entry, size_t N>
bool changeEntries(Entry (&entries)[N], uint8_t& count, const Entry& key, bool add) {
  const size_t index = findEntry(entries, count, key);
  if (add) {
    if (index != count || count == N) return false;
    memcpy(entries[count++], key, sizeof(key));
  } else {
    if (index == count) return false;
    if (--count > index) memmove(entries + index, entries + index + 1, (count - index) * sizeof(key));
    memset(entries[count], 0, sizeof(key));
  }
  return true;
}

}  // namespace

bool NocRepeater::verify(const uint8_t* key, const uint8_t* signature, const uint8_t* message, size_t size) {
  return mesh::Identity(key).verify(signature, message, size);
}

bool NocRepeater::read(File& file, Config& config) {
  auto* bytes = reinterpret_cast<uint8_t*>(&config);
  if (file.read(bytes, 1) != 1 || config.version < 1 || config.version > 4) return false;
  const size_t size = config.version == 1 ? offsetof(Config, channel) :
                      config.version == 2 ? offsetof(Config, channelHash) :
                      config.version == 3 ? offsetof(Config, revisions) : sizeof(Config);
  uint8_t stored[CheckSize], calculated[CheckSize];
  if (file.read(bytes + 1, size - 1) != size - 1 || file.read(stored, sizeof(stored)) != sizeof(stored)) return false;
  mesh::Utils::sha256(calculated, sizeof(calculated), bytes, size);
  if (memcmp(stored, calculated, sizeof(stored)) != 0 ||
      config.publishers > mesh::noc::MaxPublishers || config.groups > mesh::noc::MaxGroups ||
      config.channelHash > 1 || !validText(config.channel, sizeof(config.channel), true)) return false;
  const uint8_t zero[mesh::noc::PublicKeySize] = {};
  for (size_t i = 0; i < config.publishers; ++i) {
    if (memcmp(config.keys[i], zero, sizeof(zero)) == 0 || findEntry(config.keys, i, config.keys[i]) != i) return false;
  }
  for (size_t i = 0; i < config.groups; ++i) {
    if (!validText(config.names[i], sizeof(config.names[i]), false)) return false;
    for (size_t j = 0; j < i; ++j) if (strcmp(config.names[j], config.names[i]) == 0) return false;
    memset(config.names[i] + strlen(config.names[i]), 0, sizeof(config.names[i]) - strlen(config.names[i]));
  }
  return true;
}

bool NocRepeater::write(File& file, void* candidate) {
  const auto* bytes = static_cast<const uint8_t*>(candidate);
  uint8_t check[CheckSize];
  mesh::Utils::sha256(check, sizeof(check), bytes, sizeof(Config));
  return file.write(bytes, sizeof(Config)) == sizeof(Config) && file.write(check, sizeof(check)) == sizeof(check);
}

bool NocRepeater::usable(File& file, void*) { Config config; return read(file, config); }

bool NocRepeater::written(File& file, void* expected) {
  Config config;
  return read(file, config) && memcmp(&config, expected, sizeof(config)) == 0;
}

void NocRepeater::updateChannel() {
  memset(_channel.secret, 0, sizeof(_channel.secret));
  mesh::Utils::sha256(_channel.secret, CIPHER_KEY_SIZE,
                      reinterpret_cast<const uint8_t*>(_config.channel), strlen(_config.channel));
  mesh::Utils::sha256(_channel.hash, sizeof(_channel.hash), _channel.secret, CIPHER_KEY_SIZE);
}

void NocRepeater::begin(FILESYSTEM* fs, const uint8_t* localKey) {
  _fs = fs;
  _receiver.setLocalKey(localKey);
  char path[64];
  if (chooseConfigToLoad(fs, ConfigPath, usable, nullptr, path, sizeof(path)) != PERSIST_LOAD_NONE) {
    File file = fsOpenRead(fs, path);
    Config config;
    if (file && read(file, config)) {
      _config = config;
      for (size_t i = 0; i < config.publishers; ++i) {
        uint32_t revision;
        memcpy(&revision, config.revisions[i], sizeof(revision));
        _receiver.addPublisher(config.keys[i], revision);
      }
      for (size_t i = 0; i < config.groups; ++i) _receiver.addGroup(config.names[i]);
    }
  }
  updateChannel();
}

bool NocRepeater::writeConfig(Config& config) {
  config.version = 4;
  return saveStaged(_fs, ConfigPath, write, &config, written, &config, usable, nullptr);
}

bool NocRepeater::saveRevision(void* context, const uint8_t* key, uint32_t revision) {
  auto& repeater = *static_cast<NocRepeater*>(context);
  Config& config = repeater._config;
  for (size_t i = 0; i < config.publishers; ++i) {
    if (memcmp(config.keys[i], key, mesh::noc::PublicKeySize) != 0) continue;
    uint32_t previous;
    memcpy(&previous, config.revisions[i], sizeof(previous));
    memcpy(config.revisions[i], &revision, sizeof(revision));
    if (repeater.writeConfig(config)) return true;
    memcpy(config.revisions[i], &previous, sizeof(previous));
    return false;
  }
  return false;
}

bool NocRepeater::save(Config& config) {
  // Enrollment changes can move key indexes. Carry checkpoints by key.
  memset(config.revisions, 0, sizeof(config.revisions));
  for (size_t i = 0; i < config.publishers; ++i) {
    const size_t index = findEntry(_config.keys, _config.publishers, config.keys[i]);
    if (index < _config.publishers) {
      memcpy(config.revisions[i], _config.revisions[index], sizeof(config.revisions[i]));
    }
  }
  if (!writeConfig(config)) return false;
  for (size_t i = 0; i < _config.publishers; ++i) {
    if (findEntry(config.keys, config.publishers, _config.keys[i]) == config.publishers) {
      _receiver.removePublisher(_config.keys[i]);
    }
  }
  for (size_t i = 0; i < config.publishers; ++i) _receiver.addPublisher(config.keys[i]);
  while (_receiver.groupCount()) _receiver.removeGroup(_receiver.groupName(0));
  for (size_t i = 0; i < config.groups; ++i) _receiver.addGroup(config.names[i]);
  _config = config;
  updateChannel();
  return true;
}

bool NocRepeater::handleSerialCommand(const char* command, char* reply) {
  if (strncmp(command, "noc", 3) != 0 || (command[3] != 0 && command[3] != ' ')) return false;
  if (command[3] == 0) {
    Serial.print("NOC channel: ");
    Serial.println(_config.channel);
    for (size_t i = 0; i < _config.publishers; ++i) {
      mesh::Utils::printHex(Serial, _config.keys[i], mesh::noc::PublicKeySize);
      Serial.println();
    }
    for (size_t i = 0; i < _config.groups; ++i) Serial.println(_config.names[i]);
    snprintf(reply, CLI_REPLY_MAX, "OK - %u schema handlers; channel hash %s",
             (unsigned)_receiver.handlerCount(), channelHashEnabled() ? "on" : "off");
    return true;
  }

  Config next = _config;
  const char* sub = command + 4;
  bool changed = false;
  if (strcmp(sub, "reset") == 0) {
    next = Config{};
    changed = true;
  } else if (strcmp(sub, "chanhash on") == 0 || strcmp(sub, "chanhash off") == 0) {
    next.channelHash = strcmp(sub, "chanhash on") == 0;
    changed = true;
  } else if (strncmp(sub, "trust ", 6) == 0 || strncmp(sub, "untrust ", 8) == 0) {
    const bool add = sub[0] == 't';
    const char* hex = sub + (add ? 6 : 8);
    uint8_t key[mesh::noc::PublicKeySize];
    const uint8_t zero[sizeof(key)] = {};
    if (strlen(hex) == 2 * sizeof(key) && cliDecodeHex(hex, strlen(hex), key, sizeof(key)) &&
        memcmp(key, zero, sizeof(key)) != 0) {
      changed = changeEntries(next.keys, next.publishers, key, add);
    }
  } else if (strncmp(sub, "channel ", 8) == 0 && validText(sub + 8, sizeof(next.channel), true)) {
    memset(next.channel, 0, sizeof(next.channel));
    strcpy(next.channel, sub + 8);
    changed = true;
  } else if (strncmp(sub, "join ", 5) == 0 || strncmp(sub, "leave ", 6) == 0) {
    const bool add = sub[0] == 'j';
    const char* group = sub + (add ? 5 : 6);
    char name[mesh::noc::MaxGroupNameSize + 1] = {};
    if (validText(group, sizeof(name), false)) {
      strcpy(name, group);
      changed = changeEntries(next.names, next.groups, name, add);
    }
  }
  strcpy(reply, !changed ? "Err - invalid, duplicate, missing or full" :
                 save(next) ? "OK" : "Err - NOC config write failed");
  return true;
}

int NocRepeater::appendChannels(const uint8_t* hash, mesh::GroupChannel* channels, int limit, int count) const {
  if (count == limit || !_receiver.publisherCount() || memcmp(hash, _channel.hash, sizeof(_channel.hash))) {
    return count;
  }
  for (int i = 0; i < count; ++i) {
    if (memcmp(channels[i].secret, _channel.secret, sizeof(_channel.secret)) == 0) return count;
  }
  channels[count++] = _channel;
  return count;
}

uint32_t NocRepeater::onGroupData(const mesh::GroupChannel& channel, const uint8_t* data, size_t len) {
  uint32_t verified = 0;
  if (memcmp(channel.secret, _channel.secret, sizeof(channel.secret)) == 0) {
    _receiver.receiveGroupData(nullptr, data, len, &verified);
  }
  return verified;
}
#endif
