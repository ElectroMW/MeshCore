#include "NocRepeater.h"
#include <stdarg.h>
#if WITH_NOC_RECEIVER
#include "CliUtil.h"
#include "NocBuildTime.h"
#include "NocFeedRules.h"
#include "PersistUtil.h"
#include <helpers/UTF8Helpers.h>
#include <helpers/ClientACL.h>

namespace {

// Append to a reply that holds `used` bytes and never let it pass CLI_REPLY_MAX (review F9): a
// snprintf that is cut short returns the length it wanted, so `used` is clamped to what was written.
__attribute__((format(printf, 3, 4)))
size_t appendReply(char* reply, size_t used, const char* fmt, ...) {
  if (used >= CLI_REPLY_MAX - 1) return CLI_REPLY_MAX - 1;
  va_list args;
  va_start(args, fmt);
  const int n = vsnprintf(reply + used, CLI_REPLY_MAX - used, fmt, args);
  va_end(args);
  if (n < 0) return used;
  used += (size_t)n;
  return used < CLI_REPLY_MAX - 1 ? used : CLI_REPLY_MAX - 1;
}
constexpr char ConfigPath[] = "/noc_cfg";
constexpr size_t CheckSize = 8;
constexpr uint8_t ClockGateTag = 0xC1;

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
bool changeEntries(Entry (&entries)[N], uint8_t& count, const Entry& key, bool add,
                   char* reply, const char* full, const char* missing) {
  const size_t index = findEntry(entries, count, key);
  if (add) {
    if (index != count) {
      strcpy(reply, "OK - already set");
      return true;
    }
    if (count == N) {
      strcpy(reply, full);
      return false;
    }
    memcpy(entries[count++], key, sizeof(key));
  } else {
    if (index == count) {
      strcpy(reply, missing);
      return false;
    }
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
                      config.version == 3 ? offsetof(Config, revisions) : offsetof(Config, clockGate);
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
  // After the record: off (00) or strict (02). Anything else, or nothing, is the default, on.
  uint8_t gate[3];
  config.clockGate = ClockGateOn;
  if (file.read(gate, sizeof(gate)) == sizeof(gate) && gate[0] == ClockGateTag && gate[2] == 0xFF &&
      (gate[1] == ClockGateOff || gate[1] == ClockGateStrict)) config.clockGate = gate[1];
  return true;
}

bool NocRepeater::write(File& file, void* candidate) {
  const auto* bytes = static_cast<const uint8_t*>(candidate);
  constexpr size_t size = offsetof(Config, clockGate);
  static_assert(size == 436, "the version 4 record must stay readable by v1.0.0");
  uint8_t check[CheckSize];
  mesh::Utils::sha256(check, sizeof(check), bytes, size);
  if (file.write(bytes, size) != size || file.write(check, sizeof(check)) != sizeof(check)) return false;
  // Only "off" and "strict" are stored, after the version 4 record. v1.0.0 reads that record and
  // ignores what follows it. It would discard a file with a newer version number. Builds before
  // card 10a-9 read "strict" as on, which was strict in them.
  const uint8_t mode = static_cast<const Config*>(candidate)->clockGate;
  if (mode == ClockGateOn) return true;
  const uint8_t gate[] = {ClockGateTag, mode, 0xFF};
  return file.write(gate, sizeof(gate)) == sizeof(gate);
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
  _receiver.setUptime([]() -> uint32_t { return millis(); });
  char path[64];
  if (chooseConfigToLoad(fs, ConfigPath, usable, nullptr, path, sizeof(path)) != PERSIST_LOAD_NONE) {
    File file = fsOpenRead(fs, path);
    Config config;
    if (file && read(file, config)) {
      _config = config;
      // The replay floor starts empty. After a restart, the clock check refuses old parts.
      for (size_t i = 0; i < config.publishers; ++i) _receiver.addPublisher(config.keys[i]);
      for (size_t i = 0; i < config.groups; ++i) _receiver.addGroup(config.names[i]);
    }
  }
  _receiver.setClockCheck(clockGateEnabled());
  _receiver.setFeedFloor(_config.clockGate == ClockGateOn);
  updateChannel();
}

void NocRepeater::setClock(mesh::noc::ReadClock clock, void* context) {
  _receiver.setClock(clock, context, buildTime());
}

uint32_t NocRepeater::buildTime() { return nocBuildTime(__DATE__, __TIME__); }

bool NocRepeater::writeConfig(Config& config) {
  config.version = 4;
  return saveStaged(_fs, ConfigPath, write, &config, written, &config, usable, nullptr);
}

// Enrollment changes can move key indexes. Carry the stored v1.0.0 revisions by key.
void NocRepeater::carryRevisions(Config& next, const Config& current) {
  memset(next.revisions, 0, sizeof(next.revisions));
  for (size_t i = 0; i < next.publishers; ++i) {
    const size_t index = findEntry(current.keys, current.publishers, next.keys[i]);
    if (index < current.publishers) {
      memcpy(next.revisions[i], current.revisions[index], sizeof(next.revisions[i]));
    }
  }
}

void NocRepeater::apply(const Config& config) {
  for (size_t i = 0; i < _config.publishers; ++i) {
    if (findEntry(config.keys, config.publishers, _config.keys[i]) == config.publishers) {
      _receiver.removePublisher(_config.keys[i]);
    }
  }
  for (size_t i = 0; i < config.publishers; ++i) _receiver.addPublisher(config.keys[i]);
  while (_receiver.groupCount()) _receiver.removeGroup(_receiver.groupName(0));
  for (size_t i = 0; i < config.groups; ++i) _receiver.addGroup(config.names[i]);
  _config = config;
  _receiver.setClockCheck(clockGateEnabled());
  _receiver.setFeedFloor(_config.clockGate == ClockGateOn);
  updateChannel();
}

bool NocRepeater::handleCommand(const char* command, char* reply, const ClientInfo* client, Stream* usb,
                                 bool spamFeedEnabled, NocFeedRules* filter) {
  if (strncmp(command, "noc", 3) != 0 || (command[3] != 0 && command[3] != ' ')) return false;
  if (!usb && (!client || !client->isAdmin())) {
    strcpy(reply, "Err - NOC requires admin login or USB");
    return true;
  }
  const char* sub = command + 3;
  while (*sub == ' ') ++sub;
  if (!*sub) {
    if (usb) {
      usb->print("NOC channel: ");
      usb->print(_config.channel);
      usb->print("\r\n");
      for (size_t i = 0; i < _config.publishers; ++i) {
        mesh::Utils::printHex(*usb, _config.keys[i], mesh::noc::PublicKeySize);
        usb->print("\r\n");
      }
      for (size_t i = 0; i < _config.groups; ++i) {
        usb->print(_config.names[i]);
        usb->print("\r\n");
      }
    }
    snprintf(reply, CLI_REPLY_MAX, "NOC channel %s; keys %u; groups %u; chanhash %s; schemas %u; %s%s",
             _config.channel, (unsigned)_config.publishers, (unsigned)_config.groups,
             channelHashEnabled() ? "on" : "off", (unsigned)_receiver.handlerCount(),
             !clockGateEnabled() ? "clock check off" : _receiver.clockIsSet() ? "clock set" : "clock NOT set",
             _unsaved ? "; NOT SAVED" : "");
    return true;
  }

  // The last feed part: its result, revision and age. Kept out of `noc caps` so that host= and kinds= fit.
  if (strcmp(sub, "caps last") == 0) {
    if (!_haveLast) {
      strcpy(reply, "last=none");
    } else {
      const char* name = resultName(_lastResult);
      const unsigned long ago = (uint32_t)(millis() - _lastAtMillis) / 1000;
      if (_lastRevision) {
        snprintf(reply, CLI_REPLY_MAX, "last=%s rev=%lu ago=%lus", name, (unsigned long)_lastRevision, ago);
      } else {
        snprintf(reply, CLI_REPLY_MAX, "last=%s ago=%lus", name, ago);
      }
    }
    return true;
  }

  if (strcmp(sub, "caps") == 0) {
    const bool schema01 = _receiver.supportsSchema(0x01, 0x01);
    const bool schema02 = _receiver.supportsSchema(0x02, 0x01);
    const char* schemas = schema01 ? (schema02 ? "01,02" : "01") : (schema02 ? "02" : "none");
    const char* spam = schema02 ? (spamFeedEnabled ? "on" : "off") : "unsupported";
    // The longest line (a 24-character version, 99 skipped, chanhash=off, schema 01 alone) is
    // under CLI_REPLY_MAX: the last feed part is in `noc caps last`, so that host= and kinds= fit.
    size_t used = appendReply(reply, 0, "NOC schemas=%s chanhash=%s spamfeed=%s",
                           schemas, channelHashEnabled() ? "on" : "off", spam);
    // Appended fields: highest rule field this build understands (a rule carrying a higher one is
    // skipped whole), the host and its kinds (NocKind bits the host runs itself), the firmware
    // version, and how many rules the latest update left out.
    if (filter) {
      used = appendReply(reply, used, " fields=%02X", filter->highestRuleField());
      if (filter->hostName()) {
        used = appendReply(reply, used, " host=%s kinds=%08lX", filter->hostName(),
                         (unsigned long)filter->hostKinds());
      }
    }
    used = appendReply(reply, used, " fw=%.24s", NOC_FIRMWARE_VERSION);
    if (filter && filter->skippedRules()) {
      used = appendReply(reply, used, " skipped=%u", filter->skippedRules());
    }
    appendReply(reply, used, " clock=%s",
                !clockGateEnabled() ? "off" : _receiver.clockIsSet() ? "ok" :
                _receiver.provisional() ? "feed" : "unset");
    return true;
  }

  if (filter && strncmp(sub, "rules", 5) == 0 && (sub[5] == 0 || sub[5] == ' ')) {
    const char* arg = sub + 5;
    while (*arg == ' ') ++arg;
    filter->formatRuleStatus(arg, reply);
    return true;
  }

  const bool keys = strncmp(sub, "keys", 4) == 0 && (sub[4] == 0 || sub[4] == ' ');
  const bool groups = strncmp(sub, "groups", 6) == 0 && (sub[6] == 0 || sub[6] == ' ');
  if (keys || groups) {
    const char* arg = sub + (keys ? 4 : 6);
    while (*arg == ' ') ++arg;
    const unsigned count = keys ? _config.publishers : _config.groups;
    long page = 1;
    if (!count) {
      strcpy(reply, keys ? "NOC has no trusted keys" : "NOC has no groups");
    } else if (*arg && (!allDigits(arg) || !parseIntRange(arg, 1, count, &page))) {
      snprintf(reply, CLI_REPLY_MAX, "Err - use noc %s <1-%u>", keys ? "keys" : "groups", count);
    } else if (keys) {
      char hex[2 * mesh::noc::PublicKeySize + 1];
      mesh::Utils::toHex(hex, _config.keys[page - 1], mesh::noc::PublicKeySize);
      snprintf(reply, CLI_REPLY_MAX, "%ld/%u %s", page, count, hex);
    } else {
      snprintf(reply, CLI_REPLY_MAX, "%ld/%u %s", page, count, _config.names[page - 1]);
    }
    return true;
  }

  updateConfig(sub, reply);
  return true;
}

// A resent "untrust" or "leave" finds nothing left to remove, but its save may still be owed.
void NocRepeater::retrySave(char* reply) {
  if (!_unsaved) return;
  _unsaved = !writeConfig(_config);
  const size_t used = strlen(reply);
  snprintf(reply + used, CLI_REPLY_MAX - used, _unsaved ?
           ". The earlier change is still NOT SAVED: the old NOC settings return after a restart" :
           " now. The earlier change is saved");
}

void NocRepeater::updateConfig(const char* sub, char* reply) {
  Config next = _config;
  uint8_t key[mesh::noc::PublicKeySize];
  bool showKey = false;
  // A command that takes something away works at once, even if it can't be saved.
  // One that allows more only works once it is saved.
  bool restricts = false;
  strcpy(reply, "OK");
  if (strcmp(sub, "reset") == 0) {
    next = Config{};
    restricts = true;
  } else if (strcmp(sub, "chanhash on") == 0 || strcmp(sub, "chanhash off") == 0) {
    next.channelHash = strcmp(sub, "chanhash on") == 0;
    restricts = !next.channelHash;
  } else if (strcmp(sub, "clockgate on") == 0 || strcmp(sub, "clockgate off") == 0 ||
             strcmp(sub, "clockgate strict") == 0) {
    // off < on (the feed time floor while the clock is unset) < strict.
    next.clockGate = ClockGateStrict;
    if (strcmp(sub, "clockgate on") == 0) next.clockGate = ClockGateOn;
    if (strcmp(sub, "clockgate off") == 0) next.clockGate = ClockGateOff;
    restricts = next.clockGate != ClockGateOff && next.clockGate >= _config.clockGate;
  } else if (strncmp(sub, "trust ", 6) == 0 || strncmp(sub, "untrust ", 8) == 0) {
    const bool add = sub[0] == 't';
    const char* hex = sub + (add ? 6 : 8);
    const uint8_t zero[sizeof(key)] = {};
    const size_t length = strlen(hex);
    if (length != 2 * sizeof(key) || cliDecodeHex(hex, length, key, sizeof(key)) != sizeof(key) ||
        memcmp(key, zero, sizeof(key)) == 0) {
      strcpy(reply, "Err - expected a nonzero 64-digit hex public key");
      return;
    }
    if (!changeEntries(next.keys, next.publishers, key, add, reply, "Err - trusted key list full",
                       "Err - key is not trusted")) {
      if (!add) retrySave(reply);
      return;
    }
    showKey = add;
    restricts = !add;
  } else if (strncmp(sub, "channel ", 8) == 0) {
    if (!validText(sub + 8, sizeof(next.channel), true)) {
      strcpy(reply, "Err - expected a public hashtag of 2 to 31 bytes");
      return;
    }
    memset(next.channel, 0, sizeof(next.channel));
    strcpy(next.channel, sub + 8);
  } else if (strncmp(sub, "join ", 5) == 0 || strncmp(sub, "leave ", 6) == 0) {
    const bool add = sub[0] == 'j';
    const char* group = sub + (add ? 5 : 6);
    char name[mesh::noc::MaxGroupNameSize + 1] = {};
    if (!validText(group, sizeof(name), false)) {
      strcpy(reply, "Err - expected a group name of 1 to 63 UTF-8 bytes");
      return;
    }
    strcpy(name, group);
    if (!changeEntries(next.names, next.groups, name, add, reply, "Err - group list full",
                       "Err - group is not joined")) {
      if (!add) retrySave(reply);
      return;
    }
    restricts = !add;
  } else {
    strcpy(reply, "Err - use noc [keys|groups|trust|untrust|join|leave|channel|chanhash|clockgate|reset]");
    return;
  }

  if (memcmp(&next, &_config, sizeof(next)) != 0 || _unsaved) {
    carryRevisions(next, _config);
    if (restricts) apply(next);
    if (!writeConfig(next)) {
      if (restricts) {
        _unsaved = true;
        snprintf(reply, CLI_REPLY_MAX, "Err - NOT SAVED. It's %s now, but the old NOC settings return after "
                 "a restart. Send it again to retry", strcmp(sub, "clockgate on") == 0 ? "on" :
                 strcmp(sub, "clockgate strict") == 0 ? "strict" : "off");
      } else {
        strcpy(reply, "Err - NOC config write failed, nothing changed");
      }
      return;
    }
    _unsaved = false;
    if (!restricts) apply(next);
  }
  if (showKey) {
    char start[9], end[9];
    mesh::Utils::toHex(start, key, 4);
    mesh::Utils::toHex(end, key + sizeof(key) - 4, 4);
    const size_t used = strlen(reply);
    snprintf(reply + used, CLI_REPLY_MAX - used, " %s...%s", start, end);
  }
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

const char* NocRepeater::resultName(mesh::noc::Result result) {
  switch (result) {
    case mesh::noc::Result::Applied: return "applied";
    case mesh::noc::Result::Invalid: return "invalid";
    case mesh::noc::Result::Untrusted: return "untrusted";
    case mesh::noc::Result::Unsupported: return "unsupported";
    case mesh::noc::Result::Replay: return "replay";
    case mesh::noc::Result::NoTarget: return "notarget";
    case mesh::noc::Result::Rejected: return "rejected";
    case mesh::noc::Result::ClockUnset: return "noclock";
    case mesh::noc::Result::TooOld: return "tooold";
    case mesh::noc::Result::TooNew: return "toonew";
  }
  return "unknown";
}

uint32_t NocRepeater::onGroupData(const mesh::GroupChannel& channel, const uint8_t* data, size_t len) {
  uint32_t verified = 0;
  _current = false;
  if (memcmp(channel.secret, _channel.secret, sizeof(channel.secret)) == 0) {
    _lastResult = _receiver.receiveGroupData(nullptr, data, len, &verified);
    _lastRevision = verified;
    _current = _receiver.lastWasCurrent();
    _lastAtMillis = millis();
    _haveLast = true;
  }
  return verified;
}
#endif
