// NocTestHelpers.h: signed feed parts, and a repeater made of the real feature list
// code and the real wiring files.
#pragma once

#include <gtest/gtest.h>
#include <string>
#include <vector>
#include <ed_25519.h>
#include <helpers/ClientACL.h>
#include "CliUtil.h"
#include "FakeNocMesh.h"
#include "NocRepeater.h"
#include "RepeaterFeatures.h"

RepeaterFeature& nocFeature();

const std::vector<uint8_t> AllDropAdverts{0, 1, 0x13};   // everyone: rule 13, drop flooded adverts

struct NocSigner {
  uint8_t key[32], secret[64];
  explicit NocSigner(uint8_t number) {
    const uint8_t seed[32] = {number};
    ed25519_create_keypair(key, secret, seed);
  }
  std::string hex() const {
    char text[65];
    mesh::Utils::toHex(text, key, sizeof(key));
    return text;
  }
  // The decrypted Group Data of one feed part, padded as it is on the air.
  std::vector<uint8_t> part(uint32_t revision, const std::vector<uint8_t>& target = AllDropAdverts) const {
    std::vector<uint8_t> bytes{0xB7, 0xFF, uint8_t(revision), uint8_t(revision >> 8),
                               uint8_t(revision >> 16), uint8_t(revision >> 24), 0, 1, 1};
    bytes.insert(bytes.end(), target.begin(), target.end());
    uint8_t signature[64];
    ed25519_sign(signature, bytes.data(), bytes.size(), key, secret);
    std::vector<uint8_t> payload{0xB7, 0xFF, uint8_t(bytes.size() - 2 + sizeof(signature))};
    payload.insert(payload.end(), bytes.begin() + 2, bytes.end());
    payload.insert(payload.end(), signature, signature + sizeof(signature));
    payload.resize((payload.size() + 15) & ~size_t(15));
    return payload;
  }
};

// A settings file as noc-schema-01-v1.0.0 lays it out: this key, group "north",
// channel "#regional", chanhash on and a saved revision.
inline std::vector<uint8_t> v100Settings(const uint8_t* key) {
  std::vector<uint8_t> file(436, 0);
  file[0] = 4; file[1] = 1; file[2] = 1;
  memcpy(&file[3], key, 32);
  memcpy(&file[131], "north", 5);
  memcpy(&file[387], "#regional", 9);
  file[419] = 1;
  file[420] = 7;
  uint8_t check[8];
  mesh::Utils::sha256(check, sizeof(check), file.data(), file.size());
  file.insert(file.end(), check, check + sizeof(check));
  return file;
}

inline mesh::Packet nocPacket(uint8_t route = ROUTE_TYPE_FLOOD, uint8_t type = PAYLOAD_TYPE_GRP_DATA) {
  mesh::Packet packet;
  packet.header = (route & PH_ROUTE_MASK) | ((type & PH_TYPE_MASK) << PH_TYPE_SHIFT);
  packet.setPathHashSizeAndCount(1, 0);
  packet.payload_len = 64;
  memset(packet.payload, 0, sizeof(packet.payload));
  return packet;
}


// One start of the repeater. The features are the firmware's own single objects, so
// each test leaves them reset.
struct NocRig {
  static constexpr uint32_t Day = 86400;
  NativeFS fs;
  MyMesh mesh;
  RepeaterFeatures features;
  ClientInfo admin{};
  mesh::GroupChannel channel{};

  explicit NocRig(const std::vector<uint8_t>& settings = {}) {
    memset(&mesh.self_id, 0x21, sizeof(mesh.self_id.pub_key));
    mesh.clock.now = NocRepeater::buildTime() + 30 * Day;
    admin.permissions = PERM_ACL_ADMIN;
    setChannel("#noc");
    if (!settings.empty()) fs.files["/noc_cfg"] = settings;
#if NOC_HAS_FILTER
    mesh.features = &features;
#endif
    features.begin(mesh, &fs);
  }
  ~NocRig() {
    fs.fail_write = false;
    EXPECT_EQ(run("noc reset"), "OK");
  }
  void setChannel(const char* name) {
    memset(channel.secret, 0, sizeof(channel.secret));
    mesh::Utils::sha256(channel.secret, CIPHER_KEY_SIZE, reinterpret_cast<const uint8_t*>(name), strlen(name));
    mesh::Utils::sha256(channel.hash, sizeof(channel.hash), channel.secret, CIPHER_KEY_SIZE);
  }
  std::string runAs(const std::string& text, const ClientInfo* client, Stream* usb = nullptr) {
    char reply[CLI_REPLY_BUFFER_MAX] = {};
    std::string command = text;
    return features.handleCommand(0, &command[0], reply, client, usb) ? reply : "<not handled>";
  }
  std::string run(const std::string& text) { return runAs(text, &admin); }
  std::string caps(const std::string& name) {
    const bool inLast = name == "last" || name == "rev" || name == "ago";   // `noc caps last`
    const std::string line = run(inLast ? "noc caps last" : "noc caps") + " ";
    if (line.find(name + "=") == 0) return line.substr(name.size() + 1, line.find(' ') - name.size() - 1);
    const size_t at = line.find(" " + name + "=");
    if (at == std::string::npos) return "(none)";
    const size_t from = at + name.size() + 2;
    return line.substr(from, line.find(' ', from) - from);
  }
  int channelsFor(mesh::GroupChannel (&found)[4]) { return features.addChannels(channel.hash, found, 4); }

  // The calls MyMesh makes for one received packet. Returns whether it is relayed.
  bool receive(mesh::Packet& packet, std::vector<uint8_t> data) {
    features.beforeReceive(&packet);
    features.onGroupData(&packet, packet.getPayloadType(), channel, data.data(), data.size());
    const bool relayed = !packet.isMarkedDoNotRetransmit() && features.allowForward(&packet) &&
                         features.confirmForward(&packet);
    features.afterReceive(&packet);
    return relayed;
  }
};
