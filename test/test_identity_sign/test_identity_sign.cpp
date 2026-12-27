// `identity sign` signs with the node's own key, so who may use it matters as much as what it signs:
// the USB console (a v1 message) and a logged-in admin over the mesh (a v2 message), nobody else.

#include <gtest/gtest.h>
#include <ed_25519.h>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

// ClientACL declares filesystem operations that these tests do not call.
#ifndef FILESYSTEM
struct TestFileSystem { void mkdir(const char*); };
#define FILESYSTEM TestFileSystem
#endif
#include "../../examples/simple_repeater/IdentitySign.h"

// The native environment omits the firmware's crypto-backed Identity.cpp.
mesh::Identity::Identity() : pub_key{} {}

namespace {
using mesh::ownerProof::MessageSize;
typedef std::vector<uint8_t> Bytes;

const char REFUSED[] = "Error: identity sign is only for the USB serial console or an admin over the mesh";
const char DEFAULT_PASSWORD[] =
    "Error: the admin password is still the default or empty. Change it first: password <new password>";

struct TestId {
  uint8_t pub[32], prv[64];
  std::vector<Bytes> signed_messages;
  explicit TestId(const char* seed = "TEST KEY - never use on a node!!") {
    ed25519_create_keypair(pub, prv, (const uint8_t*)seed);
  }
  void sign(uint8_t* sig, const uint8_t* message, int length) {
    signed_messages.emplace_back(message, message + length);
    ed25519_sign(sig, message, length, pub, prv);
  }
};

ClientInfo client(uint8_t permissions) {
  ClientInfo c{};
  c.permissions = permissions;
  memcpy(c.id.pub_key, TestId("TEST ADMIN KEY - never use this!").pub, 32);
  return c;
}

std::string run(TestId& id, const std::string& command, bool usb, const ClientInfo* from,
                bool default_password = false) {
  char reply[160] = "";
  EXPECT_TRUE(identitySignCommand(command.c_str(), reply, usb, from, default_password, id)) << command;
  return reply;
}
std::string overUsb(TestId& id, const std::string& command) { return run(id, command, true, nullptr); }
std::string overMesh(TestId& id, const std::string& command) {
  const ClientInfo admin = client(PERM_ACL_ADMIN);
  return run(id, command, false, &admin);
}

Bytes unhex(const std::string& hex) {
  Bytes out;
  for (size_t i = 0; i + 1 < hex.size(); i += 2) out.push_back((uint8_t)strtol(hex.substr(i, 2).c_str(), nullptr, 16));
  return out;
}
std::string hexOf(const uint8_t* data, size_t length) {
  std::string out(2 * length + 1, 0);
  identitySignHex(&out[0], data, length);
  out.pop_back();
  return out;
}

// One value of owner_proof_vectors.json, from `at` on. Enough for that file, not a JSON parser.
std::string field(const std::string& json, const std::string& name, size_t at = 0) {
  const std::string key = "\"" + name + "\": \"";
  const size_t start = json.find(key, at);
  if (start == std::string::npos) return "missing " + name;
  return json.substr(start + key.size(), json.find('"', start + key.size()) - start - key.size());
}
}

// The file is for other verifiers, such as the NOC's. It was made without this code.
TEST(IdentitySign, MatchesThePublishedTestVectors) {
  const std::string here = __FILE__;
  std::ifstream file(here.substr(0, here.find_last_of('/') + 1) + "owner_proof_vectors.json");
  ASSERT_TRUE(file.good());
  const std::string json((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
  EXPECT_EQ(field(json, "node_public_key"), hexOf(TestId().pub, 32));
  EXPECT_EQ(field(json, "admin_public_key"), hexOf(client(PERM_ACL_ADMIN).id.pub_key, 32));
  int count[3] = {};
  for (size_t at = json.find("\"version\""); at != std::string::npos; at = json.find("\"version\"", at + 1)) {
    const int version = json[at + 11] - '0';
    TestId id;
    const std::string command = field(json, "command", at);
    const std::string reply = version == 1 ? overUsb(id, command) : overMesh(id, command);
    EXPECT_EQ(reply, field(json, "reply", at)) << command;
    ASSERT_EQ(id.signed_messages.size(), 1u);
    const Bytes& message = id.signed_messages[0];
    EXPECT_EQ(hexOf(message.data(), message.size()), field(json, "message", at)) << command;
    EXPECT_EQ(ed25519_verify(unhex(field(json, "signature", at)).data(), message.data(), message.size(), id.pub), 1);
    count[version]++;
  }
  EXPECT_EQ(count[1], 3);
  EXPECT_EQ(count[2], 3);
}

TEST(IdentitySign, UsbSignsTheV1MessageAsBefore) {
  TestId id;
  const std::string answer = overUsb(id, "identity sign 0001ff");
  ASSERT_EQ(answer.size(), 130u);
  Bytes expected(128, 0);
  memcpy(expected.data(), "MeshCore owner proof v1", 24);
  expected[24] = 3; expected[26] = 0x01; expected[27] = 0xff;
  ASSERT_EQ(id.signed_messages.size(), 1u);
  EXPECT_EQ(id.signed_messages[0], expected);
  EXPECT_EQ(ed25519_verify(unhex(answer.substr(2)).data(), expected.data(), 128, id.pub), 1);
}

TEST(IdentitySign, AnAdminOverTheMeshGetsAV2ProofThatNamesThem) {
  TestId id;
  const ClientInfo admin = client(PERM_ACL_ADMIN);
  const std::string answer = overMesh(id, "identity sign 0001ff");
  ASSERT_EQ(answer.size(), 147u);
  Bytes expected(128, 0);
  memcpy(expected.data(), "MeshCore owner proof v2", 24);
  expected[24] = 3; expected[26] = 0x01; expected[27] = 0xff;
  expected[89] = 1;
  memcpy(&expected[90], admin.id.pub_key, 8);
  ASSERT_EQ(id.signed_messages.size(), 1u);
  EXPECT_EQ(id.signed_messages[0], expected);
  EXPECT_EQ(ed25519_verify(unhex(answer.substr(2, 128)).data(), expected.data(), 128, id.pub), 1);
  EXPECT_EQ(answer.substr(130), " " + hexOf(admin.id.pub_key, 8));
  for (char c : answer) EXPECT_FALSE(c >= 'A' && c <= 'F') << answer;   // lower case
  // A v2 proof can't be passed off as a v1 one.
  Bytes v1 = expected;
  v1[22] = '1';
  EXPECT_EQ(ed25519_verify(unhex(answer.substr(2, 128)).data(), v1.data(), 128, id.pub), 0);
}

TEST(IdentitySign, EveryoneElseIsRefusedAndNothingIsSigned) {
  TestId id;
  for (const char* command : {"identity sign 00", "identity sign", "identity sign zz"}) {
    for (uint8_t role : {PERM_ACL_GUEST, PERM_ACL_READ_ONLY, PERM_ACL_READ_WRITE}) {
      for (uint8_t other_bits : {0x00, 0x80}) {
        const ClientInfo c = client(role | other_bits);
        EXPECT_EQ(run(id, command, false, &c), REFUSED) << (int)c.permissions;
        EXPECT_EQ(run(id, command, true, &c), REFUSED) << (int)c.permissions;   // a client is never USB
      }
    }
    // The Ethernet console, a fleet job, a script: neither USB nor a client.
    EXPECT_EQ(run(id, command, false, nullptr), REFUSED);
  }
  EXPECT_TRUE(id.signed_messages.empty());
}

TEST(IdentitySign, TheDefaultPasswordStopsItOverTheMeshOnly) {
  TestId id;
  const ClientInfo admin = client(PERM_ACL_ADMIN);
  EXPECT_EQ(run(id, "identity sign 00", false, &admin, true), DEFAULT_PASSWORD);
  EXPECT_TRUE(id.signed_messages.empty());
  EXPECT_EQ(run(id, "identity sign 00", true, nullptr, true).size(), 130u);
  EXPECT_EQ(run(id, "identity sign 00", false, &admin, false).size(), 147u);
}

TEST(IdentitySign, TheDefaultAndAnEmptyPasswordAreWeak) {
  EXPECT_TRUE(identitySignWeakPassword("password", "password", 16));
  EXPECT_TRUE(identitySignWeakPassword("", "password", 16));
  EXPECT_TRUE(identitySignWeakPassword("", "", 16));
  EXPECT_TRUE(identitySignWeakPassword("a default that ", "a default that is too long", 16));   // kept cut short
  for (const char* good : {"passwor", "password1", "Password", " ", "s3cret"})
    EXPECT_FALSE(identitySignWeakPassword(good, "password", 16)) << good;
}

TEST(IdentitySign, FitsARadioCommandAndReply) {
  TestId id;
  const size_t most = 160;   // the longest text an app sends, or a reply holds
  EXPECT_LE(3 + std::string("identity sign ").size() + 2 * 64, most);
  EXPECT_LE(3 + overMesh(id, "identity sign " + std::string(128, 'a')).size(), most);
  // Through `admin confirm <code> `: 49 bytes are the most, or 48 with an app's prefix.
  const size_t confirm = 14 + 32 + 1 + std::string("identity sign ").size();
  EXPECT_LE(confirm + 2 * 49, most);
  EXPECT_GT(confirm + 2 * 50, most);
  EXPECT_LE(3 + confirm + 2 * 48, most);
  EXPECT_GT(3 + confirm + 2 * 49, most);
}

TEST(IdentitySign, OnlyTheCommandItselfIsHandled) {
  TestId id;
  char reply[160];
  for (const char* other : {"identity", "identity signx 00", "identity sig 00", "get public.key", "ver", ""})
    EXPECT_FALSE(identitySignCommand(other, reply, true, nullptr, false, id)) << other;
  EXPECT_TRUE(id.signed_messages.empty());
}

TEST(IdentitySign, RefusesBadChallenges) {
  TestId id;
  for (auto from : {overUsb, overMesh}) {
    EXPECT_EQ(from(id, "identity sign"), "Usage: identity sign <data_hex>");
    for (const std::string& bad : {std::string("0"), std::string("abc"), std::string("zz"), std::string("0x00"),
                                   std::string("00 11"), std::string(2 * 65, 'a')})
      EXPECT_EQ(from(id, "identity sign " + bad), "Error: data must be 1-64 bytes hex") << bad;
  }
  EXPECT_TRUE(id.signed_messages.empty());
}

// What it signs is never a message a MeshCore packet could carry a signature for.
TEST(IdentitySign, NothingItSignsCanBeAnAdvert) {
  // An advert is signed over public key (32), timestamp (4) and app data (at most 32).
  const size_t longest_advert = PUB_KEY_SIZE + 4 + MAX_ADVERT_DATA_SIZE;
  TestId id;
  for (int length = 1; length <= 64; length++) {
    overUsb(id, "identity sign " + std::string(2 * length, '5'));
    overMesh(id, "identity sign " + std::string(2 * length, '5'));
  }
  ASSERT_EQ(id.signed_messages.size(), 128u);
  for (const auto& message : id.signed_messages) {
    EXPECT_EQ(message.size(), MessageSize);
    EXPECT_GT(message.size(), longest_advert);
    EXPECT_NE(memcmp(message.data(), id.pub, sizeof(id.pub)), 0);   // an advert starts with the signer's key
  }
}

TEST(IdentitySign, TheReplyHoldsNoPrivateKey) {
  TestId id;
  const std::string secret = hexOf(id.prv, 16);
  EXPECT_EQ(overUsb(id, "identity sign 01").find(secret), std::string::npos);
  EXPECT_EQ(overMesh(id, "identity sign 01").find(secret), std::string::npos);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
