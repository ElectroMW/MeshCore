#include <gtest/gtest.h>
#include "CliUtil.h"
#include "NocFilterLink.h"
#include "NocRepeater.h"
#if NOC_HAS_FILTER
#include "NocFilterSchema.h"
#endif
#include <helpers/ClientACL.h>
#include <ed_25519.h>

// The host suite links its software verifier in place of the board verifier.
mesh::Identity::Identity() { memset(pub_key, 0, sizeof(pub_key)); }

bool mesh::Identity::verify(const uint8_t* signature, const uint8_t* message, int length) const {
  return ed25519_verify(signature, message, length, pub_key) != 0;
}

namespace {
class SerialCapture : public Stream {
public:
  std::string output;
  size_t write(uint8_t byte) override {
    output.push_back(static_cast<char>(byte));
    return 1;
  }
};

const std::string Key = "A1234567" + std::string(48, '0') + "B1234567";
const std::string OtherKey = "C1234567" + std::string(48, '0') + "D1234567";
const uint8_t LocalKey[32] = {0x21};

class NocAdminCli : public testing::Test {
protected:
  NativeFS fs;
  ClientInfo admin{};
  NocRepeater repeater;
  void SetUp() override {
    admin.permissions = PERM_ACL_ADMIN;
    repeater.begin(&fs, LocalKey);
  }

  std::string command(NocRepeater& target, const std::string& text, const ClientInfo* sender,
                      Stream* usb = nullptr, bool spamFeedEnabled = false) {
    char reply[CLI_REPLY_MAX + 1] = {};
    reply[CLI_REPLY_MAX] = '!';
    EXPECT_TRUE(target.handleCommand(text.c_str(), reply, sender, usb, spamFeedEnabled));
    EXPECT_EQ(reply[CLI_REPLY_MAX], '!');
    EXPECT_LT(strnlen(reply, CLI_REPLY_MAX), size_t(CLI_REPLY_MAX));
    return reply;
  }

  std::string run(const std::string& text) { return command(repeater, text, &admin); }
};

TEST_F(NocAdminCli, AdminChangesSurviveRebootIncludingReset) {
  ASSERT_EQ(run("noc trust " + Key), "OK A1234567...B1234567");
  ASSERT_EQ(run("noc trust " + OtherKey), "OK C1234567...D1234567");
  ASSERT_EQ(run("noc untrust " + Key), "OK");
  ASSERT_EQ(run("noc join north hilltops"), "OK");
  ASSERT_EQ(run("noc join south hilltops"), "OK");
  ASSERT_EQ(run("noc leave north hilltops"), "OK");
  ASSERT_EQ(run("noc channel #regional-noc"), "OK");
  ASSERT_EQ(run("noc chanhash off"), "OK");

  NocRepeater rebooted;
  rebooted.begin(&fs, LocalKey);
  EXPECT_FALSE(rebooted.channelHashEnabled());
  EXPECT_EQ(command(rebooted, "noc keys", &admin), "1/1 " + OtherKey);
  EXPECT_EQ(command(rebooted, "noc groups", &admin), "1/1 south hilltops");
  EXPECT_NE(command(rebooted, "noc", &admin).find("#regional-noc"), std::string::npos);
  EXPECT_EQ(command(rebooted, "noc chanhash on", &admin), "OK");
  NocRepeater enabled;
  enabled.begin(&fs, LocalKey);
  EXPECT_TRUE(enabled.channelHashEnabled());
  EXPECT_EQ(command(rebooted, "noc chanhash off", &admin), "OK");

  EXPECT_EQ(command(rebooted, "noc reset", &admin), "OK");
  NocRepeater reset;
  reset.begin(&fs, LocalKey);
  EXPECT_TRUE(reset.channelHashEnabled());
  EXPECT_EQ(command(reset, "noc keys", &admin), "NOC has no trusted keys");
  EXPECT_EQ(command(reset, "noc groups", &admin), "NOC has no groups");
  EXPECT_NE(command(reset, "noc", &admin).find("channel #noc;"), std::string::npos);
}

TEST_F(NocAdminCli, OtherAclRolesAndCallsWithoutLoginCannotReadOrWrite) {
  ASSERT_EQ(run("noc trust " + Key), "OK A1234567...B1234567");
  ASSERT_EQ(run("noc join north"), "OK");
  const auto saved = fs.files;
  ClientInfo other{};
  for (uint8_t permissions : {PERM_ACL_GUEST, PERM_ACL_READ_ONLY, PERM_ACL_READ_WRITE}) {
    other.permissions = permissions;
    for (const std::string& text : std::vector<std::string>{
        "noc", "noc caps", "noc keys", "noc groups", "noc trust " + OtherKey, "noc untrust " + Key,
        "noc join south", "noc leave north", "noc channel #other", "noc chanhash on", "noc clockgate off", "noc reset"}) {
      EXPECT_EQ(command(repeater, text, &other), "Err - NOC requires admin login or USB");
      EXPECT_EQ(command(repeater, text, nullptr), "Err - NOC requires admin login or USB");
    }
  }
  EXPECT_EQ(fs.files, saved);
  EXPECT_EQ(run("noc keys"), "1/1 " + Key);
  EXPECT_EQ(run("noc groups"), "1/1 north");
}

#if NOC_HAS_FILTER
TEST_F(NocAdminCli, CapabilitiesReportRegisteredSchemasAndLiveOptIns) {
  const std::string tail = std::string(" fw=") + NOC_FIRMWARE_VERSION + " clock=unset";
  EXPECT_EQ(run("noc caps"), "NOC schemas=none chanhash=on spamfeed=unsupported" + tail);
  FilterRules filter;
  NocFilterSchema schema(filter);
  ASSERT_TRUE(repeater.addHandler(schema));
  const bool dual = schema.supports(2, 1);
  const std::string schemas = dual ? "NOC schemas=01,02" : "NOC schemas=01";
  EXPECT_EQ(run("noc caps"), schemas + " chanhash=on spamfeed=" + (dual ? "off" : "unsupported") + tail);
  ASSERT_EQ(run("noc chanhash off"), "OK");
  const size_t writes = fs.write_open_attempts;
  const std::string expected = schemas + " chanhash=off spamfeed=" + (dual ? "on" : "unsupported") + tail;
  EXPECT_EQ(command(repeater, "noc caps", &admin, nullptr, true), expected);
  SerialCapture serial;
  EXPECT_EQ(command(repeater, "noc caps", nullptr, &serial, true), expected);
  EXPECT_EQ(fs.write_open_attempts, writes);
}
#endif

#if NOC_HAS_FILTER
TEST_F(NocAdminCli, CapabilitiesReportHighestRuleFieldWhenAFilterIsAttached) {
  FilterRules filter;
  NocFilterSchema schema(filter);
  ASSERT_TRUE(repeater.addHandler(schema));
  char reply[CLI_REPLY_BUFFER_MAX];
  ASSERT_TRUE(repeater.handleCommand("noc caps", reply, &admin, nullptr, false, &schema));
  const std::string head = schema.supports(2, 1) ? "NOC schemas=01,02 chanhash=on spamfeed=off"
                                                 : "NOC schemas=01 chanhash=on spamfeed=unsupported";
  // The host and its kinds follow the field. Only a build with a host (Schema 1's jh1) reports them.
  char host[40] = "";
  if (schema.hostName()) snprintf(host, sizeof(host), " host=%s kinds=%08lX", schema.hostName(), (unsigned long)schema.hostKinds());
  EXPECT_EQ(std::string(reply), head + " fields=1E" + host + " fw=" + NOC_FIRMWARE_VERSION + " clock=unset");
  EXPECT_EQ(NocFilterSchema::lastRuleField(), 0x1E);
}
#endif

#if NOC_HAS_FILTER
TEST_F(NocAdminCli, CapabilitiesShowTheLastFeedPartResultAndItsAge) {
  const uint8_t seed[32] = {9}, otherSeed[32] = {10};
  uint8_t key[32], secret[64], otherKey[32], otherSecret[64];
  ed25519_create_keypair(key, secret, seed);
  ed25519_create_keypair(otherKey, otherSecret, otherSeed);
  char hex[65];
  mesh::Utils::toHex(hex, key, sizeof(key));
  ASSERT_EQ(run(std::string("noc trust ") + hex).substr(0, 3), "OK ");
  ASSERT_EQ(run("noc clockgate off"), "OK");  // the revisions below are small numbers, not times
  FilterRules filter;
  NocFilterSchema schema(filter);
  ASSERT_TRUE(repeater.addHandler(schema));
  mesh::GroupChannel channel{};
  constexpr char hashtag[] = "#noc";
  mesh::Utils::sha256(channel.secret, CIPHER_KEY_SIZE, reinterpret_cast<const uint8_t*>(hashtag), sizeof(hashtag) - 1);
  // Schema 01 part for everyone carrying the fixed profiles 0x12 and 0x13 (as in the schema tests).
  auto part = [&](uint32_t revision, const uint8_t* publicKey, const uint8_t* privateKey) {
    std::vector<uint8_t> bytes{0xB7, 0xFF, uint8_t(revision), uint8_t(revision >> 8), 0, 0, 0, 1, 1,
                               0, 2, 0x12, 0x13};
    uint8_t signature[64];
    ed25519_sign(signature, bytes.data(), bytes.size(), publicKey, privateKey);
    std::vector<uint8_t> payload{0xB7, 0xFF, static_cast<uint8_t>(bytes.size() - 2 + sizeof(signature))};
    payload.insert(payload.end(), bytes.begin() + 2, bytes.end());
    payload.insert(payload.end(), signature, signature + sizeof(signature));
    payload.resize((payload.size() + 15) & ~size_t(15));
    return payload;
  };
  auto caps = [&]() {
    char reply[CLI_REPLY_BUFFER_MAX];
    EXPECT_TRUE(repeater.handleCommand("noc caps", reply, &admin, nullptr, false, &schema));
    return std::string(reply);
  };
  auto last = [&]() {
    char reply[CLI_REPLY_BUFFER_MAX];
    EXPECT_TRUE(repeater.handleCommand("noc caps last", reply, &admin, nullptr, false, &schema));
    return std::string(reply);
  };
  EXPECT_EQ(last(), "last=none");
  g_mock_millis = 1000;
  const auto good = part(7, key, secret);
  EXPECT_EQ(repeater.onGroupData(channel, good.data(), good.size()), 7u);
  g_mock_millis = 6000;
  EXPECT_EQ(last(), "last=applied rev=7 ago=5s");
  EXPECT_EQ(caps().find("last="), std::string::npos) << caps();   // not in `noc caps` any more
  // The same revision and part again is a replay: signed, but not fresh, so no rev.
  g_mock_millis = 7000;
  repeater.onGroupData(channel, good.data(), good.size());
  EXPECT_EQ(last(), "last=replay ago=0s");
  // Signed by a key that is not trusted: untrusted, and no verified revision.
  const auto stranger = part(8, otherKey, otherSecret);
  repeater.onGroupData(channel, stranger.data(), stranger.size());
  EXPECT_EQ(last(), "last=untrusted ago=0s");
  // Not a NOC frame at all.
  const std::vector<uint8_t> junk(16, 0x5A);
  repeater.onGroupData(channel, junk.data(), junk.size());
  EXPECT_EQ(last(), "last=invalid ago=0s");
  EXPECT_LT(caps().size(), size_t(CLI_REPLY_MAX));
}
#endif

#if NOC_HAS_FILTER
TEST_F(NocAdminCli, FeedRuleStatusRequiresAdminOrUsb) {
  FilterRules filter;
  NocFilterSchema schema(filter);
  schema.begin();
  char reply[CLI_REPLY_BUFFER_MAX];
  ClientInfo guest{};
  guest.permissions = PERM_ACL_GUEST;
  EXPECT_TRUE(repeater.handleCommand("noc rules", reply, &guest, nullptr, false, &schema));
  EXPECT_STREQ(reply, "Err - NOC requires admin login or USB");
  EXPECT_TRUE(repeater.handleCommand("noc rules", reply, &admin, nullptr, false, &schema));
  EXPECT_STREQ(reply, "NOC has no active rules");
  SerialCapture serial;
  EXPECT_TRUE(repeater.handleCommand("noc rules", reply, nullptr, &serial, false, &schema));
  EXPECT_STREQ(reply, "NOC has no active rules");
}
#endif

TEST_F(NocAdminCli, RepliesAreBoundedAndJoinAndTrustAreIdempotent) {
  for (unsigned i = 0; i < 4; ++i) {
    const auto key = Key.substr(0, 63) + char('0' + i);
    ASSERT_EQ(run("noc trust " + key), "OK A1234567..." + key.substr(56));
    ASSERT_EQ(run("noc keys " + std::to_string(i + 1)), std::to_string(i + 1) + "/" +
              std::to_string(i + 1) + " " + key);
    const auto name = std::string(61, 'a' + i) + "\xC3\xA9";
    ASSERT_EQ(run("noc join " + name), "OK");
  }
  const auto key = Key.substr(0, 63) + '0';
  const size_t writes = fs.write_open_attempts;
  EXPECT_EQ(run("noc trust " + key), "OK - already set A1234567...B1234560");
  EXPECT_EQ(run("noc join " + std::string(61, 'a') + "\xC3\xA9"), "OK - already set");
  EXPECT_EQ(fs.write_open_attempts, writes);

  for (unsigned i = 0; i < 4; ++i) {
    const auto name = std::string(61, 'a' + i) + "\xC3\xA9";
    EXPECT_EQ(run("noc groups " + std::to_string(i + 1)), std::to_string(i + 1) + "/4 " + name);
  }
  EXPECT_EQ(run("noc keys"), "1/4 " + key);
  EXPECT_EQ(run("noc groups 5"), "Err - use noc groups <1-4>");
  EXPECT_EQ(run("noc keys 1x"), "Err - use noc keys <1-4>");
  EXPECT_EQ(run("noc trust " + OtherKey), "Err - trusted key list full");
  EXPECT_EQ(run("noc join overflow"), "Err - group list full");
  EXPECT_EQ(run("noc untrust " + OtherKey), "Err - key is not trusted");
  EXPECT_EQ(run("noc leave missing"), "Err - group is not joined");
  EXPECT_EQ(run("noc trust " + std::string(64, '0')), "Err - expected a nonzero 64-digit hex public key");
  EXPECT_EQ(run("noc join " + std::string(64, 'a')), "Err - expected a group name of 1 to 63 UTF-8 bytes");
  EXPECT_EQ(run("noc channel private"), "Err - expected a public hashtag of 2 to 31 bytes");
}

TEST_F(NocAdminCli, UsbListingStillShowsFullEntriesAndWriteFailureLeavesPolicyIntact) {
  SerialCapture serial;
  ASSERT_EQ(command(repeater, "noc trust " + Key, nullptr, &serial), "OK A1234567...B1234567");
  ASSERT_EQ(command(repeater, "noc join north", nullptr, &serial), "OK");
  EXPECT_NE(command(repeater, "noc", nullptr, &serial).find("keys 1; groups 1"), std::string::npos);
  EXPECT_EQ(serial.output, "NOC channel: #noc\r\n" + Key + "\r\nnorth\r\n");
  fs.fail_write = true;
  EXPECT_EQ(run("noc trust " + OtherKey), "Err - NOC config write failed, nothing changed");
  EXPECT_EQ(run("noc channel #other"), "Err - NOC config write failed, nothing changed");
  EXPECT_EQ(run("noc keys"), "1/1 " + Key);
  EXPECT_TRUE(repeater.channelHashEnabled());
}

#if NOC_HAS_FILTER
TEST_F(NocAdminCli, SignedNocDataCannotRunCliCommands) {
  const uint8_t seed[32] = {9};
  uint8_t key[32], secret[64];
  ed25519_create_keypair(key, secret, seed);
  char hex[65];
  mesh::Utils::toHex(hex, key, sizeof(key));
  ASSERT_EQ(run(std::string("noc trust ") + hex).substr(0, 3), "OK ");
  ASSERT_EQ(run("noc join north"), "OK");
  ASSERT_EQ(run("noc clockgate off"), "OK");  // so that the parts below reach the schema handler
  FilterRules filter;
  NocFilterSchema schema(filter);
  ASSERT_TRUE(repeater.addHandler(schema));
  const auto saved = fs.files;
  mesh::GroupChannel channel{};
  constexpr char hashtag[] = "#noc";
  mesh::Utils::sha256(channel.secret, CIPHER_KEY_SIZE, reinterpret_cast<const uint8_t*>(hashtag), sizeof(hashtag) - 1);

  for (const std::string& text : std::vector<std::string>{
      "noc reset", "noc join south", "noc channel #other", "noc chanhash off", "noc clockgate on", "noc trust " + OtherKey}) {
    std::vector<uint8_t> bytes{0xB7, 0xFF, 1, 0, 0, 0, 0, 1, 1, 0, static_cast<uint8_t>(text.size())};
    bytes.insert(bytes.end(), text.begin(), text.end());
    uint8_t signature[64];
    ed25519_sign(signature, bytes.data(), bytes.size(), key, secret);
    std::vector<uint8_t> payload{0xB7, 0xFF, static_cast<uint8_t>(bytes.size() - 2 + sizeof(signature))};
    payload.insert(payload.end(), bytes.begin() + 2, bytes.end());
    payload.insert(payload.end(), signature, signature + sizeof(signature));
    payload.resize((payload.size() + 15) & ~size_t(15));
    EXPECT_EQ(repeater.onGroupData(channel, payload.data(), payload.size()), 1u);
    EXPECT_EQ(fs.files, saved);
  }
  EXPECT_EQ(run("noc keys"), std::string("1/1 ") + hex);
  EXPECT_EQ(run("noc groups"), "1/1 north");
  EXPECT_TRUE(repeater.channelHashEnabled());
}
#endif

}  // namespace

// Review F9: whatever the host reports, `noc caps` stays inside CLI_REPLY_MAX and ends in a
// terminator (a snprintf that is cut short returns the length it wanted, not what it wrote).
namespace {
struct LongHostRules : public NocFeedRules {
  const char* name;
  explicit LongHostRules(const char* n) : name(n) {}
  bool supports(uint8_t, uint8_t) const override { return false; }
  bool apply(const mesh::noc::Part&) override { return false; }
  uint8_t highestRuleField() const override { return 0x1E; }
  const char* hostName() const override { return name; }
  uint32_t hostKinds() const override { return 0xFFFFFFFFu; }
  unsigned skippedRules() const override { return 99; }
  void receiving(bool) override {}
  void packetRead(const mesh::Packet*) override {}
  void advertVerified(const mesh::Packet*) override {}
  void partChecked(const mesh::Packet*, const NocCheckedPart&) override {}
  void groupText(const mesh::Packet&, const mesh::GroupChannel&, const uint8_t*, size_t) override {}
  void savedKeysFrom(SavedKeys, const void*) override {}
  void startNames(mesh::RNG*) override {}
  void formatRuleStatus(const char*, char*) override {}
};
}

TEST_F(NocAdminCli, CapsNeverPassesTheReplyLimitWhateverTheHostReports) {
  const std::string longName(400, 'h');
  LongHostRules rules(longName.c_str());
  char reply[CLI_REPLY_MAX + 1];
  memset(reply, '!', sizeof reply);
  ASSERT_TRUE(repeater.handleCommand("noc caps", reply, &admin, nullptr, true, &rules));
  EXPECT_EQ(reply[CLI_REPLY_MAX], '!');                      // nothing written past the limit
  EXPECT_LT(strnlen(reply, CLI_REPLY_MAX), size_t(CLI_REPLY_MAX));   // and a terminator inside it
  EXPECT_EQ(std::string(reply).rfind("NOC schemas=none chanhash=on spamfeed=unsupported fields=1E host=hhh", 0), 0u);
  // A host that fits leaves the line whole, ending in the clock.
  LongHostRules fits("jh1");
  ASSERT_TRUE(repeater.handleCommand("noc caps", reply, &admin, nullptr, false, &fits));
  const std::string whole(reply);
  EXPECT_NE(whole.find(" host=jh1 kinds=FFFFFFFF "), std::string::npos);
  EXPECT_EQ(whole.substr(whole.size() - 22), "skipped=99 clock=unset");
}
