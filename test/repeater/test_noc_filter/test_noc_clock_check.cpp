#include "NocFilterLink.h"
#if NOC_HAS_FILTER
// The NOC clock check: a feed part applies only while the repeater's clock is set
// and the part's revision (UTC Unix seconds) is close to it. The replay floor is
// in RAM only, so this check is what stops an old recording after a restart.
#include <gtest/gtest.h>
#include "CliUtil.h"
#include "NocBuildTime.h"
#include "NocFilterSchema.h"
#include "NocRepeater.h"
#include "FilterTestHelpers.h"
#include <helpers/ClientACL.h>
#include <ed_25519.h>
#include <random>

namespace {
using mesh::noc::MaxPartAgeSeconds;
using mesh::noc::MaxPartAheadSeconds;

constexpr uint32_t Day = 86400;
constexpr uint32_t Hour = 3600;
constexpr uint32_t UnsetClock = 1715770351;  // what a board without a clock chip starts at
const uint8_t LocalKey[32] = {0x21};
const std::vector<uint8_t> DropAdverts{0, 1, 0x13};
const std::vector<uint8_t> DropRequests{0, 1, 0x12};
const std::vector<uint8_t> ClearAdverts{0, 3, 0xE2, 1, 0x13};
const std::vector<uint8_t> AnotherNode{3, 1, 0xC3, 0xB2, 0xA1, 0x13};

uint32_t readTestClock(void* context) { return *static_cast<uint32_t*>(context); }

// One boot of a repeater: the objects NocFeature wires together, over a shared filesystem.
struct Boot {
  FilterRules filter;
  NocFilterSchema schema{filter};
  NocRepeater repeater;

  Boot(NativeFS& fs, uint32_t& clock) {
    schema.begin();
    EXPECT_TRUE(repeater.addHandler(schema));
    repeater.setClock(readTestClock, &clock);
    repeater.begin(&fs, LocalKey);
    EXPECT_EQ(schema.channelHashEnabled(), NocRepeater().channelHashEnabled());  // before NocFeature links them
    schema.setChannelHash(repeater.channelHashEnabled());
    filter.setEnabled(true);
  }
};

class NocClockCheck : public testing::Test {
protected:
  NativeFS fs;
  uint32_t now = 0;
  uint32_t real = 0;  // the hub's time
  ClientInfo admin{};
  uint8_t key[32], secret[64];
  std::string keyHex;
  mesh::GroupChannel channel{};
  std::unique_ptr<Boot> node;

  void SetUp() override {
    g_mock_millis = 1000;
    admin.permissions = PERM_ACL_ADMIN;
    const uint8_t seed[32] = {9};
    ed25519_create_keypair(key, secret, seed);
    char hex[65];
    mesh::Utils::toHex(hex, key, sizeof(key));
    keyHex = hex;
    constexpr char hashtag[] = "#noc";
    mesh::Utils::sha256(channel.secret, CIPHER_KEY_SIZE, reinterpret_cast<const uint8_t*>(hashtag),
                        sizeof(hashtag) - 1);
    real = now = NocRepeater::buildTime() + 30 * Day;
    reboot();
    ASSERT_EQ(run("noc trust " + keyHex).substr(0, 3), "OK ");
  }

  void reboot() { node.reset(); node.reset(new Boot(fs, now)); }

  std::string run(const std::string& text) {
    char reply[CLI_REPLY_BUFFER_MAX] = {};
    EXPECT_TRUE(node->repeater.handleCommand(text.c_str(), reply, &admin, nullptr, false, &node->schema));
    node->schema.setChannelHash(node->repeater.channelHashEnabled());  // as NocFeature does
    return reply;
  }

  std::string field(const std::string& name) {
    // The last feed part (last=, rev=, ago=) is in `noc caps last`.
    const bool inLast = name == "last" || name == "rev" || name == "ago";
    const std::string caps = run(inLast ? "noc caps last" : "noc caps") + " ";
    const size_t at = caps.find(name + "=") == 0 ? 0 : caps.find(" " + name + "=");
    if (at == 0) return caps.substr(name.size() + 1, caps.find(' ') - name.size() - 1);
    if (at == std::string::npos) return "(none)";
    const size_t from = at + name.size() + 2;
    return caps.substr(from, caps.find(' ', from) - from);
  }

  // Returns the revision that NocFeature treats as proof for relaying, or 0.
  uint32_t hear(uint32_t revision, const std::vector<uint8_t>& target = DropAdverts,
                uint8_t part = 0, uint8_t schema = 1) {
    std::vector<uint8_t> bytes{0xB7, 0xFF, uint8_t(revision), uint8_t(revision >> 8),
                               uint8_t(revision >> 16), uint8_t(revision >> 24), part, schema, 1};
    bytes.insert(bytes.end(), target.begin(), target.end());
    uint8_t signature[64];
    ed25519_sign(signature, bytes.data(), bytes.size(), key, secret);
    std::vector<uint8_t> payload{0xB7, 0xFF, uint8_t(bytes.size() - 2 + sizeof(signature))};
    payload.insert(payload.end(), bytes.begin() + 2, bytes.end());
    payload.insert(payload.end(), signature, signature + sizeof(signature));
    payload.resize((payload.size() + 15) & ~size_t(15));
    return node->repeater.onGroupData(channel, payload.data(), payload.size());
  }

  // Is the part fresh: verified and not refused for its age? NocFeature then has the core let it
  // through every feed rule.
  bool heardFresh(uint32_t revision, const std::vector<uint8_t>& target = DropAdverts, uint8_t schema = 1) {
    return hear(revision, target, 0, schema) != 0;
  }

  int rules() { return node->schema.ruleCount(node->filter.uptimeMillis(millis())); }
  void pass(uint32_t seconds) { g_mock_millis += seconds * 1000; now += seconds; real += seconds; }
};

// `noc clockgate strict` (option A). The default judges parts by the feed time floor (card 10a-9).
TEST_F(NocClockCheck, UnsetClockAppliesNothingButStillRelays) {
  ASSERT_EQ(run("noc clockgate strict"), "OK");
  now = UnsetClock;
  EXPECT_EQ(field("last"), "none");
  EXPECT_EQ(field("clock"), "unset");
  EXPECT_NE(run("noc").find("clock NOT set"), std::string::npos);
  EXPECT_TRUE(heardFresh(real));
  EXPECT_EQ(field("last"), "noclock");
  EXPECT_EQ(field("rev"), std::to_string(real));
  EXPECT_EQ(rules(), 0);
  // Without a clock an old part can't be told from a current one, so it is relayed too.
  EXPECT_TRUE(heardFresh(real - 30 * Day));
  EXPECT_TRUE(heardFresh(real, AnotherNode));
  EXPECT_TRUE(heardFresh(real, DropAdverts, 3));
  EXPECT_EQ(rules(), 0);

  // Setting the clock is enough. The refused parts left nothing behind.
  now = real;
  EXPECT_EQ(field("clock"), "ok");
  EXPECT_EQ(hear(real), real);
  EXPECT_EQ(field("last"), "applied");
  EXPECT_EQ(rules(), 1);
}

TEST_F(NocClockCheck, ClockCountsAsSetFromTheBuildTimeOnwards) {
  ASSERT_EQ(run("noc clockgate strict"), "OK");   // so that an unset clock applies nothing
  const uint32_t built = NocRepeater::buildTime();
  ASSERT_GE(built, NocSourceTime);
  now = built - 1;
  EXPECT_EQ(hear(built), built);  // relayed
  EXPECT_EQ(field("last"), "noclock");
  EXPECT_EQ(rules(), 0);
  now = built;
  EXPECT_EQ(hear(built), built);
  EXPECT_EQ(field("last"), "applied");
  EXPECT_EQ(rules(), 1);
}

TEST_F(NocClockCheck, RepeaterWithoutAClockSourceRefusesTheFeed) {
  NocRepeater bare;
  FilterRules filter;
  NocFilterSchema schema(filter);
  ASSERT_TRUE(bare.addHandler(schema));
  bare.begin(&fs, LocalKey);
  char reply[CLI_REPLY_BUFFER_MAX];
  ASSERT_TRUE(bare.handleCommand("noc caps", reply, &admin));
  EXPECT_NE(std::string(reply).find("clock=unset"), std::string::npos);
}

TEST_F(NocClockCheck, OldLimitIsTwoHoursInclusive) {
  EXPECT_EQ(MaxPartAgeSeconds, 2 * Hour);
  EXPECT_FALSE(heardFresh(real - 2 * Hour - 1));
  EXPECT_EQ(field("last"), "tooold");
  EXPECT_EQ(field("rev"), "(none)");
  EXPECT_EQ(rules(), 0);
  EXPECT_FALSE(heardFresh(real - 2 * Hour - 1, AnotherNode));
  EXPECT_EQ(field("last"), "notarget");
  EXPECT_FALSE(heardFresh(real - 2 * Hour - 1, DropAdverts, 3));
  EXPECT_EQ(field("last"), "unsupported");

  EXPECT_TRUE(heardFresh(real - 2 * Hour));
  EXPECT_EQ(field("last"), "applied");
  EXPECT_EQ(rules(), 1);
}

TEST_F(NocClockCheck, NewLimitIsTenMinutesInclusive) {
  EXPECT_EQ(MaxPartAheadSeconds, 600u);
  EXPECT_FALSE(heardFresh(real + 601));
  EXPECT_EQ(field("last"), "toonew");
  EXPECT_EQ(field("rev"), "(none)");
  EXPECT_EQ(rules(), 0);
  EXPECT_FALSE(heardFresh(real + 601, AnotherNode));
  EXPECT_FALSE(heardFresh(UINT32_MAX));
  EXPECT_EQ(field("last"), "toonew");

  EXPECT_TRUE(heardFresh(real + 600));
  EXPECT_EQ(field("last"), "applied");
  // A refused future part never raised the floor, so the hub's next refresh still applies.
  pass(900);
  EXPECT_EQ(hear(real), real);
}

TEST_F(NocClockCheck, ArithmeticHoldsAtBothEndsOfTheRange) {
  now = UINT32_MAX - 5;
  EXPECT_EQ(hear(UINT32_MAX), UINT32_MAX);
  EXPECT_EQ(field("last"), "applied");
  EXPECT_EQ(hear(1), 0u);
  EXPECT_EQ(field("last"), "tooold");
}

TEST_F(NocClockCheck, OldRecordingIsRefusedAfterARestart) {
  ASSERT_EQ(run("noc clockgate strict"), "OK");   // kept over the restarts below
  const uint32_t recorded = real;
  ASSERT_EQ(hear(recorded), recorded);
  pass(900);
  ASSERT_EQ(hear(real, ClearAdverts), real);
  EXPECT_EQ(rules(), 0);
  pass(3 * Hour);

  // A board with a clock chip: the time is good straight away.
  reboot();
  EXPECT_EQ(hear(recorded), 0u);
  EXPECT_EQ(field("last"), "tooold");
  EXPECT_EQ(rules(), 0);

  // A board without one: nothing applies until the clock is set, and then the recording is too old.
  now = UnsetClock;
  reboot();
  hear(recorded);
  EXPECT_EQ(field("last"), "noclock");
  EXPECT_EQ(rules(), 0);
  now = real;
  EXPECT_EQ(hear(recorded), 0u);
  EXPECT_EQ(field("last"), "tooold");
  EXPECT_EQ(rules(), 0);
  EXPECT_EQ(hear(real), real);
  EXPECT_EQ(rules(), 1);
}

TEST_F(NocClockCheck, RecordingUnderTwoHoursOldCanApplyOnceAfterARestart) {
  // The known gap: the floor is in RAM, and the window is two hours wide.
  const uint32_t recorded = real;
  ASSERT_EQ(hear(recorded), recorded);
  pass(Hour);
  reboot();
  EXPECT_EQ(hear(recorded), recorded);
  EXPECT_EQ(hear(recorded), 0u);
  EXPECT_EQ(field("last"), "replay");
  // A clear ends it.
  EXPECT_EQ(hear(real, ClearAdverts), real);
  EXPECT_EQ(rules(), 0);
}

TEST_F(NocClockCheck, WithdrawnRuleReplayedAfterARestartRunsUntilUntrust) {
  const std::vector<uint8_t> longRule{0, 10, 0xE3, 8, 0x31, 8, 2, 0x10, 0, 0x14, 1, 0x60};
  const uint32_t recorded = real;
  ASSERT_EQ(hear(recorded, longRule), recorded);
  pass(900);
  ASSERT_EQ(hear(real, {0, 3, 0xE2, 1, 0x31}), real);
  pass(Hour);
  reboot();
  ASSERT_EQ(hear(recorded, longRule), recorded);
  // A newer update that doesn't name the rule leaves it running.
  pass(900);
  ASSERT_EQ(hear(real, DropRequests), real);
  EXPECT_EQ(rules(), 2);
  pass(22 * Hour);
  EXPECT_EQ(rules(), 1);
  EXPECT_EQ(run("noc untrust " + keyHex), "OK");
  EXPECT_EQ(rules(), 0);
}

TEST_F(NocClockCheck, PartsOfOneSetAreJudgedOneByOneAcrossALimit) {
  // Two parts with one revision (index in the high four bits, count minus one in the low four).
  const uint32_t revision = real - 2 * Hour;
  ASSERT_EQ(hear(revision, DropAdverts, 0x01), revision);
  pass(1);
  EXPECT_EQ(hear(revision, DropRequests, 0x11), 0u);
  EXPECT_EQ(field("last"), "tooold");
  EXPECT_EQ(rules(), 1);
  // The next refresh carries both, and both apply.
  EXPECT_EQ(hear(real, DropAdverts, 0x01), real);
  EXPECT_EQ(hear(real, DropRequests, 0x11), real);
  EXPECT_EQ(rules(), 2);

  // A part refused as too new isn't marked as held, so it can apply when heard again in time.
  const uint32_t early = real + 601;
  EXPECT_EQ(hear(early, DropAdverts, 0x01), 0u);
  pass(1);
  EXPECT_EQ(hear(early, DropRequests, 0x11), early);
  EXPECT_EQ(hear(early, DropAdverts, 0x01), early);
}

TEST_F(NocClockCheck, ClockJumpsNeitherExtendNorCutALease) {
  for (const int64_t jump : {int64_t(400) * Day, -int64_t(20) * Day, int64_t(UnsetClock) - int64_t(real)}) {
    now = real;
    ASSERT_EQ(hear(real), real);
    ASSERT_EQ(rules(), 1);
    now = uint32_t(int64_t(real) + jump);
    g_mock_millis += mesh::noc::LeaseMillis - 1;
    EXPECT_EQ(rules(), 1) << jump;
    g_mock_millis += 1;
    EXPECT_EQ(rules(), 0) << jump;
    real += Hour;
  }
}

TEST_F(NocClockCheck, FeedReturnsWithoutARestartOnceAWrongClockIsPutRight) {
  ASSERT_EQ(hear(real), real);
  for (const int64_t error : {int64_t(5) * Day, -int64_t(5) * Day}) {
    pass(900);
    now = uint32_t(int64_t(real) + error);
    EXPECT_EQ(hear(real), 0u);
    EXPECT_EQ(field("last"), error > 0 ? "tooold" : "toonew");
    pass(900);
    now = real;
    EXPECT_EQ(hear(real), real) << error;
    EXPECT_EQ(field("last"), "applied");
  }
}

TEST_F(NocClockCheck, ClockMovedBackDoesNotLetAnOldRecordingApply) {
  // A withdrawn rule with a 24 hour lease, recorded three days ago.
  const std::vector<uint8_t> longRule{0, 10, 0xE3, 8, 0x31, 8, 2, 0x10, 0, 0x14, 1, 0x60};
  const uint32_t recorded = real;
  ASSERT_EQ(hear(recorded, longRule), recorded);
  pass(3 * Day);
  ASSERT_EQ(hear(real, ClearAdverts), real);
  ASSERT_EQ(rules(), 0);
  EXPECT_EQ(hear(recorded, longRule), 0u);
  EXPECT_EQ(field("last"), "tooold");

  now = recorded + 60;  // for example, false adverts with clock mesh on
  EXPECT_FALSE(heardFresh(recorded, longRule));
  EXPECT_EQ(field("last"), "replay");
  EXPECT_FALSE(heardFresh(recorded + 300, longRule));
  EXPECT_EQ(field("last"), "replay");
  EXPECT_EQ(rules(), 0);

  now = real;
  pass(900);
  EXPECT_EQ(hear(real), real);
}

TEST_F(NocClockCheck, AFutureRevisionHoldsUntilAHigherOneOrTheOwnerClearsIt) {
  // The clock and the publisher were both a day fast.
  const uint32_t future = real + Day;
  const auto takeFuture = [&] {
    now = future;
    ASSERT_EQ(hear(future), future);
    now = real;
    EXPECT_EQ(hear(real), 0u);
    EXPECT_EQ(field("last"), "replay");
  };
  takeFuture();
  // The owner's ways out, without a restart.
  ASSERT_EQ(run("noc clockgate on"), "OK");  // already on: changes nothing
  EXPECT_EQ(hear(real), 0u);
  ASSERT_EQ(run("noc clockgate off"), "OK");
  ASSERT_EQ(run("noc clockgate on"), "OK");
  EXPECT_EQ(hear(real), real);
  EXPECT_EQ(hear(real), 0u);

  takeFuture();
  ASSERT_EQ(run("noc join north"), "OK");  // other settings don't forget it
  EXPECT_EQ(hear(real), 0u);
  ASSERT_EQ(run("noc untrust " + keyHex), "OK");
  ASSERT_EQ(run("noc trust " + keyHex).substr(0, 3), "OK ");
  EXPECT_EQ(hear(real), real);

  // And a higher revision, once the clock allows it.
  takeFuture();
  pass(Day + 1);
  EXPECT_EQ(hear(real), real);
}

TEST_F(NocClockCheck, HubFeedReturnsAfterAnyOrderOfClockChanges) {
  // The hub signs max(its time, last + 1), so each revision is above every one it signed before.
  std::mt19937 random(3);
  uint32_t last = 0;
  const auto issue = [&] { return last = std::max(real, last + 1); };
  const int32_t errors[] = {0, 0, 300, -300, 7000, -599, -601, 9000, int32_t(5 * Day), -int32_t(5 * Day)};
  for (int round = 0; round < 300; ++round) {
    for (int step = random() % 6; step > 0; --step) {
      pass(random() % 1200);
      now = random() % 8 ? real + uint32_t(errors[random() % 10]) : UnsetClock;
      hear(issue());
    }
    now = real;
    pass(random() % 3);
    const uint32_t next = issue();
    ASSERT_LE(next, real + 10);
    ASSERT_EQ(hear(next), next) << round;
    ASSERT_EQ(field("last"), "applied") << round;
  }
}

TEST_F(NocClockCheck, SmallStepBackKeepsTheFloor) {
  ASSERT_EQ(hear(real), real);
  now = real - MaxPartAheadSeconds;
  EXPECT_EQ(hear(real), 0u);
  EXPECT_EQ(field("last"), "replay");
  EXPECT_EQ(hear(real - 60), 0u);
  EXPECT_EQ(field("last"), "replay");
}

TEST_F(NocClockCheck, TurningTheCheckOffAppliesPartsWhateverTheClock) {
  EXPECT_EQ(run("noc clockgate off"), "OK");
  EXPECT_EQ(field("clock"), "off");
  EXPECT_NE(run("noc").find("clock check off"), std::string::npos);
  now = UnsetClock;
  EXPECT_TRUE(heardFresh(real - 30 * Day));
  EXPECT_EQ(field("last"), "applied");
  EXPECT_FALSE(heardFresh(real - 30 * Day));
  EXPECT_EQ(field("last"), "replay");
  EXPECT_EQ(hear(real + 30 * Day), real + 30 * Day);

  // Back on: a future revision taken while it was off doesn't lock the feed out.
  now = real;
  EXPECT_EQ(run("noc clockgate on"), "OK");
  EXPECT_EQ(field("clock"), "ok");
  EXPECT_EQ(hear(real), real);
  EXPECT_EQ(field("last"), "applied");
}

TEST_F(NocClockCheck, AdminCommandsWorkWithAnUnsetClock) {
  ASSERT_EQ(hear(real), real);
  ASSERT_EQ(rules(), 1);
  now = UnsetClock;
  EXPECT_EQ(run("noc rules").substr(0, 4), "1/1 ");
  EXPECT_EQ(run("noc keys"), "1/1 " + keyHex);
  EXPECT_EQ(run("noc join north"), "OK");
  EXPECT_EQ(run("noc untrust " + keyHex), "OK");
  EXPECT_EQ(rules(), 0);
  EXPECT_EQ(run("noc trust " + keyHex).substr(0, 3), "OK ");
  EXPECT_EQ(run("noc reset"), "OK");
  EXPECT_EQ(run("noc keys"), "NOC has no trusted keys");
}

TEST_F(NocClockCheck, SettingIsOnByDefaultSavedAndReset) {
  EXPECT_TRUE(node->repeater.clockGateEnabled());
  ASSERT_EQ(run("noc clockgate off"), "OK");
  const size_t writes = fs.write_open_attempts;
  EXPECT_EQ(run("noc clockgate off"), "OK");
  EXPECT_EQ(fs.write_open_attempts, writes);
  reboot();
  EXPECT_FALSE(node->repeater.clockGateEnabled());
  EXPECT_EQ(run("noc keys"), "1/1 " + keyHex);
  EXPECT_EQ(run("noc join north"), "OK");
  reboot();
  EXPECT_FALSE(node->repeater.clockGateEnabled());

  ASSERT_EQ(run("noc clockgate on"), "OK");
  reboot();
  EXPECT_TRUE(node->repeater.clockGateEnabled());
  EXPECT_EQ(run("noc groups"), "1/1 north");

  ASSERT_EQ(run("noc clockgate off"), "OK");
  ASSERT_EQ(run("noc reset"), "OK");
  EXPECT_TRUE(node->repeater.clockGateEnabled());
  EXPECT_EQ(run("noc clockgate maybe").substr(0, 3), "Err");
}

TEST_F(NocClockCheck, HearingTheFeedNeverWritesToFlash) {
  const auto files = fs.files;
  const size_t writes = fs.write_open_attempts;
  for (int i = 0; i < 100; ++i) {
    pass(900);
    ASSERT_EQ(hear(real), real);
    hear(real);
    hear(real - 5 * Hour);
    hear(real + 5 * Hour);
    hear(real, AnotherNode);
    node->filter.loop(&fs);
  }
  EXPECT_EQ(fs.write_open_attempts, writes);
  EXPECT_EQ(fs.files, files);
}

// The /noc_cfg file as noc-schema-01-v1.0.0 writes it: a 436 byte version 4 record
// and an 8 byte check. It holds a saved revision for each publisher.
std::vector<uint8_t> v100File(const uint8_t* key, uint32_t revision) {
  std::vector<uint8_t> file(436, 0);
  file[0] = 4;
  file[1] = 1;
  file[2] = 1;
  memcpy(&file[3], key, 32);
  memcpy(&file[3 + 4 * 32], "north", 5);
  memcpy(&file[3 + 4 * 32 + 4 * 64], "#regional", 9);
  file[3 + 4 * 32 + 4 * 64 + 32] = 1;
  for (int i = 0; i < 4; ++i) file[420 + i] = uint8_t(revision >> (8 * i));
  uint8_t check[8];
  mesh::Utils::sha256(check, sizeof(check), file.data(), 436);
  file.insert(file.end(), check, check + sizeof(check));
  return file;
}

TEST_F(NocClockCheck, V100SettingsLoadUnchangedAndStayReadableByV100) {
  constexpr uint32_t Saved = 1797999999;
  const auto original = v100File(key, Saved);
  fs.files.clear();
  fs.files["/noc_cfg"] = original;
  reboot();
  EXPECT_EQ(run("noc keys"), "1/1 " + keyHex);
  EXPECT_EQ(run("noc groups"), "1/1 north");
  EXPECT_NE(run("noc").find("#regional;"), std::string::npos);
  EXPECT_TRUE(node->repeater.channelHashEnabled());
  EXPECT_TRUE(node->repeater.clockGateEnabled());
  EXPECT_EQ(fs.files["/noc_cfg"], original);

  // With the check off, v1.0.0's record and check come first, byte for byte, with its saved
  // revision intact. The setting follows them, where v1.0.0 doesn't look.
  ASSERT_EQ(run("noc clockgate off"), "OK");
  const auto off = fs.files["/noc_cfg"];
  ASSERT_EQ(off.size(), original.size() + 3);
  EXPECT_TRUE(std::equal(original.begin(), original.end(), off.begin()));
  ASSERT_EQ(run("noc clockgate on"), "OK");
  EXPECT_EQ(fs.files["/noc_cfg"], original);

  // A damaged setting falls back to on, and the rest still loads.
  auto damaged = off;
  damaged.back() ^= 1;
  fs.files["/noc_cfg"] = damaged;
  reboot();
  EXPECT_TRUE(node->repeater.clockGateEnabled());
  EXPECT_EQ(run("noc keys"), "1/1 " + keyHex);
}

// chanhash (channel-tag rules, field 06).
const std::vector<uint8_t> TagAndAdverts{0, 7, 0xE0, 4, 0x31, 6, 1, 0xC3, 0x13};

class NocChannelTag : public NocClockCheck {
protected:
  bool drops(uint8_t type, uint8_t tag) {
    auto packet = makePacket(ROUTE_TYPE_FLOOD, type);
    packet.payload[0] = tag;
    return node->filter.checkPacket(&packet, millis(), nullptr) == FILTER_ACT_DROP;
  }
  bool dropsTag(uint8_t tag) { return drops(PAYLOAD_TYPE_GRP_TXT, tag); }

  // A settings file as an older build wrote it, up to the given version's last field.
  void saved(uint8_t version, uint8_t chanhash) {
    std::vector<uint8_t> file = v100File(key, 7);
    file.resize(version == 1 ? 387 : version == 2 ? 419 : version == 3 ? 420 : 436);
    file[0] = version;
    if (version >= 3) file[419] = chanhash;
    uint8_t check[8];
    mesh::Utils::sha256(check, sizeof(check), file.data(), file.size());
    file.insert(file.end(), check, check + sizeof(check));
    fs.files.clear();
    fs.files["/noc_cfg"] = file;
    reboot();
    EXPECT_EQ(run("noc keys"), "1/1 " + keyHex) << int(version);
    EXPECT_EQ(run("noc groups"), "1/1 north") << int(version);
  }
};

TEST_F(NocChannelTag, OffSkipsOnlyTheTagRuleAndTheRestOfThePartApplies) {
  ASSERT_EQ(run("noc chanhash off"), "OK");
  EXPECT_EQ(hear(real, TagAndAdverts), real);
  EXPECT_EQ(field("last"), "applied");
  EXPECT_EQ(field("skipped"), "1");
  EXPECT_EQ(rules(), 1);
  EXPECT_TRUE(drops(PAYLOAD_TYPE_ADVERT, 0));
  EXPECT_FALSE(dropsTag(0xC3));

  // The part is held, so turning the setting on doesn't bring the rule back from a repeat.
  ASSERT_EQ(run("noc chanhash on"), "OK");
  EXPECT_EQ(hear(real, TagAndAdverts), 0u);
  EXPECT_EQ(field("last"), "replay");
  EXPECT_FALSE(dropsTag(0xC3));
  // The next update does.
  pass(900);
  EXPECT_EQ(hear(real, TagAndAdverts), real);
  EXPECT_EQ(field("skipped"), "(none)");
  EXPECT_EQ(rules(), 2);
  EXPECT_TRUE(dropsTag(0xC3));
  EXPECT_FALSE(dropsTag(0xC4));
}

TEST_F(NocChannelTag, OffRemovesAnEarlierRuleWithTheSameId) {
  // Rule 31 starts as a sender rule on Public, which doesn't depend on the setting.
  const std::vector<uint8_t> sender{0, 11, 0xE0, 9, 0x31, 1, 1, 1, 2, 3, 'B', 'o', 'b'};
  ASSERT_EQ(run("noc chanhash off"), "OK");
  ASSERT_EQ(hear(real, sender), real);
  ASSERT_EQ(rules(), 1);
  ASSERT_EQ(hear(real + 1, TagAndAdverts), real + 1);
  EXPECT_EQ(rules(), 1);
  EXPECT_NE(run("noc rules 1").find("id=13"), std::string::npos);
}

TEST_F(NocChannelTag, ATagOfTheWrongLengthLeavesOutOnlyItsRule) {
  const std::vector<uint8_t> twoBytes{0, 8, 0xE0, 5, 0x31, 6, 2, 0xC3, 0xC4, 0x13};
  const std::vector<uint8_t> empty{0, 6, 0xE0, 3, 0x31, 6, 0, 0x13};
  uint32_t revision = real;
  for (const char* setting : {"noc chanhash off", "noc chanhash on"}) {
    ASSERT_EQ(run(setting).substr(0, 2), "OK");
    for (const auto& bad : {twoBytes, empty}) {
      hear(revision++, bad);
      EXPECT_EQ(field("last"), "applied") << setting;
      EXPECT_EQ(field("skipped"), "1");
      EXPECT_EQ(rules(), 1);
    }
  }
}

TEST_F(NocChannelTag, SkippedRulesAddUpOverOneUpdateAndIncludeUnknownFields) {
  ASSERT_EQ(run("noc chanhash off"), "OK");
  const std::vector<uint8_t> unknown{0, 9, 0xE0, 7, 0x32, 1, 1, 1, 0x7F, 1, 0};
  ASSERT_EQ(hear(real, TagAndAdverts, 0x02), real);
  ASSERT_EQ(hear(real, unknown, 0x12), real);
  ASSERT_EQ(hear(real, DropRequests, 0x22), real);
  EXPECT_EQ(field("skipped"), "2");
  EXPECT_EQ(run("noc untrust " + keyHex), "OK");
  EXPECT_EQ(field("skipped"), "(none)");
}

TEST_F(NocChannelTag, OnByDefaultOnANewRepeaterAndAfterReset) {
  fs.files.clear();
  reboot();
  EXPECT_EQ(field("chanhash"), "on");
  ASSERT_EQ(run("noc chanhash off"), "OK");
  reboot();
  EXPECT_EQ(field("chanhash"), "off");
  EXPECT_FALSE(node->schema.channelHashEnabled());
  ASSERT_EQ(run("noc reset"), "OK");
  EXPECT_EQ(field("chanhash"), "on");
  reboot();
  EXPECT_EQ(field("chanhash"), "on");
  EXPECT_TRUE(node->schema.channelHashEnabled());
}

TEST_F(NocChannelTag, OldFilesWithoutTheSettingGetOnAndASavedValueIsKept) {
  for (uint8_t version : {uint8_t(1), uint8_t(2)}) {
    saved(version, 0);
    EXPECT_EQ(field("chanhash"), "on") << int(version);
  }
  for (uint8_t version : {uint8_t(3), uint8_t(4)}) {
    for (uint8_t value : {uint8_t(0), uint8_t(1)}) {
      saved(version, value);
      EXPECT_EQ(field("chanhash"), value ? "on" : "off") << int(version);
      // Another change saves the file again and must not alter it.
      ASSERT_EQ(run("noc join south"), "OK");
      reboot();
      EXPECT_EQ(field("chanhash"), value ? "on" : "off") << int(version);
    }
  }
}

TEST_F(NocClockCheck, SavedV100RevisionIsNotUsedAsAFloor) {
  fs.files.clear();
  fs.files["/noc_cfg"] = v100File(key, real + 300);
  reboot();
  ASSERT_EQ(run("noc channel #noc"), "OK");
  EXPECT_EQ(hear(real), real);
}

// Settings that can't be saved. Taking something away must work at once.
constexpr char NotSavedOff[] = "Err - NOT SAVED. It's off now, but the old NOC settings return after a restart. "
                               "Send it again to retry";
constexpr char NotSavedOn[] = "Err - NOT SAVED. It's on now, but the old NOC settings return after a restart. "
                              "Send it again to retry";
constexpr char NothingChanged[] = "Err - NOC config write failed, nothing changed";

class NocFailedSave : public NocClockCheck {
protected:
  bool unsaved() { return run("noc").find("; NOT SAVED") != std::string::npos; }
};

TEST_F(NocFailedSave, UntrustStopsTheKeyAndItsRulesAtOnce) {
  ASSERT_EQ(hear(real), real);
  ASSERT_EQ(rules(), 1);
  EXPECT_FALSE(unsaved());
  const auto files = fs.files;
  fs.fail_write = true;
  EXPECT_EQ(run("noc untrust " + keyHex), NotSavedOff);
  EXPECT_EQ(rules(), 0);
  EXPECT_EQ(run("noc keys"), "NOC has no trusted keys");
  EXPECT_TRUE(unsaved());
  pass(900);
  EXPECT_EQ(hear(real), 0u);
  EXPECT_EQ(field("last"), "untrusted");
  EXPECT_EQ(rules(), 0);
  EXPECT_EQ(fs.files, files);

  // As the reply says, the old settings are back after a restart.
  reboot();
  EXPECT_EQ(run("noc keys"), "1/1 " + keyHex);
  EXPECT_FALSE(unsaved());
}

TEST_F(NocFailedSave, SendingUntrustAgainSavesIt) {
  fs.fail_open = true;
  ASSERT_EQ(run("noc untrust " + keyHex), NotSavedOff);
  EXPECT_EQ(run("noc untrust " + keyHex), "Err - key is not trusted. The earlier change is still NOT SAVED: "
                                          "the old NOC settings return after a restart");
  EXPECT_TRUE(unsaved());
  fs.fail_open = false;
  EXPECT_EQ(run("noc untrust " + keyHex), "Err - key is not trusted now. The earlier change is saved");
  EXPECT_FALSE(unsaved());
  EXPECT_EQ(run("noc untrust " + keyHex), "Err - key is not trusted");
  reboot();
  EXPECT_EQ(run("noc keys"), "NOC has no trusted keys");
}

TEST_F(NocFailedSave, ResetClearsEverythingAtOnceAndCanBeSentAgain) {
  ASSERT_EQ(run("noc trust " + std::string(64, 'A')).substr(0, 3), "OK ");
  ASSERT_EQ(run("noc join north"), "OK");
  ASSERT_EQ(hear(real), real);
  fs.fail_write = true;
  EXPECT_EQ(run("noc reset"), NotSavedOff);
  EXPECT_EQ(rules(), 0);
  EXPECT_EQ(run("noc keys"), "NOC has no trusted keys");
  EXPECT_EQ(run("noc groups"), "NOC has no groups");
  EXPECT_EQ(run("noc reset"), NotSavedOff);  // not "OK" while the file is still the old one
  reboot();
  EXPECT_EQ(run("noc keys 2").substr(0, 4), "2/2 ");
  EXPECT_EQ(run("noc reset"), NotSavedOff);
  fs.fail_write = false;
  EXPECT_EQ(run("noc reset"), "OK");
  EXPECT_FALSE(unsaved());
  reboot();
  EXPECT_EQ(run("noc keys"), "NOC has no trusted keys");
}

TEST_F(NocFailedSave, ChanhashOffLeaveAndClockgateOnAlsoWorkAtOnce) {
  const std::vector<uint8_t> north{0x45, 1, 'n', 'o', 'r', 't', 'h', 0x13};
  ASSERT_EQ(run("noc join north"), "OK");
  ASSERT_EQ(run("noc clockgate off"), "OK");
  ASSERT_EQ(hear(5, {0, 6, 0xE0, 4, 0x31, 6, 1, 0xC3}), 5u);
  fs.fail_write = true;

  EXPECT_EQ(run("noc clockgate on"), NotSavedOn);
  EXPECT_EQ(hear(6), 0u);
  EXPECT_EQ(field("last"), "tooold");

  EXPECT_EQ(run("noc chanhash off"), NotSavedOff);
  auto packet = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  packet.payload[0] = 0xC3;
  EXPECT_EQ(node->filter.checkPacket(&packet, millis(), nullptr), FILTER_ACT_ALLOW);

  EXPECT_EQ(run("noc leave north"), NotSavedOff);
  hear(real, north);
  EXPECT_EQ(field("last"), "notarget");
  EXPECT_EQ(run("noc leave north").substr(0, 26), "Err - group is not joined.");

  // The next change that can be saved saves all of them.
  fs.fail_write = false;
  ASSERT_EQ(run("noc join south"), "OK");
  EXPECT_FALSE(unsaved());
  reboot();
  EXPECT_TRUE(node->repeater.clockGateEnabled());
  EXPECT_FALSE(node->repeater.channelHashEnabled());
  EXPECT_EQ(run("noc groups"), "1/1 south");
}

TEST_F(NocFailedSave, CommandsThatAllowMoreChangeNothingUnlessSaved) {
  ASSERT_EQ(run("noc chanhash off"), "OK");
  ASSERT_EQ(run("noc untrust " + keyHex), "OK");
  for (const bool open : {false, true}) {
    fs.fail_write = !open;
    fs.fail_open = open;
    for (const std::string& text : {"noc trust " + keyHex, std::string("noc join north"),
                                    std::string("noc channel #other"), std::string("noc chanhash on"),
                                    std::string("noc clockgate off")}) {
      EXPECT_EQ(run(text), NothingChanged) << text;
    }
  }
  EXPECT_FALSE(unsaved());
  EXPECT_EQ(hear(real), 0u);
  EXPECT_EQ(field("last"), "untrusted");
  EXPECT_EQ(rules(), 0);
  EXPECT_EQ(run("noc groups"), "NOC has no groups");
  EXPECT_FALSE(node->repeater.channelHashEnabled());
  EXPECT_TRUE(node->repeater.clockGateEnabled());
  // Nor may the refused key slip in with the next change that is saved.
  fs.fail_write = fs.fail_open = false;
  ASSERT_EQ(run("noc join south"), "OK");
  reboot();
  EXPECT_EQ(run("noc keys"), "NOC has no trusted keys");
}

TEST_F(NocClockCheck, StatusLimitsTheDocsDescribe) {
  ASSERT_EQ(hear(real), real);
  auto advert = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
  EXPECT_EQ(node->filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_DROP);
  node->filter.setEnabled(false);
  EXPECT_EQ(node->filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_ALLOW);
  EXPECT_EQ(field("last"), "applied");
  // Anyone can send junk on the public channel. It changes last= and nothing else.
  const std::vector<uint8_t> junk(16, 0);
  node->repeater.onGroupData(channel, junk.data(), junk.size());
  EXPECT_EQ(field("last"), "invalid");
  EXPECT_EQ(rules(), 1);
}

TEST_F(NocClockCheck, LongestStatusLineIsNotCut) {
  // 16 parts of 8 skipped rules pass the counter's limit of 99.
  std::vector<uint8_t> unknown{0, 0};
  for (uint8_t id = 1; id <= 8; ++id) unknown.insert(unknown.end(), {0xE0, 6, id, 6, 1, 0xAA, 0x7F, 0});
  unknown[1] = uint8_t(unknown.size() - 2);
  for (int part = 0; part < 16; ++part) ASSERT_NE(hear(real, unknown, uint8_t(part << 4 | 15)), 0u);
  now = UnsetClock;
  hear(UINT32_MAX, DropAdverts, 0, 3);
  g_mock_millis += 4294966000u;
  // The last feed part is its own reply, at the limits of its numbers.
  EXPECT_EQ(run("noc caps last"), "last=unsupported rev=4294967295 ago=4294966s");
  // `noc caps` is the longest it gets: host= and kinds=, 99 skipped, and room for chanhash=off and a
  // 24 character version. With schema 02 the line is shorter: schemas=01,02 adds three characters and
  // spamfeed=off saves eight. It is whole, and under the reply limit.
  const std::string caps = run("noc caps");
  EXPECT_NE(caps.find(NOC_HOST_JH2 ? " fields=1E host=jh2 kinds=0007FFFF fw=" : " fields=1E host=jh1 kinds=00003F7F fw="),
            std::string::npos) << caps;
  EXPECT_NE(caps.find(" skipped=99 clock=feed"), std::string::npos) << caps;
  EXPECT_EQ(caps.find("last="), std::string::npos) << caps;
  EXPECT_LT(caps.size() + 3 /* chanhash=off */ + 24 - strlen(NOC_FIRMWARE_VERSION), size_t(CLI_REPLY_MAX));
}

TEST_F(NocClockCheck, NocCapsLastIsWhatLastWasInNocCaps) {
  EXPECT_EQ(run("noc caps last"), "last=none");
  ASSERT_NE(hear(real, DropAdverts, 0, 1), 0u);
  const std::string last = run("noc caps last");
  EXPECT_EQ(last.find("last=applied rev=" + std::to_string(real) + " ago="), 0u) << last;
  const std::string caps = run("noc caps");
  EXPECT_EQ(caps.find("last="), std::string::npos) << caps;
  EXPECT_NE(caps.find(NOC_HOST_JH2 ? " host=jh2 kinds=0007FFFF " : " host=jh1 kinds=00003F7F "), std::string::npos) << caps;
  EXPECT_LT(caps.size(), size_t(CLI_REPLY_MAX)) << caps;
}

TEST(NocBuildTime, ReadsTheCompilersDateAndRejectsAnUnusableOne) {
  EXPECT_EQ(nocBuildTime("Dec 27 2026", "01:02:03"), 1798333323u);
  EXPECT_EQ(nocBuildTime("Jan  1 2027", "00:00:00"), 1798761600u);
  EXPECT_EQ(nocBuildTime("Feb 29 2028", "23:59:59"), 1835481599u);
  // GCC writes question marks when it has no date. Reproducible builds may give the epoch or nothing.
  EXPECT_EQ(nocBuildTime("??? ?? ????", "??:??:??"), NocSourceTime);
  EXPECT_EQ(nocBuildTime("", ""), NocSourceTime);
  EXPECT_EQ(nocBuildTime("Jan  1 1970", "00:00:00"), NocSourceTime);
  EXPECT_EQ(nocBuildTime("Dec 25 2026", "23:59:59"), NocSourceTime);
  EXPECT_EQ(nocBuildTime("Abc 27 2026", "01:02:03"), NocSourceTime);
  EXPECT_EQ(nocBuildTime("Dec 27 2026", "25:02:03"), NocSourceTime);
}
}  // namespace
#endif  // NOC_HAS_FILTER
