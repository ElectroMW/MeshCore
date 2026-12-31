// The NOC receiver in a build without the packet filter: the real wiring file
// (NocFeature.cpp), the clock check and failed saves. The tests that need rules to
// act are in ../test_noc_filter.
#include "NocTestHelpers.h"
#include <algorithm>
#include <fstream>

// Stands in for RepeaterFeatureList.cpp.
void addRepeaterFeatures(RepeaterFeatures& features) { features.add(nocFeature()); }

namespace {
class QuietStream : public Stream {
public:
  size_t write(uint8_t) override { return 1; }
};

TEST(NocFeatureWiring, CapsReportNoSchemasWithoutAFilter) {
  NocRig r;
  EXPECT_EQ(r.run("noc caps"), std::string("NOC schemas=none chanhash=on spamfeed=unsupported fw=") +
            NOC_FIRMWARE_VERSION + " clock=ok");
  EXPECT_EQ(std::string(NOC_FIRMWARE_VERSION).find("v1.0.0"), std::string::npos);
  EXPECT_NE(r.run("noc").find("schemas 0;"), std::string::npos);
  EXPECT_EQ(r.run("noc rules").substr(0, 13), "Err - use noc");
}

TEST(NocFeatureWiring, CommandsNeedAnAdminLoginOrUsb) {
  NocRig r;
  const NocSigner publisher(9);
  QuietStream usb;
  ClientInfo guest{};
  for (uint8_t permissions : {PERM_ACL_GUEST, PERM_ACL_READ_ONLY, PERM_ACL_READ_WRITE}) {
    guest.permissions = permissions;
    EXPECT_EQ(r.runAs("noc trust " + publisher.hex(), &guest), "Err - NOC requires admin login or USB");
  }
  // A console that isn't USB (Ethernet, a script) comes with neither.
  EXPECT_EQ(r.runAs("noc trust " + publisher.hex(), nullptr), "Err - NOC requires admin login or USB");
  EXPECT_EQ(r.run("noc keys"), "NOC has no trusted keys");
  EXPECT_EQ(r.runAs("noc trust " + publisher.hex(), nullptr, &usb).substr(0, 3), "OK ");
  EXPECT_EQ(r.run("noc join north"), "OK");
  EXPECT_EQ(r.run("nocturnal"), "<not handled>");
  EXPECT_EQ(r.run("get name"), "<not handled>");
}

TEST(NocFeatureWiring, TheChannelKeyIsOfferedOnlyWithATrustedPublisher) {
  NocRig r;
  mesh::GroupChannel found[4];
  EXPECT_EQ(r.channelsFor(found), 0);
  r.run("noc trust " + NocSigner(9).hex());
  ASSERT_EQ(r.channelsFor(found), 1);
  EXPECT_EQ(memcmp(found[0].secret, r.channel.secret, sizeof(found[0].secret)), 0);
  const uint8_t other[1] = {uint8_t(r.channel.hash[0] ^ 0xFF)};
  EXPECT_EQ(r.features.addChannels(other, found, 4), 0);
  EXPECT_EQ(nocFeature().addChannels(r.channel.hash, found, 4, 4), 4);   // no room
}

TEST(NocFeatureWiring, OnlyFloodedGroupDataIsReadAsAFeedPart) {
  NocRig r;
  const NocSigner publisher(9);
  r.run("noc trust " + publisher.hex());
  const auto part = publisher.part(r.mesh.clock.now);
  auto text = nocPacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  auto direct = nocPacket(ROUTE_TYPE_DIRECT);
  r.receive(text, part);
  r.receive(direct, part);
  EXPECT_EQ(r.caps("last"), "none");
  auto flood = nocPacket();
  EXPECT_TRUE(r.receive(flood, part));             // relayed for others, even with no rules here
  EXPECT_EQ(r.caps("last"), "unsupported");
  EXPECT_EQ(r.caps("rev"), std::to_string(r.mesh.clock.now));
}

// The filter and everything else below must still see what the NOC has read.
TEST(NocFeatureWiring, TheFeaturesBelowStillSeeEveryGroupPacket) {
  NocRig r;
  const NocSigner publisher(9);
  r.run("noc trust " + publisher.hex());
  auto part = publisher.part(r.mesh.clock.now);
  auto feed = nocPacket(), text = nocPacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  EXPECT_TRUE(nocFeature().onGroupData(&feed, PAYLOAD_TYPE_GRP_DATA, r.channel, part.data(), part.size()));
  EXPECT_EQ(r.caps("rev"), std::to_string(r.mesh.clock.now));
  EXPECT_TRUE(nocFeature().onGroupData(&text, PAYLOAD_TYPE_GRP_TXT, r.channel, part.data(), part.size()));
  EXPECT_FALSE(feed.isMarkedDoNotRetransmit());
}

TEST(NocFeatureWiring, TheRepeatersOwnClockIsUsed) {
  NocRig r;
  EXPECT_EQ(r.caps("clock"), "ok");
  r.mesh.clock.now = NocRepeater::buildTime() - 1;
  EXPECT_EQ(r.caps("clock"), "feed");   // unset: judged by the feed time floor (card 10a-9)
  r.mesh.clock.now++;
  EXPECT_EQ(r.caps("clock"), "ok");
}

TEST(NocFeatureWiring, SettingsAreWrittenBeforeTheReplyToTheirOwnFile) {
  NocRig r;
  ASSERT_EQ(r.run("noc join north"), "OK");
  const auto saved = r.fs.files;
  ASSERT_EQ(saved.count("/noc_cfg"), 1u);
  EXPECT_EQ(saved.count(FORK_CFG_FILE), 0u);
  // Neither time passing nor a reboot command writes anything more.
  g_mock_millis += 60000;
  r.features.loop(&r.fs);
  EXPECT_EQ(r.run("reboot"), "<not handled>");
  EXPECT_EQ(r.fs.files, saved);
}

TEST(NocFeatureWiring, V100SettingsLoad) {
  const NocSigner publisher(9);
  const auto file = v100Settings(publisher.key);
  NocRig r(file);
  EXPECT_EQ(r.run("noc keys"), "1/1 " + publisher.hex());
  EXPECT_EQ(r.run("noc groups"), "1/1 north");
  EXPECT_NE(r.run("noc").find("channel #regional;"), std::string::npos);
  EXPECT_EQ(r.fs.files["/noc_cfg"], file);
  r.setChannel("#regional");
  mesh::GroupChannel found[4];
  EXPECT_EQ(r.channelsFor(found), 1);
}

TEST(NocFeatureWiring, AFailedSaveIsReportedToTheOwner) {
  NocRig r;
  const NocSigner publisher(9);
  ASSERT_EQ(r.run("noc trust " + publisher.hex()).substr(0, 3), "OK ");
  r.fs.fail_write = true;
  EXPECT_EQ(r.run("noc join north"), "Err - NOC config write failed, nothing changed");
  EXPECT_EQ(r.run("noc groups"), "NOC has no groups");
  // Taking trust away works at once, and says that it wasn't saved.
  EXPECT_EQ(r.run("noc untrust " + publisher.hex()).substr(0, 15), "Err - NOT SAVED");
  mesh::GroupChannel found[4];
  EXPECT_EQ(r.channelsFor(found), 0);
  EXPECT_NE(r.run("noc").find("; NOT SAVED"), std::string::npos);
  r.fs.fail_write = false;
  EXPECT_EQ(r.run("noc untrust " + publisher.hex()),
            "Err - key is not trusted now. The earlier change is saved");
  EXPECT_EQ(r.run("noc").find("NOT SAVED"), std::string::npos);
}

// The order in the firmware's own list. Other branches add lines to that file, so it is
// read as text: linking it would need every feature in the build.
TEST(NocFeatureWiring, NetworkControlIsFirstInTheFeatureList) {
  std::string path = __FILE__;
  path = path.substr(0, path.rfind("test/repeater/")) + "examples/simple_repeater/RepeaterFeatureList.cpp";
  std::ifstream list(path);
  ASSERT_TRUE(list.good()) << path;
  std::string line, first, all;
  while (std::getline(list, line)) {
    if (line.compare(0, 2, "//") == 0 || line.find("features.add(") == std::string::npos) continue;
    if (first.empty()) first = line;
    all += line + "\n";
  }
  EXPECT_NE(first.find("features.add(nocFeature());"), std::string::npos) << first;
  // When the packet filter is in the build, a merge that dropped its line would leave
  // "noc caps" saying rules are applied while none act. Nothing else would notice.
  std::string dir = path.substr(0, path.rfind('/') + 1);
  if (std::ifstream(dir + "FilterFeature.h").good()) {
    EXPECT_NE(all.find("features.add(filterFeature());"), std::string::npos)
        << "FilterFeature.h is in the build but RepeaterFeatureList.cpp does not add it";
  }
}

// The clock check and publisher removal, with a stand-in for the filter's rules.
struct CountingRules : public mesh::noc::Handler {
  int applied = 0, removed = 0;
  bool supports(uint8_t schema, uint8_t) const override { return schema == 1; }
  bool apply(const mesh::noc::Part&) override { ++applied; return true; }
  void publisherRemoved(const uint8_t*) override { ++removed; }
};

struct NocClock : public testing::Test {
  NativeFS fs;
  NocRepeater noc;
  CountingRules rules;
  NocSigner publisher{9};
  ClientInfo admin{};
  mesh::GroupChannel channel{};
  uint32_t now = NocRepeater::buildTime() + 30 * 86400;

  void SetUp() override {
    admin.permissions = PERM_ACL_ADMIN;
    mesh::Utils::sha256(channel.secret, CIPHER_KEY_SIZE, reinterpret_cast<const uint8_t*>("#noc"), 4);
    noc.addHandler(rules);
    noc.setClock([](void* clock) { return *static_cast<uint32_t*>(clock); }, &now);
    noc.begin(&fs, publisher.key);
    ASSERT_EQ(run("noc trust " + publisher.hex()).substr(0, 3), "OK ");
  }
  std::string run(const std::string& text) {
    char reply[CLI_REPLY_BUFFER_MAX] = {};
    EXPECT_TRUE(noc.handleCommand(text.c_str(), reply, &admin));
    return reply;
  }
  // Whether the part counts as fresh, which lets it through a pause.
  bool hear(uint32_t revision) {
    const auto data = publisher.part(revision);
    return noc.onGroupData(channel, data.data(), data.size()) != 0;
  }
  bool last(const char* result) { return (run("noc caps last") + " ").find(std::string("last=") + result + " ") != std::string::npos; }
};

TEST_F(NocClock, OnlyPartsNearTheClockApply) {
  EXPECT_FALSE(hear(now - mesh::noc::MaxPartAgeSeconds - 1));
  EXPECT_TRUE(last("tooold"));
  EXPECT_FALSE(hear(now + mesh::noc::MaxPartAheadSeconds + 1));
  EXPECT_TRUE(last("toonew"));
  EXPECT_EQ(rules.applied, 0);
  EXPECT_TRUE(hear(now - mesh::noc::MaxPartAgeSeconds));
  EXPECT_TRUE(last("applied"));
  EXPECT_TRUE(hear(now + mesh::noc::MaxPartAheadSeconds));
  EXPECT_TRUE(last("applied"));
  EXPECT_EQ(rules.applied, 2);
  EXPECT_FALSE(hear(now + mesh::noc::MaxPartAheadSeconds));
  EXPECT_TRUE(last("replay"));
  EXPECT_EQ(rules.applied, 2);
}

// Check 5 of card 10a-9: `noc clockgate strict` is option A, as before the feed time floor.
TEST_F(NocClock, StrictAppliesNothingWithTheClockUnsetAndStillCarriesTheFeed) {
  ASSERT_EQ(run("noc clockgate strict"), "OK");
  const uint32_t revision = now;
  now = 1715770351;   // what a board without a clock chip starts at
  EXPECT_TRUE(hear(revision));
  EXPECT_TRUE(last("noclock"));
  EXPECT_EQ(rules.applied, 0);
  now = revision;
  EXPECT_TRUE(hear(revision));
  EXPECT_EQ(rules.applied, 1);
}

// Card 10a-9: by default an unset clock applies the feed under the feed time floor.
TEST_F(NocClock, AnUnsetClockAppliesTheFeedUnderTheFloor) {
  const uint32_t revision = now;
  now = 1715770351;
  EXPECT_TRUE(hear(revision));
  EXPECT_TRUE(last("applied"));
  EXPECT_EQ(rules.applied, 1);
  EXPECT_FALSE(hear(revision + 601));   // further ahead than uptime + 10 minutes
  EXPECT_TRUE(last("toonew"));
  EXPECT_FALSE(hear(revision - 1));     // behind the floor
  EXPECT_TRUE(last("tooold"));
  EXPECT_EQ(rules.applied, 1);
  // After `time`, the strict check is back: the floor no longer counts.
  now = revision + 3 * 3600;
  EXPECT_FALSE(hear(revision + 1));
  EXPECT_TRUE(last("tooold"));
  EXPECT_TRUE(hear(now));
  EXPECT_EQ(rules.applied, 2);
}

// Check 6 of card 10a-9: `noc caps` says clock=feed only while parts are judged by the floor.
// The other tokens and their order are as before.
TEST_F(NocClock, CapsShowTheFeedClockOnlyWhileProvisional) {
  const std::string head = std::string("NOC schemas=01 chanhash=on spamfeed=unsupported fw=") + NOC_FIRMWARE_VERSION;
  EXPECT_EQ(run("noc caps"), head + " clock=ok");
  const uint32_t set = now;
  now = NocRepeater::buildTime() - 1;
  EXPECT_EQ(run("noc caps"), head + " clock=feed");
  ASSERT_EQ(run("noc clockgate strict"), "OK");
  EXPECT_EQ(run("noc caps"), head + " clock=unset");
  ASSERT_EQ(run("noc clockgate off"), "OK");
  EXPECT_EQ(run("noc caps"), head + " clock=off");
  ASSERT_EQ(run("noc clockgate on"), "OK");
  EXPECT_EQ(run("noc caps"), head + " clock=feed");
  now = set;
  EXPECT_EQ(run("noc caps"), head + " clock=ok");
}

// `noc clockgate strict` is saved after the version 4 record, where v1.0.0 doesn't look, and comes
// back after a restart. Builds from before card 10a-9 read it as on, which was strict in them.
TEST_F(NocClock, StrictIsSavedAndKeptOverARestart) {
  const auto onFile = fs.files["/noc_cfg"];
  ASSERT_EQ(run("noc clockgate strict"), "OK");
  const auto strictFile = fs.files["/noc_cfg"];
  ASSERT_EQ(strictFile.size(), onFile.size() + 3);
  EXPECT_TRUE(std::equal(onFile.begin(), onFile.end(), strictFile.begin()));
  EXPECT_EQ(strictFile[onFile.size() + 1], 2);
  NocRepeater again;
  again.setClock([](void* clock) { return *static_cast<uint32_t*>(clock); }, &now);
  again.begin(&fs, publisher.key);
  EXPECT_TRUE(again.clockGateEnabled());
  now = 1715770351;
  char reply[CLI_REPLY_BUFFER_MAX] = {};
  ASSERT_TRUE(again.handleCommand("noc caps", reply, &admin));
  EXPECT_NE(std::string(reply).find(" clock=unset"), std::string::npos) << reply;
  ASSERT_EQ(run("noc clockgate on"), "OK");
  EXPECT_EQ(fs.files["/noc_cfg"], onFile);
}

TEST_F(NocClock, UntrustEndsTheKeyAndItsRulesEvenIfItCannotBeSaved) {
  ASSERT_TRUE(hear(now));
  fs.fail_write = true;
  EXPECT_EQ(run("noc untrust " + publisher.hex()).substr(0, 15), "Err - NOT SAVED");
  EXPECT_EQ(rules.removed, 1);
  EXPECT_FALSE(hear(now + 1));
  EXPECT_TRUE(last("untrusted"));
  EXPECT_EQ(rules.applied, 1);
}
}  // namespace

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
