// The NOC receiver and the packet filter together, through the real wiring files:
// NocFeature.cpp, NocFilterLink.cpp and FilterFeature.cpp.
#include "NocTestHelpers.h"

#if NOC_HAS_FILTER
#include "FilterFeature.h"
#include "NocRules.h"
#include "FilterTestHelpers.h"
#include "KeyedChannel.h"
#include "../test_packet_filter/RegionMapStub.cpp"

RepeaterFeature& relayProtection();
RepeaterFeature& trafficFeature();
static bool filterFirst = false;
bool withDale = false;   // test_noc_dale.cpp
// Stands in for RepeaterFeatureList.cpp. Its order is checked in ../test_noc.
void addRepeaterFeatures(RepeaterFeatures& features) {
  if (filterFirst) {
    features.add(nocNamesFeature());
    features.add(filterFeature());
  }
  features.add(nocFeature());
  if (withDale) features.add(relayProtection());
  if (!filterFirst) {
    features.add(nocNamesFeature());
    features.add(filterFeature());
  }
  if (withDale) features.add(trafficFeature());
}

namespace {
struct Joined : public NocRig {
  NocSigner publisher{9};
  FilterRules& filter = filterRules();
  explicit Joined(const std::vector<uint8_t>& settings = {}) : NocRig(settings) {
    filter.clearRules();
    filter.setEnabled(true);
    filter.setAdvertRatelimit(0);
    run("filter pause off");
    if (settings.empty()) run("noc trust " + publisher.hex());
  }
  ~Joined() { run("filter pause off"); }
  bool hear(uint32_t revision, const std::vector<uint8_t>& target = AllDropAdverts) {
    auto packet = nocPacket();
    return receive(packet, publisher.part(revision, target));
  }
  bool relaysAdvert() {
    auto advert = nocPacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
    features.beforeReceive(&advert);
    const bool relayed = features.allowForward(&advert);
    features.afterReceive(&advert);
    return relayed;
  }
};

TEST(NocFilterLink, CapsReportSchema01AndItsFields) {
  Joined r;
  const std::string caps = r.run("noc caps");
  EXPECT_EQ(caps.find("NOC schemas=01"), 0u) << caps;
  EXPECT_EQ(r.caps("fields"), "1D");
  EXPECT_EQ(r.caps("fw"), NOC_FIRMWARE_VERSION);
  EXPECT_NE(r.run("noc").find("schemas 1;"), std::string::npos);
  EXPECT_EQ(r.run("noc rules"), "NOC has no active rules");
}

TEST(NocFilterLink, FeedRulesActInTheRepeatersOwnFilterInEitherOrder) {
  for (bool order : {false, true}) {
    filterFirst = order;
    Joined r;
    EXPECT_TRUE(r.relaysAdvert());
    EXPECT_TRUE(r.hear(r.mesh.clock.now));
    EXPECT_EQ(r.caps("last"), "applied");
    EXPECT_FALSE(r.relaysAdvert());
    EXPECT_NE(r.run("noc rules").find("1/1 schema=01 id=13 drops=1"), std::string::npos) << r.run("noc rules");
    EXPECT_EQ(r.run("filter list"), "no rules");   // the owner's own table is untouched
    EXPECT_EQ(r.run("noc untrust " + r.publisher.hex()), "OK");
    EXPECT_TRUE(r.relaysAdvert());
  }
  filterFirst = false;
}

TEST(NocFilterLink, AFreshPartPassesThePauseAndNothingElseDoes) {
  Joined r;
  const uint32_t now = r.mesh.clock.now;
  ASSERT_EQ(r.run("filter pause on"), "OK - forwarding pause on");
  auto chat = nocPacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  EXPECT_FALSE(r.features.allowForward(&chat));
  EXPECT_TRUE(r.hear(now));
  EXPECT_FALSE(r.hear(now));                                         // a replay
  EXPECT_EQ(r.caps("last"), "replay");
  EXPECT_FALSE(r.hear(now - mesh::noc::MaxPartAgeSeconds - 1));      // too old
  EXPECT_FALSE(r.hear(now + mesh::noc::MaxPartAheadSeconds + 1));    // too new
  auto stranger = nocPacket();
  EXPECT_FALSE(r.receive(stranger, NocSigner(10).part(now + 1)));    // not trusted
  EXPECT_TRUE(r.hear(now + 1, {3, 1, 0xC3, 0xB2, 0xA1, 0x13}));      // for another node: carried
  EXPECT_EQ(r.caps("last"), "notarget");
}

TEST(NocFilterLink, ThePauseExemptionEndsWithThePacket) {
  Joined r;
  r.run("filter pause on");
  auto part = nocPacket();
  auto data = r.publisher.part(r.mesh.clock.now);
  auto other = nocPacket();
  // Cleared after a packet. The pool reuses packet objects, so the address may come back.
  r.features.beforeReceive(&part);
  r.features.onGroupData(&part, PAYLOAD_TYPE_GRP_DATA, r.channel, data.data(), data.size());
  EXPECT_TRUE(r.features.allowForward(&part));
  EXPECT_FALSE(r.features.allowForward(&other));
  r.features.afterReceive(&part);
  EXPECT_FALSE(r.features.allowForward(&part));
  // And before one.
  data = r.publisher.part(r.mesh.clock.now + 1);
  r.features.onGroupData(&part, PAYLOAD_TYPE_GRP_DATA, r.channel, data.data(), data.size());
  EXPECT_TRUE(r.features.allowForward(&part));
  r.features.beforeReceive(&part);
  EXPECT_FALSE(r.features.allowForward(&part));
  r.features.afterReceive(&part);
}

TEST(NocFilterLink, WithTheClockUnsetTheFeedPassesThePauseAndAppliesNothing) {
  Joined r;
  const uint32_t revision = r.mesh.clock.now;
  r.mesh.clock.now = 1715770351;
  r.run("filter pause on");
  EXPECT_TRUE(r.hear(revision));
  EXPECT_EQ(r.caps("last"), "noclock");
  EXPECT_EQ(r.run("noc rules"), "NOC has no active rules");
}

TEST(NocFilterLink, TheNocKeyComesFirstWhetherPausedOrNot) {
  Joined r;
  // Another channel with the NOC channel's tag byte.
  char spec[65];
  uint8_t secret[32], length, tag;
  bool found_key = false;
  for (unsigned i = 1; i < 0x10000 && !found_key; ++i) {
    snprintf(spec, sizeof(spec), "%04x%028x", i, 1u);
    ASSERT_TRUE(parseChannelSpec(spec, secret, &length, &tag));
    found_key = tag == r.channel.hash[0];
  }
  ASSERT_TRUE(found_key);
  ASSERT_EQ(r.run(std::string("filter chan add same ") + spec).substr(0, 2), "OK");
  for (const char* pause : {"filter pause off", "filter pause on"}) {
    r.run(pause);
    mesh::GroupChannel found[4];
    ASSERT_EQ(r.channelsFor(found), 2) << pause;
    EXPECT_EQ(memcmp(found[0].secret, r.channel.secret, 32), 0) << pause;
    EXPECT_EQ(memcmp(found[1].secret, secret, 32), 0) << pause;
  }
  EXPECT_EQ(r.run("filter chan del same").substr(0, 2), "OK");
}

TEST(NocFilterLink, ChanhashReachesTheCoreAtStartAndFromTheCommand) {
  auto settings = v100Settings(NocSigner(9).key);
  settings.resize(436);
  settings[419] = 0;   // v1.0.0's default: off
  uint8_t check[8];
  mesh::Utils::sha256(check, sizeof(check), settings.data(), settings.size());
  settings.insert(settings.end(), check, check + sizeof(check));
  Joined r(settings);
  const NocRules& core = *static_cast<NocRules*>(nocFilterAttach());   // the core keeps and applies it
  EXPECT_FALSE(core.channelHashEnabled());
  EXPECT_EQ(r.run("noc chanhash on"), "OK");
  EXPECT_TRUE(core.channelHashEnabled());
  EXPECT_EQ(r.run("noc chanhash off"), "OK");
  EXPECT_FALSE(core.channelHashEnabled());
  EXPECT_EQ(r.run("noc reset"), "OK");
  EXPECT_TRUE(core.channelHashEnabled());
}

TEST(NocFilterLink, TheOwnersRulesStillApplyToTheFeed) {
  Joined r;
  ASSERT_EQ(r.run("filter add type=data").substr(0, 2), "OK");
  EXPECT_FALSE(r.hear(r.mesh.clock.now));     // not relayed, although it is fresh
  EXPECT_EQ(r.caps("last"), "applied");       // the rules in it still arrived
}
}  // namespace

#else

// Skipped, not passed: these tests need the packet filter, which this branch doesn't have.
TEST(NocFilterLink, NeedsThePacketFilter) { GTEST_SKIP() << "this branch has no packet filter"; }
void addRepeaterFeatures(RepeaterFeatures& features) { features.add(nocFeature()); }

#endif

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
