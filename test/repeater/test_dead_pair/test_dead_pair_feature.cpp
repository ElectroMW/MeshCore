// The dead-pair feature's commands and wiring. native_dead_pair runs this with
// a stand-in for the packet filter. native_dead_pair_filter runs it with the
// real one, and does nothing in a branch that doesn't have it.
#include <gtest/gtest.h>

#ifndef DEAD_PAIR_WITH_FILTER
  #define HAVE_FILTER 1
#elif __has_include("FilterFeature.h")
  #define HAVE_FILTER 1
#else
  #define HAVE_FILTER 0
#endif

#if HAVE_FILTER
#include "FakeMesh.h"
#ifdef DEAD_PAIR_WITH_FILTER
  #include "FilterFeature.h"
#else
  #include "FakeFilter.h"
#endif
#include "CliUtil.h"
#include <string>

RepeaterFeature& deadPairFeature();

static const uint32_t MIN = 60000;

void addRepeaterFeatures(RepeaterFeatures& features) {
  features.add(deadPairFeature());
#ifdef DEAD_PAIR_WITH_FILTER
  features.add(filterFeature());
#endif
}

// One node for the whole file, as in the repeater: features are singletons.
struct Repeater {
  MyMesh mesh;
  NativeFS fs;
  RepeaterFeatures features;
  Repeater() { features.begin(mesh, &fs); }
};
static Repeater& node() { static Repeater r; return r; }

static std::string cmd(const char* text) {
  char in[160], out[CLI_REPLY_MAX] = "";
  strncpy(in, text, sizeof(in) - 1);
  in[sizeof(in) - 1] = 0;
  return node().features.handleCommand(0, in, out, nullptr, nullptr) ? out : "(not handled)";
}

static mesh::Packet packet(uint8_t type, uint8_t dst, uint8_t src) {
  mesh::Packet p;
  p.header = ROUTE_TYPE_FLOOD | (type << PH_TYPE_SHIFT);
  p.setPathHashSizeAndCount(1, 0);
  p.payload[0] = dst;
  p.payload[1] = src;
  p.payload_len = 20;
  return p;
}

// Receives a packet and says whether it's relayed.
static bool relayed(mesh::Packet& p) {
  auto& f = node().features;
  f.beforeReceive(&p);
  bool yes = f.allowForward(&p) && f.confirmForward(&p);
  f.afterReceive(&p);
  return yes;
}

class DeadPairFeatureTest : public ::testing::Test {
protected:
  void SetUp() override {
    node();
    g_mock_millis += 8u * 24 * 60 * MIN;   // later than anything the last test did
    filterRules().setEnabled(true);
    cmd("filter deadpair on");
    cmd("filter deadpair clear");
  }
  // Eight unanswered requests over two hours. The next one goes through as the
  // hourly probe, and the pair is dead.
  void killPair() {
    auto req = packet(PAYLOAD_TYPE_REQ, 0x80, 0xB1);
    for (int i = 0; i < 9; i++) {
      EXPECT_TRUE(relayed(req)) << i;
      g_mock_millis += (i == 7 ? 60 : 15) * MIN;
    }
  }
};

TEST_F(DeadPairFeatureTest, StopsRequestsOfADeadPairAndCountsTheAirtime) {
  killPair();
  auto req = packet(PAYLOAD_TYPE_REQ, 0x80, 0xB1);
  auto other = packet(PAYLOAD_TYPE_REQ, 0x81, 0xB1);
  uint64_t saved = filterRules().getAirSavedMs();
  EXPECT_FALSE(relayed(req));
  EXPECT_EQ(filterRules().getAirSavedMs() - saved, 250u);
  EXPECT_TRUE(relayed(other));
  EXPECT_EQ(cmd("filter deadpair"),
            "on; pairs 2/128; dead 1; refused req 1 anon 0; probes 1; timed out 0");
}

TEST_F(DeadPairFeatureTest, AReplyBringsThePairBack) {
  killPair();
  auto req = packet(PAYLOAD_TYPE_REQ, 0x80, 0xB1);
  auto reply = packet(PAYLOAD_TYPE_RESPONSE, 0xB1, 0x80);
  ASSERT_FALSE(relayed(req));
  relayed(reply);
  EXPECT_TRUE(relayed(req));
}

TEST_F(DeadPairFeatureTest, RequestsToThisNodeAreNeverStopped) {
  auto req = packet(PAYLOAD_TYPE_REQ, 0x42, 0xB1);
  for (int i = 0; i < 20; i++) { EXPECT_TRUE(relayed(req)); g_mock_millis += 15 * MIN; }
}

TEST_F(DeadPairFeatureTest, OffLearnsAndStopsNothing) {
  for (int filter_off = 0; filter_off < 2; filter_off++) {
    if (filter_off) { cmd("filter deadpair on"); filterRules().setEnabled(false); }
    else EXPECT_EQ(cmd("filter deadpair off"), "OK - deadpair off");
    auto req = packet(PAYLOAD_TYPE_REQ, 0x80, 0xB1);
    for (int i = 0; i < 20; i++) { EXPECT_TRUE(relayed(req)); g_mock_millis += 15 * MIN; }
    EXPECT_NE(cmd("filter deadpair status").find("; pairs 0/128;"), std::string::npos);
  }
}

TEST_F(DeadPairFeatureTest, Commands) {
  EXPECT_EQ(cmd("filter deadpair on"), "OK - deadpair on");
  EXPECT_EQ(cmd("filter deadpair clear"), "OK - deadpair cleared");
  for (const char* bad : { "filter deadpair bad", "filter deadpair clear junk", "filter deadpair on x",
                           "filter deadpair status x" })
    EXPECT_EQ(cmd(bad), "Err - usage") << bad;
}

TEST_F(DeadPairFeatureTest, StatsResetKeepsThePairsAndIsLeftForTheFilterToAnswer) {
  killPair();
  EXPECT_NE(cmd("filter stats reset"), "Err - usage");
  EXPECT_EQ(cmd("filter deadpair"),
            "on; pairs 1/128; dead 1; refused req 0 anon 0; probes 0; timed out 0");
}

// A flood packet can wait while others arrive: each keeps its own reading.
TEST_F(DeadPairFeatureTest, EachPacketKeepsTheSignalStrengthItArrivedWith) {
#ifdef DEAD_PAIR_WITH_FILTER
  ASSERT_EQ(cmd("filter add type=req rssi=[*,-70]").substr(0, 2), "OK");
#else
  filterRules().needs_rssi = true;
#endif
  auto weak = packet(PAYLOAD_TYPE_REQ, 0x10, 0x11), strong = packet(PAYLOAD_TYPE_REQ, 0x12, 0x13);
  auto& f = node().features;
  f.onHeardRaw(5, -90.4f, nullptr, 0);
  f.onHeard(&weak, 22);
  f.onHeardRaw(5, -40, nullptr, 0);
  f.onHeard(&strong, 22);
#ifdef DEAD_PAIR_WITH_FILTER
  EXPECT_TRUE(relayed(strong));
  EXPECT_FALSE(relayed(weak));
  EXPECT_TRUE(relayed(weak));    // done with: its reading is forgotten
  EXPECT_EQ(cmd("filter get 0").find("unsupported"), std::string::npos);
  cmd("filter del 0");
#else
  int16_t dbm = 0;
  ASSERT_TRUE(filterRules().rssi(&weak, dbm));
  EXPECT_EQ(dbm, -90);
  relayed(weak);
  EXPECT_FALSE(filterRules().rssi(&weak, dbm));
  EXPECT_TRUE(filterRules().rssi(&strong, dbm));
  EXPECT_EQ(dbm, -40);
#endif
}

#ifdef DEAD_PAIR_WITH_FILTER
TEST_F(DeadPairFeatureTest, TheSwitchIsSavedWithTheFilter) {
  auto& n = node();
  cmd("filter deadpair on");
  n.features.loop(&n.fs);
  g_mock_millis += 10000;
  n.features.loop(&n.fs);
  FilterRules other;
  ForkConfig store;
  store.addFeature(FORK_FIELD_FILTER, other);
  store.begin(&n.fs);
  EXPECT_TRUE(other.deadPairEnabled());
}
#endif

#else
#include "RepeaterFeatures.h"
void addRepeaterFeatures(RepeaterFeatures&) { }
TEST(DeadPairWithFilter, ThisBranchHasNoFilter) { }
#endif   // HAVE_FILTER

#ifdef DEAD_PAIR_WITH_FILTER   // the other build has it in test_dead_pair.cpp
int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
#endif
