// Fleet management as the repeater sees it: a job in, its commands run in turn,
// an answer out, and settings from older firmware.

#include <gtest/gtest.h>
#include "FakeMesh.h"
#include "FleetFeature.h"
#include "BuildEpoch.h"
#include "FleetManager.h"
#include "ForkConfig.h"

RepeaterFeature& fleetFeature();
#define KEY "00112233445566778899aabbccddeeff"

struct FleetFeatureTest : public ::testing::Test {
  NativeFS fs;
  ForkConfig store;
  MyMesh mesh;
  RepeaterFeature& fleet = fleetFeature();
  mesh::GroupChannel chan;
  mesh::Packet packet;
  char reply[160];

  void SetUp() override {
    g_mock_millis = 1000;
    fleet.setup(mesh, store);
    store.begin(&fs);
    fleet.begin(&fs);
  }
  const char* run(const char* command) {
    char buf[160];
    strcpy(buf, command);
    strcpy(reply, "(not ours)");
    fleet.handleCommand(0, buf, reply, nullptr, nullptr);
    return reply;
  }
  void turnOn() {
    run("fleet forget all");
    run("fleet chan set " KEY);
    run("fleet on");
    memset(&chan, 0, sizeof(chan));
    chan.hash[0] = fleetManager().getChanHash();
    memcpy(chan.secret, fleetManager().getChanSecret(), 32);
    g_mock_millis += 3000;
    fleet.loop(&fs);
  }
  void deliver(const std::string& text, uint32_t ts) {
    uint8_t data[MAX_PACKET_PAYLOAD] = { 0 };
    memcpy(data, &ts, 4);
    const std::string body = "sam: " + text;
    memcpy(data + 5, body.c_str(), body.size());
    packet.header = PAYLOAD_TYPE_GRP_TXT << PH_TYPE_SHIFT;
    packet.payload_len = 20;
    packet.payload[0] = chan.hash[0];
    memcpy(packet.payload + 1, data, 19);
    fleet.onGroupData(&packet, PAYLOAD_TYPE_GRP_TXT, chan, data, 5 + body.size());
  }
  void passes(int n) { for (int i = 0; i < n; i++) fleet.loop(&fs); }
  // The manager is shared between tests: let what an earlier one left finish.
  void settle() {
    run("fleet off");   // cancels anything queued
    for (int i = 0; i < 12; i++) {
      g_mock_millis += 30000;
      passes(1);
    }
  }
};

TEST_F(FleetFeatureTest, OffUntilTheOwnerTurnsItOn) {
  mesh::GroupChannel found[4];
  uint8_t hash = 0;
  EXPECT_EQ(fleet.addChannels(&hash, found, 4, 2), 2);
  EXPECT_EQ(std::string(run("fleet")).substr(0, 16), "off, chan -, tag");
  EXPECT_STREQ(run("fleets"), "(not ours)");
}

TEST_F(FleetFeatureTest, RunsAJobOnceItsDateIsSaved) {
  turnOn();
  deliver("!id j1\n!ack\nset a\nget b", mesh.rtc.now);
  passes(5);
  EXPECT_TRUE(mesh.ran.empty());
  EXPECT_FALSE(fs.exists("/fleet_seen"));
  g_mock_millis += 3000;
  passes(2);
  EXPECT_TRUE(fs.exists("/fleet_seen"));
  EXPECT_EQ(mesh.ran, (std::vector<std::string>{"set a", "get b"}));
  EXPECT_EQ(mesh.sent, (std::vector<std::string>{"hill: j1\nran 2 ok"}));
}

TEST_F(FleetFeatureTest, TheBoardStaysAwakeWhileAJobOrReplyIsWaiting) {
  settle();
  turnOn();
  EXPECT_FALSE(fleet.needsAwake());
  deliver("!id w1\n!ack\nset a", mesh.rtc.now);
  EXPECT_TRUE(fleet.needsAwake());          // a job is queued
  g_mock_millis += 3000;
  passes(2);
  ASSERT_EQ(mesh.sent.size(), 1u);
  if (FLEET_ACK_RETRY) EXPECT_TRUE(fleet.needsAwake());   // sent, waiting to be heard repeated
  for (int i = 0; i < 12 && fleet.needsAwake(); i++) {
    g_mock_millis += 30000;
    passes(1);
  }
  EXPECT_FALSE(fleet.needsAwake());         // nothing left to wait for
  deliver("!id w2\nset a", mesh.rtc.now + 1);
  g_mock_millis += 3000;
  passes(2);
  EXPECT_FALSE(fleet.needsAwake());         // a job without a reply is done once it has run
}

// The clock can't be used to judge a job's date until it's later than this
// firmware's build.
TEST_F(FleetFeatureTest, AClockBeforeTheBuildJudgesNothing) {
  turnOn();
  const uint32_t built = meshclock::buildEpoch();
  const uint32_t year = 86400UL * 365;
  mesh.rtc.now = built - 1000;
  deliver("!id c1\nset a", built + year);
  EXPECT_EQ(fleetManager().getJobFloor(), built + year);   // the floor, as before
  EXPECT_EQ(fleetManager().getJobAhead(), 0u);
  mesh.rtc.now = built + 1000;                              // set
  deliver("!id c2\nset a", built + 1000 + year);
  EXPECT_EQ(fleetManager().getJobAhead(), built + 1000 + year);
}

TEST_F(FleetFeatureTest, TheFloorIsWrittenBeforeARebootJobRestartsTheNode) {
  settle();
  turnOn();
  deliver("!id rb\nreboot", mesh.rtc.now);
  EXPECT_FALSE(fs.exists("/fleet_seen"));   // still waiting for its few seconds
  fleet.beforeReboot(&fs);
  EXPECT_TRUE(fs.exists("/fleet_seen"));
  settle();
}

TEST_F(FleetFeatureTest, AFullQueueDoesNotWait) {
  turnOn();
  deliver("!id q1\nset a", mesh.rtc.now);
  deliver("!id q2\nset b", mesh.rtc.now + 1);
  passes(2);
  deliver("!id q3\nset c", mesh.rtc.now + 2);
  EXPECT_EQ(mesh.ran, (std::vector<std::string>{"set a", "set b"}));
  g_mock_millis += 3000;
  passes(1);
  EXPECT_EQ(mesh.ran.size(), 3u);
}

TEST_F(FleetFeatureTest, AnswersOnTheScopeTheJobCameInOn) {
  turnOn();
  mesh.scope.scope = mesh::REPLY_SCOPE_REQUEST;
  mesh.scope.key[0] = 7;
  deliver("!id s1\n!ack\nset a", mesh.rtc.now);
  mesh.scope = defaultReplyScope();   // another packet has come in since
  g_mock_millis += 3000;
  passes(2);
  ASSERT_EQ(mesh.sent_on.size(), 1u);
  EXPECT_EQ(mesh.sent_on[0].scope, mesh::REPLY_SCOPE_REQUEST);
  EXPECT_EQ(mesh.sent_on[0].key[0], 7);
}

TEST_F(FleetFeatureTest, OnlyAProvenFleetPacketIsProtected) {
  turnOn();
  deliver("!id p1\nset a", mesh.rtc.now);
  EXPECT_TRUE(fleet.protectsRelay(&packet));
  packet.payload[5] ^= 1;   // same channel tag, not the packet that was checked
  EXPECT_FALSE(fleet.protectsRelay(&packet));
}

TEST_F(FleetFeatureTest, SettingsSurviveARestart) {
  turnOn();
  run("fleet tag add roof");
  store.loop(&fs);
  g_mock_millis += 3000;
  store.loop(&fs);
  run("fleet off");
  run("fleet tag clear");
  store.begin(&fs);
  EXPECT_STREQ(run("fleet tag list"), "tags: roof");
  EXPECT_TRUE(fleetManager().isEnabled());
}

// A /fleet_cfg as BBN Brew 0.3.2 and 0.3.3 write it:
// their save() is still in FleetManager.cpp, unchanged.
TEST_F(FleetFeatureTest, ReadsTheOldSettingsFileOnce) {
  NativeFS old;
  FleetManager writer;
  writer.setChannel(KEY);
  writer.addTag("roof");
  writer.setReplyWindowMs(30000);
  writer.setEnabled(true);
  ASSERT_TRUE(writer.save(&old));
  ASSERT_EQ(old.files["/fleet_cfg"].size(), 182u);

  store.begin(&old);
  EXPECT_FALSE(old.exists("/fleet_cfg"));
  store.begin(&old);   // from the shared file from then on
  EXPECT_TRUE(fleetManager().isEnabled());
  EXPECT_EQ(memcmp(fleetManager().getChanSecret(), writer.getChanSecret(), 32), 0);
  EXPECT_STREQ(run("fleet tag list"), "tags: roof");
  EXPECT_STREQ(run("fleet reply"), "reply window 30s");
}
