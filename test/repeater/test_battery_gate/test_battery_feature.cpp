// The battery gate as the repeater sees it: relays stopped, exempt ones not,
// readings that can't be right, and settings from older firmware.

#include <gtest/gtest.h>
#include <string>
#include <vector>
#include "FakeMesh.h"
#include "BatteryFeature.h"
#include "ForkConfig.h"

FakeBoard board;
RepeaterFeature& batteryFeature();

static std::vector<std::string> g_alerts;
static bool isExempt(const mesh::Packet* p) { return p->payload_len == 1; }

struct BatteryFeatureTest : public ::testing::Test {
  NativeFS fs;
  ForkConfig store;
  MyMesh mesh;
  RepeaterFeature& battery = batteryFeature();
  mesh::Packet packet, fleet_packet;
  char reply[160];

  void SetUp() override {
    g_mock_millis = 1000;
    g_alerts.clear();
    board.mV = 4200;
    packet.payload_len = 9;
    fleet_packet.payload_len = 1;
    setBatteryExemption(NULL);
    setBatteryAlert(NULL);
    battery.setup(mesh, store);
  }
  void start() { store.begin(&fs); }
  const char* run(const char* command) {
    char buf[160];
    strcpy(buf, command);
    strcpy(reply, "(not ours)");
    battery.handleCommand(0, buf, reply, nullptr, nullptr);
    return reply;
  }
  void readings(int n) {
    for (int i = 0; i < n; i++) { battery.beforeLoop(&fs); g_mock_millis += 30000; }
  }
  bool judgesGroupData() {
    mesh::GroupChannel ch;
    uint8_t data[1];
    return battery.onGroupData(&packet, 0, ch, data, 1);
  }
};

TEST_F(BatteryFeatureTest, OffUntilTheOwnerSetsIt) {
  start();
  board.mV = 1500;
  readings(10);
  EXPECT_TRUE(battery.allowForward(&packet));
  EXPECT_STREQ(run("battery"), "batt 1500mV; gate off; drops 0");
  EXPECT_STREQ(run("batteryx"), "(not ours)");
}

TEST_F(BatteryFeatureTest, StopsRelayingWhenLowAndStartsAgain) {
  start();
  EXPECT_STREQ(run("battery 3400"), "OK - gate on; suspend <3400mV; resume >=3600mV");
  board.mV = 3300;
  readings(2);
  EXPECT_TRUE(battery.allowForward(&packet));
  readings(1);
  EXPECT_FALSE(battery.allowForward(&packet));
  EXPECT_FALSE(judgesGroupData());
  EXPECT_STREQ(run("battery"), "batt 3300mV; gate on; SUSPENDED; suspend <3400mV; resume >=3600mV; drops 1");
  board.mV = 3700;
  readings(3);
  EXPECT_TRUE(battery.allowForward(&packet));
  EXPECT_TRUE(judgesGroupData());
}

TEST_F(BatteryFeatureTest, ExemptRelaysStillGoAndAlertsAreSentOnce) {
  start();
  setBatteryExemption(isExempt);
  setBatteryAlert([](bool suspended, uint16_t mV) { g_alerts.push_back((suspended ? "low " : "ok ") + std::to_string(mV)); });
  run("battery 3400");
  board.mV = 3300;
  readings(6);
  EXPECT_TRUE(battery.allowForward(&fleet_packet));
  EXPECT_FALSE(battery.allowForward(&packet));
  board.mV = 3700;
  readings(6);
  EXPECT_EQ(g_alerts, (std::vector<std::string>{"low 3300", "ok 3700"}));
}

// Boards without battery sense answer 0. That used to switch relaying off for good.
TEST_F(BatteryFeatureTest, ABoardWithNoBatterySenseKeepsRelaying) {
  start();
  run("battery 3400");
  for (uint16_t mV : {0, 1, 999}) {
    board.mV = mV;
    readings(10);
    EXPECT_TRUE(battery.allowForward(&packet)) << mV;
  }
  EXPECT_NE(strstr(run("battery"), "no battery reading, gate can't act"), nullptr) << reply;
}

TEST_F(BatteryFeatureTest, LosingTheReadingEndsASuspension) {
  start();
  run("battery 3400");
  board.mV = 3300;
  readings(3);
  ASSERT_FALSE(battery.allowForward(&packet));
  board.mV = 0;
  readings(2);
  EXPECT_FALSE(battery.allowForward(&packet));   // one bad reading isn't enough
  readings(1);
  EXPECT_TRUE(battery.allowForward(&packet));
}

TEST_F(BatteryFeatureTest, OneWrongReadingDoesNothing) {
  start();
  run("battery 3400");
  readings(1);
  board.mV = 1200;
  readings(2);
  board.mV = 4000;
  readings(1);
  board.mV = 1200;
  readings(2);
  EXPECT_TRUE(battery.allowForward(&packet));
}

TEST_F(BatteryFeatureTest, RefusesThresholdsOutOfRange) {
  start();
  EXPECT_STREQ(run("battery 0"), "Err - millivolts must be 1..10000");
  EXPECT_STREQ(run("battery 70000"), "Err - millivolts must be 1..10000");
  EXPECT_STREQ(run("battery 3600 3400"), "Err - resume must be greater than suspend");
  EXPECT_STREQ(run("battery -5"), "Err - usage: battery | battery off | battery <suspend-mV> [resume-mV]");
  readings(5);
  EXPECT_TRUE(battery.allowForward(&packet));
}

// The six bytes BBN Brew 0.3.2 and 0.3.3 save, and today's head on nRF52.
TEST_F(BatteryFeatureTest, ReadsTheOldSettingsFileOnce) {
  fs.files["/batt_cfg"] = {1, 1, 0x48, 0x0D, 0x10, 0x0E};   // on, 3400, 3600
  start();
  EXPECT_STREQ(run("battery"), "batt 4200mV; gate on; forwarding; suspend <3400mV; resume >=3600mV; drops 0");
  EXPECT_FALSE(fs.exists("/batt_cfg"));
  store.begin(&fs);   // and from the shared file from then on
  EXPECT_STREQ(run("battery"), "batt 4200mV; gate on; forwarding; suspend <3400mV; resume >=3600mV; drops 0");
}
