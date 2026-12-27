#include <gtest/gtest.h>

#include <Arduino.h>
#include <vector>
#include "BatteryGate.h"
#include "ChatBot.h"
#include "FleetManager.h"
#include "ForkConfig.h"
#include "HamMode.h"
#include "bbn_files.h"

typedef std::vector<uint8_t> Bytes;
#define FILE_OF(a) Bytes(a, a + sizeof(a))

struct Node {
  BatteryGate battery;
  FleetManager fleet;
  ChatBot bot;
  HamMode ham;
  ForkConfig store;
  explicit Node(NativeFS& fs) {
    store.addFeature(FORK_FIELD_BATTERY, battery);
    store.addFeature(FORK_FIELD_FLEET, fleet);
    store.addFeature(FORK_FIELD_BOT, bot);
    store.addFeature(FORK_FIELD_HAM, ham);
    store.begin(&fs);
  }
  void save(NativeFS& fs) {
    store.loop(&fs);
    g_mock_millis += LAZY_SAVE_DELAY_MS + 1;
    store.loop(&fs);
  }
};

static void expectAll(Node& n) {
  EXPECT_TRUE(n.battery.isEnabled());
  EXPECT_EQ(n.battery.getSuspendMilliVolts(), 3300);
  EXPECT_EQ(n.battery.getResumeMilliVolts(), 3500);

  EXPECT_TRUE(n.fleet.isEnabled());
  ASSERT_TRUE(n.fleet.hasChannel());
  for (int i = 0; i < 32; i++) EXPECT_EQ(n.fleet.getChanSecret()[i], i < 16 ? i : 0);
  EXPECT_EQ(n.fleet.getReplyWindowMs(), 30000u);
  char reply[CLI_REPLY_MAX];
  fleetCLI(n.fleet, "tag list", reply);
  EXPECT_STREQ(reply, "tags: roof north");

  EXPECT_TRUE(n.bot.isEnabled());
  EXPECT_STREQ(n.bot.getName(), "Rover");
  ChatBot same;
  same.setChannel("#bottest");
  EXPECT_EQ(n.bot.getChanHash(), same.getChanHash());

  EXPECT_TRUE(n.ham.isEnabled());
  EXPECT_STREQ(n.ham.getCallsign(), "N0CALL");
  EXPECT_EQ(n.ham.getHamDbm(), 27);
  ASSERT_EQ(n.ham.getTagCount(), 1);
  EXPECT_STREQ(n.ham.getTag(0), "#hams");
}

TEST(BbnSettings, PerFeatureFilesAreReadAndMovedToTheSharedFile) {
  g_mock_millis = 0;
  NativeFS fs;
  fs.files["/batt_cfg"] = FILE_OF(kBattery);
  fs.files["/fleet_cfg"] = FILE_OF(kFleet);
  fs.files["/bot_cfg"] = FILE_OF(kBot);
  fs.files["/ham_cfg"] = FILE_OF(kHam);
  { Node n(fs); expectAll(n); n.save(fs); }
  EXPECT_TRUE(fs.exists(FORK_CFG_FILE));
  Node again(fs);
  expectAll(again);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
