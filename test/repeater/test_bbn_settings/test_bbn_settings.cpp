#include <gtest/gtest.h>

#include <Arduino.h>
#include <algorithm>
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

// 0.3.2 and 0.3.3 on every board, and today's head on nRF52.
TEST(BbnSettings, PerFeatureFilesAreReadAndMovedToTheSharedFile) {
  g_mock_millis = 0;
  NativeFS fs;
  fs.files["/batt_cfg"] = FILE_OF(kBattery);
  fs.files["/fleet_cfg"] = FILE_OF(kFleet);
  fs.files["/bot_cfg"] = FILE_OF(kBot);
  fs.files["/ham_cfg"] = FILE_OF(kHam);
  { Node n(fs); expectAll(n); n.save(fs); }
  EXPECT_TRUE(fs.exists("/bbn_fork_cfg"));
  Node again(fs);
  expectAll(again);
}

// Today's head on ESP32. Groups this build doesn't know (BBN's filter 0x8001,
// the clock, and the empty 6 BBN leaves for older builds) are kept for a build that does.
TEST(BbnSettings, TheSharedFileIsReadAndTheOtherGroupsAreKept) {
  g_mock_millis = 0;
  NativeFS fs;
  fs.files["/bbn_fork_cfg"] = FILE_OF(kBbnForkCfg);
  Node n(fs);
  expectAll(n);
  EXPECT_EQ(n.store.unknownsKept(), 3);
  EXPECT_EQ(n.store.unknownsLost(), 0);
  EXPECT_EQ(n.store.featuresBadValues(), 0);

  n.bot.setName("Other");
  n.save(fs);
  Bytes& now = fs.files["/bbn_fork_cfg"];
  // Each unknown group is still there, byte for byte.
  Bytes old = FILE_OF(kBbnForkCfg);
  int seen = 0;
  for (size_t p = 4; p + 6 <= old.size(); ) {
    unsigned id = old[p] | old[p + 1] << 8, len = old[p + 2] | old[p + 3] << 8;
    if (id == FORK_FIELD_CLOCK || id == FORK_FIELD_RADIO2 || id == 0x8001) {
      seen++;
      EXPECT_NE(std::search(now.begin(), now.end(), old.begin() + p, old.begin() + p + 6 + len), now.end()) << id;
    }
    p += 6 + len;
  }
  EXPECT_EQ(seen, 3);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
