#include <gtest/gtest.h>

#include "BatteryGate.h"
#include "ChatBot.h"
#include "FleetManager.h"
#include "ForkConfig.h"
#include "HamMode.h"
#include "MeshClockSync.h"
#include "PacketFilter.h"
#include "Radio2.h"

namespace {
class FakeRadio : public Radio2Device {
public:
  bool retune(float, float, uint8_t, uint8_t, bool) override { return true; }
  bool hasCompletedReceive() const override { return false; }
  bool isReceiveInProgress() override { return false; }
  bool isInRecvMode() const override { return true; }
  int getNoiseFloor() const override { return -120; }
  float captureCostSymbols() const override { return 0; }
};

struct Features {
  FilterRules filter;
  BatteryGate battery;
  FleetManager fleet;
  ChatBot bot;
  MeshClockSync clock;
  FakeRadio device;
  Radio2 radio{device};
  HamMode ham;
};

class ForkConfigTest : public testing::Test {
protected:
  FILESYSTEM fs;
  Features legacy;
  Features current;
  ForkConfig config{current.filter, current.battery, current.fleet, current.bot,
                    current.clock, current.radio, current.ham};

  void SetUp() override { g_mock_millis = 0; }

  void tick(uint32_t elapsed = 1000) {
    g_mock_millis += elapsed;
    config.loop(&fs);
  }

  void exportAll(bool dev8 = false) {
    ASSERT_EQ(config.startLegacyExport(&fs, dev8), nullptr);
    for (int step = 0; step < 9; ++step) tick();
    ASSERT_STREQ(config.legacyExportStatus(), "OK - legacy config verified");
  }

  void configureLegacy() {
    legacy.filter.begin(&fs);
    char reply[192];
    filterCLI(legacy.filter, "add type=advert action=drop", reply, nullptr);
    ASSERT_EQ(legacy.filter.getNumRules(), 1);
    ASSERT_TRUE(legacy.filter.save(&fs));
    ASSERT_TRUE(legacy.battery.setThresholds(3300, 3500));
    legacy.battery.setEnabled(true);
    ASSERT_TRUE(legacy.battery.save(&fs));
    ASSERT_TRUE(legacy.fleet.addTag("bench"));
    legacy.fleet.setReplyWindowMs(1300);
    ASSERT_TRUE(legacy.fleet.save(&fs));
    legacy.bot.setName("BenchBot");
    ASSERT_TRUE(legacy.bot.save(&fs));
    legacy.clock.setEnabled(true);
    ASSERT_TRUE(legacy.clock.setSlots(8, 5));
    legacy.clock.loop(&fs);
    g_mock_millis += LAZY_SAVE_DELAY_MS;
    legacy.clock.loop(&fs);
    legacy.radio.setPrimary(869.618, 62.5, 8, 5);
    ASSERT_EQ(legacy.radio.setPreset(868.2, 62.5, 8, 5), RADIO2_SET_OK);
    ASSERT_TRUE(legacy.radio.save(&fs));
    legacy.ham.setCallsign("BENCH");
    ASSERT_TRUE(legacy.ham.save(&fs));
  }

  static void expectSettings(const Features& f) {
    EXPECT_EQ(f.filter.getNumRules(), 1);
    EXPECT_EQ(f.filter.getNumChannels(), 1);
    EXPECT_EQ(f.battery.getSuspendMilliVolts(), 3300);
    EXPECT_TRUE(f.battery.isEnabled());
    EXPECT_EQ(f.fleet.getReplyWindowMs(), 1300u);
    EXPECT_STREQ(f.bot.getName(), "BenchBot");
    EXPECT_TRUE(f.clock.isEnabled());
    EXPECT_FLOAT_EQ(f.radio.getSecondaryProfile().freq, 868.2);
    EXPECT_STREQ(f.ham.getCallsign(), "BENCH");
  }
};

TEST_F(ForkConfigTest, MigratesExistingFilesAndReadsConsolidatedSettings) {
  configureLegacy();
  fs.files["/prefs.json"] = {1, 2, 3};
  fs.files["/id"] = {4, 5, 6};
  const auto before = fs.files;
  config.begin(&fs);
  ASSERT_TRUE(config.loaded());
  expectSettings(current);
  for (const auto& entry : before) EXPECT_EQ(fs.files.at(entry.first), entry.second);

  Features rebooted;
  ForkConfig reopened{rebooted.filter, rebooted.battery, rebooted.fleet,
                      rebooted.bot, rebooted.clock, rebooted.radio, rebooted.ham};
  reopened.begin(&fs);
  ASSERT_TRUE(reopened.loaded());
  expectSettings(rebooted);
}

TEST_F(ForkConfigTest, ExportIsPacedAndReimportsEditsMadeOnOlderFirmware) {
  configureLegacy();
  config.begin(&fs);
  current.bot.setName("Updated");
  ASSERT_EQ(config.startLegacyExport(&fs), nullptr);
  const auto before = fs.files;
  tick(999);
  EXPECT_EQ(fs.files, before);
  tick(1);
  EXPECT_STREQ(config.legacyExportStatus(), "Legacy export in progress");
  EXPECT_EQ(fs.files["/bot_cfg"], before.at("/bot_cfg"));
  for (int step = 0; step < 8; ++step) tick();
  ASSERT_STREQ(config.legacyExportStatus(), "OK - legacy config verified");
  ASSERT_TRUE(fs.exists(FORK_CFG_IMPORT_FILE));
  // The old firmware uses the stand-alone bot file as usual.
  legacy.bot.begin(&fs, nullptr, nullptr, nullptr);
  ASSERT_STREQ(legacy.bot.getName(), "Updated");
  legacy.bot.setName("Edited on old");
  ASSERT_TRUE(legacy.bot.save(&fs));

  Features rebooted;
  ForkConfig reopened{rebooted.filter, rebooted.battery, rebooted.fleet,
                      rebooted.bot, rebooted.clock, rebooted.radio, rebooted.ham};
  reopened.begin(&fs);
  EXPECT_TRUE(reopened.loaded());
  EXPECT_STREQ(rebooted.bot.getName(), "Edited on old");
  EXPECT_FALSE(fs.exists(FORK_CFG_IMPORT_FILE));
}

TEST_F(ForkConfigTest, ProtectsNewPeerSelectorsFromOlderFirmware) {
  config.begin(&fs);
  char reply[192];
  filterCLI(current.filter, "add type=msg peer=08A1 action=drop", reply, nullptr);
  ASSERT_EQ(current.filter.getNumRules(), 1);
  ASSERT_NE(config.startLegacyExport(&fs), nullptr);
  exportAll(true);
  legacy.filter.begin(&fs);
  ASSERT_EQ(legacy.filter.getNumRules(), 1);
  const FilterRule* rule = legacy.filter.getRule(0);
  ASSERT_EQ(rule->peer_n, 1);
  EXPECT_EQ(rule->peer[0][0], 2);
  EXPECT_EQ(rule->peer[0][1], 0x08);
  EXPECT_EQ(rule->peer[0][2], 0xA1);
}

TEST_F(ForkConfigTest, EditInvalidatesExportAndKeepsNewConsolidatedSettings) {
  config.begin(&fs);
  exportAll();
  current.bot.setName("Newer");
  tick();
  EXPECT_STREQ(config.legacyExportStatus(), "Err - settings changed; export again");
  tick(LAZY_SAVE_DELAY_MS);
  EXPECT_FALSE(fs.exists(FORK_CFG_IMPORT_FILE));

  Features rebooted;
  ForkConfig reopened{rebooted.filter, rebooted.battery, rebooted.fleet,
                      rebooted.bot, rebooted.clock, rebooted.radio, rebooted.ham};
  reopened.begin(&fs);
  EXPECT_STREQ(rebooted.bot.getName(), "Newer");
}

TEST_F(ForkConfigTest, FailedMigrationLeavesLegacySavesUsable) {
  configureLegacy();
  fs.fail_write = true;
  config.begin(&fs);
  EXPECT_FALSE(config.loaded());
  expectSettings(current);
  fs.fail_write = false;
  current.bot.setName("LegacyFallback");
  g_mock_millis += LAZY_SAVE_DELAY_MS;
  current.bot.loop(&fs);
  legacy.bot.begin(&fs, nullptr, nullptr, nullptr);
  EXPECT_STREQ(legacy.bot.getName(), "LegacyFallback");
}

TEST_F(ForkConfigTest, MissingWholeFeatureFallsBackToVerifiedBackup) {
  configureLegacy();
  config.begin(&fs);
  current.bot.setName("Another name");
  tick();
  tick(LAZY_SAVE_DELAY_MS);
  auto& bytes = fs.files.at(FORK_CFG_FILE);
  // A well-framed file that ends after its first field is still incomplete.
  bytes.resize(4 + 6 + getU16le(bytes.data() + 6));
  Features rebooted;
  ForkConfig reopened{rebooted.filter, rebooted.battery, rebooted.fleet,
                      rebooted.bot, rebooted.clock, rebooted.radio, rebooted.ham};
  reopened.begin(&fs);
  EXPECT_TRUE(reopened.loaded());
  expectSettings(rebooted);
}
}

int main(int argc, char** argv) {
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
