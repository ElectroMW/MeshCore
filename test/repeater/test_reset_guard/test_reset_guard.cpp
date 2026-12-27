// Native tests for the abnormal-reset counter (ResetGuard.h): boot-cause
// classification, counting, saturation, persistence and the `resets` CLI. The
// watchdog itself and the fault handler are hardware and are not run here.

#include <gtest/gtest.h>

#include <string>

#include <Arduino.h>   // g_mock_millis (NativeShim.h is force-included)
#include "ResetGuard.h"
#include "CliUtil.h"
#include "RepeaterFeature.h"
#include <vector>

// Stands in for the hardware: what the feature did to the watchdog, in order.
static std::vector<std::string> did;
ResetCause resetGuardCause() { did.push_back("cause"); return RESET_CAUSE_WATCHDOG; }
void resetGuardStart() { did.push_back("start"); }
void resetGuardFeed() { did.push_back("feed"); }
void resetGuardUpdateStarting() { did.push_back("update"); }
RepeaterFeature& resetGuardFeature();

struct ResetGuardTest : public ::testing::Test {
  NativeFS fs;
  void SetUp() override { g_mock_millis = 1000; }
  void TearDown() override { g_mock_millis = 0; }

  std::string cli(ResetLog& log, const char* cmd) {
    char reply[CLI_REPLY_BUFFER_MAX];
    memset(reply, 0, sizeof(reply));
    resetLogCLI(log, cmd, reply);
    return reply;
  }
};

TEST_F(ResetGuardTest, Nrf52CauseFromRegisters) {
  EXPECT_EQ(resetCauseNrf52(0x00, 0), RESET_CAUSE_NORMAL);     // power on
  EXPECT_EQ(resetCauseNrf52(0x01, 0), RESET_CAUSE_NORMAL);     // reset pin
  EXPECT_EQ(resetCauseNrf52(0x04, 0), RESET_CAUSE_NORMAL);     // soft reset
  EXPECT_EQ(resetCauseNrf52(0x02, 0), RESET_CAUSE_WATCHDOG);
  EXPECT_EQ(resetCauseNrf52(0x08, 0), RESET_CAUSE_LOCKUP);
  // the fault handler resets through SREQ: only the marker tells it apart
  EXPECT_EQ(resetCauseNrf52(0x04, RESET_FAULT_MARKER), RESET_CAUSE_FAULT);
  // a power-management shutdown code in the same register is not a fault
  EXPECT_EQ(resetCauseNrf52(0x04, 0x4C), RESET_CAUSE_NORMAL);
}

TEST_F(ResetGuardTest, NormalBootWritesNothing) {
  ResetLog log;
  log.begin(&fs, RESET_CAUSE_NORMAL);
  EXPECT_FALSE(fs.exists(RESET_LOG_FILE));
  EXPECT_EQ(fs.write_open_attempts, (size_t)0);
  EXPECT_EQ(cli(log, ""), "resets: boot=normal wdt=0 fault=0 lockup=0");
}

TEST_F(ResetGuardTest, CountsPersistAcrossBoots) {
  { ResetLog log; log.begin(&fs, RESET_CAUSE_WATCHDOG); }
  { ResetLog log; log.begin(&fs, RESET_CAUSE_WATCHDOG); }
  { ResetLog log; log.begin(&fs, RESET_CAUSE_FAULT); }
  ResetLog log;
  log.begin(&fs, RESET_CAUSE_NORMAL);
  EXPECT_EQ(log.count(RESET_CAUSE_WATCHDOG), 2);
  EXPECT_EQ(log.count(RESET_CAUSE_FAULT), 1);
  EXPECT_EQ(log.count(RESET_CAUSE_LOCKUP), 0);
  EXPECT_EQ(cli(log, ""), "resets: boot=normal wdt=2 fault=1 lockup=0");
  EXPECT_EQ(fs.files[RESET_LOG_FILE].size(), (size_t)RESET_LOG_BYTES);
  // no staging files for an 8-byte counter
  EXPECT_FALSE(fs.exists(RESET_LOG_FILE ".bak"));
  EXPECT_FALSE(fs.exists(RESET_LOG_FILE ".tmp"));
}

TEST_F(ResetGuardTest, SaturatedCounterStopsWriting) {
  for (int i = 0; i < RESET_COUNT_MAX + 20; i++) {
    ResetLog log;
    log.begin(&fs, RESET_CAUSE_WATCHDOG);
  }
  // a reset loop costs at most RESET_COUNT_MAX flash writes
  EXPECT_EQ(fs.write_open_attempts, (size_t)RESET_COUNT_MAX);
  ResetLog log;
  log.begin(&fs, RESET_CAUSE_NORMAL);
  EXPECT_EQ(log.count(RESET_CAUSE_WATCHDOG), RESET_COUNT_MAX);
}

TEST_F(ResetGuardTest, CorruptFileReadsAsZero) {
  { ResetLog log; log.begin(&fs, RESET_CAUSE_LOCKUP); }
  fs.files[RESET_LOG_FILE][3] ^= 0x55;   // breaks the CRC
  ResetLog log;
  log.begin(&fs, RESET_CAUSE_NORMAL);
  EXPECT_EQ(log.count(RESET_CAUSE_LOCKUP), 0);
  fs.files[RESET_LOG_FILE].resize(3);    // truncated
  ResetLog log2;
  log2.begin(&fs, RESET_CAUSE_WATCHDOG);
  EXPECT_EQ(log2.count(RESET_CAUSE_WATCHDOG), 1);
}

TEST_F(ResetGuardTest, FullFilesystemOnlyLosesTheCount) {
  fs.fail_open = true;
  ResetLog log;
  log.begin(&fs, RESET_CAUSE_WATCHDOG);
  EXPECT_EQ(log.count(RESET_CAUSE_WATCHDOG), 1);   // still shown this boot
  EXPECT_EQ(fs.write_open_attempts, (size_t)1);    // one attempt, no retry loop
  log.loop(&fs);
  g_mock_millis += 60000;
  log.loop(&fs);
  EXPECT_EQ(fs.write_open_attempts, (size_t)1);
}

TEST_F(ResetGuardTest, ClearIsSavedFromLoopNotFromTheHandler) {
  { ResetLog log; log.begin(&fs, RESET_CAUSE_WATCHDOG); }
  ResetLog log;
  log.begin(&fs, RESET_CAUSE_FAULT);
  const size_t writes = fs.write_open_attempts;
  EXPECT_EQ(cli(log, "clear"), "OK - reset counters cleared");
  EXPECT_EQ(fs.write_open_attempts, writes);       // the handler wrote nothing
  EXPECT_EQ(cli(log, ""), "resets: boot=fault wdt=0 fault=0 lockup=0");
  g_mock_millis += LAZY_SAVE_DELAY_MS + 1;
  log.loop(&fs);
  EXPECT_EQ(fs.write_open_attempts, writes + 1);
  ResetLog again;
  again.begin(&fs, RESET_CAUSE_NORMAL);
  EXPECT_EQ(again.count(RESET_CAUSE_WATCHDOG), 0);
  EXPECT_EQ(again.count(RESET_CAUSE_FAULT), 0);
}

TEST_F(ResetGuardTest, CliUsage) {
  ResetLog log;
  log.begin(&fs, RESET_CAUSE_NORMAL);
  EXPECT_EQ(cli(log, "bogus"), RESET_USAGE);
  EXPECT_EQ(cli(log, "clear now"), RESET_USAGE);
}

TEST_F(ResetGuardTest, TheFeatureFeedsEveryPassAndStandsAsideForAnUpdate) {
  typedef std::vector<std::string> Did;
  RepeaterFeature& f = resetGuardFeature();
  f.begin(&fs);
  EXPECT_EQ(did, (Did{ "cause", "start" }));
  did.clear();
  f.beforeLoop(&fs);
  f.loop(&fs);
  EXPECT_EQ(did, (Did{ "feed", "feed" }));
  did.clear();
  char reply[CLI_REPLY_BUFFER_MAX] = "";
  char ota[] = "start ota", resets[] = "resets", other[] = "resetsx";
  EXPECT_FALSE(f.handleCommand(0, ota, reply, nullptr, nullptr)) << "the stock command still runs";
  EXPECT_STREQ(reply, "");
  EXPECT_EQ(did, (Did{ "update" }));
  EXPECT_FALSE(f.handleCommand(0, other, reply, nullptr, nullptr));
  EXPECT_TRUE(f.handleCommand(0, resets, reply, nullptr, nullptr));
  EXPECT_STREQ(reply, "resets: boot=watchdog wdt=1 fault=0 lockup=0");
}

int main(int argc, char **argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
