// The `sys` command: its reply, and the load figures behind it. The first tests
// run the feature as MyMesh does; the rest are Dale Ruane's for SysStats.
#include <gtest/gtest.h>
#include <regex>
#include <string>
#include "FakeMesh.h"
#include "CliUtil.h"
#include "SysStats.h"

unsigned long POWERSAVING_FIRSTSLEEP_SECS = 120;   // the firmware defines it in main.cpp
#ifdef SYS_TEST_ESP32
FakeEsp ESP;
#endif
RepeaterFeature& sysFeature();
void addRepeaterFeatures(RepeaterFeatures& features) { features.add(sysFeature()); }

// One repeater for the whole file: features are singletons.
struct Repeater {
  MyMesh mesh;
  NativeFS fs;
  RepeaterFeatures features;
  Repeater() { features.begin(mesh, &fs); }
  std::string run(const char* command) {
    char cmd[64], reply[200] = "";
    strcpy(cmd, command);
    features.handleCommand(0, cmd, reply, nullptr, nullptr);
    return reply;
  }
  // `secs` of passes: `mesh_us` in the mesh, `rest_us` in the rest of the main
  // loop, then `gap_us` asleep.
  void passes(int secs, uint32_t mesh_us, uint32_t rest_us, uint32_t gap_us) {
    const uint32_t t0 = g_mock_micros;
    while (g_mock_micros - t0 < (uint32_t)secs * 1000000u) {
      features.beforeLoop(&fs);
      g_mock_micros += mesh_us;
      features.loop(&fs);
      g_mock_micros += rest_us + gap_us;
      g_mock_millis = g_mock_micros / 1000;
    }
  }
};
static Repeater& node() { static Repeater r; return r; }

TEST(SysCommand, TheLongestReplyFitsAndShowsOnlyNumbers) {
  g_mock_micros += 0x7FFFFFFF;   // one endless pass
  node().features.beforeLoop(&node().fs);
  g_mock_micros += 0xFFFFFFF0;
  node().features.beforeLoop(&node().fs);
  const std::string r = node().run("sys");
  EXPECT_LT(r.size(), (size_t)CLI_REPLY_MAX);
#ifdef SYS_TEST_ESP32
  const char* form = "heap \\d+ free \\(min \\d+\\) of \\d+; stack \\d+ free; cpu \\d+\\.\\d% 1m, \\d+\\.\\d% boot; loop max \\d+ms; pass avg \\d+us 1m, \\d+us boot";
#else
  const char* form = "cpu \\d+\\.\\d% 1m, \\d+\\.\\d% boot; loop max \\d+ms; pass avg \\d+us 1m, \\d+us boot";
#endif
  EXPECT_TRUE(std::regex_match(r, std::regex(form))) << r;
  EXPECT_TRUE(node().fs.files.empty());   // and nothing is written
}

TEST(SysCommand, OtherCommandsAreLeftAlone) {
  EXPECT_EQ(node().run("system"), "");
  EXPECT_EQ(node().run("sys x"), "");
  EXPECT_EQ(node().run("sy"), "");
}

static double minuteCpu(const std::string& r) { return atof(r.c_str() + r.find("cpu ") + 4); }

TEST(SysCommand, ASleepingRepeaterShowsTheShareOfTimeAwake) {
  node().mesh.prefs.powersaving_enabled = 1;
  g_mock_millis = 300000; g_mock_micros = 300000000u;
  node().passes(121, 1000, 0, 9000);
  EXPECT_NEAR(minuteCpu(node().run("sys")), 10, 1);
}

TEST(SysCommand, APassThatDoesNotSleepCountsTheWholeMainLoop) {
  node().mesh.prefs.powersaving_enabled = 0;
  node().passes(121, 500, 7000, 0);
  EXPECT_NE(node().run("sys").find("loop max 8ms"), std::string::npos) << node().run("sys");
}


// Spinning loop (powersaving off): idle passes of 80 us plus a 9 us yield, as
// measured on a Xiao nRF52. Every `every_us`, one pass does `work_us` of work.
// The first `quiet_us` is idle, so the best one-second rate is the idle rate.
static uint32_t spin(SysStats& s, uint32_t t, uint32_t until_us, uint32_t work_us, uint32_t every_us,
                     uint32_t quiet_us = 2000000) {
  const uint32_t t0 = t;
  uint32_t next_work = t0 + quiet_us;
  while ((int32_t)(until_us - t) > 0) {   // signed difference: works across the wrap
    uint32_t d = 80;
    if (work_us && (int32_t)(t - next_work) >= 0) { d = work_us; next_work += every_us; }
    s.begin(t);
    t += d;
    s.end(t, false);
    t += 9;
  }
  return t;
}

TEST(SysStats, QuietSpinningLoopReadsZero) {
  SysStats s;
  uint32_t t = spin(s, 1000, 1000 + 61000000UL, 0, 0);
  EXPECT_LE(s.minutePerMille(t), 2);   // integer rate rounding: 0.2% at most
  EXPECT_LE(s.bootPerMille(t), 2);
}

TEST(SysStats, SpinningLoadIsWorkShare) {
  // 1 ms of work every 10 ms takes about 10% of the loop's time
  SysStats s;
  uint32_t t = spin(s, 0, 62000000UL, 1000, 10000);
  EXPECT_NEAR(s.minutePerMille(t), 95, 8);   // the window includes the 2 s quiet start
  EXPECT_EQ(s.maxPassUs(), 1000u);
}

TEST(SysStats, SleepingLoopReportsAwakeShare) {
  // powersaving on: 500 us passes, 9.5 ms asleep between them: 5% awake
  SysStats s;
  uint32_t t = 0;
  while ((int32_t)(61000000UL - t) > 0) { s.begin(t); t += 500; s.end(t, true); t += 9500; }
  EXPECT_NEAR(s.minutePerMille(t), 50, 1);
}

TEST(SysStats, IdleSleepingLoopReadsNearZero) {
  SysStats s;
  uint32_t t = 0;
  while ((int32_t)(61000000UL - t) > 0) { s.begin(t); t += 50; s.end(t, true); t += 99950; }
  EXPECT_EQ(s.minutePerMille(t), 0);
}

TEST(SysStats, SurvivesMicrosWrap) {
  SysStats s;
  uint32_t t = spin(s, 0xFFFFFFFFu - 30000000u, 32000000u, 1000, 10000);   // crosses the 32-bit wrap
  EXPECT_NEAR(s.minutePerMille(t), 95, 8);
  EXPECT_NEAR(s.bootPerMille(t), 95, 8);
}

// The boot figure after weeks without a restart: the sums of passes and of time
// get large, and the arithmetic must not wrap.
TEST(SysStats, BootFigureHoldsAfterThirtyDays) {
  const uint64_t span = 30ULL * 24 * 3600 * 1000000ULL;   // microseconds
  SysStats s;
  s.started = true;
  s.peak_rate = 11000;                       // idle passes of 80 us plus a 9 us yield
  s.win_start = 5000;
  s.boot_total = span;
  s.boot_passes = span * s.peak_rate / 1000000ULL;   // the loop ran at its best rate all the time
  EXPECT_LE(s.bootPerMille(5000), 2);
  s.boot_passes = s.boot_passes * 9 / 10;            // a tenth of the time went to work
  EXPECT_NEAR(s.bootPerMille(5000), 100, 3);
  s.peak_rate = 0;                                   // no best rate yet: the awake share
  s.boot_awake = span / 4;
  EXPECT_EQ(s.bootPerMille(5000), 250);
}

// Average awake time per pass: awake / passes, sleep excluded.
TEST(SysStats, PassAverageForMinuteAndBoot) {
  SysStats s;
  uint32_t t = 0;
  // 61 s of 500 us passes with 9.5 ms asleep: the first minute completes
  while ((int32_t)(61000000UL - t) > 0) { s.begin(t); t += 500; s.end(t, true); t += 9500; }
  EXPECT_EQ(s.minuteAvgUs(), 500u);
  EXPECT_EQ(s.bootAvgUs(), 500u);
  // then passes of 100 us: boot moves a little, the last full minute not yet
  s.begin(t); t += 100; s.end(t, true);
  EXPECT_EQ(s.minuteAvgUs(), 500u);
  EXPECT_LT(s.bootAvgUs(), 500u);
  EXPECT_GT(s.bootAvgUs(), 490u);
}

TEST(SysStats, PassAverageIsRunningWindowBeforeFirstMinute) {
  SysStats s;
  uint32_t t = 0;
  for (int i = 0; i < 100; i++) { s.begin(t); t += 300; s.end(t, false); t += 700; }
  EXPECT_EQ(s.minuteAvgUs(), 300u);
  EXPECT_EQ(s.bootAvgUs(), 300u);
}

TEST(SysStats, PassAverageIsZeroWithNoPasses) {
  SysStats s;
  EXPECT_EQ(s.minuteAvgUs(), 0u);
  EXPECT_EQ(s.bootAvgUs(), 0u);
}

TEST(SysStats, PassAverageSurvivesMicrosWrap) {
  SysStats s;
  uint32_t t = 0xFFFFFFFFu - 30000000u;
  const uint32_t end = t + 62000000u;   // crosses the 32-bit wrap
  while ((int32_t)(end - t) > 0) { s.begin(t); t += 250; s.end(t, true); t += 9750; }
  EXPECT_EQ(s.minuteAvgUs(), 250u);
  EXPECT_EQ(s.bootAvgUs(), 250u);
}

TEST(SysStats, PassAverageHoldsAfterThirtyDays) {
  const uint64_t span = 30ULL * 24 * 3600 * 1000000ULL;
  SysStats s;
  s.started = true;
  s.boot_passes = span / 10000;     // a 10 ms cycle all month
  s.boot_awake = s.boot_passes * 400ULL;   // 400 us awake per pass
  EXPECT_EQ(s.bootAvgUs(), 400u);
}

int main(int argc, char **argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
