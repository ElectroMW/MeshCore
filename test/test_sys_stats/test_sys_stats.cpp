#include <gtest/gtest.h>
#include "SysStats.h"

SysStats sysStats;   // the firmware defines it in main.cpp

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

int main(int argc, char **argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
