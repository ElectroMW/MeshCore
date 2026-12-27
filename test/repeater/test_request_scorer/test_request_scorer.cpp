// Tests for RequestScorer. req_vectors.h is synthetic traffic replayed through
// ml/req/reqref.py: the C++ must reproduce its features and scores.
#include <gtest/gtest.h>
#include <math.h>
#include <string.h>
#include "RequestScorer.h"
#include "req_vectors.h"

TEST(RequestScorer, FeaturesAndScoresMatchReference) {
  RequestScorer s;
  s.setMode(REQ_MODE_SHADOW);
  s.setBudget(0);
  int mismatch = 0, n = 0;
  for (size_t i = 0; i < sizeof(REQ_VECS) / sizeof(REQ_VECS[0]); i++) {
    const ReqVec& v = REQ_VECS[i];
    if (v.kind == 1) {
      s.reply(v.t, v.dst, (uint8_t)v.src[0]);
      continue;
    }
    RequestScorer probe = s;
    float f[REQ_NUM_FEATURES];
    probe.observe(v.t, (const uint8_t*)v.src, v.sl, v.dst, v.hops, v.plen, v.kind == 2, f);
    for (int k = 0; k < REQ_NUM_FEATURES; k++) {
      ASSERT_NEAR(f[k], v.f[k], 1e-3f * (1.0f + fabsf(v.f[k]))) << "vector " << i << " feature " << k;
    }
    uint8_t got = 0;
    s.check(v.t, (const uint8_t*)v.src, v.sl, v.dst, v.hops, v.plen, v.kind == 2, 0, &got);
    EXPECT_LE(abs((int)got - (int)v.score), 1) << "vector " << i;
    if (got != v.score) mismatch++;
    n++;
  }
  EXPECT_LE(mismatch, n / 100 + 1);
}

TEST(RequestScorer, OffDoesNothing) {
  RequestScorer s;
  s.setMode(REQ_MODE_OFF);
  const uint8_t src = 0x5a;
  for (int i = 0; i < 50; i++) EXPECT_FALSE(s.check(1000 + i * 300, &src, 1, 0x77, 9, 22, false, 0));
  EXPECT_EQ(s.scored, 0u);
}

TEST(RequestScorer, UnansweredRetryLoopIsFlaggedAdminSessionIsNot) {
  RequestScorer s;
  s.setMode(REQ_MODE_SHADOW);
  s.setBudget(0);
  uint32_t t = 100000;
  const uint8_t admin[8] = { 0x22, 9, 9, 9, 9, 9, 9, 9 };
  uint8_t sc = 0, worst_admin = 0;
  // admin: login (anon), reply, two requests
  s.check(t, admin, 8, 0x91, 4, 48, true, 0, &sc); worst_admin = sc;
  s.reply(t + 4, 0x22, 0x91);
  s.check(t + 30, admin, 1, 0x91, 4, 22, false, 0, &sc); if (sc > worst_admin) worst_admin = sc;
  s.check(t + 70, admin, 1, 0x91, 4, 22, false, 0, &sc); if (sc > worst_admin) worst_admin = sc;
  EXPECT_LT(worst_admin, 90);
  // retry loop: every 5 min, never answered
  const uint8_t loop = 0x5a;
  for (int i = 0; i < 24; i++) s.check(t + 200 + i * 300, &loop, 1, 0x77, 9, 22, false, 0, &sc);
  EXPECT_GE(sc, 90);
  EXPECT_FALSE(s.check(t + 200 + 24 * 300, &loop, 1, 0x77, 9, 22, false, 0));   // shadow never drops
  EXPECT_EQ(s.dropped, 0u);
}

TEST(RequestScorer, DropModeDropsFlagged) {
  RequestScorer s;
  s.setMode(REQ_MODE_DROP);
  s.setBudget(0);
  const uint8_t loop = 0x5a;
  bool dropped = false;
  for (int i = 0; i < 24; i++) dropped = s.check(1000 + i * 300, &loop, 1, 0x77, 9, 22, false, 0);
  EXPECT_TRUE(dropped);
  EXPECT_GT(s.dropped, 0u);
}

TEST(RequestScorer, BudgetRefillsAndTightensWithQosLevel) {
  RequestScorer s;
  s.setMode(REQ_MODE_SHADOW);
  s.setThreshold(101);   // model never flags: budget only
  s.setBudget(30);
  const uint8_t a = 0x41;
  uint32_t t = 50000;
  for (int i = 0; i < 30; i++) s.check(t, &a, 1, (uint8_t)i, 3, 22, false, 0);
  EXPECT_EQ(s.over_budget, 0u);
  s.check(t, &a, 1, 0xEE, 3, 22, false, 0);
  EXPECT_EQ(s.over_budget, 1u);
  // two minutes later one token has refilled (30/h)
  s.check(t + 120, &a, 1, 0xEE, 3, 22, false, 0);
  EXPECT_EQ(s.over_budget, 1u);
  // another sender at level 2 gets a quarter: 7 an hour
  const uint8_t b = 0x42;
  for (int i = 0; i < 7; i++) s.check(t, &b, 1, (uint8_t)i, 3, 22, false, 2);
  EXPECT_EQ(s.over_budget, 1u);
  s.check(t, &b, 1, 0x99, 3, 22, false, 2);
  EXPECT_EQ(s.over_budget, 2u);
  EXPECT_EQ(s.dropped, 0u);
}

TEST(RequestScorer, ASmallBudgetIsNeverCutToNothing) {
  for (int budget = 1; budget <= 5; budget++) {
    for (uint8_t level = 0; level <= 2; level++) {
      RequestScorer s;
      s.setMode(REQ_MODE_DROP);
      s.setThreshold(101);
      s.setBudget(budget);
      const uint8_t a = 0x41;
      int passed = 0;
      for (int i = 0; i < 10; i++) passed += !s.check(1000, &a, 1, (uint8_t)i, 3, 22, false, level);
      EXPECT_EQ(passed, (budget >> level) ? (budget >> level) : 1) << budget << " at level " << (int)level;
      EXPECT_FALSE(s.check(1000 + 3600, &a, 1, 0x50, 3, 22, false, level));   // and it fills up again
    }
  }
}

TEST(RequestScorer, BudgetTableEvictsOldestSender) {
  RequestScorer s;
  s.setMode(REQ_MODE_SHADOW);
  s.setThreshold(101);
  s.setBudget(2);
  for (int i = 0; i < REQ_BUDGET_SLOTS + 10; i++) {
    const uint8_t src[2] = { (uint8_t)i, (uint8_t)(i >> 8) };
    s.check(1000 + i, src, 2, 1, 1, 22, false, 0);
  }
  EXPECT_EQ(s.over_budget, 0u);   // every sender fresh, nobody over
}

TEST(RequestScorer, LastListAndBriefFit) {
  RequestScorer s;
  s.setMode(REQ_MODE_SHADOW);
  char buf[160];
  s.formatLast(buf, sizeof(buf), 0);
  EXPECT_STREQ(buf, "req last: none flagged");
  const uint8_t loop = 0x5a;
  for (int i = 0; i < 40; i++) s.check(1000 + i * 300, &loop, 1, 0x77, 9, 22, false, 0);
  s.formatLast(buf, sizeof(buf), 1000 + 40 * 300);
  EXPECT_EQ(strncmp(buf, "5m 5a>77 h9 s", 13), 0) << buf;
  s.scored = 4000000000UL; s.flagged = s.over_budget = s.dropped = 4000000000UL;
  s.formatBrief(buf, sizeof(buf));
  EXPECT_LT(strlen(buf), 60u);
  s.formatStatus(buf, sizeof(buf));
  EXPECT_LT(strlen(buf), 157u);
}

TEST(RequestScorer, StateFitsBudget) {
  EXPECT_LE(sizeof(RequestScorer), 6400u);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
