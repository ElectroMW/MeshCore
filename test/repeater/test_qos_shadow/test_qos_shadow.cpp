// Tests for QosShadow: the logistic relay policy must match the Python model
// that was evaluated in simulation (qos_vectors.h), and the ladder must follow
// the simulated hysteresis.
#include <gtest/gtest.h>
#include <math.h>
#include "QosShadow.h"
#include "qos_vectors.h"

TEST(QosShadow, LogitMatchesPythonModel) {
  const size_t n = sizeof(QOS_VECS) / sizeof(QOS_VECS[0]);
  int cancels = 0;
  for (size_t i = 0; i < n; i++) {
    const float z = QosShadow::logit(QOS_VECS[i].x);
    ASSERT_NEAR(z, QOS_VECS[i].z, 1e-3f * (1.0f + fabsf(QOS_VECS[i].z))) << "vector " << i;
    if (fabsf(z - QOS_CUT) > 1e-3f) EXPECT_EQ(z < QOS_CUT, QOS_VECS[i].cancel) << "vector " << i;
    cancels += QOS_VECS[i].cancel;
  }
  EXPECT_GT(cancels, 0);
  EXPECT_LT(cancels, (int)n);
}

TEST(QosShadow, OffCountsNothing) {
  QosShadow q;
  q.setMode(QOS_MODE_OFF);
  q.onTx(1000, 60000);
  q.onRx(1000, 42, true, 3, 0x10, 5.0f, 500);
  EXPECT_FALSE(q.onRelay(2000, 42, 3, QOS_CLASS_HUMAN, 80, 500));
  EXPECT_EQ(q.relays, 0u);
  EXPECT_EQ(q.busy(2000), 0.0f);
}

TEST(QosShadow, BusyIsAirtimeOverTwoMinutes) {
  QosShadow q;
  q.setMode(QOS_MODE_SHADOW);
  q.onTx(5000, 30000);
  q.onRx(15000, 7, false, 0, 0, 0.0f, 30000);
  EXPECT_NEAR(q.busy(20000), 0.5f, 1e-4f);
  EXPECT_EQ(q.busy(200000), 0.0f);   // aged out of the window
}

// Feed a steady fraction of airtime every 10 s and tick every second.
static void steady(QosShadow& q, uint32_t& t, uint32_t until, float frac) {
  for (; t < until; t += 1000) {
    if (t % QOS_BUCKET_MS == 0) q.onTx(t, (uint32_t)(frac * QOS_BUCKET_MS));
    q.tick(t);
  }
}

TEST(QosShadow, LadderEscalatesWithHysteresisAndStepsDown) {
  QosShadow q;
  q.setMode(QOS_MODE_SHADOW);
  uint32_t t = 0;
  steady(q, t, 600000, 0.10f);
  EXPECT_EQ(q.getLevel(), 0);
  steady(q, t, 1200000, 0.60f);            // well above both thresholds for 10 min
  EXPECT_EQ(q.getLevel(), 2);
  steady(q, t, 1200000 + 200000, 0.0f);    // quiet, but not for 5 minutes yet
  EXPECT_EQ(q.getLevel(), 2);
  steady(q, t, 1200000 + 500000, 0.0f);    // one step after 5 min (+ window drain)
  EXPECT_EQ(q.getLevel(), 1);
  steady(q, t, 1200000 + 900000, 0.0f);
  EXPECT_EQ(q.getLevel(), 0);
  EXPECT_GT(q.level_ms[2], 0u);
}

TEST(QosShadow, Level1NeedsAMinuteAtThreshold) {
  QosShadow q;
  q.setMode(QOS_MODE_SHADOW);
  uint32_t t = 0;
  steady(q, t, 150000, 0.35f);   // window fills to ~35% after 2 min, then held < 1 min
  EXPECT_EQ(q.getLevel(), 0);
  steady(q, t, 260000, 0.35f);
  EXPECT_EQ(q.getLevel(), 1);
}

// Level 2 decisions for a set of relays; returns how many were dropped.
static int ladder(QosShadow& q, uint32_t t, uint8_t* mult_out) {
  struct { QosClass c; uint8_t hops; } r[] = {
    { QOS_CLASS_ADVERT, 3 },    // far advert: dropped
    { QOS_CLASS_ADVERT, 2 },    // near advert: kept, delayed
    { QOS_CLASS_REQUEST, 10 },  // far request: dropped
    { QOS_CLASS_REQUEST, 9 },   // near request: kept, delayed
    { QOS_CLASS_HUMAN, 30 },    // far human: delayed, never dropped
    { QOS_CLASS_HUMAN, 2 },     // local human: untouched
  };
  int dropped = 0;
  for (int i = 0; i < 6; i++) {
    if (q.forwardDrop(t, r[i].c, r[i].hops, 900)) dropped++;
    mult_out[i] = q.delayMult(t, r[i].c, r[i].hops);
  }
  return dropped;
}

TEST(QosShadow, Level2DropsOnlyFarAdvertsAndRequestsNeverHumans) {
  QosShadow q;
  q.setMode(QOS_MODE_SHADOW);
  uint32_t t = 0;
  steady(q, t, 900000, 0.60f);
  ASSERT_EQ(q.getLevel(), 2);
  uint8_t mult[6];
  EXPECT_EQ(ladder(q, t, mult), 0);          // shadow: counted, never done
  EXPECT_EQ(q.drop_advert, 1u);
  EXPECT_EQ(q.drop_request, 1u);
  for (int i = 0; i < 6; i++) EXPECT_EQ(mult[i], 1) << i;
}

TEST(QosShadow, ActiveDropsAndDelaysWhenBusy) {
  QosShadow q;
  q.setMode(QOS_MODE_ACTIVE);
  uint32_t t = 0;
  steady(q, t, 900000, 0.60f);
  ASSERT_EQ(q.getLevel(), 2);
  uint8_t mult[6];
  EXPECT_EQ(ladder(q, t, mult), 2);          // the far advert and the far request
  EXPECT_EQ(mult[1], QOS_DELAY_MULT);        // near advert waits
  EXPECT_EQ(mult[3], QOS_DELAY_MULT);        // near request waits
  EXPECT_EQ(mult[4], QOS_DELAY_MULT);        // far human waits
  EXPECT_EQ(mult[5], 1);                     // local human: never touched
  EXPECT_GT(q.saved_air_ms, 0u);
}

TEST(QosShadow, ActiveIsStockWhenQuiet) {
  QosShadow q;
  q.setMode(QOS_MODE_ACTIVE);
  uint32_t t = 0;
  steady(q, t, 900000, 0.20f);
  ASSERT_EQ(q.getLevel(), 0);
  uint8_t mult[6];
  EXPECT_EQ(ladder(q, t, mult), 0);
  for (int i = 0; i < 6; i++) EXPECT_EQ(mult[i], 1) << i;
  EXPECT_EQ(q.would_delay, 0u);
  // a redundant-looking relay on a quiet channel is still sent
  for (int i = 0; i < 8; i++) q.onRx(t + i * 100, 77, true, 4, (uint8_t)(0x20 + i % 3), 10.0f, 0);
  EXPECT_FALSE(q.onRelay(t + 2000, 77, 4, QOS_CLASS_HUMAN, 80, 600));
}

TEST(QosShadow, ActivePolicyCancelsOnlyWhenBusy) {
  QosShadow q;
  q.setMode(QOS_MODE_ACTIVE);
  uint32_t t = 0;
  steady(q, t, 900000, 0.60f);
  for (int i = 0; i < 8; i++) q.onRx(t + i * 100, 88, true, (uint8_t)(4 + (i > 3)), (uint8_t)(0x20 + i % 3), 10.0f, 0);
  const bool cancel = q.onRelay(t + 2000, 88, 4, QOS_CLASS_HUMAN, 80, 600);
  EXPECT_TRUE(cancel);                       // busy and redundant: cancelled
  EXPECT_EQ(q.would_cancel, 1u);
  EXPECT_EQ(q.would_cancel_any, 1u);
  QosShadow s;                               // same traffic in shadow: counted, still sent
  s.setMode(QOS_MODE_SHADOW);
  uint32_t u = 0;
  steady(s, u, 900000, 0.60f);
  for (int i = 0; i < 8; i++) s.onRx(u + i * 100, 88, true, (uint8_t)(4 + (i > 3)), (uint8_t)(0x20 + i % 3), 10.0f, 0);
  EXPECT_FALSE(s.onRelay(u + 2000, 88, 4, QOS_CLASS_HUMAN, 80, 600));
  EXPECT_EQ(s.would_cancel, q.would_cancel);
}

TEST(QosShadow, InvalidModeFallsBackToOff) {
  QosShadow q;
  q.setMode(9);
  EXPECT_EQ(q.getMode(), QOS_MODE_OFF);
  q.setMode(QOS_MODE_ACTIVE);
  EXPECT_EQ(q.getMode(), QOS_MODE_ACTIVE);
}

TEST(QosShadow, CopiesFeedThePolicyAndItIsGatedOnBusy) {
  QosShadow q;
  q.setMode(QOS_MODE_SHADOW);
  // a flood heard 8 times, strong first copy, quiet channel: redundant but not busy
  for (int i = 0; i < 8; i++) q.onRx(1000 + i * 100, 99, true, (uint8_t)(4 + (i > 3)), (uint8_t)(0x20 + i % 3), 10.0f, 0);
  q.onRelay(3000, 99, 4, QOS_CLASS_HUMAN, 80, 600);
  EXPECT_EQ(q.nofeat, 0u);
  EXPECT_EQ(q.would_cancel_any, 1u);   // the model calls it redundant
  EXPECT_EQ(q.would_cancel, 0u);       // but the channel is quiet, so it would still be sent
  EXPECT_NEAR(q.feat_sum[1], 8.0f, 1e-6f);     // copies
  EXPECT_NEAR(q.feat_sum[7], 4.0f, 1e-6f);     // copies from relays further along
  EXPECT_NEAR(q.feat_sum[8], 3.0f, 1e-6f);     // three distinct relays heard
  q.onRelay(3000, 12345, 4, QOS_CLASS_HUMAN, 80, 600);   // never heard: no features
  EXPECT_EQ(q.nofeat, 1u);
  char s[160];
  q.formatStatus(s, sizeof(s), 3000);
  EXPECT_LT(strlen(s), 157u) << s;
  q.formatFeatures(s, sizeof(s));
  EXPECT_LT(strlen(s), 157u) << s;
  // monitor prefixes "spam shadow 4294967295/4294967295/4294967295 | " (47 chars) worst case
  q.formatBrief(s, sizeof(s), 3000);
  EXPECT_LT(strlen(s) + 47, 157u) << s;
  EXPECT_EQ(strncmp(s, "qos L0 busy 0% L1/2 0/0% relays 2 cancel 0(1)", 45), 0) << s;
}

TEST(QosShadow, DegreeCountsRelaysHeardInLast30Minutes) {
  QosShadow q;
  q.setMode(QOS_MODE_SHADOW);
  q.onRx(1000, 1, true, 2, 0xAA, 0.0f, 0);
  q.onRx(2000, 2, true, 5, 0xBB, 0.0f, 0);
  q.onRx(3000, 3, true, 0, 0xCC, 0.0f, 0);   // zero-hop: heard from its origin, not a relay
  q.onRx(4000, 4, false, 3, 0xDD, 0.0f, 0);  // direct-routed: not counted
  EXPECT_EQ(q.degree(5000), 2);
  EXPECT_EQ(q.degree(1801000), 1);           // 0xAA (1 s) is 30 min old, 0xBB (2 s) not yet
  EXPECT_EQ(q.degree(2000 + 1900000), 0);
}

TEST(QosShadow, StateFitsBudget) {
  EXPECT_LE(sizeof(QosShadow), 3200u);
}

int main(int argc, char **argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
