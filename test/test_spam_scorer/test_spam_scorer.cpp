// Parity and behaviour tests for SpamScorer. vectors.h is real traffic replayed
// through ml/spamref.py: the C++ must reproduce its features and scores, or the
// model on the device is not the model that was evaluated.
#include <gtest/gtest.h>
#include <string.h>
#include "SpamScorer.h"
#include "vectors.h"

TEST(SpamScorer, HashMatchesReference) {
  // fixed points shared with spamref.py
  EXPECT_EQ(SpamScorer::fnv1a16((const uint8_t*)"test", 4), 0xde35);
  // case, digits and punctuation fold together
  EXPECT_EQ(SpamScorer::bodyHash("Hello, World 42!", 16), SpamScorer::bodyHash("hello world 17", 14));
}

TEST(SpamScorer, FeaturesAndScoresMatchReference) {
  SpamScorer s;
  int score_mismatch = 0;
  const size_t n = sizeof(SPAM_VECS) / sizeof(SPAM_VECS[0]);
  for (size_t i = 0; i < n; i++) {
    const SpamVec& v = SPAM_VECS[i];
    SpamScorer probe = s;   // features from a copy, then score on the real state
    float f[SPAM_NUM_FEATURES];
    probe.observe(v.t, v.fh, v.ch, v.hops, v.plen, v.s, v.sl, v.x, v.xl, f);
    for (int k = 0; k < SPAM_NUM_FEATURES; k++) {
      ASSERT_NEAR(f[k], v.f[k], 1e-3f * (1.0f + fabsf(v.f[k]))) << "vector " << i << " feature " << k;
    }
    const uint8_t got = s.score(v.t, v.fh, v.ch, v.hops, v.plen, v.s, v.sl, v.x, v.xl);
    // float summation order can move a score that sits on a .5 boundary by one
    EXPECT_LE(abs((int)got - (int)v.score), 1) << "vector " << i;
    if (got != v.score) score_mismatch++;
  }
  EXPECT_LE(score_mismatch, (int)(n / 100) + 1);
}

TEST(SpamScorer, RotatingNameBurstScoresHigh) {
  SpamScorer s;
  // a quiet hub with regulars, then one hub injecting a new random name every 20 s
  uint32_t t = 1000000;
  const char* regulars[] = { "Alice", "Bob M0ABC", "Carol T114" };
  for (int i = 0; i < 30; i++, t += 240) {
    const char* n = regulars[i % 3];
    s.score(t, 0x29, 0x11, 3, 60, n, strlen(n), "Morning all", 11);
  }
  uint8_t last = 0;
  for (int i = 0; i < 20; i++, t += 20) {
    char name[9];
    for (int c = 0; c < 8; c++) name[c] = (char)("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789%*<>(+=$"[(i * 7 + c * 13) % 42]);
    name[8] = 0;
    const char* msg = "Still clinging to the trademarks like a desperate leech.";
    last = s.score(t, 0x0f, 0x11, 4, 80, name, 8, msg, strlen(msg));
  }
  EXPECT_GE(last, 90);
}

TEST(SpamScorer, OrdinaryChatScoresLow) {
  // Five regulars on stable names chatting for five hours: each line differs,
  // as real conversation does, and every name also sends repeated radio tests
  // ("test"), which policy counts as normal. Same lines reposted over and over
  // would be repost behaviour, which is what the model is meant to score up.
  SpamScorer s;
  uint32_t t = 2000000;
  const char* names[] = { "Alice", "Bob M0ABC", "Carol T114", "Dave", "Eve 2E0XYZ" };
  const char* openers[] = { "anyone hear me from", "good signal today near", "just put a new antenna up in",
                            "evening all from", "heading out to", "repeater looks busy around",
                            "rain stopped in", "lost the link to" };
  const char* places[] = { "Leeds", "York", "Hull", "Wakefield", "Harrogate", "Selby", "Goole",
                           "Pontefract", "Otley", "Ilkley", "Keighley" };
  uint8_t worst = 0;
  char msg[96];
  for (int i = 0; i < 200; i++, t += 90) {
    const char* n = names[(i * 3) % 5];
    if (i % 6 == 0) snprintf(msg, sizeof(msg), "test");
    else snprintf(msg, sizeof(msg), "%s %s %d", openers[(i * 5) % 8], places[(i * 7) % 11], i);
    uint8_t sc = s.score(t, (uint8_t)(0x20 + i % 4), 0x11, 5, 50, n, strlen(n), msg, strlen(msg));
    if (i > 20 && sc > worst) worst = sc;   // after names have been seen once
  }
  EXPECT_LT(worst, 50);
}

TEST(SpamScorer, ModesGateDropping) {
  SpamScorer s;
  s.setThreshold(80);
  EXPECT_FALSE(s.flags(95));
  s.setMode(SPAM_MODE_SHADOW);
  EXPECT_TRUE(s.flags(95));
  EXPECT_FALSE(s.shouldDrop(95));
  s.setMode(SPAM_MODE_DROP);
  EXPECT_TRUE(s.shouldDrop(95));
  EXPECT_FALSE(s.shouldDrop(79));
  s.setMode(7);   // invalid falls back to off, never to drop
  EXPECT_EQ(s.getMode(), SPAM_MODE_OFF);
}

TEST(SpamScorer, StateFitsBudget) {
  // ring + new bits + two Bloom generations, plus a few scalars
  EXPECT_LE(sizeof(SpamScorer), 6400u);
}

int main(int argc, char **argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
