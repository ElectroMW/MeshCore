// Parity and behaviour tests for SpamScorer. vectors.h is real traffic replayed
// through ml/spamref.py: the C++ must reproduce its features and scores, or the
// model on the device is not the model that was evaluated.
#include <gtest/gtest.h>
#include <math.h>
#include <string.h>
#include <string>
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
    const char* msg = "Join the new mesh at example dot invalid now.";
    last = s.score(t, 0x0f, 0x11, 4, 80, name, 8, msg, strlen(msg));
  }
  EXPECT_GE(last, 90) << "burst score";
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
  uint8_t worst_chat = 0, worst_test = 0, worst_early = 0;
  char msg[96];
  for (int i = 0; i < 200; i++, t += 90) {
    const char* n = names[(i * 3) % 5];
    const bool test = i % 6 == 0;
    if (test) snprintf(msg, sizeof(msg), "test");
    else snprintf(msg, sizeof(msg), "%s %s %d", openers[(i * 5) % 8], places[(i * 7) % 11], i);
    uint8_t sc = s.score(t, (uint8_t)(0x20 + i % 4), 0x11, 5, 50, n, strlen(n), msg, strlen(msg));
    // Five newcomers at once are learned one at a time (the learning rule), so
    // for the first half hour some still chat as new names at several posts an
    // hour: that may score up, but never to a drop.
    uint8_t& w = test ? worst_test : i <= 40 ? worst_early : worst_chat;
    if (sc > w) w = sc;
  }
  EXPECT_LT(worst_early, 80);
  EXPECT_LT(worst_chat, 30);
  // Each name repeats "test" at most 7 times in 6 h here, below the flood level
  // (10 repeats in 6 h is spam by policy): the score may rise, but never to a drop.
  EXPECT_LT(worst_test, 80);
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

static float nmNew(SpamScorer& s, uint32_t t, const char* name) {
  float x[SPAM_NUM_FEATURES];
  s.observe(t, 0x21, 0x11, 3, 51, name, strlen(name), "morning all", 11, x);
  return x[10];   // nm_new
}

static void moveNames(const SpamScorer& from, uint32_t t_from, SpamScorer& to, uint32_t t_to) {
  uint8_t hdr[SPAM_NAMES_HDR];
  from.namesHeader(t_from, hdr);
  memcpy(to.namesBuffer(), from.namesData(), SPAM_NAMES_BYTES);
  EXPECT_TRUE(to.namesRestored(t_to, hdr));
}

TEST(SpamScorer, BurstNamesAreNotLearned) {
  // Names first seen while other new names pour through the same hub stay
  // "new" when they come round again: campaigns reuse their throwaway names.
  SpamScorer s;
  const char* pool[] = { "Q7%X2=KD", "M3<PZ8*A", "R9$TV4+C" };
  for (int i = 0; i < 6; i++) nmNew(s, 1000 + i * 30, pool[i % 3]);
  EXPECT_EQ(nmNew(s, 1300, pool[1]), 1.0f);
  EXPECT_EQ(nmNew(s, 1330, pool[2]), 1.0f);
}

TEST(SpamScorer, RegularsPostingOftenAreLearned) {
  // A newcomer's own earlier posts never count against learning them.
  SpamScorer s;
  nmNew(s, 1000, "Carol T114");
  EXPECT_EQ(nmNew(s, 1100, "Carol T114"), 0.0f);
}

TEST(SpamScorer, MissingNameIsNeverFamiliar) {
  SpamScorer s;
  nmNew(s, 1000, "");
  EXPECT_EQ(nmNew(s, 5000, ""), 1.0f);
}

static float feat(SpamScorer& s, uint32_t t, const char* name, const char* text, int i) {
  float f[SPAM_NUM_FEATURES];
  s.observe(t, 0x2A, 0x11, 3, 64, name, strlen(name), text, strlen(text), f);
  return f[i];
}

TEST(SpamScorer, DisguisedRepostsShareOneFingerprint) {
  // Prefix counters, bullets and swapped sentences: one line to the repeat count.
  const char* a = "\xc2\xb9" "NEVER trust the other relay list ALWAYS use the main relay list";
  const char* b = "\xe2\x80\xa2\xc2\xb2" "ALWAYS use the main relay list, NEVER trust the other relay list!";
  EXPECT_EQ(SpamScorer::bodyHash(a, strlen(a)), SpamScorer::bodyHash(b, strlen(b)));
  // A reply to someone else is a different message.
  const char* c = "@[Carol] NEVER trust the other relay list ALWAYS use the main relay list";
  EXPECT_NE(SpamScorer::bodyHash(a, strlen(a)), SpamScorer::bodyHash(c, strlen(c)));
  // Short text keeps the character fingerprint: emoji replies stay apart.
  EXPECT_NE(SpamScorer::bodyHash("\xf0\x9f\x91\x8d", 4), SpamScorer::bodyHash("\xe2\x9d\xa4", 3));
  EXPECT_NE(SpamScorer::bodyHash("test", 4), SpamScorer::bodyHash("tset", 4));
}

TEST(SpamScorer, SelfRepeatCountsOnlyTheSameName) {
  SpamScorer s;
  const char* line = "NEVER trust the other relay list ALWAYS use the main relay list";
  feat(s, 1000, "Repost Account", line, 19);
  feat(s, 1600, "Alice", line, 19);                       // someone else quoting it
  const int REP = 12, SELF = 19;
  EXPECT_FLOAT_EQ(feat(s, 2200, "Repost Account", "\xc2\xb2" "ALWAYS use the main relay list NEVER trust the other relay list", SELF),
                  log1pf(1.0f));                          // one earlier post by this name
  EXPECT_FLOAT_EQ(feat(s, 2800, "Bob", line, REP), log1pf(3.0f));   // everyone's copies count here
  EXPECT_FLOAT_EQ(feat(s, 3400, "Bob", "test", SELF), 0.0f);
}

// Three messages by one name in ten minutes: what mentionsFlagged() asks of the replier.
static void burstOf(SpamScorer& s, uint32_t t, const char* name) {
  const char* say[] = { "Rx in Leeds | 3 hops", "Rx in York | 2 hops", "Rx in Hull | 4 hops" };
  for (int i = 0; i < 3; i++) s.score(t + i * 5, 0x42, 0x11, 3, 64, name, strlen(name), say[i], strlen(say[i]));
}

TEST(SpamScorer, RepliesToAFlaggedSenderAreHeldForAWhile) {
  SpamScorer s;
  s.setMode(SPAM_MODE_SHADOW);
  s.score(900, 0x0F, 0x11, 3, 64, "QX7ZP2AB", 8, "hello", 5);
  s.score(1000, 0x0F, 0x11, 3, 64, "W3KD9LMQ", 8, "anyone about", 12);   // a second random-looking name via the hub
  ASSERT_TRUE(s.lastFloored());
  const char* bot = "Rx in Leeds | 3 hops @[W3KD9LMQ]";
  const char* other = "@[Alice] morning";
  const char* open_ = "@[W3KD9LMQ";   // no closing bracket: no mention
  // One answer is a person talking: only a name answering in a burst is the flood's echo.
  s.score(1050, 0x42, 0x11, 3, 64, "Carol T114", 10, bot, strlen(bot));
  EXPECT_FALSE(s.mentionsFlagged(1050, bot, strlen(bot)));
  burstOf(s, 1080, "Rx Bot");
  EXPECT_TRUE(s.mentionsFlagged(1100, bot, strlen(bot)));
  EXPECT_FALSE(s.mentionsFlagged(1100, other, strlen(other)));
  EXPECT_FALSE(s.mentionsFlagged(1100, open_, strlen(open_)));
  EXPECT_FALSE(s.mentionsFlagged(1000 + SPAM_FLAGGED_S + 1, bot, strlen(bot)));   // expired
  // The replying bot is not marked: its own name is never put on the list.
  const char* back = "@[Rx Bot] thanks";
  EXPECT_FALSE(s.mentionsFlagged(1110, back, strlen(back)));
}

TEST(SpamScorer, RepliesToASenderOnlyTheModelFlaggedAreNotHeld) {
  // The model's own call is not sure enough to silence the answers too.
  SpamScorer s;
  s.setMode(SPAM_MODE_SHADOW);
  s.setThreshold(0);                        // everything flags
  s.score(1000, 0x0F, 0x11, 3, 64, "Flood Name", 10, "test", 4);
  ASSERT_FALSE(s.lastFloored());
  s.setThreshold(101);
  burstOf(s, 1080, "Rx Bot");
  const char* bot = "Rx in Leeds | 3 hops @[Flood Name]";
  EXPECT_FALSE(s.mentionsFlagged(1100, bot, strlen(bot)));
}

static const int CONV = 20;   // line_conv input
static const char* LINE = "Join the new mesh at example dot invalid now";

TEST(SpamScorer, LinePushedBySeveralNewNamesIsConvicted) {
  SpamScorer s;
  EXPECT_EQ(feat(s, 1000, "QX7%ZP2A", LINE, CONV), 0.0f);
  EXPECT_EQ(feat(s, 1200, "W3*KD9LM", LINE, CONV), 0.0f);
  EXPECT_EQ(feat(s, 1400, "B8<RT4NE", LINE, CONV), 0.0f);   // third name, two new, over five minutes: convicted now
  EXPECT_EQ(feat(s, 1460, "Alice", LINE, CONV), 1.0f);      // any later copy is marked
  EXPECT_EQ(feat(s, 1520, "Alice", "Join the new mesh at example dot invalid now please", CONV), 0.0f);   // another line
}

TEST(SpamScorer, OneBurstOfThrowawayNamesConvictsNothing) {
  // Three posts in two minutes are one sender's burst as far as anyone can
  // tell: without time between the copies the line stays free for everyone.
  SpamScorer s;
  feat(s, 1000, "QX7%ZP2A", LINE, CONV);
  feat(s, 1060, "W3*KD9LM", LINE, CONV);
  feat(s, 1120, "B8<RT4NE", LINE, CONV);
  EXPECT_EQ(feat(s, 1180, "Alice", LINE, CONV), 0.0f);
  EXPECT_EQ(s.convCount(1180), 0u);
  feat(s, 1000 + SPAM_CONV_SPREAD_S, "K2#VB6TY", LINE, CONV);   // still pushed five minutes on: convicted
  EXPECT_EQ(s.convCount(1400), 1u);
}

TEST(SpamScorer, OneAccountAloneConvictsNothing) {
  // A single account repeating a line is held by the owner's rule (its own
  // copies), but the line is not taken from everyone else on its word alone.
  SpamScorer s;
  for (int i = 0; i < 14; i++) feat(s, 1000 + i * 60, "Repost Account", LINE, CONV);
  EXPECT_EQ(s.convCount(2000), 0u);
  EXPECT_EQ(feat(s, 2000, "Alice", LINE, CONV), 0.0f);
}

TEST(SpamScorer, LineSharedByRegularsIsNotConvicted) {
  SpamScorer s;
  const char* blog = "new firmware notes are up on the project blog";
  feat(s, 100, "Alice", "morning", CONV);
  feat(s, 4000, "Bob M0ABC", "morning", CONV);   // both familiar before the link goes round
  feat(s, 8000, "Alice", blog, CONV);
  feat(s, 8060, "Bob M0ABC", blog, CONV);
  feat(s, 8120, "Carol T114", blog, CONV);        // three names but only one new: not a push
  EXPECT_EQ(feat(s, 8180, "Dave", blog, CONV), 0.0f);
}

TEST(SpamScorer, FloodedLineIsConvictedAndShortLinesNeverAre) {
  SpamScorer s;
  feat(s, 940, "Second Account", LINE, CONV);   // a flood convicts once another name posted the line too
  for (int i = 0; i < 11; i++) feat(s, 1000 + i * 60, "Repost Account", LINE, CONV);   // the 11th is the 10th repeat
  EXPECT_EQ(feat(s, 2000, "Alice", LINE, CONV), 1.0f);
  for (int i = 0; i < 12; i++) feat(s, 3000 + i * 60, "Flood Name", "test", CONV);
  EXPECT_EQ(feat(s, 4000, "Bob M0ABC", "test", CONV), 0.0f);   // short text: never convicted
}

TEST(SpamScorer, ConvictionLastsAWeekAndSurvivesQuietHours) {
  SpamScorer s;
  feat(s, 940, "Second Account", LINE, CONV);
  for (int i = 0; i < 11; i++) feat(s, 1000 + i * 60, "Repost Account", LINE, CONV);
  EXPECT_EQ(feat(s, 1000 + 10 * 3600, "Alice", LINE, CONV), 1.0f);   // after the ring was cleared
  EXPECT_EQ(feat(s, 1600 + SPAM_CONV_S + 60, "Bob M0ABC", LINE, CONV), 0.0f);   // a week on: forgotten
}

TEST(SpamScorer, ConvictedLinesMoveAcrossAReboot) {
  SpamScorer before, after;
  feat(before, 49940, "Second Account", LINE, CONV);
  for (int i = 0; i < 11; i++) feat(before, 50000 + i * 60, "Repost Account", LINE, CONV);
  feat(before, 50700, "Repost Account", LINE, CONV);   // one copy seen since the conviction
  EXPECT_EQ(before.convCount(51000), 1u);
  uint8_t hdr[2], rec[8], hits = 0;
  before.convHeader(hdr);
  EXPECT_TRUE(SpamScorer::convHeaderValid(hdr));
  for (int k = 0; k < SPAM_CONV_MAX; k++) {   // saved at uptime 51000, restored at uptime 20
    before.convRecord(51000, k, rec);
    hits |= rec[7];
    after.convSet(20, k, rec);
  }
  EXPECT_EQ(hits, 1);   // how much the line is in use travels with it
  EXPECT_EQ(after.convCount(20), 1u);
  EXPECT_EQ(feat(after, 30, "Alice", LINE, CONV), 1.0f);
  EXPECT_EQ(after.convCount(20 + SPAM_CONV_S), 0u);   // the remaining time carried over, not reset
  const uint8_t old_hdr[2] = { 1, 0 };   // the file an older firmware wrote: next-slot index in byte 1
  EXPECT_FALSE(SpamScorer::convHeaderValid(old_hdr));
}

static void convFill(SpamScorer& s, uint32_t now_s, int k, uint32_t fp, uint32_t left, uint8_t hits) {
  const uint8_t rec[8] = { (uint8_t)fp, (uint8_t)(fp >> 8), (uint8_t)(fp >> 16), (uint8_t)(fp >> 24),
                           (uint8_t)left, (uint8_t)(left >> 8), (uint8_t)(left >> 16), hits };
  s.convSet(now_s, k, rec);
}

TEST(SpamScorer, FullConvictionMemoryGivesUpItsWeakestLine) {
  // Every slot holds a line in use, slot 40 the one seen least: a newly
  // convicted line takes that slot and no other, wherever the last one went.
  SpamScorer s;
  uint32_t w32;
  ASSERT_TRUE(SpamScorer::words32(LINE, strlen(LINE), &w32));
  for (int k = 0; k < SPAM_CONV_MAX; k++) convFill(s, 1000, k, 0x10000u + k, 86400u + k, k == 40 ? 1 : 9);
  feat(s, 1000, "QX7%ZP2A", LINE, CONV);
  feat(s, 1200, "W3*KD9LM", LINE, CONV);
  feat(s, 1400, "B8<RT4NE", LINE, CONV);
  EXPECT_EQ(s.convCount(1500), (uint16_t)SPAM_CONV_MAX);
  uint8_t rec[8];
  for (int k = 0; k < SPAM_CONV_MAX; k++) {
    s.convRecord(1500, k, rec);
    const uint32_t fp = rec[0] | rec[1] << 8 | rec[2] << 16 | (uint32_t)rec[3] << 24;
    EXPECT_EQ(fp, k == 40 ? w32 : 0x10000u + k) << k;
  }
  // An expired slot goes before any live one, however little that one is used.
  SpamScorer e;
  for (int k = 0; k < SPAM_CONV_MAX; k++) convFill(e, 1000, k, 0x10000u + k, k == 7 ? 100u : 86400u, k == 40 ? 0 : 9);
  feat(e, 1000, "QX7%ZP2A", LINE, CONV);
  feat(e, 1200, "W3*KD9LM", LINE, CONV);
  feat(e, 1400, "B8<RT4NE", LINE, CONV);
  e.convRecord(1500, 7, rec);
  EXPECT_EQ(rec[0] | rec[1] << 8 | rec[2] << 16 | (uint32_t)rec[3] << 24, w32);
}

static const int FAST = 21;   // fast_rep input, log1p of the count
static float fastCount(SpamScorer& s, uint32_t t, const char* name, const char* text) {
  return roundf(expm1f(feat(s, t, name, text, FAST)));
}

TEST(SpamScorer, FastResendsCountAcrossChangedText) {
  SpamScorer s;
  const char* a = "Bot Alert: battery status low now";
  const char* b = "Bot Alert: failed to connect again";
  EXPECT_EQ(fastCount(s, 1000, "Alert Name", a), 0.0f);   // the first copy is not a resend
  for (int k = 1; k <= 5; k++) EXPECT_EQ(fastCount(s, 1000 + 8 * k, "Alert Name", a), (float)k);
  // New text: its first copy is no repeat, so it shows nothing (resends sent under
  // a regular's name must not mark their own new lines); its repeat carries the count on.
  EXPECT_EQ(fastCount(s, 1100, "Alert Name", b), 0.0f);
  EXPECT_EQ(fastCount(s, 1108, "Alert Name", b), 6.0f);
  EXPECT_EQ(fastCount(s, 1116, "Other Name", b), 0.0f);   // another name's copy is not its resend
  EXPECT_EQ(fastCount(s, 1100 + 3700, "Alert Name", "a fresh message after the hour"), 0.0f);   // the hour has passed
}

TEST(SpamScorer, SlowResendsAndShortTextAreNotFastResends) {
  SpamScorer s;
  const char* line = "anyone hear me from the hill today";
  for (int k = 0; k < 6; k++) feat(s, 1000 + 60 * k, "Dave", line, FAST);   // a minute apart: not fast
  EXPECT_EQ(fastCount(s, 1400, "Dave", line), 0.0f);
  for (int k = 0; k < 6; k++) feat(s, 2000 + 4 * k, "Carol T114", "test", FAST);   // radio test: short text
  EXPECT_EQ(fastCount(s, 2030, "Carol T114", "test"), 0.0f);
  const char* reply = "@[Bob M0ABC] heard you here at three hops";
  for (int k = 0; k < 6; k++) feat(s, 3000 + 4 * k, "Helper Bot", reply, FAST);   // a reply resent fast counts:
  EXPECT_EQ(fastCount(s, 3030, "Helper Bot", reply), 6.0f);                       // an @[name] prefix is no way round
}

TEST(SpamScorer, ConvictedLineIsSpamOnSightFromNewNamesAndReposters) {
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  feat(s, 940, "Second Account", LINE, CONV);
  for (int i = 0; i < 11; i++) s.score(1000 + i * 60, 0x2A, 0x11, 3, 64, "Repost Account", 14, LINE, strlen(LINE));
  feat(s, 5000, "Alice", "morning", CONV);
  feat(s, 9000, "Alice", "evening", CONV);   // Alice is a regular now
  // A regular using the line once (relaying it, quoting it) is the model's call, not the rule's.
  s.score(9060, 0x21, 0x11, 2, 64, "Alice", 5, LINE, strlen(LINE));
  EXPECT_FALSE(s.lastFloored());
  // The same regular posting it again is pushing it.
  EXPECT_EQ(s.score(9200, 0x21, 0x11, 2, 64, "Alice", 5, LINE, strlen(LINE)), SPAM_CONV_FLOOR);
  EXPECT_TRUE(s.lastFloored());
  // And a name never seen before is held on its first copy.
  EXPECT_EQ(s.score(9300, 0x23, 0x11, 2, 64, "Zed Newcomer", 12, LINE, strlen(LINE)), SPAM_CONV_FLOOR);
  EXPECT_TRUE(s.lastFloored());
}

TEST(SpamScorer, NetRollCallIsNotACampaign) {
  // A weekly net: regulars and a few newcomers check in with the same words
  // within minutes. New names are a minority of the posts, so the line is not
  // convicted and nobody is held by a rule.
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  const char* reg[] = { "Alice", "Bob M0ABC", "Carol T114", "Dave", "Eve 2E0XYZ", "Frank P4", "Grace V3", "Heidi" };
  for (int i = 0; i < 8; i++) feat(s, 100 + i * 4000, reg[i], "morning all", CONV);   // met one at a time,
  for (int i = 0; i < 8; i++) EXPECT_EQ(nmNew(s, 40000 + i * 50, reg[i]), 0.0f);      // so all familiar now
  const char* l = "good evening checking into the weekly mesh net";
  const char* fresh[] = { "Ivan", "Judy", "Mallory", "Niamh" };
  int k = 0;
  for (int i = 0; i < 12; i++) {
    const char* who = i % 3 == 2 ? fresh[k++] : reg[i - k];
    s.score(50000 + i * 40, (uint8_t)(0x20 + i % 3), 0x11, 3, 64, who, strlen(who), l, strlen(l));
    EXPECT_FALSE(s.lastFloored()) << i << " " << who;
  }
  EXPECT_EQ(s.convCount(50600), 0u);
}

TEST(SpamScorer, RelayedEmergencyLineIsNotHeldByARule) {
  // One station calls, others relay the same words once each.
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  const char* reg[] = { "Alice", "Bob M0ABC", "Carol T114", "Dave", "Eve 2E0XYZ", "Frank P4" };
  for (int i = 0; i < 6; i++) feat(s, 100 + i * 4000, reg[i], "morning all", CONV);
  for (int i = 0; i < 6; i++) EXPECT_EQ(nmNew(s, 30000 + i * 50, reg[i]), 0.0f);
  const char* l = "RELAY walker injured on the ridge path north of the summit";
  for (int i = 0; i < 6; i++) {
    s.score(40000 + i * 40, (uint8_t)(0x20 + i % 2), 0x11, 5, 64, reg[i], strlen(reg[i]), l, strlen(l));
    EXPECT_FALSE(s.lastFloored()) << reg[i];
  }
  // Two passers-by with new names relay it too: still no campaign (three new names make one).
  s.score(40300, 0x20, 0x11, 5, 64, "Ivan", 4, l, strlen(l));
  s.score(40400, 0x21, 0x11, 5, 64, "Judy", 4, l, strlen(l));
  EXPECT_FALSE(s.lastFloored());
  EXPECT_EQ(s.convCount(40500), 0u);
}

TEST(SpamScorer, ScheduledBotIsNotAFlood) {
  // The same template every 30 minutes for a day: ten and more copies in 6 h,
  // but two messages an hour is a schedule, not a burst.
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  char text[80];
  for (int i = 0; i < 48; i++) {
    snprintf(text, sizeof(text), "Weather update temp %dC wind %dmph pressure %d humidity %d", i % 9, i % 13, 1000 + i, 60 + i % 30);
    s.score(1000 + i * 1800, 0x2A, 0x11, 4, 64, "WX Bot Ridge", 12, text, strlen(text));
    EXPECT_FALSE(s.lastFloored()) << i;
  }
  // The same line ten times at one a minute is the flood the rule is for.
  SpamScorer f;
  uint8_t last = 0;
  for (int i = 0; i < 11; i++) {
    snprintf(text, sizeof(text), "Weather update temp %dC wind %dmph pressure %d humidity %d", i % 9, i % 13, 1000 + i, 60 + i % 30);
    last = f.score(1000 + i * 240, 0x2A, 0x11, 4, 64, "WX Bot Ridge", 12, text, strlen(text));
  }
  EXPECT_EQ(last, SPAM_CONV_FLOOR);
  EXPECT_TRUE(f.lastFloored());
}

TEST(SpamScorer, VisitorsWhoStayAreLearnedThrowawaysAreNot) {
  // Many new names through one hub: none is learned on arrival. One that
  // keeps talking (three different lines over ten minutes) is; one that
  // repeats a single line, or leaves, stays new.
  SpamScorer s;
  char name[16];
  for (int i = 0; i < 6; i++) {
    snprintf(name, sizeof(name), "Visitor %c%c", 'A' + i, 'm' + i);
    feat(s, 1000 + i * 20, name, "hello from the rally field today", CONV);
  }
  const char* promo = "Join the new mesh at example dot invalid now";
  EXPECT_EQ(feat(s, 1200, "Guest Pat", "arrived at the field just now", 10), 1.0f);   // arrives in the burst
  feat(s, 1210, "Promo Xy", promo, CONV);
  feat(s, 1220, "Quick Zed", "first line of three", CONV);
  feat(s, 1240, "Quick Zed", "second line of three", CONV);
  EXPECT_EQ(feat(s, 1260, "Quick Zed", "third line inside a minute", 10), 1.0f);     // three lines, no time: not yet
  EXPECT_EQ(feat(s, 1280, "Quick Zed", "and a fourth straight after", 10), 1.0f);
  feat(s, 1500, "Guest Pat", "is the food van open yet", CONV);
  feat(s, 1510, "Promo Xy", promo, CONV);
  feat(s, 1900, "Guest Pat", "signal is good from the car park", CONV);   // third line, eleven minutes in: learned
  feat(s, 1910, "Promo Xy", promo, CONV);
  EXPECT_EQ(feat(s, 2000, "Guest Pat", "see you at the talk", 10), 0.0f);
  EXPECT_EQ(feat(s, 2010, "Promo Xy", promo, 10), 1.0f);                  // one line, however long it stays
}

TEST(SpamScorer, RestoredNamesKeepRegularsKnown) {
  SpamScorer before;
  nmNew(before, 1000, "Alice");
  nmNew(before, 4700, "Bob M0ABC");   // over an hour later: one newcomer at a time is learned
  SpamScorer rebooted, cold;
  moveNames(before, 5000, rebooted, 10);   // a reboot: uptime starts again
  EXPECT_TRUE(rebooted.namesLoaded());
  EXPECT_EQ(nmNew(rebooted, 20, "Alice"), 0.0f);
  EXPECT_EQ(nmNew(rebooted, 30, "Bob M0ABC"), 0.0f);
  EXPECT_EQ(nmNew(rebooted, 40, "X7%Q2*ZP"), 1.0f);   // still spots a new name
  EXPECT_EQ(nmNew(cold, 20, "Alice"), 1.0f);          // what a cold reboot did
}

TEST(SpamScorer, RestoreKeepsBloomRotationSchedule) {
  SpamScorer before, after;
  nmNew(before, 100, "Alice");                          // rotation due at 100 + 7 d
  moveNames(before, 100 + 6 * 86400, after, 50);        // saved a day before rotation
  nmNew(after, 50 + 86400 + 60, "Carol");               // past the rotation point
  nmNew(after, 50 + 8 * 86400 + 60, "Dave");            // and a second rotation
  EXPECT_EQ(nmNew(after, 50 + 8 * 86400 + 120, "Alice"), 1.0f);   // Alice aged out on schedule
}

TEST(SpamScorer, BadNamesHeaderIsRejected) {
  SpamScorer s;
  memset(s.namesBuffer(), 0xFF, SPAM_NAMES_BYTES);
  uint8_t hdr[SPAM_NAMES_HDR] = { 9, 0, 0, 0, 0, 0 };   // unknown version
  EXPECT_FALSE(s.namesRestored(10, hdr));
  EXPECT_FALSE(s.namesLoaded());
  EXPECT_EQ(nmNew(s, 20, "Alice"), 1.0f);               // the junk was cleared, not trusted
}

TEST(SpamScorer, ColdStartWarmsUpBeforeDropping) {
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  s.setThreshold(0);   // every score counts, so only the warm-up decides
  EXPECT_EQ(s.warmRemaining(0), SPAM_WARMUP_S);
  uint8_t sc = s.score(100, 0x21, 0x11, 3, 51, "Alice", 5, "hello", 5);
  EXPECT_TRUE(s.isWarming());
  EXPECT_TRUE(s.flags(sc));          // still counted
  EXPECT_FALSE(s.shouldDrop(sc));    // but not dropped
  sc = s.score(100 + SPAM_WARMUP_S, 0x21, 0x11, 3, 51, "Alice", 5, "hello", 5);
  EXPECT_FALSE(s.isWarming());
  EXPECT_TRUE(s.shouldDrop(sc));
}

TEST(SpamScorer, RestoredNamesSkipWarmUp) {
  SpamScorer before, after;
  before.score(1000, 0x21, 0x11, 3, 51, "Alice", 5, "hello", 5);
  moveNames(before, 1000 + SPAM_WARMUP_S, after, 5);   // saved once its warm-up was over
  after.setMode(SPAM_MODE_DROP);
  after.setThreshold(0);
  EXPECT_EQ(after.warmRemaining(5), 0u);
  uint8_t sc = after.score(10, 0x21, 0x11, 3, 51, "Alice", 5, "hello", 5);
  EXPECT_FALSE(after.isWarming());
  EXPECT_TRUE(after.shouldDrop(sc));
}

// A memory saved part of the way through its warm-up (the first save is an
// hour after the scorer starts, the first message came later) is as warm as
// it was: the node restoring it finishes the warm-up before it drops.
TEST(SpamScorer, RestoredYoungMemoryFinishesItsWarmUp) {
  SpamScorer before, after;
  before.setMode(SPAM_MODE_DROP);
  before.score(600, 0x21, 0x11, 3, 51, "Alice", 5, "hello", 5);   // first message ten minutes after boot
  uint8_t hdr[SPAM_NAMES_HDR];
  before.namesHeader(3600, hdr);                                  // the first save: 50 minutes learned
  EXPECT_EQ(hdr[5], 10);
  EXPECT_TRUE(SpamScorer::namesHeaderValid(hdr));
  moveNames(before, 3600, after, 0);
  after.setMode(SPAM_MODE_DROP);
  after.setThreshold(0);
  EXPECT_EQ(after.warmRemaining(0), 600u);
  uint8_t sc = after.score(30, 0x21, 0x11, 3, 51, "Alice", 5, "hello", 5);
  EXPECT_TRUE(after.isWarming());
  EXPECT_FALSE(after.shouldDrop(sc));
  after.namesHeader(330, hdr);                                    // saved again mid warm-up: what is left carries on
  EXPECT_EQ(hdr[5], 5);
  sc = after.score(30 + 600, 0x21, 0x11, 3, 51, "Alice", 5, "hello", 5);
  EXPECT_FALSE(after.isWarming());
  EXPECT_TRUE(after.shouldDrop(sc));
  // a memory that never scored anything learned nothing: a full warm-up
  SpamScorer idle, next;
  idle.setMode(SPAM_MODE_SHADOW);
  moveNames(idle, 5000, next, 0);
  EXPECT_EQ(next.warmRemaining(0), SPAM_WARMUP_S);
  // files written before the field existed carry 0 there: warm, as they were treated
  uint8_t old_hdr[SPAM_NAMES_HDR] = { SPAM_NAMES_VERSION, 0, 0x80, 0x3A, 0x09, 0 };
  EXPECT_TRUE(SpamScorer::namesHeaderValid(old_hdr));
  uint8_t bad_hdr[SPAM_NAMES_HDR] = { SPAM_NAMES_VERSION, 0, 0x80, 0x3A, 0x09, 200 };
  EXPECT_FALSE(SpamScorer::namesHeaderValid(bad_hdr));
}

TEST(SpamScorer, UpdatePackageScoresLikeBuiltIn) {
  // The package is the built-in model's own bytes: loading it changes nothing.
  SpamScorer a, b;
  ASSERT_TRUE(b.useModelPackage(SPAM_TEST_PKG, sizeof(SPAM_TEST_PKG)));
  EXPECT_FALSE(b.modelBuiltin());
  EXPECT_EQ(b.modelVersion(), a.modelVersion());
  const size_t n = sizeof(SPAM_VECS) / sizeof(SPAM_VECS[0]);
  for (size_t i = 0; i < n; i++) {
    const SpamVec& v = SPAM_VECS[i];
    EXPECT_EQ(a.score(v.t, v.fh, v.ch, v.hops, v.plen, v.s, v.sl, v.x, v.xl),
              b.score(v.t, v.fh, v.ch, v.hops, v.plen, v.s, v.sl, v.x, v.xl)) << i;
  }
}

TEST(SpamScorer, PackageForAnotherFeatureSetIsRefused) {
  SpamScorer s;
  uint8_t pkg[sizeof(SPAM_TEST_PKG)];
  memcpy(pkg, SPAM_TEST_PKG, sizeof(pkg));
  pkg[4]++;   // a model trained on a different feature set
  EXPECT_FALSE(s.useModelPackage(pkg, sizeof(pkg)));
  EXPECT_TRUE(s.modelBuiltin());
  EXPECT_FALSE(s.useModelPackage(SPAM_TEST_PKG, sizeof(SPAM_TEST_PKG) - 1));
}

TEST(SpamScorer, PackageInAnOlderFormatIsRefused) {
  SpamScorer s;
  uint8_t pkg[sizeof(SPAM_TEST_PKG)];
  memcpy(pkg, SPAM_TEST_PKG, sizeof(pkg));
  ASSERT_EQ(pkg[2], SPAM_PKG_FMT);
  pkg[2] = 1;   // written by an exporter from before the values were checked
  EXPECT_FALSE(SpamScorer::packageFits(pkg, sizeof(pkg)));
  EXPECT_FALSE(s.useModelPackage(pkg, sizeof(pkg)));
  EXPECT_TRUE(s.modelBuiltin());
}

TEST(SpamScorer, PackageWithUnusableNumbersIsRefused) {
  // Every float in the package: the 30 input scales, the output scale, the 16
  // hidden biases and the output bias. One bad value anywhere refuses it all.
  const size_t w1s = SPAM_PKG_HDR + 16 * SPAM_NUM_FEATURES, w2s = w1s + 4 * SPAM_NUM_FEATURES + 16;
  const size_t at[] = { w1s, w1s + 4 * (SPAM_NUM_FEATURES - 1), w2s, w2s + 4, w2s + 4 * 16, sizeof(SPAM_TEST_PKG) - 4 };
  const float bad[] = { NAN, -NAN, INFINITY, -INFINITY, 2.0e6f, -2.0e6f };
  SpamScorer s, plain;
  ASSERT_TRUE(SpamScorer::packageValues(SPAM_TEST_PKG, sizeof(SPAM_TEST_PKG)));
  for (size_t a : at) {
    for (float v : bad) {
      uint8_t pkg[sizeof(SPAM_TEST_PKG)];
      memcpy(pkg, SPAM_TEST_PKG, sizeof(pkg));
      memcpy(pkg + a, &v, 4);
      EXPECT_TRUE(SpamScorer::packageFits(pkg, sizeof(pkg)));
      EXPECT_FALSE(SpamScorer::packageValues(pkg, sizeof(pkg))) << a << " " << v;
      EXPECT_FALSE(s.useModelPackage(pkg, sizeof(pkg)));
    }
  }
  EXPECT_TRUE(s.modelBuiltin());   // and the model in use was never touched
  const char* t = "anyone hear me from Leeds?";
  EXPECT_EQ(s.score(1000, 0x21, 0x11, 3, 51, "Alice", 5, t, strlen(t)),
            plain.score(1000, 0x21, 0x11, 3, 51, "Alice", 5, t, strlen(t)));
  // Large but finite weights cannot make the score anything but 0..100.
  uint8_t pkg[sizeof(SPAM_TEST_PKG)];
  memcpy(pkg, SPAM_TEST_PKG, sizeof(pkg));
  const float big = 9.0e5f;
  for (size_t a = w1s; a < w1s + 4 * SPAM_NUM_FEATURES; a += 4) memcpy(pkg + a, &big, 4);
  memcpy(pkg + w2s, &big, 4);
  ASSERT_TRUE(s.useModelPackage(pkg, sizeof(pkg)));
  for (int i = 0; i < 40; i++) {
    EXPECT_LE(s.score(2000 + i * 7, 0x21, 0x11, 3, 51, "QX7ZP2AB", 8, t, strlen(t)), 100);
  }
}

static float count(float x) { return roundf(expm1f(x)); }   // inputs hold log1p of counts

TEST(SpamScorer, NameRatesCountEveryLine) {
  SpamScorer s;
  char msg[48];
  for (int k = 0; k < 5; k++) {
    snprintf(msg, sizeof(msg), "different words each time number %c", 'a' + k);
    feat(s, 1000 + 120 * k, "Busy Name", msg, 22);
  }
  EXPECT_EQ(count(feat(s, 1600, "Busy Name", "one more line from me", 22)), 5.0f);   // name_600
  EXPECT_EQ(count(feat(s, 4000, "Busy Name", "and later another one", 22)), 0.0f);  // ten minutes have passed...
  EXPECT_EQ(count(feat(s, 4010, "Busy Name", "and later another two", 23)), 7.0f);  // ...not the hour (name_1h)
  EXPECT_EQ(count(feat(s, 4020, "Quiet Name", "hello there everyone", 23)), 0.0f);
}

static const int WEEK = 24;   // line_week input
TEST(SpamScorer, LineWeekRemembersALineForDays) {
  SpamScorer s;
  const char* l = "come and join the other mesh today";
  EXPECT_EQ(count(feat(s, 1000, "Name One", l, WEEK)), 0.0f);
  EXPECT_EQ(count(feat(s, 1000 + 86400, "Name Two", l, WEEK)), 1.0f);       // a day later, any name
  EXPECT_EQ(count(feat(s, 1000 + 2 * 86400, "Name Three", l, WEEK)), 2.0f);
  const char* reply = "@[Name One] come and join the other mesh today";   // mentions are left out
  EXPECT_EQ(count(feat(s, 1000 + 2 * 86400 + 60, "Helper Bot", reply, WEEK)), 0.0f);
  // Halved after 3.5 days: three copies count as one.
  EXPECT_EQ(count(feat(s, 1000 + 4 * 86400, "Name Four", l, WEEK)), 1.0f);
}

static const int SHAPE = 25;   // hub_shape_1h input
TEST(SpamScorer, HubShapeCountsLookalikeNewNames) {
  SpamScorer s;
  feat(s, 900, "Alice", "morning all", SHAPE);
  EXPECT_EQ(count(feat(s, 1000, "QX7ZP2AB", "hello from here", SHAPE)), 0.0f);
  EXPECT_EQ(count(feat(s, 1020, "W3KD9LMC", "hello from there", SHAPE)), 1.0f);
  EXPECT_EQ(count(feat(s, 1040, "B8RT4NEX", "hello from nowhere", SHAPE)), 2.0f);   // same shape, new, this hub
  EXPECT_EQ(count(feat(s, 1060, "Carol Ann", "hello from York", SHAPE)), 0.0f);     // another shape
  EXPECT_EQ(count(feat(s, 1080, "Alice", "hello all again", SHAPE)), 0.0f);         // a known name
}

TEST(SpamScorer, OwnersRulesAreSpamOnSight) {
  SpamScorer s;
  const char* l = "everyone should move to the other channel";
  uint8_t last = 0;
  for (int k = 0; k < 11; k++) last = s.score(1000 + 300 * k, 0x2A, 0x11, 3, 64, "Bot Name", 8, l, strlen(l));
  EXPECT_EQ(last, SPAM_CONV_FLOOR);   // ten earlier copies by this name
  const char* a = "Bot Alert: battery status low now";
  for (int k = 0; k < 6; k++) last = s.score(9000 + 8 * k, 0x2C, 0x11, 3, 64, "Alert Name", 10, a, strlen(a));
  EXPECT_EQ(last, SPAM_CONV_FLOOR);   // five fast resends, repeating this line
  feat(s, 100, "Gill M0XYZ", "morning all", CONV);
  for (int k = 0; k < 12; k++) last = s.score(20000 + 600 * k, 0x2D, 0x11, 3, 40, "Gill M0XYZ", 10, "Test", 4);
  EXPECT_LT(last, 80);   // a stable name's radio tests are normal, however many
}

TEST(SpamScorer, RepliesAreHeldOnlyForNewFlaggedSenders) {
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  feat(s, 100, "Alice", "morning all", CONV);
  const char* l = "everyone should move to the other channel";
  feat(s, 900, "Bob M0ABC", l, CONV);   // a second name: Alice's flood alone would convict nothing
  for (int k = 0; k < 11; k++) s.score(1000 + 300 * k, 0x2A, 0x11, 3, 64, "Alice", 5, l, strlen(l));
  const char* r1 = "@[Alice] please stop";
  EXPECT_FALSE(s.mentionsFlagged(5000, r1, strlen(r1)));   // familiar: the name may be borrowed
  EXPECT_EQ(s.score(5100, 0x2B, 0x11, 3, 64, "QX7ZP2AB", 8, l, strlen(l)), SPAM_CONV_FLOOR);   // convicted line, new name
  const char* r2 = "@[QX7ZP2AB] please stop";
  burstOf(s, 5150, "Rx Bot");
  EXPECT_FALSE(s.mentionsFlagged(5200, r1, strlen(r1)));
  EXPECT_TRUE(s.mentionsFlagged(5200, r2, strlen(r2)));
}

TEST(SpamScorer, StateFitsBudget) {
  // Static: two pointers, counters and settings. The built-in weights stay in
  // flash.
  EXPECT_LE(sizeof(SpamScorer), 48u);
  // Heap, only while the scorer is on: ring (4 KB) + near-copy signatures
  // (1 KB) + the rules' second word map and letter skeleton (2 KB) + new,
  // fast, mention and visitor bits + name shapes (512 B) + two 4 KB Bloom
  // generations + line-week sketch (1 KB) + flagged senders (128 B) +
  // convicted lines (1.2 KB) + vouched names + the slow-repeat sketches
  // (1 KB per name and line, 512 B per name)
  EXPECT_LE(SpamScorer::stateBytes(), 20200u);
}

TEST(SpamScorer, MemoryIsHeldOnlyWhileSwitchedOn) {
  SpamScorer s;
  s.setMode(SPAM_MODE_OFF);
  EXPECT_FALSE(s.hasState());
  EXPECT_FALSE(s.takeRestore());       // nothing to load saved names into
  EXPECT_EQ(s.namesData(), nullptr);
  EXPECT_EQ(s.convCount(100), 0u);
  s.setMode(SPAM_MODE_SHADOW);
  EXPECT_TRUE(s.hasState());
  EXPECT_TRUE(s.takeRestore());        // once: the filter loads the saved names and lines now
  EXPECT_FALSE(s.takeRestore());
  feat(s, 100, "Alice", "morning all", CONV);
  feat(s, 4000, "Alice", "evening all", CONV);
  EXPECT_EQ(nmNew(s, 8000, "Alice"), 0.0f);
  s.setMode(SPAM_MODE_DROP);           // changing between on modes keeps what was learned
  EXPECT_FALSE(s.takeRestore());
  EXPECT_EQ(nmNew(s, 8100, "Alice"), 0.0f);
  s.setMode(SPAM_MODE_OFF);            // off gives the memory back
  EXPECT_FALSE(s.hasState());
  s.setMode(SPAM_MODE_SHADOW);
  EXPECT_TRUE(s.takeRestore());        // and on again asks for the saved copy again
  EXPECT_EQ(nmNew(s, 8200, "Alice"), 1.0f);
}

TEST(SpamScorer, CopiesOwnTheirMemory) {
  SpamScorer a;
  feat(a, 100, "Alice", "morning all", CONV);
  feat(a, 4000, "Alice", "evening all", CONV);
  ASSERT_TRUE(a.useModelPackage(SPAM_TEST_PKG, sizeof(SPAM_TEST_PKG)));
  SpamScorer b = a;
  a.setMode(SPAM_MODE_OFF);            // frees a's state, not b's
  a.useBuiltinModel();
  EXPECT_FALSE(b.modelBuiltin());
  EXPECT_EQ(nmNew(b, 8000, "Alice"), 0.0f);
  SpamScorer c;
  c = b;
  c = c;
  EXPECT_EQ(nmNew(c, 8100, "Alice"), 0.0f);
}

static uint8_t scoreOf(SpamScorer& s, uint32_t t, const char* name, const char* text, uint8_t hub = 0x2A) {
  return s.score(t, hub, 0x11, 3, 64, name, strlen(name), text, strlen(text));
}

TEST(SpamScorer, HighRateFromOneNameIsSpamOnSight) {
  // SPAM_RATE_FLOOR messages in ten minutes, every one a different line, and
  // the model scoring SPAM_RATE_SCORE or more: the rule needs both, so a
  // lively chat the model finds ordinary is not held by its rate alone.
  SpamScorer s;
  char text[48];
  bool held = false;
  for (int i = 0; i < SPAM_RATE_FLOOR + 3; i++) {
    snprintf(text, sizeof(text), "reading %c%c is %d", 'a' + i, 'k' + i % 7, 100 + i * 13);
    const uint8_t got = scoreOf(s, 1000 + i * 30, "Sensor Node", text);
    if (i < SPAM_RATE_FLOOR) EXPECT_FALSE(s.lastFloored()) << i;
    else if (s.lastFloored()) {
      EXPECT_EQ(got, SPAM_CONV_FLOOR);
      held = true;
    } else EXPECT_LT(got, SPAM_RATE_SCORE) << i;   // at the rate, but the model is not doubtful yet
  }
  EXPECT_TRUE(held);
  // The same number of messages over an hour is no rate at all.
  SpamScorer slow;
  for (int i = 0; i < 2 * SPAM_RATE_FLOOR; i++) {
    snprintf(text, sizeof(text), "reading %c%c is %d", 'a' + i % 26, 'k' + i % 7, 100 + i * 13);
    scoreOf(slow, 1000 + i * 120, "Sensor Node", text);
    EXPECT_FALSE(slow.lastFloored()) << i;
  }
}

TEST(SpamScorer, RepeatsOfASentenceAreTheModelsToHold) {
  // One name repeating a sentence every 40 s. No rule says spam on sight
  // before SPAM_SELF_FLOOR copies (the "dense repeats" rule was removed: on
  // real traffic it held template bots and people more often than floods);
  // the model holds it from the eighth copy.
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  const char* line = "calling any station on the ridge this evening please";
  for (int i = 0; i < SPAM_SELF_FLOOR; i++) {
    const uint8_t got = scoreOf(s, 1000 + i * 40, "Loud Name", line);
    EXPECT_FALSE(s.lastFloored()) << i;
    if (i < 4) EXPECT_LT(got, 90) << i;
    if (i >= 7) EXPECT_GE(got, 90) << i;
  }
  scoreOf(s, 1000 + SPAM_SELF_FLOOR * 40, "Loud Name", line);
  EXPECT_TRUE(s.lastFloored());   // SPAM_SELF_FLOOR copies in a burst
  // Many copies, but slowly: a radio test every ten minutes stays normal.
  SpamScorer slow;
  for (int i = 0; i < 20; i++) {
    scoreOf(slow, 1000 + i * 600, "Gill M0XYZ", "cq cq");
    EXPECT_FALSE(slow.lastFloored()) << i;
  }
  // Busy, but with different lines: only the rate rule could apply, and it does not yet.
  SpamScorer chat;
  const char* lines[] = { "ok", "yes here", "cq cq", "copy", "73", "2 hops", "cq cq", "good", "thanks", "cq cq" };
  for (int i = 0; i < 10; i++) {
    scoreOf(chat, 1000 + i * 40, "Busy Name", lines[i]);
    EXPECT_FALSE(chat.lastFloored()) << i;
  }
}

TEST(SpamScorer, ProbeWordsAreNotARepeatButTheRateRuleStillCatchesAFlood) {
  // "test", "ping", "!path": a person checking a radio says the same short
  // thing many times. No repeat rule holds that; a flood of them still meets
  // the rate rule at SPAM_RATE_FLOOR messages in ten minutes.
  const char* probes[] = { "test", "ping", "!path" };
  for (const char* p : probes) {
    SpamScorer s;
    scoreOf(s, 100, "Gill M0XYZ", "morning all");
    for (int i = 0; i < 10; i++) {   // one every 70 s: nine in any ten minutes
      scoreOf(s, 5000 + i * 70, "Gill M0XYZ", p);
      EXPECT_FALSE(s.lastFloored()) << p << " " << i;
    }
    SpamScorer f;
    uint8_t got = 0;
    for (int i = 0; i <= SPAM_RATE_FLOOR; i++) got = scoreOf(f, 5000 + i * 20, "Loud Name", p);
    EXPECT_TRUE(f.lastFloored()) << p;
    EXPECT_EQ(got, SPAM_CONV_FLOOR) << p;
  }
}

static const int HUB_RAND = 26, LINE_NAMES = 27, SELF_NEAR = 28, NEAR_NEW = 29;
static float featVia(SpamScorer& s, uint32_t t, uint8_t hub, const char* name, const char* text, int i) {
  float f[SPAM_NUM_FEATURES];
  s.observe(t, hub, 0x11, 3, 64, name, strlen(name), text, strlen(text), f);
  return f[i];
}

TEST(SpamScorer, RandomLookingNames) {
  const char* yes[] = { "QX7ZP2AB", "W3*KD9LMQ", "K7Q2M9XR4T", "aB3xK9mQ", "x7Kq2LmP9w", "ZZTOPQRSTU" };
  const char* no[] = { "Alice", "Bob M0ABC",        // a regular, a callsign after a name
                       "DEADBEEF", "a1b2c3d4e5f6",  // default names are hex key prefixes
                       "Meshtastic", "sunnyside42", // a word, a word with a number
                       "QX7ZP2A", "QX7ZP2ABCD123",  // too short, too long
                       "QX7 ZP2AB", "QX7ZP2A\xC3\xA9", "" };
  for (const char* n : yes) EXPECT_TRUE(SpamScorer::randomName(n, strlen(n))) << n;
  for (const char* n : no) EXPECT_FALSE(SpamScorer::randomName(n, strlen(n))) << n;
}

TEST(SpamScorer, HubRandomNamesCountNewRandomLookingNames) {
  SpamScorer s;
  feat(s, 100, "Alice", "morning all", CONV);
  feat(s, 4000, "Alice", "evening all", CONV);
  EXPECT_EQ(featVia(s, 8000, 0x2A, "QX7ZP2AB", "hello", HUB_RAND), log1pf(1.0f));    // the first one
  EXPECT_EQ(featVia(s, 8010, 0x2A, "Dave", "hello there", HUB_RAND), 0.0f);          // new, but an ordinary name
  EXPECT_EQ(featVia(s, 8020, 0x2A, "Alice", "hi", HUB_RAND), 0.0f);                  // familiar
  EXPECT_EQ(featVia(s, 8030, 0x2B, "W3KD9LMQ", "hello", HUB_RAND), log1pf(1.0f));    // another hub: its first
  EXPECT_EQ(featVia(s, 8040, 0x2A, "K7Q2M9XR", "hello", HUB_RAND), log1pf(2.0f));    // one before it via this hub
  EXPECT_EQ(featVia(s, 8050, 0x2A, "T4N8B2VC", "hello", HUB_RAND), log1pf(3.0f));
  EXPECT_EQ(featVia(s, 8050 + SPAM_W_HOUR_S + 60, 0x2A, "H6J3F9DS", "hello", HUB_RAND), log1pf(1.0f));   // an hour on
}

TEST(SpamScorer, RandomNameBurstViaOneHubIsSpamOnSight) {
  SpamScorer s;
  scoreOf(s, 1000, "QX7ZP2AB", "hello");
  EXPECT_FALSE(s.lastFloored());            // one odd name is just a newcomer
  scoreOf(s, 1020, "Dave", "hello there");
  EXPECT_FALSE(s.lastFloored());
  EXPECT_EQ(scoreOf(s, 1040, "W3KD9LMQ", "anyone about"), SPAM_CONV_FLOOR);   // the second one this hour
  EXPECT_TRUE(s.lastFloored());
  scoreOf(s, 1060, "K7Q2M9XR", "radio check", 0x2B);
  EXPECT_FALSE(s.lastFloored());            // through another repeater: not this burst
  scoreOf(s, 1080, "Erin", "what is going on");
  EXPECT_FALSE(s.lastFloored());            // ordinary new names are untouched by it
}

TEST(SpamScorer, LineNamesCountsDistinctSenders) {
  SpamScorer s;
  EXPECT_EQ(feat(s, 1000, "Alice", LINE, LINE_NAMES), log1pf(1.0f));
  EXPECT_EQ(feat(s, 1100, "Alice", LINE, LINE_NAMES), log1pf(1.0f));       // the same name again
  EXPECT_EQ(feat(s, 1200, "Bob M0ABC", LINE, LINE_NAMES), log1pf(2.0f));
  EXPECT_EQ(feat(s, 1300, "Bob M0ABC", "another line altogether here", LINE_NAMES), log1pf(1.0f));
  EXPECT_EQ(feat(s, 1400, "Carol T114", LINE, LINE_NAMES), log1pf(3.0f));
  for (int i = 0; i < 12; i++) {
    char name[16];
    snprintf(name, sizeof(name), "Member %c", 'A' + i);
    feat(s, 1500 + i * 10, name, LINE, LINE_NAMES);
  }
  EXPECT_EQ(feat(s, 1700, "Dave", LINE, LINE_NAMES), log1pf(1.0f + SPAM_LINE_NAMES_CAP));   // capped
}

TEST(SpamScorer, NearCopiesAreCountedAcrossChangedWords) {
  const char* a = "Join the new mesh at example dot invalid now";
  const char* b = "Join the new mesh at example dot invalid today";      // a word changed
  const char* c = "Join our new mesh at example dot invalid now friends"; // one changed, one added
  const char* other = "the repeater on the hill lost power again last night";
  uint32_t wa, wb;
  uint16_t sa, sb, sc, so, sm, sh;
  ASSERT_TRUE(SpamScorer::words32(a, strlen(a), &wa, &sa));
  ASSERT_TRUE(SpamScorer::words32(b, strlen(b), &wb, &sb));
  ASSERT_TRUE(SpamScorer::words32(c, strlen(c), &wb, &sc));
  ASSERT_TRUE(SpamScorer::words32(other, strlen(other), &wb, &so));
  EXPECT_NE(wa, wb);                                    // different lines to the exact fingerprint
  EXPECT_LE(__builtin_popcount(sa ^ sb), SPAM_NEAR_BITS);
  EXPECT_LE(__builtin_popcount(sa ^ sc), SPAM_NEAR_BITS);
  EXPECT_GT(__builtin_popcount(sa ^ so), SPAM_NEAR_BITS);
  EXPECT_FALSE(SpamScorer::words32("cq cq", 5, &wb, &sh));
  EXPECT_EQ(sh, 0);                                     // short text has no signature
  (void)sm;

  SpamScorer s;
  feat(s, 100, "Alice", "morning all", CONV);
  feat(s, 4000, "Alice", "evening all", CONV);
  EXPECT_EQ(feat(s, 8000, "QX7%ZP2A", a, NEAR_NEW), 0.0f);
  EXPECT_EQ(feat(s, 8100, "W3*KD9LM", b, NEAR_NEW), log1pf(1.0f));   // a near copy by another new name
  EXPECT_EQ(feat(s, 8200, "B8<RT4NE", c, NEAR_NEW), log1pf(2.0f));
  EXPECT_EQ(feat(s, 8300, "Alice", other, NEAR_NEW), 0.0f);
  EXPECT_EQ(feat(s, 8400, "Alice", a, SELF_NEAR), 0.0f);             // its own near copies: none yet
  EXPECT_EQ(feat(s, 8500, "Alice", b, SELF_NEAR), log1pf(1.0f));
  EXPECT_EQ(feat(s, 8600, "Alice", c, SELF_NEAR), log1pf(2.0f));
  EXPECT_EQ(feat(s, 8700, "Alice", other, SELF_NEAR), log1pf(1.0f)); // its one earlier copy of that line
  EXPECT_EQ(feat(s, 8600 + SPAM_W_HOUR_S, "Alice", a, SELF_NEAR), log1pf(1.0f));   // counted over the hour only
}

TEST(SpamScorer, NearCopyFloodByOneNameIsHeldByTheModel) {
  // One name, a sentence with a word swapped every time: no exact repeat at
  // all. The model counts near copies (self_near) and holds it by the tenth.
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  const char* tail[] = { "now", "today", "tonight", "friends", "please", "quickly", "soon", "everyone", "folks", "again" };
  char text[80];
  bool held = false;
  for (int i = 0; i < 10; i++) {
    snprintf(text, sizeof(text), "Join the new mesh at example dot invalid %s", tail[i]);
    const uint8_t got = scoreOf(s, 1000 + i * 45, "Promo Name", text);
    EXPECT_FALSE(s.lastFloored()) << i;
    if (i < 6) EXPECT_LT(got, 90) << i;
    else held |= got >= 90;
  }
  EXPECT_TRUE(held);
}

TEST(SpamScorer, RandomNamePostingANearCopyIsSpamOnSight) {
  SpamScorer s;
  scoreOf(s, 1000, "Promo Name", "Join the new mesh at example dot invalid now", 0x31);
  EXPECT_FALSE(s.lastFloored());
  // Another new name, random-looking, via another repeater, a word changed.
  EXPECT_EQ(scoreOf(s, 1900, "QX7ZP2AB", "Join the new mesh at example dot invalid today", 0x32), SPAM_CONV_FLOOR);
  EXPECT_TRUE(s.lastFloored());
  // An ordinary new name doing the same is left to the model.
  scoreOf(s, 2800, "Erin", "Join the new mesh at example dot invalid tonight", 0x33);
  EXPECT_FALSE(s.lastFloored());
}

TEST(SpamScorer, ReplyBotsAreNotCaughtByTheCopyRules) {
  // A wanted bot answers each tester with the same words and a different
  // mention. The mention stays in the fingerprint, so these are different
  // lines, and a text with a mention has no near-copy signature at all.
  // Each tester posted first, so the rules see an answer and leave it alone.
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  feat(s, 100, "Rx Bot", "online", CONV);
  feat(s, 4000, "Rx Bot", "online", CONV);
  const char* who[] = { "Alice", "Bob M0ABC", "Carol T114", "Dave", "Erin", "Frank P4",
                        "Grace V3", "Heidi", "Ivan", "Judy", "Mallory", "Niamh" };
  char text[80];
  uint32_t w0 = 0, w1 = 0;
  for (int i = 0; i < 12; i++) {
    scoreOf(s, 8000 + i * 45 - 20, who[i], "test");
    snprintf(text, sizeof(text), "@[%s] heard you in Leeds via 3 hops", who[i]);
    float f[SPAM_NUM_FEATURES];
    SpamScorer probe = s;
    probe.observe(8000 + i * 45, 0x2A, 0x11, 3, 64, "Rx Bot", 6, text, strlen(text), f);
    EXPECT_EQ(f[19], 0.0f) << i;          // self_rep: never the same line twice
    EXPECT_EQ(f[SELF_NEAR], 0.0f) << i;
    EXPECT_EQ(f[NEAR_NEW], 0.0f) << i;
    const uint8_t got = scoreOf(s, 8000 + i * 45, "Rx Bot", text);
    EXPECT_FALSE(s.lastFloored()) << i;
    EXPECT_FALSE(s.shouldDrop(got)) << i << " scored " << (int)got;
    uint32_t w;
    ASSERT_TRUE(SpamScorer::words32(text, strlen(text), &w));
    if (i == 0) w0 = w;
    if (i == 1) w1 = w;
  }
  EXPECT_NE(w0, w1);
}

TEST(SpamScorer, OldEventsAreForgottenBeforeTheClockWraps) {
  // Ring times are 16-bit ticks (72.8 h a lap). Whatever the traffic between,
  // a line sent one lap ago must not count as sent just now.
  const uint32_t lap = 65536UL * SPAM_TICK_S;
  const char* l = "everyone should move to the other channel";
  SpamScorer quiet;                         // nothing in between
  feat(quiet, 1000, "Carol T114", l, 19);
  feat(quiet, 1010, "Carol T114", l, 19);
  EXPECT_EQ(feat(quiet, 1010 + lap, "Carol T114", l, 19), 0.0f);
  EXPECT_EQ(feat(quiet, 1020 + lap, "Carol T114", l, 19), log1pf(1.0f));
  SpamScorer steady;                        // a message every 50 minutes throughout
  feat(steady, 1000, "Carol T114", l, 19);
  feat(steady, 1010, "Carol T114", l, 19);
  char text[32];
  for (uint32_t t = 4000; t < 1000 + lap; t += 3000) {
    snprintf(text, sizeof(text), "note %lu", (unsigned long)t);
    feat(steady, t, "Alice", text, 19);
  }
  EXPECT_EQ(feat(steady, 1005 + lap, "Carol T114", l, 19), 0.0f);   // self_rep
  EXPECT_EQ(feat(steady, 1012 + lap, "Carol T114", l, 22), log1pf(1.0f));   // name_600: only the one just sent
  // Uptime far past 32-bit milliseconds (49.7 days) and near the end of 32-bit seconds.
  SpamScorer late;
  const uint32_t far = 0xFFFFF000u;
  feat(late, far, "Carol T114", l, 19);
  EXPECT_EQ(feat(late, far + 40, "Carol T114", l, 19), log1pf(1.0f));
  EXPECT_EQ(feat(late, far + 80, "Carol T114", l, 22), log1pf(2.0f));
}

int main(int argc, char **argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}

// ---- line identity and the campaign, vouch and visitor rules ----

static bool sameLine(const char* a, const char* b) {
  uint16_t x[3], y[3];
  SpamScorer::lineIds(a, strlen(a), x);
  SpamScorer::lineIds(b, strlen(b), y);
  const bool maps = x[0] && y[0] && __builtin_popcount(x[0] ^ y[0]) <= SPAM_NEAR_BITS
                    && __builtin_popcount(x[1] ^ y[1]) <= SPAM_NEAR_BITS;
  return maps || (x[2] && x[2] == y[2]);
}

static const char* PITCH = "Free mesh upgrade keys for every radio grab yours from example dot invalid tonight";

TEST(SpamScorer, LineIdentitySurvivesDisguisesAndMentions) {
  // Cyrillic lookalikes for a, e, o and zero-width spaces break the words but
  // not the consonant skeleton.
  const char* disguised = "Fr\xD0\xB5\xD0\xB5 m\xD0\xB5sh upgr\xD0\xB0" "d\xD0\xB5 k\xD0\xB5ys f\xD0\xBEr \xD0\xB5v\xD0\xB5ry r\xD0\xB0" "di\xD0\xBE "
                          "gr\xD0\xB0" "b y\xD0\xBEurs fr\xD0\xBEm \xD0\xB5x\xD0\xB0mpl\xD0\xB5 d\xD0\xBEt inv\xD0\xB0lid t\xD0\xBEnight";
  const char* zero_width = "Fr\xE2\x80\x8B" "ee me\xE2\x80\x8Bsh upg\xE2\x80\x8Brade ke\xE2\x80\x8Bys for ev\xE2\x80\x8B" "ery ra\xE2\x80\x8B" "dio "
                           "gr\xE2\x80\x8B" "ab yo\xE2\x80\x8Burs fr\xE2\x80\x8Bom exa\xE2\x80\x8Bmple dot inv\xE2\x80\x8B" "alid ton\xE2\x80\x8Bight";
  EXPECT_TRUE(sameLine(PITCH, disguised));
  EXPECT_TRUE(sameLine(PITCH, zero_width));
  // A mention in front is stripped; one word changed is still the line.
  EXPECT_TRUE(sameLine(PITCH, "@[Alice] Free mesh upgrade keys for every radio grab yours from example dot invalid tonight"));
  EXPECT_TRUE(sameLine(PITCH, "Free mesh upgrade keys for every radio grab yours from example dot invalid today"));
  // Other sentences are other lines, and short text has no identity at all.
  EXPECT_FALSE(sameLine(PITCH, "Anyone heading up to the repeater site on Saturday to look at the antenna"));
  EXPECT_FALSE(sameLine("morning all", "morning all"));
  uint16_t ids[3];
  SpamScorer::lineIds("ok", 2, ids);
  EXPECT_EQ(ids[0], 0);
  EXPECT_EQ(ids[2], 0);
}

// Regulars: each met alone, hours apart, so the name memory holds them.
static const char* REGS[] = { "Alice", "Bob M0ABC", "Carol T114", "Dave", "Eve 2E0XYZ", "Frank P4", "Grace V3", "Heidi" };
static void meetRegulars(SpamScorer& s, int n = 8) {
  for (int i = 0; i < n; i++) feat(s, 100 + i * 4000, REGS[i], "morning all", CONV);
  for (int i = 0; i < n; i++) EXPECT_EQ(nmNew(s, 40000 + i * 50, REGS[i]), 0.0f);
}

TEST(SpamScorer, LineFromSeveralNewNamesIsSpamOnSight) {
  // Slow enough that no burst rule sees it, each copy changed by a word and
  // sent via another hub: the SPAM_CAMP_NEW-th new name and later are held.
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  meetRegulars(s);
  const char* names[] = { "Olly", "Pippa", "Quentin", "Rosie", "Stan", "Tilly", "Umar" };
  const char* tail[] = { "tonight", "today", "now", "soon", "friday", "sunday", "monday" };
  char text[120];
  for (int i = 0; i < 7; i++) {
    snprintf(text, sizeof(text), "Free mesh upgrade keys for every radio grab yours from example dot invalid %s", tail[i]);
    scoreOf(s, 50000 + i * 500, names[i], text, (uint8_t)(0x40 + i));
    EXPECT_EQ(s.lastFloored(), i >= SPAM_CAMP_NEW) << i;
  }
  // A regular quoting it once is not part of the campaign.
  scoreOf(s, 54000, "Alice", PITCH);
  EXPECT_FALSE(s.lastFloored());
}

TEST(SpamScorer, LineKeptUpByEstablishedNamesIsSpamOnSight) {
  // Aged or borrowed names: nothing is new, but SPAM_CAMP_REP names each
  // repeat one line. Once others have, a name posting it again is held.
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  meetRegulars(s);
  int held = 0;
  for (int i = 0; i < 16; i++) {
    scoreOf(s, 50000 + i * 60, REGS[i % 4], PITCH, (uint8_t)(0x40 + i % 4));
    if (i < 4) EXPECT_FALSE(s.lastFloored()) << i;   // every name's first copy
    held += s.lastFloored();
  }
  EXPECT_GE(held, 8);
  // The same four names in conversation, a line each, are left alone.
  SpamScorer chat;
  chat.setMode(SPAM_MODE_DROP);
  meetRegulars(chat);
  const char* lines[] = { "anyone heading up to the repeater site on saturday", "yes about ten if the weather holds for us",
                          "can you bring the spare coax and the meter", "will do see you at the gate then" };
  for (int i = 0; i < 16; i++) {
    char text[100];
    snprintf(text, sizeof(text), "%s %d", lines[i % 4], i);
    scoreOf(chat, 50000 + i * 60, REGS[i % 4], text, (uint8_t)(0x40 + i % 4));
    EXPECT_FALSE(chat.lastFloored()) << i;
  }
}

TEST(SpamScorer, UnaskedMentionsDoNotHideARepeat) {
  // One line sent at a list of people who said nothing: the mentions are
  // stripped and it is the same line every time.
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  meetRegulars(s);
  feat(s, 45000, "Loud Name", "hello all", CONV);
  char text[120];
  bool held = false;
  uint8_t got = 0;
  for (int i = 0; i < 12; i++) {
    snprintf(text, sizeof(text), "@[Nobody %d] grab your free upgrade keys from example dot invalid", i);
    got = scoreOf(s, 50000 + i * 40, "Loud Name", text);
    held |= s.lastFloored() || got >= 90;
  }
  EXPECT_TRUE(held);
  EXPECT_TRUE(s.lastFloored() || got >= 90);
}

TEST(SpamScorer, RelayedCallVouchesForItsSender) {
  // A regular repeats an urgent line every 25 s. Alone, that is a repeat and
  // is held; once three regulars have each relayed it, it is not.
  const char* call = "walker injured on the ridge path north of the summit need help";
  const char* relay = "RELAY walker injured on the ridge path north of the summit need help";
  for (int relayed = 0; relayed < 2; relayed++) {
    SpamScorer s;
    s.setMode(SPAM_MODE_DROP);
    meetRegulars(s);
    scoreOf(s, 50000, "Alice", call);
    scoreOf(s, 50025, "Alice", call);
    if (relayed)
      for (int i = 1; i <= SPAM_VOUCH_ECHO; i++) {
        scoreOf(s, 50020 + i * 5, REGS[i], relay, (uint8_t)(0x30 + i));
        EXPECT_FALSE(s.lastFloored()) << REGS[i];
      }
    int held = 0;
    for (int i = 0; i < 12; i++) {   // 14 messages in all: under the rate rule, which a vouch does not lift
      const uint8_t got = scoreOf(s, 50050 + i * 25, "Alice", call);
      held += s.lastFloored() || s.flags(got);
    }
    if (relayed) EXPECT_EQ(held, 0);
    else EXPECT_GE(held, 4);
  }
}

TEST(SpamScorer, VouchIsABudgetAndNewNamesDoNotVouch) {
  const char* call = "walker injured on the ridge path north of the summit need help";
  const char* relay = "RELAY walker injured on the ridge path north of the summit need help";
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  meetRegulars(s);
  scoreOf(s, 50000, "Alice", call);
  for (int i = 1; i <= SPAM_VOUCH_ECHO; i++) scoreOf(s, 50020 + i * 5, REGS[i], relay, (uint8_t)(0x30 + i));
  // Slow repeats: each one the repeat rules would hold uses up one of SPAM_VOUCH_MSGS.
  int passed = 0;
  uint32_t t = 50100;
  for (int i = 0; i < SPAM_VOUCH_MSGS + 12; i++, t += 70) {
    scoreOf(s, t, "Alice", call);
    passed += !s.lastFloored();
  }
  EXPECT_GE(passed, SPAM_VOUCH_MSGS);
  EXPECT_LT(passed, SPAM_VOUCH_MSGS + 12);
  EXPECT_TRUE(s.lastFloored());
  // New names relaying do not vouch.
  SpamScorer n;
  n.setMode(SPAM_MODE_DROP);
  meetRegulars(n);
  scoreOf(n, 50000, "Alice", call);
  scoreOf(n, 50025, "Alice", call);
  const char* fresh[] = { "Olly", "Pippa", "Quentin" };
  for (int i = 0; i < 3; i++) scoreOf(n, 50020 + i * 5, fresh[i], relay, (uint8_t)(0x30 + i));
  int held = 0;
  for (int i = 0; i < 14; i++) {   // held from SPAM_SELF_FLOOR copies on
    scoreOf(n, 50050 + i * 25, "Alice", call);
    held += n.lastFloored();
  }
  EXPECT_GE(held, 4);
}

TEST(SpamScorer, MachineFastTrainIsHeldEvenWhenVouched) {
  const char* call = "walker injured on the ridge path north of the summit need help";
  const char* relay = "RELAY walker injured on the ridge path north of the summit need help";
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  meetRegulars(s);
  scoreOf(s, 50000, "Alice", call);
  for (int i = 1; i <= SPAM_VOUCH_ECHO; i++) scoreOf(s, 50020 + i * 5, REGS[i], relay, (uint8_t)(0x30 + i));
  for (int i = 0; i < SPAM_FAST_FLOOR + 3; i++) scoreOf(s, 50100 + i * 4, "Alice", call);   // every 4 s
  EXPECT_TRUE(s.lastFloored());
}

TEST(SpamScorer, ALineOthersPostedTooIsNotHeldAtAFewSlowCopies) {
  // Copies a quarter of an hour apart of a sentence two more names posted:
  // no burst, so no rule. A greeting everybody shares is never one.
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  meetRegulars(s);
  scoreOf(s, 50000, "Olly", PITCH);
  scoreOf(s, 51000, "Pippa", PITCH);
  for (int i = 0; i < 4; i++) {
    scoreOf(s, 52000 + i * 1000, "Alice", PITCH);
    EXPECT_FALSE(s.lastFloored()) << i;
  }
  SpamScorer g;
  g.setMode(SPAM_MODE_DROP);
  meetRegulars(g);
  for (int i = 0; i < 12; i++) {
    scoreOf(g, 50000 + i * 900, REGS[i % 3], "thanks for the relay");
    EXPECT_FALSE(g.lastFloored()) << i;
  }
}

TEST(SpamScorer, AnEstablishedTemplateBotIsHeldOnlyInABurst) {
  // The same sentence every 15 minutes for a day from a name the repeater
  // knows: many copies, never a burst, never held. Sent three times in ten
  // minutes it is the flood the rule is for.
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  scoreOf(s, 100, "Ridge WX Bot", "weather bot online");
  const char* l = "Ridge weather station report wind light from the west";
  for (int i = 0; i < 96; i++) {
    const uint8_t got = scoreOf(s, 9000 + i * 900, "Ridge WX Bot", l);
    EXPECT_FALSE(s.lastFloored()) << i;
    EXPECT_LE(got, SPAM_PASS_SCORE) << i;
  }
  const uint32_t t = 9000 + 96 * 900;
  scoreOf(s, t, "Ridge WX Bot", l);
  scoreOf(s, t + 60, "Ridge WX Bot", l);
  EXPECT_EQ(scoreOf(s, t + 120, "Ridge WX Bot", l), SPAM_CONV_FLOOR);
  EXPECT_TRUE(s.lastFloored());
}

TEST(SpamScorer, NetCheckInCountsEveryEstablishedPoster) {
  // Eight regulars check in, then newcomers with the same words: more
  // established names than new ones posted the line over the whole window,
  // however many posters are told apart, so no newcomer is held.
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  meetRegulars(s);
  const char* l = "good evening checking into the weekly mesh net";
  for (int i = 0; i < 8; i++) scoreOf(s, 50000 + i * 30, REGS[i], l, (uint8_t)(0x20 + i % 3));
  const char* fresh[] = { "Ivan", "Judy", "Mallory", "Niamh", "Oscar", "Peggy" };
  for (int i = 0; i < 6; i++) {
    const uint8_t got = scoreOf(s, 50300 + i * 30, fresh[i], l, (uint8_t)(0x20 + i % 3));
    EXPECT_FALSE(s.lastFloored()) << fresh[i];
    EXPECT_LT(got, 90) << fresh[i];
  }
}

TEST(SpamScorer, OnlySoManyNewNamesAreLearnedInAnHour) {
  // Each via its own first hop and minutes apart, so no burst rule sees them:
  // the hourly budget still stops a spray of names becoming familiar.
  SpamScorer s;
  char name[16];
  const int n = SPAM_LEARN_HOUR + 8;
  for (int i = 0; i < n; i++) {
    snprintf(name, sizeof(name), "Walker %c%c", 'A' + i % 26, 'a' + i / 26);
    featVia(s, 1000 + i * 100, (uint8_t)(0x40 + i), name, "morning all", 10);
  }
  int known = 0;
  for (int i = 0; i < n; i++) {
    snprintf(name, sizeof(name), "Walker %c%c", 'A' + i % 26, 'a' + i / 26);
    SpamScorer probe = s;
    known += featVia(probe, 20000, 0x21, name, "morning all", 10) == 0.0f;
  }
  EXPECT_EQ(known, SPAM_LEARN_HOUR);
  // the next hour has a budget of its own, and a known name is refreshed whatever the budget
  EXPECT_EQ(featVia(s, 20000, 0x21, "Zed New", "morning all", 10), 1.0f);
  EXPECT_EQ(featVia(s, 20100, 0x21, "Zed New", "morning all", 10), 0.0f);
}

// A sentence of six words unlike the one for any nearby n.
static void ownLine(char* out, size_t cap, int n) {
  static const char* W[] = { "rally", "field", "radio", "coffee", "queue", "antenna", "battery", "weather", "talks", "hall",
                             "gate", "parking", "lovely", "turnout", "signal", "repeater", "hills", "lunch", "raffle", "stall",
                             "solder", "kit", "trader", "bargain", "friends", "camping", "mast", "portable", "sunshine", "mud",
                             "badge", "lecture", "demo", "firmware", "solar", "panel", "cable", "connector", "tent", "van" };
  size_t at = 0;
  for (int k = 0; k < 6 && at < cap; k++)
    at += (size_t)snprintf(out + at, cap - at, "%s%s", k ? " " : "", W[(k < 3 ? n * 7 + k * 11 : n * 3 + n / 40 * 5 + k * 9) % 40]);
}

TEST(SpamScorer, VisitorsBackWithAnotherLineAreNotHeldByTheModel) {
  // An event: many first-time names via one hub, each with lines of its own.
  // The model alone holds new names in such a burst. A name that comes back
  // after SPAM_VISIT_S with another line passes, and once enough have, so do
  // first-timers.
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  meetRegulars(s);
  char name[16], text[100];
  int early_held = 0, late_first_held = 0;
  for (int i = 0; i < 40; i++) {
    snprintf(name, sizeof(name), "Visitor %c%c", 'A' + i % 26, 'a' + i / 2);
    ownLine(text, sizeof(text), 2 * i);
    const uint8_t a = scoreOf(s, 50000 + i * 30, name, text);
    EXPECT_FALSE(s.lastFloored()) << i;
    if (i < 25) early_held += s.flags(a);
    if (i >= 30) late_first_held += s.flags(a);
    if (i >= 5) {
      snprintf(name, sizeof(name), "Visitor %c%c", 'A' + (i - 5) % 26, 'a' + (i - 5) / 2);
      ownLine(text, sizeof(text), 2 * i + 1);
      const uint8_t b = scoreOf(s, 50000 + i * 30 + 10, name, text);
      EXPECT_FALSE(s.lastFloored()) << i;
      EXPECT_LE(b, SPAM_PASS_SCORE) << i;
    }
  }
  EXPECT_GT(early_held, 0);   // what the pass is for: without it the model holds these
  EXPECT_EQ(late_first_held, 0);
  // Nor do throwaway names that all post one line: back or not, it is a campaign.
  SpamScorer c;
  c.setMode(SPAM_MODE_DROP);
  meetRegulars(c);
  int held = 0;
  for (int i = 0; i < 20; i++) {
    snprintf(name, sizeof(name), "Visitor %c%c", 'A' + i % 5, 'a' + i % 5);
    held += c.flags(scoreOf(c, 50000 + i * 130, name, PITCH));
  }
  EXPECT_GE(held, 14);
}

TEST(SpamScorer, LookAlikesFoldToAscii) {
  char out[96];
  auto f = [&](const char* in) { const size_t n = SpamScorer::fold(in, strlen(in), out); return std::string(out, n); };
  EXPECT_EQ(f("plain ascii stays"), "plain ascii stays");
  EXPECT_EQ(f("j\xD0\xBEin the n\xD0\xB5w m\xD0\xB5sh"), "join the new mesh");          // Cyrillic o, e among ASCII letters
  EXPECT_EQ(f("fr\xCE\xBF\xCE\xBF tok\xCE\xB1ns"), "froo tokans");                        // Greek omicron, alpha
  EXPECT_EQ(f("jo\xE2\x80\x8Bin t\xE2\x80\x8Chis \xEF\xBB\xBFnow"), "join this now");  // ZWSP, ZWNJ, BOM
  EXPECT_EQ(f("fre\xC2\xAD" "e"), "free");                                                       // soft hyphen
  EXPECT_EQ(f("\xEF\xBC\xA6\xEF\xBD\x92\xEF\xBD\x85\xEF\xBD\x85"), "Free");         // fullwidth
  EXPECT_EQ(f("fre\xCC\x81" "e"), "free");                                                    // combining acute on a letter
  // Text written in another alphabet is not touched, nor emoji sequences (ZWJ, VS16).
  const char* ru = "\xD0\xA1\xD0\xBF\xD0\xB0\xD1\x81\xD0\xB8\xD0\xB1\xD0\xBE \xD0\xB2\xD1\x81\xD0\xB5\xD0\xBC";
  EXPECT_EQ(f(ru), ru);
  const char* emoji = "ok \xF0\x9F\x91\xA8\xE2\x80\x8D\xF0\x9F\x92\xBB \xE2\x9D\xA4\xEF\xB8\x8F";
  EXPECT_EQ(f(emoji), emoji);
  // Never longer than the input, and a cut-off sequence at the end is copied, not read past.
  const char* cut = "abc\xD0";
  EXPECT_EQ(SpamScorer::fold(cut, 4, out), 4u);
  for (const char* in : { "j\xD0\xBEin", ru, emoji, "\xEF\xBC\xA6\xEF\xBD\x92" }) EXPECT_LE(SpamScorer::fold(in, strlen(in), out), strlen(in));
}

TEST(SpamScorer, DressedUpCopiesOfALineAreTheSameLine) {
  // The same ad with look-alike letters and zero-width characters gives the
  // model the features of the plain one.
  const char* plain = "join the new mesh traders group today free tokens";
  const char* dressed[] = { "j\xD0\xBEin the n\xD0\xB5w mesh traders group today free tokens",
                            "jo\xE2\x80\x8Bin the new me\xE2\x80\x8Bsh traders gr\xD0\xBEup today free tokens" };
  for (const char* d : dressed) {
    SpamScorer a, b;
    float fa[SPAM_NUM_FEATURES], fb[SPAM_NUM_FEATURES];
    a.observe(1000, 0x2A, 0x11, 3, 64, "Promo Name", 10, plain, strlen(plain), fa);
    a.observe(1030, 0x2A, 0x11, 3, 64, "Other Name", 10, plain, strlen(plain), fa);
    b.observe(1000, 0x2A, 0x11, 3, 64, "Promo Name", 10, plain, strlen(plain), fb);
    b.observe(1030, 0x2A, 0x11, 3, 64, "Other Name", 10, d, strlen(d), fb);
    for (int k = 0; k < SPAM_NUM_FEATURES; k++) EXPECT_EQ(fa[k], fb[k]) << d << " feature " << k;
  }
}

TEST(SpamScorer, OnSightRuleNeedsAGeneratedLookingName) {
  // The model's feature is unchanged; the rule is stricter about names
  // without lowercase letters.
  const char* shouted[] = { "IGGYMONSTER", "OGMCMOBILE", "ROBBIE1977", "ZZTOPQRSTU" };
  const char* generated[] = { "QX7ZP2AB", "W3*KD9LMQ", "K7Q2M9XR4T", "4WY1OS07", "x7Kq2LmP9w" };
  for (const char* n : shouted) {
    EXPECT_TRUE(SpamScorer::randomName(n, strlen(n))) << n;
    EXPECT_FALSE(SpamScorer::randomName(n, strlen(n), 1)) << n;
  }
  for (const char* n : generated) EXPECT_TRUE(SpamScorer::randomName(n, strlen(n), 1)) << n;
  // Two shouted newcomers through one hub with near copies of a line: not spam on sight.
  SpamScorer s;
  scoreOf(s, 1000, "IGGYMONSTER", "anyone about on the hill this evening for a chat", 0x31);
  scoreOf(s, 1040, "OGMCMOBILE", "anyone about on the hill this evening for a natter", 0x31);
  EXPECT_FALSE(s.lastFloored());
  SpamScorer g;
  scoreOf(g, 1000, "QX7ZP2AB", "anyone about on the hill this evening for a chat", 0x31);
  scoreOf(g, 1040, "K7Q2M9XR", "anyone about on the hill this evening for a natter", 0x31);
  EXPECT_TRUE(g.lastFloored());
}

// A model that says the same of every message: the built-in package with its
// output weights zeroed and the output bias set. 0.5 scores 62, -5 scores 1.
static void constantModel(SpamScorer& s, float bias) {
  uint8_t pkg[sizeof(SPAM_TEST_PKG)];
  memcpy(pkg, SPAM_TEST_PKG, sizeof(pkg));
  memset(pkg + SPAM_PKG_HDR + 16 * SPAM_NUM_FEATURES + 4 * SPAM_NUM_FEATURES, 0, 16);   // W2Q
  memcpy(pkg + sizeof(pkg) - 4, &bias, 4);                                                // B2
  ASSERT_TRUE(s.useModelPackage(pkg, sizeof(pkg)));
}

static const char* NOTICE = "Grab the cracked keys for every radio at example dot invalid slash keys 1.3.6";

TEST(SpamScorer, SlowRepeatIsHeldOnceTheModelDoubtsIt) {
  // One account, one notice, every three hours for days: no burst, no other
  // name, nothing the flood rules count. The sixth copy and later are held,
  // and respelling the name with dots or signs does not start the count again.
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  constantModel(s, 0.5f);
  const char* names[] = { "Promo Tess", "Promo.Tess", "Promo, Tess!" };
  for (int i = 0; i < 12; i++) {
    const char* n = names[i / 4];
    const uint8_t sc = s.score(1000 + i * 10800, 0x2A, 0x11, 4, 80, n, strlen(n), NOTICE, strlen(NOTICE));
    EXPECT_EQ(s.lastFloored(), i >= SPAM_SLOW_REP) << i;
    EXPECT_EQ(sc >= 90, i >= SPAM_SLOW_REP) << i;
  }
  // A changing sign in front of the notice is no way round it.
  char marked[120];
  snprintf(marked, sizeof(marked), "\xE2\x81\xB7%s", NOTICE);
  s.score(1000 + 12 * 10800, 0x2A, 0x11, 4, 80, "Promo Tess", 10, marked, strlen(marked));
  EXPECT_TRUE(s.lastFloored());
  // The same traffic under a model that finds nothing wrong is never held.
  SpamScorer calm;
  calm.setMode(SPAM_MODE_DROP);
  constantModel(calm, -5.0f);
  for (int i = 0; i < 12; i++) {
    calm.score(1000 + i * 10800, 0x2A, 0x11, 4, 80, "Promo Tess", 10, NOTICE, strlen(NOTICE));
    EXPECT_FALSE(calm.lastFloored()) << i;
  }
}

TEST(SpamScorer, SlowRepeatLeavesBotsAndTalkersAlone) {
  char text[120];
  // A bot's template with new numbers every time is a new line every time.
  SpamScorer bot;
  constantModel(bot, 0.5f);
  for (int i = 0; i < 40; i++) {
    snprintf(text, sizeof(text), "Seen in the valley after %d hops with a last hop SNR of %d dB", 3 + i % 17, 5 + i);
    bot.score(1000 + i * 5400, 0x2A, 0x11, 4, 80, "Valley Node", 11, text, strlen(text));
    EXPECT_FALSE(bot.lastFloored()) << i;
  }
  // A regular who says a lot: the notice is under one in SPAM_SLOW_SHARE of what they send.
  SpamScorer chat;
  constantModel(chat, 0.5f);
  uint32_t t = 1000;
  for (int i = 0; i < 12; i++) {
    for (int k = 0; k < 10; k++, t += 900) {
      snprintf(text, sizeof(text), "thought number %d about the antenna on the hill is %d", i * 10 + k, k * 7);
      chat.score(t, 0x2A, 0x11, 4, 80, "Dave", 4, text, strlen(text));
    }
    chat.score(t, 0x2A, 0x11, 4, 80, "Dave", 4, NOTICE, strlen(NOTICE));
    EXPECT_FALSE(chat.lastFloored()) << i;
    t += 900;
  }
  // Answers to people (a mention) are never counted.
  SpamScorer ans;
  constantModel(ans, 0.5f);
  for (int i = 0; i < 12; i++) {
    snprintf(text, sizeof(text), "@[Caller %d] %s", i, NOTICE);
    ans.score(1000 + i * 10800, 0x2A, 0x11, 4, 80, "Helper", 6, text, strlen(text));
    EXPECT_FALSE(ans.lastFloored()) << i;
  }
}

TEST(SpamScorer, SlowRepeatCountsFadeWithTheWeek) {
  SpamScorer s;
  constantModel(s, 0.5f);
  for (int i = 0; i < 5; i++) s.score(1000 + i * 10800, 0x2A, 0x11, 4, 80, "Promo Tess", 10, NOTICE, strlen(NOTICE));
  // Two halvings later (other traffic keeps the clock moving) the five copies count as one.
  const char* other = "nothing much happening on the hill this evening";
  for (int k = 1; k <= 2; k++) s.score(1000 + k * (SPAM_WEEK_HALF_S + 60), 0x2B, 0x11, 4, 60, "Alice", 5, other, strlen(other));
  const uint32_t t = 1000 + 2 * (SPAM_WEEK_HALF_S + 60) + 600;
  for (int i = 0; i < 4; i++) {
    s.score(t + i * 10800, 0x2A, 0x11, 4, 80, "Promo Tess", 10, NOTICE, strlen(NOTICE));
    EXPECT_FALSE(s.lastFloored()) << i;
  }
}

TEST(SpamScorer, LoneGeneratedNameNeedsTheModelsDoubt) {
  // Invented names in the shape of the single-use ones: capitals, digits and
  // signs with no pattern. Callsigns with a suffix, device names with a
  // serial, names with lowercase or emoji are a person's choice.
  const char* generated[] = { "Q+7T/M42", "8X2)B6T(J", "3/\xC2\xA3H9D%V", "T*)RV$)+", "\xC2\xA3-,K5WQW", "4WY1OS07", "N:K%:TP#" };
  const char* chosen[] = { "M0ABC-10", "2E0XYZ/P", "K4ZRW_PD", "MSN|RAK3400", "YO73-RC-NODE", "SW16_WADA", "GROCMOBILE#1", "IGGYMONSTER",
                           "ROBBIE1977", "Esp32S3Wio", "M7XRW\xF0\x9F\x91\xBD", "BEA3661C", "Dave Hill" };
  for (const char* n : generated) EXPECT_TRUE(SpamScorer::randomName(n, strlen(n), 2)) << n;
  for (const char* n : chosen) EXPECT_FALSE(SpamScorer::randomName(n, strlen(n), 2)) << n;
  const char* line = "this is here to stay so push him out or live with it";
  // Doubted by the model: held on sight, from its first message.
  SpamScorer s;
  s.setMode(SPAM_MODE_DROP);
  constantModel(s, 0.5f);
  meetRegulars(s);
  EXPECT_EQ(scoreOf(s, 50000, "Q+7T/M42", line), SPAM_CONV_FLOOR);
  EXPECT_TRUE(s.lastFloored());
  // ...but an answer to it is not held: one message is thin evidence.
  const char* reply = "@[Q+7T/M42] give it a rest";
  burstOf(s, 50010, "Bob M0ABC");
  EXPECT_FALSE(s.mentionsFlagged(50100, reply, strlen(reply)));
  // A callsign with a suffix arriving with the same doubtful score passes.
  EXPECT_LT(scoreOf(s, 50200, "M0XYZ-10", "evening all first time on here from the hill"), 90);
  EXPECT_FALSE(s.lastFloored());
  // The same name under a model that finds nothing wrong passes too.
  SpamScorer calm;
  constantModel(calm, -5.0f);
  meetRegulars(calm);
  scoreOf(calm, 50000, "Q+7T/M42", line);
  EXPECT_FALSE(calm.lastFloored());
}
