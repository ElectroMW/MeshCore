// Native tests for the companion's channel spam filter (examples/companion_radio/ChannelSpam*).
#include <gtest/gtest.h>
#include <string.h>
#include <string>

#include "ChannelSpamService.h"

// The filter needs the repeaters' scorer. Where a branch has no scorer the
// companion is unchanged, and there is nothing here to test.
#ifdef WITH_CHANNEL_SPAM
#include "../simple_repeater/CliUtil.h"

static const char* LINE = "Join the new mesh at example dot invalid now";

static uint8_t say(ChannelSpam& c, uint32_t t_s, const char* sender, const char* text, uint8_t first_hop = 0x2A,
                   uint8_t hops = 3) {
  std::string body = std::string(sender) + ": " + text;
  return c.check(t_s * 1000UL, first_hop, 0x11, hops, 64, 0, body.c_str());
}

// The convicted-line scenario from the repeater's scorer tests: a line pushed
// by a repost account (a flood), then a regular, then a brand-new name.
static void pushLine(ChannelSpam& c, uint8_t* worst_in_warmup) {
  *worst_in_warmup = CSPAM_PASS;
  uint8_t v = say(c, 940, "Second Account", LINE);
  if (v > *worst_in_warmup) *worst_in_warmup = v;
  for (int i = 0; i < 11; i++) {
    v = say(c, 1000 + i * 60, "Repost Account", LINE);
    if (v > *worst_in_warmup) *worst_in_warmup = v;
  }
}

TEST(ChannelSpam, OffPassesEverythingAndScoresNothing) {
  ChannelSpam c;
  EXPECT_EQ(c.getMode(), CSPAM_OFF);
  uint8_t worst;
  pushLine(c, &worst);
  EXPECT_EQ(worst, CSPAM_PASS);
  EXPECT_EQ(say(c, 9300, "Zed Newcomer", LINE, 0x23, 2), CSPAM_PASS);
  EXPECT_EQ(c.spamScorer().getScored(), 0u);
  EXPECT_FALSE(c.spamScorer().hasState());   // off holds no memory
}

TEST(ChannelSpam, HideWaitsOutTheHourThenHidesAConvictedLine) {
  ChannelSpam c;
  c.setMode(CSPAM_HIDE);
  uint8_t worst;
  pushLine(c, &worst);                                     // all within the first hour
  EXPECT_EQ(worst, CSPAM_PASS) << "nothing is hidden while it warms up";
  EXPECT_GT(c.spamScorer().getFlagged(), 0u) << "but it was learning and flagging";
  EXPECT_EQ(say(c, 5000, "Alice", "morning", 0x21, 2), CSPAM_PASS);
  EXPECT_EQ(say(c, 9000, "Alice", "evening", 0x21, 2), CSPAM_PASS);   // a regular, untouched
  EXPECT_EQ(say(c, 9300, "Zed Newcomer", LINE, 0x23, 2), CSPAM_HELD);
  EXPECT_EQ(c.getHidden(), 1u);
  EXPECT_EQ(c.lastCount(), 1);
}

TEST(ChannelSpam, MarkTagsWhatHideWouldHold) {
  ChannelSpam c;
  c.setMode(CSPAM_MARK);
  uint8_t worst;
  pushLine(c, &worst);
  EXPECT_EQ(worst, CSPAM_PASS) << "the warm-up holds for mark too";
  EXPECT_EQ(say(c, 9000, "Alice", "evening", 0x21, 2), CSPAM_PASS);
  EXPECT_EQ(say(c, 9300, "Zed Newcomer", LINE, 0x23, 2), CSPAM_TAG);
  EXPECT_EQ(c.getMarked(), 1u);
  EXPECT_EQ(c.getHidden(), 0u);
  EXPECT_EQ(c.lastCount(), 0) << "marked messages were delivered, so none are listed";
}

TEST(ChannelSpam, WarmUpIsOneHour) {
  ChannelSpam c;
  c.setMode(CSPAM_HIDE);
  EXPECT_EQ(SPAM_WARMUP_S, 3600UL);
  say(c, 100, "Alice", "hello", 0x21, 2);
  EXPECT_EQ(c.spamScorer().warmRemaining(100), 3600u);
  EXPECT_EQ(c.spamScorer().warmRemaining(100 + 3600), 0u);
}

TEST(ChannelSpam, SplitMatchesTheRepeatersParser) {
  const char* bodies[] = { "Alice: hello there", "Al:ice: two colons", "Bob:no space", "just text no colon",
                           "Carol \t:   padded", "Dave: ", ": no sender" };
  for (const char* b : bodies) {
    char s1[64], t1[200], s2[64], t2[200];
    ChannelSpam::splitBody(b, s1, sizeof(s1), t1, sizeof(t1));
    uint8_t raw[256] = { 0 };   // timestamp(4) + type(1) + body, as on air
    memcpy(raw + 5, b, strlen(b));
    bool has_text, has_sender;
    parseGroupText(raw, 5 + strlen(b), s2, sizeof(s2), t2, sizeof(t2), &has_text, &has_sender);
    EXPECT_STREQ(s1, s2) << b;
    EXPECT_STREQ(t1, t2) << b;
  }
}

TEST(ChannelSpam, TagGoesAfterTheSender) {
  char out[64];
  ASSERT_GT(ChannelSpam::tagBody("Zed: buy now", out, sizeof(out)), 0u);
  EXPECT_STREQ(out, "Zed: [spam] buy now");
  ASSERT_GT(ChannelSpam::tagBody("no sender here", out, sizeof(out)), 0u);
  EXPECT_STREQ(out, "[spam] no sender here");
  char tiny[8];
  EXPECT_EQ(ChannelSpam::tagBody("Zed: buy now", tiny, sizeof(tiny)), 0u) << "too long: delivered untagged";
}

TEST(ChannelSpam, LastListIsNewestFirstAndFitsAReply) {
  ChannelSpam c;
  c.setMode(CSPAM_HIDE);
  uint8_t worst;
  pushLine(c, &worst);
  say(c, 9000, "Alice", "evening", 0x21, 2);
  char name[24];
  for (int i = 0; i < 6; i++) {   // new names repeating a convicted line: each one held
    snprintf(name, sizeof(name), "New Name %d", i);
    EXPECT_EQ(say(c, 9300 + i * 10, name, LINE, 0x23, 2), CSPAM_HELD);
  }
  char reply[160];
  c.formatLast(reply, sizeof(reply), 9400 * 1000UL, 0);
  EXPECT_LT(strlen(reply), sizeof(reply));
  EXPECT_EQ(strncmp(reply, "50s ch0 New Name 5:", 19), 0) << reply;   // newest first
  EXPECT_NE(strstr(reply, "next="), nullptr) << "six do not fit one reply";
  c.formatLast(reply, sizeof(reply), 9400 * 1000UL, 5);
  EXPECT_NE(strstr(reply, "New Name 0"), nullptr) << reply;
  c.formatLast(reply, sizeof(reply), 9400 * 1000UL, 9);
  EXPECT_STREQ(reply, "only 6 hidden");
  c.resetCounters();
  c.formatLast(reply, sizeof(reply), 9400 * 1000UL, 0);
  EXPECT_STREQ(reply, "no hidden messages");
}

TEST(ChannelSpam, StatusSaysWhenItIsWarmingUp) {
  ChannelSpam c;
  char reply[160];
  c.formatStatus(reply, sizeof(reply), 0);
  EXPECT_EQ(strncmp(reply, "spam off;", 9), 0) << reply;
  c.setMode(CSPAM_HIDE);
  say(c, 100, "Alice", "hello", 0x21, 2);
  c.formatStatus(reply, sizeof(reply), 200 * 1000UL);
  EXPECT_NE(strstr(reply, "warming up 59m (nothing hidden yet)"), nullptr) << reply;
  say(c, 100 + 3600, "Alice", "hello again", 0x21, 2);
  c.formatStatus(reply, sizeof(reply), (100 + 3600) * 1000UL);
  EXPECT_EQ(strstr(reply, "warming"), nullptr) << reply;
}

TEST(ChannelSpam, ClockCarriesAcrossTheMillisWrap) {
  ChannelSpam c;
  EXPECT_EQ(c.nowS(0xFFFFF000u), 0xFFFFF000u / 1000);
  EXPECT_EQ(c.nowS(0x00001000u), (uint32_t)((0x100000000ULL + 0x1000) / 1000));
}

TEST(ChannelSpam, SettingsRoundTripAndBadOnesAreRefused) {
  ChannelSpam a, b;
  a.setMode(CSPAM_MARK);
  a.setThreshold(75);
  uint8_t cfg[CSPAM_CFG_BYTES];
  a.cfgBytes(cfg);
  ASSERT_TRUE(ChannelSpam::cfgValid(cfg, sizeof(cfg)));
  b.loadCfg(cfg);
  EXPECT_EQ(b.getMode(), CSPAM_MARK);
  EXPECT_EQ(b.getThreshold(), 75);
  const uint8_t bad_mode[CSPAM_CFG_BYTES] = { CSPAM_CFG_VERSION, 7, 90 };
  const uint8_t bad_ver[CSPAM_CFG_BYTES] = { 99, CSPAM_HIDE, 90 };
  EXPECT_FALSE(ChannelSpam::cfgValid(bad_mode, sizeof(bad_mode)));
  EXPECT_FALSE(ChannelSpam::cfgValid(bad_ver, sizeof(bad_ver)));
  EXPECT_FALSE(ChannelSpam::cfgValid(cfg, 2));
}

TEST(ChannelSpam, UnknownModeNeverFiltersAndOffFreesMemory) {
  ChannelSpam c;
  c.setMode(9);
  EXPECT_EQ(c.getMode(), CSPAM_OFF);
  c.setMode(CSPAM_HIDE);
  say(c, 100, "Alice", "hello", 0x21, 2);
  EXPECT_TRUE(c.spamScorer().hasState());
  c.setMode(CSPAM_OFF);
  EXPECT_FALSE(c.spamScorer().hasState());
}

TEST(ChannelSpam, OnlyPublicAndHashtagChannelsAreScored) {
  const uint8_t pub[16] = { 0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a, 0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd, 0x72 };
  const uint8_t own[16] = { 1, 2, 3 };
  EXPECT_TRUE(ChannelSpam::scores(pub, "Public"));
  EXPECT_TRUE(ChannelSpam::scores(pub, "My name for it"));
  EXPECT_TRUE(ChannelSpam::scores(own, "#test"));
  EXPECT_FALSE(ChannelSpam::scores(own, "Family"));
  EXPECT_FALSE(ChannelSpam::scores(own, "Public"));
  EXPECT_FALSE(ChannelSpam::scores(own, ""));
}

// ---- the command and the files, as the companion runs them

struct Companion {
  NativeFS fs;
  ChannelSpamService* s = nullptr;
  uint32_t t = 0;   // seconds since start-up
  Companion() { boot(); }
  ~Companion() { delete s; }
  void boot() {
    delete s;
    s = new ChannelSpamService();
    t = 0;
    s->begin(&fs, NULL, 0);
    s->service(0);
  }
  void wait(uint32_t secs) { t += secs; s->service(t * 1000UL); }
  std::string run(const char* sub) {
    char reply[CSPAM_REPLY_MAX + 1];
    memset(reply, '~', sizeof(reply));
    s->command(sub, reply, t * 1000UL);
    EXPECT_EQ(reply[CSPAM_REPLY_MAX], '~');
    return reply;
  }
};

TEST(ChannelSpamService, OffByDefaultAndWritesNothing) {
  Companion c;
  for (int i = 0; i < 100; i++) c.wait(3600);
  EXPECT_EQ(c.run("").compare(0, 9, "spam off;"), 0);
  EXPECT_TRUE(c.fs.files.empty());
}

TEST(ChannelSpamService, SettingsSurviveARestartAndAreWrittenOnce) {
  Companion c;
  EXPECT_EQ(c.run("mark"), "OK - spam mark");
  EXPECT_EQ(c.run("threshold 80"), "OK - spam threshold 80");
  EXPECT_TRUE(c.fs.files.empty()) << "a command writes nothing itself";
  c.wait(1);
  ASSERT_FALSE(c.fs.files.empty());
  c.fs.files.clear();
  c.run("mark");           // no change
  for (int i = 0; i < 100; i++) c.wait(3600);
  EXPECT_TRUE(c.fs.files.empty()) << "nothing changed and nothing was scored: no more writes";
  c.run("threshold 81");
  c.wait(1);
  c.boot();
  EXPECT_EQ(c.s->spam.getMode(), CSPAM_MARK);
  EXPECT_EQ(c.s->spam.getThreshold(), 81);
}

TEST(ChannelSpamService, WhatItLearnedSurvivesARestart) {
  Companion c;
  c.run("hide");
  c.wait(1);
  uint8_t worst;
  pushLine(c.s->spam, &worst);
  say(c.s->spam, 5000, "Alice", "morning", 0x21, 2);
  c.wait(5000);
  c.boot();
  EXPECT_FALSE(c.s->spam.spamScorer().isWarming());
  EXPECT_EQ(say(c.s->spam, 60, "Alice", "evening", 0x21, 2), CSPAM_PASS);
  EXPECT_EQ(say(c.s->spam, 100, "Zed Newcomer", LINE, 0x23, 2), CSPAM_HELD);
}

TEST(ChannelSpamService, OffFreesTheMemoryAndKeepsWhatItLearned) {
  Companion c;
  c.run("hide");
  c.wait(1);
  say(c.s->spam, 100, "Alice", "hello", 0x21, 2);
  EXPECT_EQ(c.run("off"), "OK - spam off");
  c.wait(1);
  EXPECT_FALSE(c.s->spam.spamScorer().hasState());
  EXPECT_TRUE(c.fs.exists("/spam_names"));
  c.boot();
  EXPECT_EQ(c.s->spam.getMode(), CSPAM_OFF);
}

TEST(ChannelSpamService, BadCommandsChangeNothing) {
  Companion c;
  for (const char* bad : { "hid", "threshold 0", "threshold 101", "threshold x", "lastly", "on" })
    EXPECT_EQ(c.run(bad).compare(0, 3, "Err"), 0) << bad;
  c.wait(1);
  EXPECT_TRUE(c.fs.files.empty());
}

#else
TEST(ChannelSpam, NoScorerInThisBranch) { GTEST_SKIP(); }
#endif

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
