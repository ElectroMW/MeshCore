// Behaviour tests for FlowGuard: the tiers, every protection it promises, the
// CLI surface and the saved configuration. Traffic here is synthetic: a steady
// background of about 21 KB an hour over 40 first hops, which is the shape of
// the real history the thresholds were tuned on.
#include <gtest/gtest.h>
#include <functional>
#include <string.h>
#include <string>
#include "FlowGuard.h"
#include "CliUtil.h"

static_assert(sizeof(FlowGuard) <= 768, "FlowGuard state must stay well under 1 KB");

namespace {

const uint32_t kHour = 3600, kDay = 86400;
const uint8_t kPublic = 0x11, kOther = 0x22, kFloodHub = 0xF1;

struct Sim {
  FlowGuard fg;
  uint32_t t = 0;
  int held = 0, flagged = 0;

  // Background: one 70-byte Public packet every 12 s, five hops out, spread over 40 first hops.
  void background(uint32_t now) {
    if (now % 12 == 0) fg.observe(now, true, true, kPublic, 5, (uint8_t)(0x10 + (now / 12) % 40), 70, true);
  }
  void run(uint32_t until, const std::function<void(uint32_t)>& extra = nullptr) {
    for (; t < until; t++) {
      background(t);
      if (extra) extra(t);
    }
  }
  // One flood packet: 100 bytes via kFloodHub on kOther.
  // `flags` also takes the old true and false: may hold, may not.
  uint8_t flood(uint32_t now, uint8_t hops = 6, uint8_t hub = kFloodHub, uint8_t chan = kOther, uint8_t flags = FLOW_MAY_HOLD) {
    const uint8_t r = fg.observe(now, true, true, chan, hops, hub, 100, flags);
    if (r == FLOW_TIER_HOLD) held++;
    if (r != FLOW_TIER_NONE) flagged++;
    return r;
  }
  // A flood of one packet every `every` seconds until `until`.
  void floodUntil(uint32_t until, uint32_t every = 20, uint8_t hops = 6) {
    run(until, [&](uint32_t now) { if (now % every == 0) flood(now, hops); });
  }
  uint8_t hubTier(uint8_t hub = kFloodHub, uint8_t chan = kOther) { return fg.tierOf(FLOW_KIND_HUB, (uint16_t)(hub << 8 | chan)); }
};

std::string cli(FlowGuard& fg, const char* cmd, uint32_t now = 0) {
  char args[200], reply[CLI_REPLY_MAX + 8];
  memset(reply, 0x5A, sizeof(reply));
  strncpy(args, cmd, sizeof(args) - 1); args[sizeof(args) - 1] = 0;
  fg.command(args, reply, now);
  EXPECT_NE(memchr(reply, 0, CLI_REPLY_MAX), nullptr) << "reply overran: " << cmd;
  EXPECT_EQ((uint8_t)reply[CLI_REPLY_MAX], 0x5A) << "reply overran: " << cmd;
  return std::string(reply);
}

}  // namespace

// ---------------------------------------------------------------- tiers

TEST(FlowGuard, DefaultModeFlagsButNeverHolds) {
  Sim s;
  EXPECT_EQ(s.fg.getMode(), FLOW_MODE_FLAG);
  s.run(2 * kDay);
  s.floodUntil(2 * kDay + 2 * kHour);
  EXPECT_GT(s.flagged, 100);
  EXPECT_EQ(s.held, 0);
  EXPECT_EQ(s.fg.heldPackets(), 0u);
  EXPECT_EQ(s.hubTier(), FLOW_TIER_HOLD);   // shown as what hold mode would do
  EXPECT_GE(s.fg.flagEvents(), 1u);
}

TEST(FlowGuard, HoldModeHoldsAFloodThroughOneHub) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  s.run(2 * kDay);
  s.floodUntil(2 * kDay + 2 * kHour);
  EXPECT_GT(s.held, 100);
  EXPECT_EQ(s.fg.heldPackets(), (uint32_t)s.held);
  EXPECT_EQ(s.fg.holdEvents(), 2u);               // the hub flow, and its channel over the higher bar
  // background traffic was never touched: only the flood flow is flagged
  EXPECT_EQ(s.fg.tierOf(FLOW_KIND_HUB, 0x1011), FLOW_TIER_NONE);
  EXPECT_EQ(s.fg.tierOf(FLOW_KIND_CHAN, kPublic), FLOW_TIER_NONE);
}

TEST(FlowGuard, BelowTheMessageFloorIsNotFlagged) {
  Sim s;
  s.run(2 * kDay);
  // 20 big packets an hour: a large share, far over its own week, but under 30 messages
  s.run(2 * kDay + 3 * kHour, [&](uint32_t now) { if (now % 180 == 0) s.fg.observe(now, true, true, kOther, 6, kFloodHub, 600, true); });
  EXPECT_EQ(s.hubTier(), FLOW_TIER_NONE);
  EXPECT_EQ(s.fg.flagEvents(), 0u);
}

TEST(FlowGuard, SmallShareIsNotFlagged) {
  Sim s;
  s.run(2 * kDay);
  // 45 messages an hour at 70 bytes: about 13% of what is heard
  s.run(2 * kDay + 3 * kHour, [&](uint32_t now) { if (now % 80 == 0) s.fg.observe(now, true, true, kOther, 6, kFloodHub, 70, true); });
  EXPECT_EQ(s.hubTier(), FLOW_TIER_NONE);
}

TEST(FlowGuard, FlagClearsOnceTheFloodStops) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  s.run(2 * kDay);
  s.floodUntil(2 * kDay + kHour);
  EXPECT_EQ(s.hubTier(), FLOW_TIER_HOLD);
  s.run(2 * kDay + 3 * kHour);
  EXPECT_EQ(s.hubTier(), FLOW_TIER_NONE);
  // a quiet mesh still clears it: tick() alone rolls the clock
  Sim q;
  q.run(2 * kDay);
  q.floodUntil(2 * kDay + kHour);
  EXPECT_NE(q.hubTier(), FLOW_TIER_NONE);
  for (uint32_t now = q.t; now < q.t + 3 * kHour; now += 30) q.fg.tick(now);
  EXPECT_EQ(q.hubTier(), FLOW_TIER_NONE);
}

// RT-05: a flood that claims a different first hop for every packet has no
// hub flow to hold. Its channel holds the far packets of hubs that are not
// established, and only those.
TEST(FlowGuard, ChannelHoldsAFloodSpreadOverManyFirstHops) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  const uint8_t regular = 0x77;
  // a hub with regulars on the channel: ten messages in the first minutes of every hour
  auto chat = [&](uint32_t now) { if (now % kHour < 600 && now % 60 == 0) s.fg.observe(now, true, true, kOther, 5, regular, 60, true); };
  s.run(4 * kDay, chat);
  ASSERT_TRUE(s.fg.isEstablished(FLOW_KIND_HUB, (uint16_t)(regular << 8 | kOther)));
  int regular_held = 0;
  s.run(4 * kDay + 2 * kHour, [&](uint32_t now) {
    if (now % 10 == 0) s.flood(now, 6, (uint8_t)(now / 10));
    if (now % kHour < 600 && now % 60 == 0 && s.fg.observe(now, true, true, kOther, 5, regular, 60, true) == FLOW_TIER_HOLD) regular_held++;
  });
  EXPECT_EQ(s.fg.tierOf(FLOW_KIND_CHAN, kOther), FLOW_TIER_HOLD);
  EXPECT_GT(s.held, 400);                         // of 720
  EXPECT_EQ(regular_held, 0);
  // local traffic on the channel still passes, and so does what a rule decided
  EXPECT_NE(s.flood(s.t, 1, 0x05), FLOW_TIER_HOLD);
  EXPECT_NE(s.flood(s.t, 0, 0), FLOW_TIER_HOLD);
  EXPECT_NE(s.flood(s.t, 6, 0x05, kOther, false), FLOW_TIER_HOLD);
  EXPECT_EQ(s.flood(s.t, 6, 0x05), FLOW_TIER_HOLD);
}

TEST(FlowGuard, ChannelNeedsAHigherBarThanAHubBeforeItHolds) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  // the channel's own week: 3 messages a minute for the first 10 minutes of each hour, 840 B/h
  auto chat = [&](uint32_t now) { if (now % kHour < 600 && now % 20 == 0) s.fg.observe(now, true, true, kOther, 5, (uint8_t)(now / 20), 28, true); };
  s.run(4 * kDay, chat);
  // 12 times that through rotating first hops, a quarter of the airtime: a hub flow
  // would be held (10 times), the channel needs 20 times
  s.run(4 * kDay + 2 * kHour, [&](uint32_t now) { if (now % 36 == 0) s.flood(now, 6, (uint8_t)(now / 36)); });
  EXPECT_EQ(s.fg.tierOf(FLOW_KIND_CHAN, kOther), FLOW_TIER_FLAG);
  EXPECT_GT(s.flagged, 100);
  EXPECT_EQ(s.held, 0);
}

// The channel is judged without its flagged hubs. A flood through one
// established hub (or one that forges its byte) is that hub's flow: it must
// not get the channel's other, smaller hubs held.
TEST(FlowGuard, AFloodThroughOneHubDoesNotHoldTheRestOfItsChannel) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  const uint8_t regular = 0x77;
  auto chat = [&](uint32_t now) { if (now % kHour < 600 && now % 60 == 0) s.fg.observe(now, true, true, kOther, 5, regular, 60, true); };
  s.run(4 * kDay, chat);
  int others_held = 0, n = 0;
  s.run(4 * kDay + 2 * kHour, [&](uint32_t now) {
    if (now % 10 == 0) s.flood(now, 6, regular);
    if (now % 120 == 0) { n++; others_held += s.fg.observe(now, true, true, kOther, 5, (uint8_t)(now / 120), 60, true) == FLOW_TIER_HOLD; }
  });
  EXPECT_EQ(s.held, 0);                           // established: flagged, never held
  EXPECT_EQ(s.hubTier(regular), FLOW_TIER_FLAG);
  EXPECT_EQ(n, 60);
  EXPECT_EQ(others_held, 0);
}

TEST(FlowGuard, NonGroupFloodIsFlaggedNeverHeld) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  s.run(2 * kDay);
  int held = 0;
  // requests (payload type 0) pouring in through one hub
  s.run(2 * kDay + 2 * kHour, [&](uint32_t now) {
    if (now % 20 == 0 && s.fg.observe(now, true, false, 0, 6, kFloodHub, 100, true) == FLOW_TIER_HOLD) held++;
  });
  EXPECT_EQ(s.fg.tierOf(FLOW_KIND_TYPE, (uint16_t)(kFloodHub << 8)), FLOW_TIER_FLAG);
  EXPECT_EQ(held, 0);
  EXPECT_EQ(s.fg.heldPackets(), 0u);
}

// ---------------------------------------------------------------- protections

TEST(FlowGuard, ZeroHopTrafficIsNeverHeldAndNeverFeedsAHubFlow) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  s.run(2 * kDay);
  // a local node flooding: no path, so no hub flow exists for it at all
  s.run(2 * kDay + 2 * kHour, [&](uint32_t now) { if (now % 20 == 0) s.flood(now, 0, 0); });
  EXPECT_EQ(s.held, 0);
  EXPECT_EQ(s.hubTier(0, kOther), FLOW_TIER_NONE);
  EXPECT_EQ(s.fg.baselineOf(FLOW_KIND_HUB, kOther), 0);
  EXPECT_NE(s.fg.tierOf(FLOW_KIND_CHAN, kOther), FLOW_TIER_NONE);   // the operator still hears about it
}

TEST(FlowGuard, LocalPacketsPassWhileTheSameChannelsFarFloodIsHeld) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  s.run(2 * kDay);
  s.floodUntil(2 * kDay + kHour);
  ASSERT_EQ(s.hubTier(), FLOW_TIER_HOLD);
  const uint32_t now = s.t;
  EXPECT_EQ(s.flood(now, 6), FLOW_TIER_HOLD);                 // far: gives way
  EXPECT_NE(s.flood(now, 1), FLOW_TIER_HOLD);                 // one hop: local priority
  EXPECT_NE(s.flood(now, 0, 0), FLOW_TIER_HOLD);              // heard direct
  EXPECT_NE(s.flood(now, 0, kFloodHub), FLOW_TIER_HOLD);      // zero hops whatever byte is claimed
}

TEST(FlowGuard, NothingIsHeldOnAQuietMesh) {
  FlowGuard fg;
  fg.setMode(FLOW_MODE_HOLD);
  int held = 0;
  // one hub is all there is: a packet an hour for two days, then 90 an hour.
  // Only 9 KB is heard, which is under the busy threshold.
  for (uint32_t now = 0; now < 3 * kDay; now += 40) {
    if (now < 2 * kDay && now % kHour != 0) continue;
    if (fg.observe(now, true, true, kOther, 6, kFloodHub, 100, true) == FLOW_TIER_HOLD) held++;
  }
  EXPECT_EQ(held, 0);
  EXPECT_EQ(fg.tierOf(FLOW_KIND_HUB, (uint16_t)(kFloodHub << 8 | kOther)), FLOW_TIER_FLAG);
  fg.setBusyKb(4);
  for (uint32_t now = 3 * kDay; now < 3 * kDay + kHour; now += 40) {
    if (fg.observe(now, true, true, kOther, 6, kFloodHub, 100, true) == FLOW_TIER_HOLD) held++;
  }
  EXPECT_GT(held, 0);
}

TEST(FlowGuard, AHubThatIsAlwaysBusyIsNotFlagged) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  // the "flood" runs from the start, every day: that is this hub's normal week
  s.floodUntil(4 * kDay);
  EXPECT_EQ(s.held, 0);
  EXPECT_EQ(s.flagged, 0);
  // 18 KB an hour, though no hour teaches a hub more than an eighth of the airtime
  EXPECT_GT(s.fg.baselineOf(FLOW_KIND_HUB, (uint16_t)(kFloodHub << 8 | kOther)), 4000);
  // the same volume from a hub with no history is flagged
  s.run(4 * kDay + 2 * kHour, [&](uint32_t now) {
    if (now % 20 == 0) s.flood(now);
    if (now % 20 == 10) s.fg.observe(now, true, true, 0x33, 6, 0xE2, 100, true);
  });
  EXPECT_EQ(s.hubTier(), FLOW_TIER_NONE);
  EXPECT_NE(s.hubTier(0xE2, 0x33), FLOW_TIER_NONE);
}

TEST(FlowGuard, AllowlistedFlowsAreNeverFlaggedOrHeld) {
  for (int which = 0; which < 3; which++) {
    Sim s;
    s.fg.setMode(FLOW_MODE_HOLD);
    if (which == 0) ASSERT_TRUE(s.fg.allowAdd(FLOW_ALLOW_HOP, kFloodHub, 0));
    if (which == 1) ASSERT_TRUE(s.fg.allowAdd(FLOW_ALLOW_CHAN, 0, kOther));
    if (which == 2) ASSERT_TRUE(s.fg.allowAdd(FLOW_ALLOW_HOP | FLOW_ALLOW_CHAN, kFloodHub, kOther));
    s.run(2 * kDay);
    s.floodUntil(2 * kDay + 2 * kHour);
    EXPECT_EQ(s.held, 0) << which;
    EXPECT_EQ(s.hubTier(), FLOW_TIER_NONE) << which;
    // a channel entry covers the channel flow too; a hub entry leaves it to be flagged
    EXPECT_EQ(s.fg.tierOf(FLOW_KIND_CHAN, kOther) == FLOW_TIER_NONE, which == 1) << which;
    // remove the entry and the flood is held like any other
    ASSERT_TRUE(s.fg.allowDel(0));
    s.floodUntil(2 * kDay + 3 * kHour);
    EXPECT_GT(s.held, 0) << which;
  }
}

TEST(FlowGuard, AllowlistMatchesOnlyWhatItNames) {
  FlowGuard fg;
  ASSERT_TRUE(fg.allowAdd(FLOW_ALLOW_HOP, 0xA7, 0x99));           // chan ignored without its flag
  ASSERT_TRUE(fg.allowAdd(FLOW_ALLOW_HOP | FLOW_ALLOW_CHAN, 0x3C, 0x11));
  EXPECT_TRUE(fg.isAllowed(FLOW_KIND_HUB, 0xA711));
  EXPECT_TRUE(fg.isAllowed(FLOW_KIND_HUB, 0xA722));
  EXPECT_TRUE(fg.isAllowed(FLOW_KIND_TYPE, 0xA704));
  EXPECT_FALSE(fg.isAllowed(FLOW_KIND_CHAN, 0x00A7));
  EXPECT_TRUE(fg.isAllowed(FLOW_KIND_HUB, 0x3C11));
  EXPECT_FALSE(fg.isAllowed(FLOW_KIND_HUB, 0x3C22));
  EXPECT_FALSE(fg.isAllowed(FLOW_KIND_CHAN, 0x0011));
  EXPECT_FALSE(fg.isAllowed(FLOW_KIND_TYPE, 0x3C04));
  EXPECT_FALSE(fg.allowAdd(FLOW_ALLOW_HOP, 0xA7, 0));              // already listed
  EXPECT_FALSE(fg.allowAdd(0, 1, 2));                              // names nothing
  for (int i = 0; i < FLOW_ALLOW_MAX; i++) fg.allowAdd(FLOW_ALLOW_CHAN, 0, (uint8_t)i);
  EXPECT_EQ(fg.allowCount(), FLOW_ALLOW_MAX);
  EXPECT_FALSE(fg.allowAdd(FLOW_ALLOW_CHAN, 0, 0xEE));             // full
}

TEST(FlowGuard, ARuleDecisionOutranksAHold) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  s.run(2 * kDay);
  s.floodUntil(2 * kDay + kHour);
  const uint32_t before = s.fg.heldPackets();
  EXPECT_EQ(s.flood(s.t, 6, kFloodHub, kOther, false), FLOW_TIER_FLAG);
  EXPECT_EQ(s.fg.heldPackets(), before);
}

TEST(FlowGuard, SprayingNewFlowsCannotEraseABusyHubsBaseline) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  s.floodUntil(3 * kDay);   // the busy hub's normal traffic
  const uint16_t key = (uint16_t)(kFloodHub << 8 | kOther);
  const uint16_t base = s.fg.baselineOf(FLOW_KIND_HUB, key);
  ASSERT_GT(base, 4000);
  // the hub goes quiet for the night; an attacker sends one packet through each of 5000 new flows
  uint32_t n = 0;
  s.run(3 * kDay + 6 * kHour, [&](uint32_t now) {
    if (now % 4 == 0) { s.fg.observe(now, true, true, (uint8_t)(n % 251), 6, (uint8_t)(n % 239), 60, true); n++; }
  });
  EXPECT_GT(s.fg.baselineOf(FLOW_KIND_HUB, key), base / 2);
  // back at its usual volume in the morning: still its own normal, nothing held
  s.held = 0;
  s.floodUntil(3 * kDay + 8 * kHour);
  EXPECT_EQ(s.held, 0);
  EXPECT_EQ(s.hubTier(), FLOW_TIER_NONE);
}

TEST(FlowGuard, AFloodIsFoundAmongMoreSmallFlowsThanTheTableHolds) {
  FlowGuard fg;
  fg.setMode(FLOW_MODE_HOLD);
  int held = 0;
  // 200 first hops, each a packet or two an hour: none earns a slot, the flood does
  for (uint32_t now = 0; now < 2 * kDay + 2 * kHour; now++) {
    if (now % 12 == 0) fg.observe(now, true, true, kPublic, 5, (uint8_t)((now / 12) % 200), 70, true);
    if (now >= 2 * kDay && now % 50 == 0 && fg.observe(now, true, true, kOther, 6, kFloodHub, 150, true) == FLOW_TIER_HOLD) held++;
  }
  EXPECT_LE(fg.flowCount(), 4);
  EXPECT_GT(held, 50);
}

TEST(FlowGuard, AFloodIsFoundWhenTheTableIsFullOfSteadyFlows) {
  FlowGuard fg;
  fg.setMode(FLOW_MODE_HOLD);
  int held = 0;
  // 40 first hops at 15 packets an hour each: every slot is taken by a flow with a baseline
  for (uint32_t now = 0; now < 2 * kDay + 2 * kHour; now++) {
    if (now % 6 == 0) fg.observe(now, true, true, kPublic, 5, (uint8_t)(0x10 + (now / 6) % 40), 35, true);
    if (now >= 2 * kDay && now % 20 == 0 && fg.observe(now, true, true, kOther, 6, kFloodHub, 100, true) == FLOW_TIER_HOLD) held++;
  }
  EXPECT_EQ(fg.flowCount(), FLOW_MAX);
  EXPECT_GT(held, 200);   // tracked within minutes, held for most of the two hours
}

TEST(FlowGuard, AFlaggedFlowKeepsItsSlot) {
  Sim s;
  s.run(2 * kDay);
  s.floodUntil(2 * kDay + kHour);
  ASSERT_NE(s.hubTier(), FLOW_TIER_NONE);
  for (uint32_t i = 0; i < 2000; i++) s.fg.observe(s.t, true, true, (uint8_t)(i % 251), 6, (uint8_t)(i % 239), 60, true);
  EXPECT_NE(s.hubTier(), FLOW_TIER_NONE);
  EXPECT_LE(s.fg.flowCount(), FLOW_MAX);
}

// ---------------------------------------------------------------- warm-up, reboot, clock

TEST(FlowGuard, NoFlagsThenNoHoldsWhileWarmingUp) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  EXPECT_TRUE(s.fg.isWarming(0));
  s.run(kHour);
  s.floodUntil(3 * kHour);                       // a flood right after boot
  EXPECT_EQ(s.flagged, 0);
  EXPECT_EQ(s.fg.flagEvents(), 0u);

  Sim m;
  m.fg.setMode(FLOW_MODE_HOLD);
  m.run(FLOW_WARMUP_FLAG_S + kHour);
  m.floodUntil(FLOW_WARMUP_FLAG_S + 3 * kHour);  // after the flag warm-up, inside the hold warm-up
  EXPECT_GT(m.flagged, 0);
  EXPECT_EQ(m.held, 0);
  EXPECT_EQ(m.hubTier(), FLOW_TIER_FLAG);
  EXPECT_TRUE(m.fg.isWarming(m.t));

  Sim l;
  l.fg.setMode(FLOW_MODE_HOLD);
  l.run(FLOW_WARMUP_S + kHour);
  l.floodUntil(FLOW_WARMUP_S + 3 * kHour);
  EXPECT_FALSE(l.fg.isWarming(l.t));
  EXPECT_GT(l.held, 0);
}

TEST(FlowGuard, ResetForgetsWhatWasLearnedAndWarmsUpAgain) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  s.run(2 * kDay);
  s.floodUntil(2 * kDay + kHour);
  ASSERT_GT(s.held, 0);
  s.fg.reset();
  EXPECT_EQ(s.fg.getMode(), FLOW_MODE_HOLD);     // configuration kept
  EXPECT_EQ(s.fg.flowCount(), 0);
  EXPECT_EQ(s.fg.heldPackets(), 0u);
  s.held = 0;
  s.floodUntil(2 * kDay + 3 * kHour);
  EXPECT_EQ(s.held, 0);                          // warming up again
  EXPECT_TRUE(s.fg.isWarming(s.t));
}

TEST(FlowGuard, ADayOfSilenceStartsAgain) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  s.run(2 * kDay);
  ASSERT_GT(s.fg.flowCount(), 0);
  s.t += 2 * kDay;                               // filter was off, or nothing reached it
  s.floodUntil(s.t + 2 * kHour);
  EXPECT_EQ(s.held, 0);
  EXPECT_TRUE(s.fg.isWarming(s.t));
}

TEST(FlowGuard, OffObservesNothingAndTurningOnStartsClean) {
  Sim s;
  s.fg.setMode(FLOW_MODE_OFF);
  s.floodUntil(kDay);
  EXPECT_EQ(s.fg.flowCount(), 0);
  EXPECT_EQ(s.fg.heardHour(s.t), 0u);
  s.fg.setMode(FLOW_MODE_HOLD);
  s.floodUntil(kDay + 2 * kHour);
  EXPECT_EQ(s.held, 0);                          // warm-up counts from when it was turned on
  EXPECT_TRUE(s.fg.isWarming(s.t));
}

TEST(FlowGuard, WorksLateInA32BitUptime) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  s.t = 4294000000u - 3 * kDay;                  // ends just short of the 32-bit limit
  const uint32_t t0 = s.t;
  s.run(t0 + 2 * kDay);
  s.floodUntil(t0 + 2 * kDay + 2 * kHour);
  EXPECT_GT(s.held, 100);
}

TEST(FlowGuard, SilentHoursAreClosedByTheTickAndBaselinesDecay) {
  Sim s;
  const uint16_t key = (uint16_t)(kFloodHub << 8 | kOther);
  s.floodUntil(kDay);
  const uint16_t base = s.fg.baselineOf(FLOW_KIND_HUB, key);
  ASSERT_GT(base, 0);
  // nothing at all is heard for 20 hours: only the loop's tick moves the clock
  for (uint32_t now = kDay; now < kDay + 20 * kHour; now += 60) s.fg.tick(now);
  EXPECT_EQ(s.fg.heardHour(kDay + 20 * kHour), 0u);
  EXPECT_LT(s.fg.baselineOf(FLOW_KIND_HUB, key), base);
  EXPECT_GT(s.fg.baselineOf(FLOW_KIND_HUB, key), 0);
}

TEST(FlowGuard, HourEstimateTracksWhatWasHeard) {
  Sim s;
  s.run(kDay + 1800);
  // 300 packets of 70 bytes an hour
  EXPECT_NEAR((double)s.fg.heardHour(s.t), 21000.0, 1000.0);
  // mid-hour and at the top of the hour alike
  s.run(kDay + 3600 + 5);
  EXPECT_NEAR((double)s.fg.heardHour(s.t), 21000.0, 1000.0);
}

// ---------------------------------------------------------------- CLI

TEST(FlowGuardCli, StatusAndModes) {
  FlowGuard fg;
  EXPECT_EQ(cli(fg, ""), "flow flag; flags 0 (0 pkts); holds 0 (0 pkts); heard 0KB/h; flows 0/16; allow 0; warming up 24h (no holds)");
  EXPECT_FALSE(fg.takeDirty());                  // reading changes nothing
  EXPECT_EQ(cli(fg, "hold"), "OK - flow hold");
  EXPECT_TRUE(fg.takeDirty());
  EXPECT_EQ(fg.getMode(), FLOW_MODE_HOLD);
  EXPECT_EQ(cli(fg, "off"), "OK - flow off");
  EXPECT_EQ(cli(fg, ""), "flow off; flags 0 (0 pkts); holds 0 (0 pkts); heard 0KB/h; flows 0/16; allow 0");
  EXPECT_EQ(cli(fg, "flag"), "OK - flow flag");
  EXPECT_EQ(cli(fg, "flag junk").substr(0, 11), "Err - usage");
  EXPECT_EQ(cli(fg, "bogus").substr(0, 11), "Err - usage");
  EXPECT_EQ(fg.getMode(), FLOW_MODE_FLAG);
}

TEST(FlowGuardCli, StatusCountsAFlood) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  s.run(2 * kDay);
  s.floodUntil(2 * kDay + kHour);
  const std::string st = cli(s.fg, "", s.t);
  EXPECT_EQ(st.substr(0, 20), "flow hold; flags 2 (");   // the hub flow and its channel
  EXPECT_NE(st.find("; holds 2 ("), std::string::npos);
  EXPECT_NE(st.find("; heard 3"), std::string::npos);    // 21 KB background + 18 KB flood
  EXPECT_EQ(st.find("warming"), std::string::npos);
  // busiest first: Public (steady, so no tier), then the flood's channel and hub flows
  const std::string top = cli(s.fg, "top", s.t);
  EXPECT_EQ(top.substr(0, 9), "flow top ");
  EXPECT_NE(top.find(": ch11 53% 1x 300/h h5 ch22 46% 225x 180/h h6 HOLD 37m f1/22 46% 225x 180/h h6 HOLD 37m "),
            std::string::npos) << top;
  EXPECT_EQ(cli(s.fg, "top 1", s.t).find(" ch11 "), std::string::npos);
  EXPECT_EQ(cli(s.fg, "top 99", s.t).substr(0, 11), "Err - usage");
  ASSERT_TRUE(s.fg.allowAdd(FLOW_ALLOW_HOP, kFloodHub, 0));
  EXPECT_NE(cli(s.fg, "top", s.t).find(" h6 ok"), std::string::npos);
  EXPECT_EQ(cli(s.fg, "reset", s.t), "OK - flow reset (warming up)");
  EXPECT_EQ(cli(s.fg, "top", s.t), "flow top: none");
}

TEST(FlowGuardCli, TopNamesWhereAFullListContinues) {
  FlowGuard fg;
  // 8 busy hubs, each with group traffic and requests: with the channel, more flows than the table holds
  for (uint32_t now = 0; now < 2 * kHour; now += 10) {
    const uint8_t hub = (uint8_t)(0x40 + (now / 10) % 8);
    fg.observe(now, true, true, kPublic, 4, hub, 80, true);
    fg.observe(now, true, false, 0, 4, hub, 80, true);
  }
  EXPECT_EQ(fg.flowCount(), FLOW_MAX);
  const std::string top = cli(fg, "top", 2 * kHour);
  EXPECT_EQ(top.substr(0, 12), "flow top 16:");
  const size_t at = top.find(" next=");
  ASSERT_NE(at, std::string::npos) << top;
  const int next = atoi(top.c_str() + at + 6);
  EXPECT_GT(next, 3);
  // the rest follows from there, and a type flow reads as hub/type
  std::string all = top;
  for (int skip = next; skip < FLOW_MAX;) {
    const std::string more = cli(fg, ("top " + std::to_string(skip)).c_str(), 2 * kHour);
    all += more;
    const size_t n = more.find(" next=");
    if (n == std::string::npos) break;
    ASSERT_GT(atoi(more.c_str() + n + 6), skip);
    skip = atoi(more.c_str() + n + 6);
  }
  EXPECT_NE(all.find("/req "), std::string::npos) << all;
  EXPECT_NE(all.find("/11 "), std::string::npos) << all;
}

TEST(FlowGuardCli, Thresholds) {
  FlowGuard fg;
  EXPECT_EQ(cli(fg, "thr"), "flag 25% 5x 30/h; hold 25% 10x 60/h; busy 16KB/h");
  EXPECT_EQ(cli(fg, "thr hold 40 12 90"), "OK - flow hold at 40% 12x 90/h");
  EXPECT_EQ(cli(fg, "thr flag 30 6 40"), "OK - flow flag at 30% 6x 40/h");
  EXPECT_TRUE(fg.takeDirty());
  EXPECT_EQ(cli(fg, "thr flag 50 6 40"), "Err - hold must not be looser than flag");
  EXPECT_EQ(cli(fg, "thr hold 40 5 90"), "Err - hold must not be looser than flag");
  EXPECT_EQ(cli(fg, "thr hold 0 12 90").substr(0, 11), "Err - usage");
  EXPECT_EQ(cli(fg, "thr hold 40 12").substr(0, 11), "Err - usage");
  EXPECT_EQ(cli(fg, "thr both 40 12 90").substr(0, 11), "Err - usage");
  EXPECT_FALSE(fg.takeDirty());                  // a refused change is no change
  EXPECT_EQ(cli(fg, "busy 22"), "OK - flow busy 22KB/h");
  EXPECT_EQ(cli(fg, "busy 256"), "Err - busy must be 0..255 (KB heard per hour)");
  EXPECT_EQ(cli(fg, "thr"), "flag 30% 6x 40/h; hold 40% 12x 90/h; busy 22KB/h");
}

TEST(FlowGuardCli, Allowlist) {
  FlowGuard fg;
  EXPECT_EQ(cli(fg, "allow"), "allow 0/8:");
  EXPECT_EQ(cli(fg, "allow add hop=a7"), "OK - flow allow 0 added");
  EXPECT_EQ(cli(fg, "allow add chanhash=11"), "OK - flow allow 1 added");
  EXPECT_EQ(cli(fg, "allow add chanhash=D9 hop=3C"), "OK - flow allow 2 added");
  EXPECT_TRUE(fg.takeDirty());
  EXPECT_EQ(cli(fg, "allow"), "allow 3/8: 0:hop=a7 1:chanhash=11 2:hop=3c,chanhash=d9");
  EXPECT_EQ(cli(fg, "allow add hop=a7"), "Err - already allowed");
  EXPECT_EQ(cli(fg, "allow add").substr(0, 22), "Err - usage: flow allo");
  EXPECT_EQ(cli(fg, "allow add hop=a").substr(0, 11), "Err - usage");
  EXPECT_EQ(cli(fg, "allow add hop=a7 hop=a8").substr(0, 11), "Err - usage");
  EXPECT_EQ(cli(fg, "allow add name=x").substr(0, 11), "Err - usage");
  EXPECT_EQ(cli(fg, "allow del 5"), "Err - no such allow entry");
  EXPECT_FALSE(fg.takeDirty());
  EXPECT_EQ(cli(fg, "allow del 0"), "OK - flow allow 0 deleted");
  EXPECT_EQ(cli(fg, "allow"), "allow 2/8: 0:chanhash=11 1:hop=3c,chanhash=d9");
  for (int i = 0; i < 6; i++) {
    char cmd[40];
    snprintf(cmd, sizeof(cmd), "allow add hop=e%d chanhash=f%d", i, i);
    EXPECT_EQ(cli(fg, cmd).substr(0, 2), "OK");
  }
  EXPECT_EQ(cli(fg, "allow add hop=77"), "Err - allowlist full");
  cli(fg, "allow");                              // a full list still fits the reply (checked in cli())
}

// ---------------------------------------------------------------- saved configuration

TEST(FlowGuardConfig, RoundTrip) {
  FlowGuard a;
  a.setMode(FLOW_MODE_HOLD);
  ASSERT_TRUE(a.setThresholds(FLOW_TIER_HOLD, { 45, 12, 90 }));
  ASSERT_TRUE(a.setThresholds(FLOW_TIER_FLAG, { 30, 6, 40 }));
  a.setBusyKb(21);
  for (int i = 0; i < FLOW_ALLOW_MAX; i++) ASSERT_TRUE(a.allowAdd(FLOW_ALLOW_HOP | FLOW_ALLOW_CHAN, (uint8_t)(0xA0 + i), (uint8_t)i));
  uint8_t buf[FLOW_CFG_MAX];
  const size_t n = a.configEncode(buf, sizeof(buf));
  ASSERT_GT(n, 0u);                              // the fullest config fits FLOW_CFG_MAX
  EXPECT_EQ(a.configEncode(buf, n - 1), 0u);
  FlowGuard b;
  ASSERT_TRUE(b.configDecode(buf, n));
  EXPECT_FALSE(b.takeDirty());                   // loading is not an edit
  EXPECT_EQ(b.getMode(), FLOW_MODE_HOLD);
  EXPECT_EQ(b.flagAt().share, 30); EXPECT_EQ(b.flagAt().ratio, 6); EXPECT_EQ(b.flagAt().msgs, 40);
  EXPECT_EQ(b.holdAt().share, 45); EXPECT_EQ(b.holdAt().ratio, 12); EXPECT_EQ(b.holdAt().msgs, 90);
  EXPECT_EQ(b.getBusyKb(), 21);
  ASSERT_EQ(b.allowCount(), FLOW_ALLOW_MAX);
  EXPECT_EQ(b.allowAt(7).hop, 0xA7); EXPECT_EQ(b.allowAt(7).chan, 7);
}

TEST(FlowGuardConfig, AbsentFieldsKeepDefaultsAndUnknownFieldsAreSkipped) {
  // only the mode, then a field from some later firmware, then the busy threshold
  const uint8_t cfg[] = { 'F', 'G', 1, 1, FLOW_MODE_HOLD, 200, 4, 9, 9, 9, 9, 4, 1, 33 };
  FlowGuard fg;
  ASSERT_TRUE(fg.configDecode(cfg, sizeof(cfg)));
  EXPECT_EQ(fg.getMode(), FLOW_MODE_HOLD);
  EXPECT_EQ(fg.getBusyKb(), 33);
  EXPECT_EQ(fg.flagAt().share, FLOW_FLAG_SHARE);
  EXPECT_EQ(fg.holdAt().msgs, FLOW_HOLD_MSGS);
  EXPECT_EQ(fg.allowCount(), 0);
  // a longer field than this firmware reads: the known prefix is used
  const uint8_t longer[] = { 'F', 'G', 1, 3, FLOW_MODE_OFF, 7, 7 };
  ASSERT_TRUE(fg.configDecode(longer, sizeof(longer)));
  EXPECT_EQ(fg.getMode(), FLOW_MODE_OFF);
  EXPECT_EQ(fg.getBusyKb(), FLOW_BUSY_KB);       // decoding starts from the defaults
}

TEST(FlowGuardConfig, BadInputChangesNothingOrOneField) {
  FlowGuard fg;
  fg.setMode(FLOW_MODE_HOLD);
  const uint8_t not_ours[] = { 'X', 'Y', 1, 1, 0 };
  EXPECT_FALSE(fg.configDecode(not_ours, sizeof(not_ours)));
  const uint8_t cut[] = { 'F', 'G', 1, 1, 0, 2, 3, 30 };   // a field running past the end
  EXPECT_FALSE(fg.configDecode(cut, sizeof(cut)));
  EXPECT_FALSE(FlowGuard::configValid(cut, sizeof(cut)));
  EXPECT_FALSE(fg.configDecode(cut, 1));
  EXPECT_EQ(fg.getMode(), FLOW_MODE_HOLD);
  // a mode this firmware does not know and a hold looser than flag: both fall back to defaults
  const uint8_t odd[] = { 'F', 'G', 1, 1, 9, 2, 3, 50, 8, 40, 3, 3, 30, 4, 20, 4, 1, 5 };
  ASSERT_TRUE(fg.configDecode(odd, sizeof(odd)));
  EXPECT_EQ(fg.getMode(), FLOW_DEFAULT_MODE);
  EXPECT_EQ(fg.flagAt().share, FLOW_FLAG_SHARE);
  EXPECT_EQ(fg.holdAt().share, FLOW_HOLD_SHARE);
  EXPECT_EQ(fg.getBusyKb(), 5);                  // the good field still applies
}

// ---------------------------------------------------------------- red-team findings

// RT-01: the first-hop byte is not authenticated. A flood that borrows the
// byte of a hub with regulars behind it must not get them held.
TEST(FlowGuard, AnEstablishedHubIsFlaggedButNeverHeld) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  const uint8_t victim = 0x21;
  const uint16_t key = (uint16_t)(victim << 8 | kOther);
  auto chat = [&](uint32_t now) { if (now % kHour < 600 && now % 60 == 0) s.fg.observe(now, true, true, kOther, 5, victim, 60, true); };
  s.run(2 * kDay, chat);
  EXPECT_FALSE(s.fg.isEstablished(FLOW_KIND_HUB, key));   // two days are not enough
  s.run(4 * kDay, chat);
  ASSERT_TRUE(s.fg.isEstablished(FLOW_KIND_HUB, key));
  int genuine_held = 0;
  s.run(4 * kDay + 6 * kHour, [&](uint32_t now) {
    if (now % 14 == 0) s.flood(now, 6, victim);           // 250 an hour with the victim's byte
    if (now % kHour < 600 && now % 60 == 0 && s.fg.observe(now, true, true, kOther, 5, victim, 60, true) == FLOW_TIER_HOLD) genuine_held++;
  });
  EXPECT_EQ(genuine_held, 0);
  EXPECT_EQ(s.held, 0);
  EXPECT_EQ(s.hubTier(victim), FLOW_TIER_FLAG);            // the operator is told
  EXPECT_NE(cli(s.fg, "top", s.t).find(" 21/22* "), std::string::npos) << cli(s.fg, "top", s.t);   // and shown why it is not held
  EXPECT_GT(s.flagged, 1000);
  EXPECT_TRUE(s.fg.isEstablished(FLOW_KIND_HUB, key));     // and the flood changed nothing about that
  // a hub nobody has seen before gets no such protection
  s.floodUntil(4 * kDay + 8 * kHour);
  EXPECT_GT(s.held, 100);
}

// A flood cannot establish itself: flagged hours do not count, and neither
// does an hour in which the flow took an eighth of the airtime.
TEST(FlowGuard, AFloodDoesNotEstablishItself) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  s.run(2 * kDay);
  s.floodUntil(6 * kDay);                                  // four days of it
  EXPECT_FALSE(s.fg.isEstablished(FLOW_KIND_HUB, (uint16_t)(kFloodHub << 8 | kOther)));
  // just under the flag's message floor, but a quarter of everything heard
  Sim q;
  q.fg.setMode(FLOW_MODE_HOLD);
  q.run(6 * kDay, [&](uint32_t now) { if (now % 124 == 0) q.fg.observe(now, true, true, kOther, 6, kFloodHub, 240, true); });
  EXPECT_EQ(q.flagged, 0);
  EXPECT_FALSE(q.fg.isEstablished(FLOW_KIND_HUB, (uint16_t)(kFloodHub << 8 | kOther)));
}

// RT-07: a week of 29 large messages an hour stays under the flag's message
// floor and used to buy a 250 an hour flood. An unflagged hour teaches a hub's
// baseline at most an eighth of the airtime, messages in proportion.
TEST(FlowGuard, AWeekJustUnderTheMessageFloorDoesNotBuyAFlood) {
  for (int which = 0; which < 2; which++) {
    Sim s;
    s.fg.setMode(FLOW_MODE_HOLD);
    // from the first second (the baselines of a warming node move fastest), or on a node that has run for a week
    const uint32_t from = which == 0 ? 0 : 8 * kDay, to = from + 7 * kDay;
    s.run(to, [&](uint32_t now) { if (now >= from && now % 124 == 0) s.fg.observe(now, true, true, kOther, 6, kFloodHub, 240, true); });
    EXPECT_EQ(s.flagged, 0) << which;
    EXPECT_LT(s.fg.baselineOf(FLOW_KIND_HUB, (uint16_t)(kFloodHub << 8 | kOther)), 3600) << which;   // it sent 6,960 an hour
    EXPECT_FALSE(s.fg.isEstablished(FLOW_KIND_HUB, (uint16_t)(kFloodHub << 8 | kOther))) << which;
    int n = 0;
    s.run(to + 6 * kHour, [&](uint32_t now) { if (now % 14 == 0) { n++; s.flood(now); } });
    EXPECT_EQ(s.hubTier(), FLOW_TIER_HOLD) << which;
    EXPECT_GT(s.held, n * 9 / 10) << which;
  }
}

// RT-07: the ratio is also taken on the message count. A hub known for a few
// large messages an hour is flagged when it turns to many small ones, though
// in bytes that is under five times its week.
TEST(FlowGuard, ABaselineOfFewLargeMessagesDoesNotCoverManySmallOnes) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  const uint16_t key = (uint16_t)(kFloodHub << 8 | kOther);
  s.run(18 * kDay, [&](uint32_t now) { if (now >= 8 * kDay && now % 300 == 0) s.fg.observe(now, true, true, kOther, 6, kFloodHub, 215, true); });
  EXPECT_EQ(s.flagged, 0);
  const uint32_t base = s.fg.baselineOf(FLOW_KIND_HUB, key);
  EXPECT_GT(base, 1700u);
  int n = 0;
  s.run(18 * kDay + 2 * kHour, [&](uint32_t now) { if (now % 27 == 0) { n++; s.fg.observe(now, true, true, kOther, 6, kFloodHub, 60, true); } });
  EXPECT_LT(n / 2 * 60u, 5 * base);                        // 8 KB an hour: under five times in bytes
  EXPECT_EQ(s.hubTier(), FLOW_TIER_FLAG);                  // ten times in messages
  EXPECT_NE(cli(s.fg, "top", s.t).find(" f1/22* 27% 10x 133/h "), std::string::npos) << cli(s.fg, "top", s.t);
  EXPECT_TRUE(s.fg.isEstablished(FLOW_KIND_HUB, key));     // it has regulars, so it is not held
}

// RT-07: past the warm-up an unflagged baseline grows by at most an eighth of itself an hour.
TEST(FlowGuard, ABaselineGrowsSlowly) {
  Sim s;
  const uint16_t key = (uint16_t)(kFloodHub << 8 | kOther);
  auto hub = [](Sim& x, uint32_t from) { return [&x, from](uint32_t now) { if (now >= from && now % 300 == 0) x.fg.observe(now, true, true, kOther, 6, kFloodHub, 215, true); }; };
  s.run(2 * kDay + 6 * kHour, hub(s, 2 * kDay));           // 2,580 bytes an hour for six hours
  EXPECT_GT(s.fg.baselineOf(FLOW_KIND_HUB, key), 0);
  EXPECT_LT(s.fg.baselineOf(FLOW_KIND_HUB, key), 10);      // it was about 300
  s.run(4 * kDay, hub(s, 0));
  EXPECT_LT(s.fg.baselineOf(FLOW_KIND_HUB, key), 700);     // and no more than its own week allows after that
  // while a node is still warming up it learns at full speed: every flow is new then
  Sim w;
  w.run(6 * kHour, hub(w, 0));
  EXPECT_GT(w.fg.baselineOf(FLOW_KIND_HUB, key), 2000);
}

// RT-08: the per-flow byte counters were 16 bit and the heard total 32, so
// the largest floods fell back under the share threshold.
TEST(FlowGuard, AFloodFarOverSixtyFourKilobytesAnHourStaysHeld) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  s.run(2 * kDay);
  int n = 0, held = 0;
  uint8_t last = FLOW_TIER_NONE;
  s.run(2 * kDay + 4 * kHour, [&](uint32_t now) {   // 3,600 an hour of 175 bytes: 630 KB an hour
    last = s.fg.observe(now, true, true, kOther, 6, kFloodHub, 175, true);
    n++; held += last == FLOW_TIER_HOLD;
  });
  EXPECT_GT(held, n * 9 / 10);
  EXPECT_EQ(last, FLOW_TIER_HOLD);
  EXPECT_GT(s.fg.heardHour(s.t), 600000u);
  // and the message count no longer stops at 255
  EXPECT_NE(cli(s.fg, "top", s.t).find(" 3600/h "), std::string::npos) << cli(s.fg, "top", s.t);
}

// Finding 6: a channel this repeater cannot read may carry telemetry it
// knows nothing about. It is flagged at the usual thresholds and held only
// when extreme; group data is never held.
TEST(FlowGuard, AnUnreadableChannelIsHeldOnlyWhenExtreme) {
  for (int which = 0; which < 4; which++) {
    Sim s;
    s.fg.setMode(FLOW_MODE_HOLD);
    s.run(2 * kDay);
    const uint8_t flags = (uint8_t)(FLOW_MAY_HOLD | (which == 0 ? 0 : FLOW_OPAQUE) | (which == 3 ? FLOW_DATA : 0));
    const uint32_t every = which == 2 || which == 3 ? 10 : 36;   // 360 an hour (63% of the airtime), or 100 an hour (32%)
    s.run(2 * kDay + 2 * kHour, [&](uint32_t now) { if (now % every == 0) s.flood(now, 6, kFloodHub, kOther, flags); });
    EXPECT_EQ(s.hubTier(), FLOW_TIER_HOLD) << which;       // the flow is at the hold tier either way
    if (which == 0 || which == 2) EXPECT_GT(s.held, 100) << which;   // readable, or unreadable and extreme
    else EXPECT_EQ(s.held, 0) << which;                    // unreadable and merely over the thresholds, or data
  }
}

// RT-11: a short token at the very end of its buffer was compared past its end.
TEST(FlowGuardCli, AShortAllowTokenIsAUsageError) {
  FlowGuard fg;
  char* cmd = new char[12];
  memcpy(cmd, "allow add h", 12);
  char reply[CLI_REPLY_MAX];
  fg.command(cmd, reply, 0);
  EXPECT_EQ(std::string(reply).substr(0, 11), "Err - usage");
  delete[] cmd;
  EXPECT_EQ(cli(fg, "allow add hop").substr(0, 11), "Err - usage");
  EXPECT_EQ(cli(fg, "allow add chanhash=1").substr(0, 11), "Err - usage");
  EXPECT_EQ(fg.allowCount(), 0);
}

// ---------------------------------------------------------------- saved baselines (RT-06)

namespace {
// What the filter does around a restart: save when due, load into a new guard.
size_t saveState(FlowGuard& fg, uint8_t* buf, uint32_t now) {
  const size_t n = fg.stateEncode(buf, FLOW_STATE_MAX);
  fg.stateSaved(now, true);
  return n;
}
}  // namespace

TEST(FlowGuardState, AFloodAnHourAfterARestartIsHeldWithSavedBaselines) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  s.run(2 * kDay);
  uint8_t buf[FLOW_STATE_MAX];
  const size_t n = saveState(s.fg, buf, s.t);
  ASSERT_GT(n, 0u);
  ASSERT_LE(n, (size_t)FLOW_STATE_MAX);
  ASSERT_LE(FLOW_STATE_MAX + 2, 126);            // with its CRC it stays inside one small flash block

  Sim r;                                         // the restart: uptime starts again at 0
  r.fg.setMode(FLOW_MODE_HOLD);
  ASSERT_TRUE(r.fg.stateDecode(buf, n));
  EXPECT_EQ(r.fg.baselineOf(FLOW_KIND_CHAN, kPublic), s.fg.baselineOf(FLOW_KIND_CHAN, kPublic));
  EXPECT_GT(r.fg.baselineOf(FLOW_KIND_CHAN, kPublic), 15000);
  EXPECT_TRUE(r.fg.isWarming(0));                // the sliding hour has to fill first
  EXPECT_NE(cli(r.fg, "").find("; warming up 1h (no holds)"), std::string::npos) << cli(r.fg, "");
  r.floodUntil(kHour - 1);                       // a flood in that first hour is not judged
  EXPECT_EQ(r.flagged, 0);
  r.floodUntil(3 * kHour);
  EXPECT_FALSE(r.fg.isWarming(r.t));
  EXPECT_GT(r.held, 300);                        // of 360 after the first hour
  // the restored baseline was not overwritten by the first hour after the restart
  EXPECT_GT(r.fg.baselineOf(FLOW_KIND_CHAN, kPublic), 15000);

  Sim cold;                                      // the same restart without the file
  cold.fg.setMode(FLOW_MODE_HOLD);
  cold.floodUntil(3 * kHour);
  EXPECT_EQ(cold.held, 0);
  EXPECT_EQ(cold.flagged, 0);
}

TEST(FlowGuardState, AnEstablishedHubStaysProtectedAcrossARestart) {
  const uint8_t victim = 0x21;
  const uint16_t key = (uint16_t)(victim << 8 | kOther);
  // a node that never stays up a whole day still counts days: the hours carry over
  uint8_t buf[FLOW_STATE_MAX];
  size_t n = 0;
  for (int boot = 0; boot < 6; boot++) {
    Sim b;
    b.fg.setMode(FLOW_MODE_HOLD);
    if (n) { ASSERT_TRUE(b.fg.stateDecode(buf, n)); }
    b.run(18 * kHour, [&](uint32_t now) { if (now % kHour < 600 && now % 60 == 0) b.fg.observe(now, true, true, kOther, 5, victim, 60, true); });
    n = saveState(b.fg, buf, b.t);
  }
  Sim r;
  r.fg.setMode(FLOW_MODE_HOLD);
  ASSERT_TRUE(r.fg.stateDecode(buf, n));
  EXPECT_TRUE(r.fg.isEstablished(FLOW_KIND_HUB, key));
  r.run(kHour);
  r.run(3 * kHour, [&](uint32_t now) { if (now % 14 == 0) r.flood(now, 6, victim); });
  EXPECT_EQ(r.held, 0);
  EXPECT_EQ(r.hubTier(victim), FLOW_TIER_FLAG);
}

TEST(FlowGuardState, AYoungSavedStateKeepsWarmingUp) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  s.run(10 * kHour);
  uint8_t buf[FLOW_STATE_MAX];
  const size_t n = saveState(s.fg, buf, s.t);
  Sim r;
  r.fg.setMode(FLOW_MODE_HOLD);
  ASSERT_TRUE(r.fg.stateDecode(buf, n));
  EXPECT_NE(cli(r.fg, "").find("warming up 15h"), std::string::npos) << cli(r.fg, "");   // nine full hours were learned
  r.run(kHour);
  r.floodUntil(4 * kHour);
  EXPECT_GT(r.flagged, 0);                       // ten hours learned: past the flag warm-up
  EXPECT_EQ(r.held, 0);                          // not past the hold warm-up
  r.run(15 * kHour);
  r.run(17 * kHour, [&](uint32_t now) { if (now % 20 == 0) r.flood(now, 6, 0xE2, 0x33); });
  EXPECT_GT(r.held, 0);                          // 24 hours learned over two boots
}

// Flash wear: while the first day is learned the state is saved every
// FLOW_SAVE_WARM_S, so a restart resumes the warm-up; after that at most once
// in FLOW_SAVE_S, and only when what a restart needs has changed.
TEST(FlowGuardState, SavesSixHourlyWhileWarmingUpThenDailyAndOnlyOnChange) {
  FlowGuard none;
  EXPECT_FALSE(none.stateDue(0));                // nothing heard, nothing to save
  EXPECT_FALSE(none.stateDue(100 * kHour));
  Sim s;
  int saves = 0, day1 = 0;
  uint32_t last = 0;
  uint8_t buf[FLOW_STATE_MAX];
  auto step = [&](uint32_t until) {
    while (s.t < until) {
      s.run(s.t + 60);
      if (!s.fg.stateDue(s.t)) continue;
      if (saves && s.t >= kDay + kHour) EXPECT_GE(s.t - last, FLOW_SAVE_S);
      else if (saves) EXPECT_GE(s.t - last, FLOW_SAVE_WARM_S);
      saveState(s.fg, buf, s.t);
      last = s.t;
      saves++;
      if (s.t <= kDay + kHour) day1++;
    }
  };
  step(kDay + kHour);
  EXPECT_GE(day1, 3);                            // the warm-up is not lost to a restart
  EXPECT_LE(day1, 5);
  step(15 * kDay);                               // a steady mesh: nothing a restart needs changes
  EXPECT_LE(saves - day1, 4) << saves;           // the first learned baselines settle, then the weekly refresh
  // a new busy hub is established: a change worth a save, but still one a day at most
  const int before = saves;
  auto hub = [&](uint32_t now) { if (now % 30 == 0) s.fg.observe(now, true, true, kPublic, 5, 0xE7, 70, true); };
  while (s.t < 24 * kDay) {
    s.run(s.t + 60, hub);
    if (!s.fg.stateDue(s.t)) continue;
    EXPECT_GE(s.t - last, FLOW_SAVE_S);
    saveState(s.fg, buf, s.t);
    last = s.t;
    saves++;
  }
  EXPECT_GT(saves, before);
  EXPECT_LE(saves - before, 9);
}

TEST(FlowGuardState, AFailingSaveBacksOff) {
  FlowGuard fg;
  fg.observe(100, true, true, kPublic, 5, 0x10, 70, true);
  uint32_t t = 100 + FLOW_SAVE_WARM_S;
  // a full or failing disk is asked again after 12, 24, then every 48 hours
  const uint32_t waits[] = { 2, 4, 8, 8, 8 };
  for (uint32_t w : waits) {
    fg.stateSaved(t, false);
    EXPECT_FALSE(fg.stateDue(t + w * FLOW_SAVE_WARM_S - 1)) << w;
    EXPECT_TRUE(fg.stateDue(t + w * FLOW_SAVE_WARM_S)) << w;
    t += w * FLOW_SAVE_WARM_S;
  }
  fg.stateSaved(t, true);
  EXPECT_FALSE(fg.stateDue(t + FLOW_SAVE_WARM_S - 1));
}

// `flow reset` asks for a save at once. When that save fails it must wait
// like any other: retried every loop pass it wore the root pages out in
// minutes on a full disk.
TEST(FlowGuardState, AResetWhoseSaveFailsIsNotRetriedEveryLoopPass) {
  Sim s;
  s.run(2 * kDay);
  uint8_t buf[FLOW_STATE_MAX];
  saveState(s.fg, buf, s.t);
  cli(s.fg, "reset", s.t);
  ASSERT_TRUE(s.fg.stateDue(s.t));
  int attempts = 0;
  const uint32_t t0 = s.t;
  for (uint32_t t = t0; t < t0 + 2 * kDay; t++) {      // the loop, once a second, the disk failing throughout
    if (!s.fg.stateDue(t)) continue;
    s.fg.stateSaved(t, false);
    attempts++;
  }
  EXPECT_EQ(attempts, 3);                        // at once, then 12 h and 24 h later
  EXPECT_FALSE(s.fg.stateDue(t0 + 2 * kDay));
  // the reset is not forgotten: the next attempt that works writes it
  ASSERT_TRUE(s.fg.stateDue(t0 + 5 * kDay));
  s.fg.stateSaved(t0 + 5 * kDay, true);
  EXPECT_FALSE(s.fg.stateDue(t0 + 5 * kDay + 60));
}

TEST(FlowGuardState, AResetIsSavedSoARestartDoesNotBringTheOldBaselinesBack) {
  Sim s;
  s.run(2 * kDay);
  uint8_t buf[FLOW_STATE_MAX];
  saveState(s.fg, buf, s.t);
  EXPECT_FALSE(s.fg.stateDue(s.t + 60));
  EXPECT_EQ(cli(s.fg, "reset", s.t), "OK - flow reset (warming up)");
  EXPECT_TRUE(s.fg.stateDue(s.t + 60));          // the loop writes it; the command did not
  const size_t n = saveState(s.fg, buf, s.t + 60);
  EXPECT_FALSE(s.fg.stateDue(s.t + 61));
  FlowGuard r;
  ASSERT_TRUE(r.stateDecode(buf, n));
  EXPECT_EQ(r.flowCount(), 0);
  EXPECT_NE(cli(r, "").find("warming up 24h"), std::string::npos);
}

TEST(FlowGuardState, BadInputChangesNothingAndOddFieldsAreSkipped) {
  Sim s;
  s.run(2 * kDay);
  const uint16_t base = s.fg.baselineOf(FLOW_KIND_CHAN, kPublic);
  const uint8_t not_ours[] = { 'X', 'Y', 16, 3, 48, 0, 0 };
  EXPECT_FALSE(s.fg.stateDecode(not_ours, sizeof(not_ours)));
  const uint8_t cut[] = { 'F', 'G', 16, 3, 48, 0, 0, 17, 14, 1, 2, 3 };
  EXPECT_FALSE(s.fg.stateDecode(cut, sizeof(cut)));
  EXPECT_FALSE(s.fg.stateDecode(cut, 1));
  EXPECT_EQ(s.fg.baselineOf(FLOW_KIND_CHAN, kPublic), base);
  uint8_t small[FLOW_STATE_MAX - 1];
  EXPECT_EQ(s.fg.stateEncode(small, sizeof(small)), 0u);
  // a field from a later firmware, a day hour out of range, a flow record cut short
  // and more records than the table holds: what can be used is used
  uint8_t odd[2 + 6 + 5 + 2 + 7 * (FLOW_MAX + 2) + 3];
  size_t i = 0;
  odd[i++] = 'F'; odd[i++] = 'G';
  odd[i++] = 99; odd[i++] = 4; i += 4;
  odd[i++] = 16; odd[i++] = 3; odd[i++] = 30; odd[i++] = 0; odd[i++] = 200;
  odd[i++] = 17; odd[i++] = 7 * (FLOW_MAX + 2) + 3;
  for (int k = 0; k < FLOW_MAX + 2; k++) {
    odd[i++] = (uint8_t)k; odd[i++] = 0x30; odd[i++] = 0xFF;   // kind 3 and every spare bit set
    odd[i++] = 0x10; odd[i++] = 0x27; odd[i++] = 80; odd[i++] = 0;
  }
  i += 3;
  ASSERT_EQ(i, sizeof(odd));
  memset(odd + 4, 7, 4); memset(odd + i - 3, 7, 3);
  FlowGuard r;
  r.setMode(FLOW_MODE_HOLD);
  ASSERT_TRUE(r.stateDecode(odd, sizeof(odd)));
  EXPECT_EQ(r.flowCount(), FLOW_MAX);
  EXPECT_NE(cli(r, "").find("allow 0; warming up 1h"), std::string::npos) << cli(r, "");
  // and it runs: nothing restored is in a tier, nothing is held out of the blue
  Sim after;
  ASSERT_TRUE(after.fg.stateDecode(odd, sizeof(odd)));
  after.run(2 * kHour);
  EXPECT_EQ(after.flagged, 0);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
