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

static_assert(sizeof(FlowGuard) <= 640, "FlowGuard state must stay well under 1 KB");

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
  uint8_t flood(uint32_t now, uint8_t hops = 6, uint8_t hub = kFloodHub, uint8_t chan = kOther, bool may_hold = true) {
    const uint8_t r = fg.observe(now, true, true, chan, hops, hub, 100, may_hold);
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
  fg.cli(args, reply, now);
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
  EXPECT_EQ(s.fg.holdEvents(), 1u);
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

TEST(FlowGuard, ChannelFlowFlagsAFloodSpreadOverManyHubsButNeverHolds) {
  Sim s;
  s.fg.setMode(FLOW_MODE_HOLD);
  s.run(2 * kDay);
  // the same flood, but every packet claims a different first hop
  s.run(2 * kDay + 2 * kHour, [&](uint32_t now) { if (now % 20 == 0) s.flood(now, 6, (uint8_t)(now / 20)); });
  EXPECT_EQ(s.fg.tierOf(FLOW_KIND_CHAN, kOther), FLOW_TIER_FLAG);
  EXPECT_GT(s.flagged, 100);
  EXPECT_EQ(s.held, 0);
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
  EXPECT_EQ(s.fg.tierOf(FLOW_KIND_CHAN, kOther), FLOW_TIER_FLAG);   // the operator still hears about it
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
  EXPECT_GT(s.fg.baselineOf(FLOW_KIND_HUB, (uint16_t)(kFloodHub << 8 | kOther)), 10000);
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
    EXPECT_EQ(s.fg.tierOf(FLOW_KIND_CHAN, kOther), which == 1 ? FLOW_TIER_NONE : FLOW_TIER_FLAG) << which;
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
  ASSERT_GT(base, 10000);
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
  EXPECT_NE(st.find("; holds 1 ("), std::string::npos);
  EXPECT_NE(st.find("; heard 3"), std::string::npos);    // 21 KB background + 18 KB flood
  EXPECT_EQ(st.find("warming"), std::string::npos);
  // busiest first: Public (steady, so no tier), then the flood's channel and hub flows
  const std::string top = cli(s.fg, "top", s.t);
  EXPECT_EQ(top.substr(0, 9), "flow top ");
  EXPECT_NE(top.find(": ch11 53% 1x 255/h h5 ch22 46% 225x 180/h h6 FLAG 37m f1/22 46% 225x 180/h h6 HOLD 37m "),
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

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
