#include "FilterTestHelpers.h"
#include "BenchFilterProfile.h"
#include "BenchWorkload.h"

TEST_F(FilterTest, LoadedBenchProfileExercisesDropForwardAndSpamPaths) {
  ASSERT_TRUE(loadBenchFilters([&](const char* setting) {
    const auto response = cli(filter, setting);
    EXPECT_EQ(response.substr(0, 3), "OK ") << setting << ": " << response;
    return response.compare(0, 3, "OK ") == 0;
  }));
  EXPECT_EQ(filter.getNumRules(), 24);
  EXPECT_EQ(filter.getNumChannels(), 9);
  EXPECT_EQ(filter.getSpamMode(), SPAM_MODE_DROP);

  const auto channel = channelFromStore(filter, filter.indexOfChannel("Public"));
  auto group = [&](const char* sender, const char* text) {
    auto packet = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
    const auto payload = makeGroupText(sender, text);
    const auto result = filter.checkContent(&packet, PAYLOAD_TYPE_GRP_TXT, channel, payload.data,
                                            payload.len, nullptr);
    if (result == FILTER_ACT_DROP) return result;
    return filter.checkPacket(&packet, 0, nullptr);
  };

  EXPECT_EQ(group("DropName", "hello"), FILTER_ACT_DROP);
  EXPECT_EQ(group("Bench", "BLOCK example"), FILTER_ACT_DROP);
  EXPECT_EQ(group("Bench", "PASS example"), FILTER_ACT_FORWARD);
  const auto scoredBefore = filter.getSpamScored();
  EXPECT_NE(group("Bench", "the same message sent again"), FILTER_ACT_DROP);
  EXPECT_EQ(filter.getSpamScored(), scoredBefore + 1);

  auto request = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, 20, 1, 22);
  EXPECT_EQ(filter.checkPacket(&request, 0, nullptr), FILTER_ACT_DROP);
  for (int rule = 20; rule < 24; ++rule) {
    EXPECT_EQ(filter.getRule(rule)->hits, 1u) << rule;
  }
}

TEST(BenchWorkload, BackgroundFitsPacketsAndSchedulesBursts) {
  unsigned groupFrames = 0;
  unsigned shortestGap = bench_workload::DurationMs;
  unsigned longestGap = 0;
  uint32_t previous = 0;
  for (unsigned index = 0; index < bench_workload::BackgroundCount; ++index) {
    const auto shape = bench_workload::background(index);
    EXPECT_LT(shape.offsetMs, bench_workload::DurationMs);
    EXPECT_LE(shape.payloadLength, MAX_PACKET_PAYLOAD);
    EXPECT_LE(2 + shape.pathLength + shape.payloadLength, MAX_TRANS_UNIT);
    if (index) {
      ASSERT_GT(shape.offsetMs, previous);
      const auto gap = shape.offsetMs - previous;
      if (gap < shortestGap) shortestGap = gap;
      if (gap > longestGap) longestGap = gap;
    }
    if (shape.type == PAYLOAD_TYPE_GRP_TXT) {
      ++groupFrames;
      ASSERT_GE(shape.payloadLength, 1 + CIPHER_MAC_SIZE + 16);
      EXPECT_EQ((shape.payloadLength - 1 - CIPHER_MAC_SIZE) % 16, 0);
    }
    previous = shape.offsetMs;
  }
  EXPECT_GT(groupFrames, 0u);
  EXPECT_LT(shortestGap, 500u);
  EXPECT_GT(longestGap, 5000u);
  EXPECT_LT(bench_workload::failureOffsetMs(bench_workload::DecodeFailures - 1),
            bench_workload::DurationMs);
}
