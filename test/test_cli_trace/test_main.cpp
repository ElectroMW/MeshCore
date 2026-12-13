#include <gtest/gtest.h>
#include "../../examples/simple_repeater/CliTrace.h"

TEST(CliTrace, RecordsTransmitOutcomeAndReturnsNewestResult) {
  CliTrace trace;
  const uint8_t admin[PUB_KEY_SIZE] = {1};
  char reply[80];
  auto* entry = trace.handle(admin, "probe ab", reply, 100);
  ASSERT_NE(entry, nullptr);
  EXPECT_STREQ(reply, "ab rx=yes");

  trace.handle(admin, "get ab", reply, 110);
  EXPECT_STREQ(reply, "ab rx=yes tx=not_queued age_ms=10");

  mesh::Packet packet;
  packet.header = ROUTE_TYPE_DIRECT | (PAYLOAD_TYPE_TXT_MSG << PH_TYPE_SHIFT);
  packet.payload_len = 1;
  packet.payload[0] = 11;
  trace.queued(*entry, &packet);
  trace.handle(admin, "get ab", reply, 120);
  EXPECT_STREQ(reply, "ab rx=yes tx=queued age_ms=20");

  mesh::Packet unrelated = packet;
  trace.complete(&unrelated, false, 130);
  EXPECT_EQ(entry->state, CliTrace::TxState::Queued);
  packet.payload[0] = 12;
  trace.complete(&packet, false, 140);
  EXPECT_EQ(entry->state, CliTrace::TxState::Queued);
  packet.payload[0] = 11;
  trace.complete(&packet, true, 750);
  trace.handle(admin, "get ab", reply, 900);
  EXPECT_STREQ(reply, "ab rx=yes tx=sent elapsed_ms=650");

  ASSERT_NE(trace.handle(admin, "probe AB", reply, 800), nullptr);
  trace.handle(admin, "get ab", reply, 900);
  EXPECT_STREQ(reply, "ab rx=yes tx=not_queued age_ms=100");
}

TEST(CliTrace, ScopesTheQueryAndResetToTheRequestingPeer) {
  CliTrace trace;
  const uint8_t first[PUB_KEY_SIZE] = {1};
  const uint8_t second[PUB_KEY_SIZE] = {2};
  char reply[80];
  ASSERT_NE(trace.handle(first, "probe 1", reply, 0), nullptr);
  trace.handle(second, "get 1", reply, 0);
  EXPECT_STREQ(reply, "Not found (missed, overwritten or cleared)");

  auto* entry = trace.handle(second, "probe 1", reply, 5);
  ASSERT_NE(entry, nullptr);
  mesh::Packet packet;
  packet.header = ROUTE_TYPE_DIRECT | (PAYLOAD_TYPE_TXT_MSG << PH_TYPE_SHIFT);
  packet.payload_len = 0;
  trace.queued(*entry, &packet);
  trace.complete(&packet, false, 20);

  EXPECT_EQ(trace.handle(first, "reset", reply, 30), nullptr);
  EXPECT_STREQ(reply, "OK - trace reset");
  trace.handle(first, "get 1", reply, 40);
  EXPECT_STREQ(reply, "Not found (missed, overwritten or cleared)");
  trace.handle(second, "get 1", reply, 40);
  EXPECT_STREQ(reply, "1 rx=yes tx=failed elapsed_ms=15");
}

TEST(CliTrace, RejectsMalformedIdsAndOverwritesOldEntries) {
  CliTrace trace;
  const uint8_t admin[PUB_KEY_SIZE] = {1};
  char command[32], reply[80];
  EXPECT_EQ(trace.handle(admin, "probe ", reply, 0), nullptr);
  EXPECT_EQ(trace.handle(admin, "probe 0g", reply, 0), nullptr);
  EXPECT_EQ(trace.handle(admin, "probe 100", reply, 0), nullptr);
  for (unsigned id = 0; id < 19; ++id) {
    snprintf(command, sizeof(command), "probe %x", id);
    ASSERT_NE(trace.handle(admin, command, reply, id), nullptr);
  }
  trace.handle(admin, "get 0", reply, 10);
  EXPECT_STREQ(reply, "Not found (missed, overwritten or cleared)");
  trace.handle(admin, "get 12", reply, 20);
  EXPECT_STREQ(reply, "12 rx=yes tx=not_queued age_ms=2");
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
