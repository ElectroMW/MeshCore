#include <gtest/gtest.h>
#include "../../examples/simple_repeater/CliTrace.h"

TEST(CliTrace, RecordsTransmitOutcomeAndReturnsNewestResult) {
  CliTrace trace;
  char reply[80];
  auto* entry = trace.handle("send ab", reply);
  ASSERT_NE(entry, nullptr);
  EXPECT_STREQ(reply, "ab rx=yes");

  trace.handle("get ab", reply);
  EXPECT_STREQ(reply, "ab rx=yes tx=not_queued");

  mesh::Packet packet;
  packet.header = ROUTE_TYPE_DIRECT | (PAYLOAD_TYPE_TXT_MSG << PH_TYPE_SHIFT);
  packet.payload_len = 1;
  packet.payload[0] = 11;
  trace.queued(*entry, &packet);
  trace.handle("get ab", reply);
  EXPECT_STREQ(reply, "ab rx=yes tx=queued");

  mesh::Packet unrelated = packet;
  trace.complete(&unrelated, false);
  EXPECT_EQ(entry->state, CliTrace::TxState::Queued);
  packet.payload[0] = 12;
  trace.complete(&packet, false);
  EXPECT_EQ(entry->state, CliTrace::TxState::Queued);
  packet.payload[0] = 11;
  trace.complete(&packet, true);
  trace.handle("get ab", reply);
  EXPECT_STREQ(reply, "ab rx=yes tx=sent");

  ASSERT_NE(trace.handle("send AB", reply), nullptr);
  trace.handle("get ab", reply);
  EXPECT_STREQ(reply, "ab rx=yes tx=not_queued");
}

TEST(CliTrace, ResetClearsTheWholeBufferAndPendingAssociations) {
  CliTrace trace;
  char reply[80];
  auto* entry = trace.handle("send 1", reply);
  ASSERT_NE(entry, nullptr);
  mesh::Packet packet;
  packet.header = ROUTE_TYPE_DIRECT | (PAYLOAD_TYPE_TXT_MSG << PH_TYPE_SHIFT);
  packet.payload_len = 0;
  trace.queued(*entry, &packet);
  trace.complete(&packet, false);
  trace.handle("get 1", reply);
  EXPECT_STREQ(reply, "1 rx=yes tx=failed");

  entry = trace.handle("send 2", reply);
  ASSERT_NE(entry, nullptr);
  trace.queued(*entry, &packet);
  EXPECT_EQ(trace.handle("reset", reply), nullptr);
  EXPECT_STREQ(reply, "OK - probe reset");
  trace.complete(&packet, true);
  for (const char* command : {"get 1", "get 2"}) {
    trace.handle(command, reply);
    EXPECT_STREQ(reply, "Not found (missed, overwritten or cleared)");
  }
}

TEST(CliTrace, RejectsMalformedIdsAndOverwritesOldEntries) {
  CliTrace trace;
  char command[32], reply[80];
  EXPECT_EQ(trace.handle("send ", reply), nullptr);
  EXPECT_EQ(trace.handle("send 0g", reply), nullptr);
  EXPECT_EQ(trace.handle("send 100", reply), nullptr);
  for (unsigned id = 0; id < 64; ++id) {
    snprintf(command, sizeof(command), "send %x", id);
    ASSERT_NE(trace.handle(command, reply), nullptr);
  }
  trace.handle("get 0", reply);
  EXPECT_STREQ(reply, "Not found (missed, overwritten or cleared)");
  trace.handle("get 3f", reply);
  EXPECT_STREQ(reply, "3f rx=yes tx=not_queued");
  trace.handle("get", reply);
  EXPECT_STREQ(reply, "rx=63 not_queued=63 queued=0 sent=0 failed=0");
}

TEST(CliTrace, SummarizesAllRetainedProbesInOneReply) {
  CliTrace trace;
  char reply[80];
  EXPECT_EQ(trace.handle("get", reply), nullptr);
  EXPECT_STREQ(reply, "rx=0 not_queued=0 queued=0 sent=0 failed=0");

  mesh::Packet packets[3];
  for (unsigned i = 0; i < 3; ++i) {
    packets[i].header = ROUTE_TYPE_DIRECT | (PAYLOAD_TYPE_TXT_MSG << PH_TYPE_SHIFT);
    packets[i].payload_len = 0;
    char command[12];
    snprintf(command, sizeof(command), "send %x", i);
    auto* entry = trace.handle(command, reply);
    ASSERT_NE(entry, nullptr);
    trace.queued(*entry, &packets[i]);
  }
  ASSERT_NE(trace.handle("send 3", reply), nullptr);
  trace.complete(&packets[0], true);
  trace.complete(&packets[1], false);
  EXPECT_EQ(trace.handle("get", reply), nullptr);
  EXPECT_STREQ(reply, "rx=4 not_queued=1 queued=1 sent=1 failed=1");

  trace.handle("reset", reply);
  trace.handle("get", reply);
  EXPECT_STREQ(reply, "rx=0 not_queued=0 queued=0 sent=0 failed=0");
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
