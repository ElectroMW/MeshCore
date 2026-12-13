#include <gtest/gtest.h>
#include "../../examples/simple_repeater/AdminRecovery.h"

namespace {
constexpr uint8_t ADMIN[32] = {1};
constexpr uint8_t OTHER_ADMIN[32] = {1, 1};
constexpr uint8_t CODE[AdminRecovery::TOKEN_SIZE] = {3};
constexpr uint8_t NEW_CODE[AdminRecovery::TOKEN_SIZE] = {4};
}

TEST(AdminRecovery, BypassIsLimitedToRecoveryCommands) {
  using Action = AdminRecovery::Action;
  EXPECT_EQ(AdminRecovery::classify("admin prepare set tx 10"), Action::Prepare);
  EXPECT_EQ(AdminRecovery::classify("admin confirm abc"), Action::Confirm);
  EXPECT_EQ(AdminRecovery::classify("admin confirm"), Action::Normal);
  EXPECT_EQ(AdminRecovery::classify("set tx 10"), Action::Normal);
}

TEST(AdminRecovery, ChecksFullIdentityAndConsumesTheExactCommandOnce) {
  AdminRecovery recovery;
  ASSERT_NE(recovery.prepare(ADMIN, "set tx 10", 100, CODE), nullptr);
  char command[AdminRecovery::COMMAND_SIZE];
  EXPECT_FALSE(recovery.consume(OTHER_ADMIN, CODE, 101, command));
  EXPECT_FALSE(recovery.consume(ADMIN, NEW_CODE, 102, command));
  ASSERT_TRUE(recovery.consume(ADMIN, CODE, 103, command));
  EXPECT_STREQ(command, "set tx 10");
  EXPECT_FALSE(recovery.consume(ADMIN, CODE, 104, command));
}

TEST(AdminRecovery, DuplicatePrepareKeepsCodeAndExpiry) {
  AdminRecovery recovery;
  ASSERT_NE(recovery.prepare(ADMIN, "set tx 10", 10, CODE), nullptr);
  const uint64_t expiry = 10 + AdminRecovery::LIFETIME_MS;
  const auto* token = recovery.prepare(ADMIN, "set tx 10", expiry - 1, NEW_CODE);
  ASSERT_NE(token, nullptr);
  EXPECT_EQ(memcmp(token, CODE, sizeof(CODE)), 0);
  char command[AdminRecovery::COMMAND_SIZE];
  EXPECT_FALSE(recovery.consume(ADMIN, CODE, expiry, command));
}

TEST(AdminRecovery, NewCommandReplacesOnlyTheSameAdminsCode) {
  AdminRecovery recovery;
  ASSERT_NE(recovery.prepare(ADMIN, "set tx 10", 0, CODE), nullptr);
  ASSERT_NE(recovery.prepare(OTHER_ADMIN, "ver", 1, CODE), nullptr);
  ASSERT_NE(recovery.prepare(ADMIN, "set tx 11", 2, NEW_CODE), nullptr);
  char command[AdminRecovery::COMMAND_SIZE];
  EXPECT_FALSE(recovery.consume(ADMIN, CODE, 3, command));
  ASSERT_TRUE(recovery.consume(OTHER_ADMIN, CODE, 3, command));
  EXPECT_STREQ(command, "ver");
  ASSERT_TRUE(recovery.consume(ADMIN, NEW_CODE, 3, command));
  EXPECT_STREQ(command, "set tx 11");
}

TEST(AdminRecovery, BoundsStorageAndRejectsNestedRecovery) {
  AdminRecovery recovery;
  EXPECT_EQ(recovery.prepare(ADMIN, "admin confirm abc", 0, CODE), nullptr);
  EXPECT_EQ(recovery.prepare(ADMIN, "", 0, CODE), nullptr);
  const std::string too_long(AdminRecovery::COMMAND_SIZE, 'a');
  EXPECT_EQ(recovery.prepare(ADMIN, too_long.c_str(), 0, CODE), nullptr);
  uint8_t owner[32]{};
  for (uint8_t i = 0; i < 4; ++i) {
    owner[0] = i;
    ASSERT_NE(recovery.prepare(owner, "ver", 0, CODE), nullptr);
  }
  owner[0] = 4;
  EXPECT_EQ(recovery.prepare(owner, "ver", 1, CODE), nullptr);
  EXPECT_NE(recovery.prepare(owner, "ver", AdminRecovery::LIFETIME_MS, NEW_CODE), nullptr);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
