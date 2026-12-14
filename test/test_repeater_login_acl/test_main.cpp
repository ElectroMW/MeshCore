#include <gtest/gtest.h>

// ClientACL declares filesystem operations that these tests do not call.
struct TestFileSystem {
  void mkdir(const char*);
};
#define FILESYSTEM TestFileSystem
#include <helpers/ClientACL.h>
#undef FILESYSTEM

// The native environment omits the firmware's crypto-backed Identity.cpp.
mesh::Identity::Identity() : pub_key{} {}

TEST(RepeaterLoginAcl, ReturningAdminWithSameCredentialsSkipsSave) {
  ClientInfo client{};
  const uint8_t secret[PUB_KEY_SIZE] = {42};
  client.permissions = PERM_ACL_ADMIN | 0x80;
  memcpy(client.shared_secret, secret, sizeof(secret));
  client.last_timestamp = 100;
  client.last_activity = 200;
  client.out_path_len = 1;

  EXPECT_TRUE(client.matchesSavedAdmin(secret));
}

TEST(RepeaterLoginAcl, NewOrPromotedAdminNeedsSave) {
  ClientInfo client{};
  const uint8_t secret[PUB_KEY_SIZE] = {};
  EXPECT_FALSE(client.matchesSavedAdmin(secret));

  client.permissions = PERM_ACL_READ_WRITE;
  EXPECT_FALSE(client.matchesSavedAdmin(secret));

  client.permissions = PERM_ACL_ADMIN;
  client.shared_login = true;
  EXPECT_FALSE(client.matchesSavedAdmin(secret));
}

TEST(RepeaterLoginAcl, ChangedAdminSecretNeedsSave) {
  ClientInfo client{};
  const uint8_t secret[PUB_KEY_SIZE] = {42};
  client.permissions = PERM_ACL_ADMIN;

  EXPECT_FALSE(client.matchesSavedAdmin(secret));
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
