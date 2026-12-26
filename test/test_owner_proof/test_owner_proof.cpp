#include <gtest/gtest.h>

#include <ed_25519.h>
#include <helpers/OwnerProof.h>

namespace {

using mesh::ownerProof::encode;
using mesh::ownerProof::MessageSize;

TEST(OwnerProof, EncodesTheDocumentedFixedLengthMessage) {
  const uint8_t challenge[] = {0, 0xAB, 0xFF};
  uint8_t message[MessageSize];
  const uint8_t expected[128] = {
    'M','e','s','h','C','o','r','e',' ','o','w','n','e','r',' ',
    'p','r','o','o','f',' ','v','1',0,3,0,0xAB,0xFF
  };
  ASSERT_TRUE(encode(message, challenge, sizeof(challenge)));
  EXPECT_EQ(memcmp(message, expected, sizeof(expected)), 0);
}

TEST(OwnerProof, EnforcesChallengeBounds) {
  uint8_t message[MessageSize];
  const uint8_t challenge[65] = {0xAB};
  EXPECT_FALSE(encode(message, nullptr, 1));
  EXPECT_FALSE(encode(message, challenge, 0));
  EXPECT_TRUE(encode(message, challenge, 64));
  EXPECT_FALSE(encode(message, challenge, 65));
}

TEST(OwnerProof, SignatureVerifiesOnlyForTheFramedChallenge) {
  const uint8_t challenge[] = {0xAB, 0, 0xCD};
  const uint8_t seed[32] = {7};
  uint8_t publicKey[32], privateKey[64], signature[64], message[MessageSize];
  ed25519_create_keypair(publicKey, privateKey, seed);
  ASSERT_TRUE(encode(message, challenge, sizeof(challenge)));
  ed25519_sign(signature, message, sizeof(message), publicKey, privateKey);
  EXPECT_TRUE(ed25519_verify(signature, message, sizeof(message), publicKey));
  EXPECT_FALSE(ed25519_verify(signature, challenge, sizeof(challenge), publicKey));
  EXPECT_EQ(MessageSize, 128u);
}

}

int main(int argc, char** argv) {
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
