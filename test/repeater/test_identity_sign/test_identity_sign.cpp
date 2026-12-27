// `identity sign` signs with the node's own key, so a reply over the radio would hand out
// signatures made with it. It must work only from the USB serial console, and what it signs must
// never be something a MeshCore packet accepts.

#include <gtest/gtest.h>
#include <ed_25519.h>
#include <string>
#include <vector>

#include "IdentitySign.h"

namespace {

// A key whose seed is fixed, so a test never prints or depends on a private key anyone uses.
struct TestId {
  uint8_t pub[32], prv[64];
  std::vector<std::vector<uint8_t>> signed_messages;
  TestId() {
    uint8_t seed[32];
    memset(seed, 7, sizeof(seed));
    ed25519_create_keypair(pub, prv, seed);
  }
  void sign(uint8_t* sig, const uint8_t* message, int length) {
    signed_messages.emplace_back(message, message + length);
    ed25519_sign(sig, message, length, pub, prv);
  }
};

std::string run(TestId& id, const std::string& command, bool console, bool* handled = nullptr) {
  char reply[160];
  reply[0] = 0;
  std::string text = command;
  const bool h = identitySignCommand(text.c_str(), reply, console, id);
  if (handled) *handled = h;
  return reply;
}

std::vector<uint8_t> unhex(const std::string& hex) {
  std::vector<uint8_t> out(hex.size() / 2);
  for (size_t i = 0; i < out.size(); i++) out[i] = (uint8_t)((hexNibble(hex[2 * i]) << 4) | hexNibble(hex[2 * i + 1]));
  return out;
}

TEST(IdentitySign, SignsAnOwnerProofFromTheUsbConsole) {
  TestId id;
  const std::string answer = run(id, "identity sign 0001ff", true);
  ASSERT_EQ(answer.size(), 2u + 128u);
  EXPECT_EQ(answer.substr(0, 2), "> ");
  const std::vector<uint8_t> signature = unhex(answer.substr(2));

  ASSERT_EQ(id.signed_messages.size(), 1u);
  const auto& message = id.signed_messages[0];
  ASSERT_EQ(message.size(), 128u);
  EXPECT_EQ(memcmp(message.data(), "MeshCore owner proof v1", 24), 0);   // with its NUL
  EXPECT_EQ(message[24], 3);                                              // challenge length
  EXPECT_EQ(message[25], 0x00);
  EXPECT_EQ(message[27], 0xff);
  EXPECT_TRUE(ed25519_verify(signature.data(), message.data(), message.size(), id.pub));
  // and not over the bare challenge
  const uint8_t bare[] = {0x00, 0x01, 0xff};
  EXPECT_FALSE(ed25519_verify(signature.data(), bare, sizeof(bare), id.pub));
}

// Anything else than the USB console: a remote admin over the radio (client set, no usb), a fleet job
// and the Ethernet console (neither). IdentitySignFeature turns "usb set and client not" into the
// flag; here it is false.
TEST(IdentitySign, RefusesEverywhereButTheConsoleAndSignsNothing) {
  TestId id;
  for (const char* command : {"identity sign 00", "identity sign 0001ff", "identity sign", "identity sign zz",
                              "identity sign 4d657368436f7265"}) {
    bool handled = false;
    EXPECT_EQ(run(id, command, false, &handled), "Error: identity sign works only from the USB serial console") << command;
    EXPECT_TRUE(handled) << command;   // answered here, so it never falls through to another handler
  }
  EXPECT_TRUE(id.signed_messages.empty());
}

TEST(IdentitySign, OnlyTheUsbConsoleIsAllowed) {
  EXPECT_TRUE(identitySignAllowed(true, false));    // typed at the USB serial port
  EXPECT_FALSE(identitySignAllowed(false, true));   // a remote admin over the radio
  EXPECT_FALSE(identitySignAllowed(true, true));    // never both: a client always means the air
  EXPECT_FALSE(identitySignAllowed(false, false));  // a fleet job, the Ethernet console
}

TEST(IdentitySign, OnlyTheCommandItselfIsHandled) {
  TestId id;
  for (const char* other : {"identity", "identity signx 00", "identity sig 00", "get public.key", "ver", ""}) {
    bool handled = true;
    run(id, other, true, &handled);
    EXPECT_FALSE(handled) << other;
  }
  EXPECT_TRUE(id.signed_messages.empty());
}

TEST(IdentitySign, RefusesBadChallenges) {
  TestId id;
  EXPECT_EQ(run(id, "identity sign", true), "Usage: identity sign <data_hex>");
  const std::string too_long(2 * 65, 'a');
  for (const std::string& bad : {std::string("0"), std::string("abc"), std::string("zz"), std::string("0x00"),
                                 std::string("00 11"), too_long}) {
    EXPECT_EQ(run(id, "identity sign " + bad, true), "Error: data must be 1-64 bytes hex") << bad;
  }
  EXPECT_TRUE(id.signed_messages.empty());
  EXPECT_EQ(run(id, "identity sign " + std::string(2 * 64, 'a'), true).size(), 130u);   // 64 bytes is the most
  EXPECT_EQ(id.signed_messages.size(), 1u);
}

// What it signs is never a message a MeshCore packet could carry a signature for.
TEST(IdentitySign, NothingItSignsCanBeAnAdvert) {
  // An advert is signed over public key (32), timestamp (4) and app data (at most 32).
  const size_t longest_advert = PUB_KEY_SIZE + 4 + MAX_ADVERT_DATA_SIZE;
  EXPECT_GT(mesh::ownerProof::MessageSize, longest_advert);

  TestId id;
  for (int length = 1; length <= 64; length++) {
    run(id, "identity sign " + std::string(2 * length, '5'), true);
  }
  ASSERT_EQ(id.signed_messages.size(), 64u);
  for (const auto& message : id.signed_messages) {
    EXPECT_EQ(message.size(), mesh::ownerProof::MessageSize);
    EXPECT_GT(message.size(), longest_advert);
    // An advert starts with the signer's own public key: this starts with the domain text.
    EXPECT_NE(memcmp(message.data(), id.pub, sizeof(id.pub)), 0);
  }
}

// The reply holds a signature and nothing of the key.
TEST(IdentitySign, TheReplyHoldsNoPrivateKey) {
  TestId id;
  const std::string answer = run(id, "identity sign 01", true);
  std::string private_hex;
  for (int i = 0; i < 64; i++) {
    char b[3];
    snprintf(b, sizeof(b), "%02x", id.prv[i]);
    private_hex += b;
  }
  EXPECT_EQ(answer.find(private_hex.substr(0, 32)), std::string::npos);
}

// The owner-proof message itself (from feature/identity-sign's own test).
TEST(OwnerProof, EncodesTheDocumentedFixedLengthMessage) {
  using mesh::ownerProof::encode;
  const uint8_t challenge[] = {0, 0xAB, 0xFF};
  uint8_t message[mesh::ownerProof::MessageSize];
  const uint8_t expected[128] = {
    'M','e','s','h','C','o','r','e',' ','o','w','n','e','r',' ',
    'p','r','o','o','f',' ','v','1',0,3,0,0xAB,0xFF
  };
  ASSERT_TRUE(encode(message, challenge, sizeof(challenge)));
  EXPECT_EQ(memcmp(message, expected, sizeof(expected)), 0);
}

TEST(OwnerProof, EnforcesChallengeBounds) {
  using mesh::ownerProof::encode;
  uint8_t message[mesh::ownerProof::MessageSize];
  const uint8_t challenge[65] = {0xAB};
  EXPECT_FALSE(encode(message, nullptr, 1));
  EXPECT_FALSE(encode(message, challenge, 0));
  EXPECT_TRUE(encode(message, challenge, 64));
  EXPECT_FALSE(encode(message, challenge, 65));
}

}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
