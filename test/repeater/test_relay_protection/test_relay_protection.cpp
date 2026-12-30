// RelayProtection on its own, through the feature list the way MyMesh asks it. The NOC's
// use of it (a checked part, airtime control at its limit) is in test_noc_filter.
#include <gtest/gtest.h>
#include <string>
#include "RelayProtection.h"
#include "RepeaterFeatures.h"

class MyMesh { };

RepeaterFeature& relayProtection();
void addRepeaterFeatures(RepeaterFeatures& features) { features.add(relayProtection()); }

namespace {
struct Relays : public ::testing::Test {
  NativeFS fs;
  MyMesh mesh;
  RepeaterFeatures features;
  char reply[160];
  void SetUp() override {
    features.begin(mesh, &fs);
    g_mock_millis += 40 * RELAY_PROTECT_REFILL_MS;   // the allowance is full again
    relayProtection().loop(&fs);
  }
  static mesh::Packet packet(uint8_t seed) {
    mesh::Packet p;
    p.header = ROUTE_TYPE_FLOOD | PAYLOAD_TYPE_GRP_DATA << PH_TYPE_SHIFT;
    p.payload_len = 32;
    for (int i = 0; i < p.payload_len; i++) p.payload[i] = uint8_t(seed * 7 + i);
    p.path_len = 0;
    return p;
  }
  // A signed message no test has used before. Each byte differs: the test SHA-256 is simple.
  static std::string id() {
    static uint8_t n = 0;
    ++n;
    std::string message(16, char(n));
    for (size_t i = 0; i < message.size(); i++) message[i] = char(n * (i + 3));
    return message;
  }
  static bool protect(const mesh::Packet& p, const std::string& message, RelaySource source = RELAY_NOC) {
    return protectRelay(&p, source, reinterpret_cast<const uint8_t*>(message.data()), message.size());
  }
  std::string status() {
    char command[] = "relay protection";
    EXPECT_TRUE(features.handleCommand(0, command, reply, nullptr, nullptr));
    return reply;
  }
};
}  // namespace

TEST_F(Relays, AProtectedRelayStaysProtectedUntilItIsSent) {
  mesh::Packet p = packet(1);
  EXPECT_FALSE(features.relayProtected(&p));
  ASSERT_TRUE(protect(p, id()));
  EXPECT_TRUE(features.relayProtected(&p));
  features.onSent(&p, 80);
  EXPECT_FALSE(features.relayProtected(&p));
}

TEST_F(Relays, EachSignedMessageGetsItOnce) {
  mesh::Packet first = packet(2), again = packet(3);
  const std::string message = id();
  EXPECT_TRUE(protect(first, message));
  EXPECT_FALSE(protect(again, message));   // in another wrapping
  EXPECT_FALSE(features.relayProtected(&again));
}

TEST_F(Relays, AReusedPacketObjectIsNotProtected) {
  mesh::Packet p = packet(4);
  ASSERT_TRUE(protect(p, id()));
  p.payload[5] ^= 1;   // the pool handed the object to another packet
  EXPECT_FALSE(features.relayProtected(&p));
  p.payload[5] ^= 1;
  EXPECT_TRUE(features.relayProtected(&p));
  features.beforeReceive(&p);
  EXPECT_FALSE(features.relayProtected(&p));
}

TEST_F(Relays, PastTheAllowanceAMessageIsOrdinaryTraffic) {
  std::vector<mesh::Packet> waiting;
  for (int i = 0; i < RELAY_PROTECT_BURST; i++) waiting.push_back(packet(10 + i));
  for (auto& p : waiting) ASSERT_TRUE(protect(p, id()));
  for (auto& p : waiting) EXPECT_TRUE(features.relayProtected(&p)) << &p - &waiting[0];   // all of them wait
  mesh::Packet over = packet(40);
  EXPECT_FALSE(protect(over, id()));
  EXPECT_FALSE(features.relayProtected(&over));
  EXPECT_NE(status().find("left 0 | fleet"), std::string::npos) << reply;
  g_mock_millis += RELAY_PROTECT_REFILL_MS;   // one more after two minutes
  EXPECT_TRUE(protect(over, id()));
  EXPECT_FALSE(protect(packet(41), id()));
  for (auto& p : waiting) features.onSent(&p, 80);
}

TEST_F(Relays, FleetHasAnAllowanceOfItsOwn) {
  mesh::Packet p = packet(50);
  for (int i = 0; i < 2 * RELAY_PROTECT_BURST; i++) protect(p, id());
  mesh::Packet fleet = packet(51);
  EXPECT_TRUE(protect(fleet, id(), RELAY_FLEET));
  EXPECT_TRUE(features.relayProtected(&fleet));
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
