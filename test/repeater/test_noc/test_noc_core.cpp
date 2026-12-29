// The NOC core on its own, with a host that gets everything wrong: it claims every field and
// would let every rule match. The feed itself must still get through, because the core, not
// the host, decides that.
#include <gtest/gtest.h>
#include <vector>
#include "NocRules.h"

namespace {
typedef std::vector<uint8_t> Bytes;

class CarelessHost final : public NocHost {
public:
  uint64_t now = 1000;
  int verifiedParts = 0;
  bool enabled = true;
  Field hostField(uint8_t, uint8_t, const uint8_t*, size_t) override { return Field::Accept; }
  bool hostFinish(uint8_t, const NocRuleMatch&) override { return true; }
  bool hostInstall(uint8_t, bool fresh) override { return fresh; }
  void hostDrop(uint8_t) override {}
  void passVerified(const mesh::Packet*, const uint8_t*, size_t) override { ++verifiedParts; }
  uint32_t kinds() const override { return 0; }
  const char* hostName() const override { return "careless"; }
  bool hostEnabled() const override { return enabled; }
  bool storesChannel(const mesh::GroupChannel&) const override { return false; }
  bool storedChannelByName(const char*, mesh::GroupChannel&) const override { return false; }
  int storedKeys(uint8_t, mesh::GroupChannel[], int, int) const override { return 0; }
  uint64_t uptimeMillis() const override { return now; }
  void setChannelHash(bool) override {}
};

class Hash final : public NocPacketHash {
  const mesh::Packet& _packet;
  uint8_t _hash[MAX_HASH_SIZE];
public:
  explicit Hash(const mesh::Packet& packet) : _packet(packet) { packet.calculatePacketHash(_hash); }
  const mesh::Packet& packet() const override { return _packet; }
  const uint8_t* hash() override { return _hash; }
};

mesh::Packet groupData(uint8_t first) {
  mesh::Packet packet;
  packet.header = ROUTE_TYPE_FLOOD | (PAYLOAD_TYPE_GRP_DATA << PH_TYPE_SHIFT);
  packet.setPathHashSizeAndCount(1, 0);
  packet.payload_len = 64;
  memset(packet.payload, first, sizeof(packet.payload));
  return packet;
}

class NocCore : public testing::Test {
protected:
  CarelessHost host;
  NocRules core;
  mesh::noc::Receiver receiver{[](const uint8_t*, const uint8_t*, const uint8_t*, size_t) { return true; }};
  uint8_t publisher[32] = {9};

  void SetUp() override {
    core.attach(&host);
    ASSERT_TRUE(receiver.addHandler(core));
    ASSERT_TRUE(receiver.addPublisher(publisher));
    // Every group data packet, flooded: a rule that would stop the feed's own parts.
    const Bytes records{0xE3, 5, 0x31, 8, 2, 0, 0x40};
    Bytes part{1, 0, 0, 0, 0, 1, 1, 0, uint8_t(records.size())};
    part.insert(part.end(), records.begin(), records.end());
    part.resize(part.size() + mesh::noc::SignatureSize);
    ASSERT_EQ(receiver.receive(publisher, part.data(), part.size(), nullptr), mesh::noc::Result::Applied);
    ASSERT_EQ(core.ruleCount(host.now), 1);
  }

  NocVerdict check(const mesh::Packet& packet) {
    Hash hash(packet);
    return core.check(core.slotAt(0), hash, nullptr, nullptr, nullptr, host.now);
  }
};

TEST_F(NocCore, ARuleTheHostLetsMatchEverythingStillSparesACurrentPart) {
  const mesh::Packet packet = groupData(1);
  EXPECT_EQ(check(packet), NocVerdict::Match);
  core.receiving(true);
  core.partIsCurrent();
  EXPECT_EQ(check(packet), NocVerdict::Pass);
  core.receiving(false);
  core.receiving(true);
  EXPECT_EQ(check(packet), NocVerdict::Match);   // a new receive starts without it
}

TEST_F(NocCore, AVerifiedPartPassesAndTheNextPacketInTheSameBufferDoesNot) {
  mesh::Packet packet = groupData(1);
  core.receiving(true);
  core.partVerified(&packet);
  EXPECT_EQ(host.verifiedParts, 1);   // the host is told, for its own forwarding pause
  EXPECT_EQ(check(packet), NocVerdict::Pass);
  memset(packet.payload, 2, sizeof(packet.payload));   // another packet at the same address
  EXPECT_EQ(check(packet), NocVerdict::Match);
  memset(packet.payload, 1, sizeof(packet.payload));
  core.receiving(false);
  EXPECT_EQ(check(packet), NocVerdict::Match);   // and only for the receive it came in
}

TEST_F(NocCore, WithTheHostTurnedOffNoRuleApplies) {
  host.enabled = false;
  EXPECT_EQ(check(groupData(1)), NocVerdict::Pass);
}

TEST_F(NocCore, WithoutAHostTheCoreTakesNoPart) {
  NocRules alone;
  EXPECT_FALSE(alone.supports(1, 1));
  EXPECT_EQ(nocHost(), nullptr);   // this build has no filter
}
}  // namespace
