#include "NocFilterLink.h"
#if NOC_HAS_FILTER
#include "FilterTestHelpers.h"
#include "KeyedChannel.h"
#include "NocFilterSchema.h"
#include <ed_25519.h>

using mesh::noc::Result;

namespace {
constexpr uint32_t Epoch = 1797000000;

struct Signer {
  uint8_t key[32];
  uint8_t secret[64];
  explicit Signer(uint8_t number) {
    const uint8_t seed[32] = {number};
    ed25519_create_keypair(key, secret, seed);
  }
};

bool verify(const uint8_t* key, const uint8_t* signature, const uint8_t* bytes, size_t length) {
  return ed25519_verify(signature, bytes, length, key) != 0;
}

std::vector<uint8_t> all(std::initializer_list<uint8_t> bytes) {
  std::vector<uint8_t> block{0, static_cast<uint8_t>(bytes.size())};
  block.insert(block.end(), bytes);
  return block;
}

class NocFilterTest : public testing::Test {
protected:
  FilterRules filter;
  NocFilterSchema handler{filter};
  mesh::noc::Receiver receiver{verify};
  Signer signer{1}, other{2};

  void SetUp() override {
    g_mock_millis = 0;
    handler.begin();
    ASSERT_TRUE(receiver.addHandler(handler));
    ASSERT_TRUE(receiver.addPublisher(signer.key));
    const uint8_t local[32] = {0xA1, 0xB2, 0xC3};
    receiver.setLocalKey(local);
  }

  Result send(const std::vector<uint8_t>& target, uint32_t revision = Epoch,
              uint32_t* verified = nullptr, const Signer* publisher = nullptr, uint8_t schema = 1,
              mesh::noc::Receiver* destination = nullptr, uint8_t part = 0, uint8_t version = 1) {
    const Signer& key = publisher ? *publisher : signer;
    std::vector<uint8_t> message{0xB7, 0xFF, uint8_t(revision), uint8_t(revision >> 8),
                                uint8_t(revision >> 16), uint8_t(revision >> 24), part, schema, version};
    message.insert(message.end(), target.begin(), target.end());
    uint8_t signature[mesh::noc::SignatureSize];
    ed25519_sign(signature, message.data(), message.size(), key.key, key.secret);
    std::vector<uint8_t> plain{0xB7, 0xFF, uint8_t(message.size() - 2 + sizeof(signature))};
    plain.insert(plain.end(), message.begin() + 2, message.end());
    plain.insert(plain.end(), signature, signature + sizeof(signature));
    plain.resize((plain.size() + 15u) & ~size_t(15), 0);
    return (destination ? *destination : receiver)
        .receiveGroupData(nullptr, plain.data(), plain.size(), verified);
  }

  // The part applies, and one rule in it is left out.
  void leavesOut(const std::vector<uint8_t>& target, uint32_t revision) {
    EXPECT_EQ(send(target, revision), Result::Applied);
    EXPECT_EQ(handler.skippedRules(), 1u);
  }

  uint8_t packet(uint8_t type, uint8_t route = ROUTE_TYPE_FLOOD) {
    auto pkt = makePacket(route, type);
    return filter.checkPacket(&pkt, millis(), nullptr, 10);
  }
};

TEST_F(NocFilterTest, FixedProfilesAndClearUseLocalFilterOrder) {
  ASSERT_EQ(send(all({0x12, 0x13})), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_DROP);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_DROP);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ, ROUTE_TYPE_DIRECT), FILTER_ACT_ALLOW);
  auto* local = filter.addRule();
  ASSERT_NE(local, nullptr);
  local->type_mask = FILTER_TYPE_ADVERT;
  local->action = FILTER_ACT_FORWARD;
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_FORWARD);
  filter.clearRules();
  ASSERT_EQ(send(all({0xE2, 1, 0x13}), Epoch + 1), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_ALLOW);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_DROP);
}

TEST_F(NocFilterTest, MalformedPartIsAtomicAndReceivableAgain) {
  EXPECT_EQ(send(all({0x13, 0xE0, 4, 0x31, 1, 2, 0x01})), Result::Rejected);   // a length past the end
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_ALLOW);
  ASSERT_EQ(send(all({0x13})), Result::Applied);
  EXPECT_EQ(send(all({0x13})), Result::Replay);
  ASSERT_TRUE(receiver.removePublisher(signer.key));
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_ALLOW);
}

TEST_F(NocFilterTest, LeaseUsesOneHourOfUptimeAndReplaysDoNotRenewIt) {
  ASSERT_EQ(send(all({0x13}), 1), Result::Applied);
  g_mock_millis += mesh::noc::LeaseMillis - 1;
  EXPECT_EQ(send(all({0x13}), 1), Result::Replay);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_DROP);
  ++g_mock_millis;
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_ALLOW);

  ASSERT_EQ(send(all({0x13}), UINT32_MAX), Result::Applied);
  EXPECT_EQ(send(all({0x13}), Epoch), Result::Replay);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_DROP);
}

struct Checkpoint {
  uint32_t revision = 0;
  unsigned writes = 0;
  bool writable = true;

  static bool save(void* context, const uint8_t*, uint32_t revision) {
    auto& checkpoint = *static_cast<Checkpoint*>(context);
    ++checkpoint.writes;
    if (!checkpoint.writable) return false;
    checkpoint.revision = revision;
    return true;
  }
};

TEST_F(NocFilterTest, CheckpointPrecedesApplicationAndRestoresReplayFloor) {
  Checkpoint checkpoint;
  mesh::noc::Receiver first{verify, Checkpoint::save, &checkpoint};
  ASSERT_TRUE(first.addPublisher(signer.key));
  ASSERT_TRUE(first.addHandler(handler));
  EXPECT_EQ(send(all({0x13, 0xE0}), Epoch, nullptr, nullptr, 1, &first), Result::Rejected);
  EXPECT_EQ(checkpoint.writes, 0u);

  checkpoint.writable = false;
  EXPECT_EQ(send(all({0x13}), Epoch, nullptr, nullptr, 1, &first, 0x12), Result::Rejected);
  EXPECT_EQ(checkpoint.revision, 0u);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_ALLOW);
  checkpoint.writable = true;
  ASSERT_EQ(send(all({0x13}), Epoch, nullptr, nullptr, 1, &first, 0x12), Result::Applied);
  EXPECT_EQ(checkpoint.revision, Epoch);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_DROP);

  ASSERT_EQ(send(all({0x12}), Epoch, nullptr, nullptr, 1, &first, 0x02), Result::Applied);
  EXPECT_EQ(send(all({0x12}), Epoch, nullptr, nullptr, 1, &first, 0x02), Result::Replay);
  EXPECT_EQ(checkpoint.writes, 2u);

  FilterRules rebootedFilter;
  NocFilterSchema rebootedHandler{rebootedFilter};
  rebootedHandler.begin();
  mesh::noc::Receiver rebooted{verify, Checkpoint::save, &checkpoint};
  ASSERT_TRUE(rebooted.addPublisher(signer.key, checkpoint.revision));
  ASSERT_TRUE(rebooted.addPublisher(other.key));
  ASSERT_TRUE(rebooted.addHandler(rebootedHandler));
  EXPECT_EQ(rebootedHandler.ruleCount(millis()), 0);
  EXPECT_EQ(send(all({0x12}), Epoch, nullptr, nullptr, 1, &rebooted, 0x22), Result::Replay);
  EXPECT_EQ(send(all({0x12}), Epoch - 1, nullptr, nullptr, 1, &rebooted), Result::Replay);
  EXPECT_EQ(checkpoint.writes, 2u);
  ASSERT_EQ(send(all({0x13}), 1, nullptr, &other, 1, &rebooted), Result::Applied);
  ASSERT_EQ(send(all({0x12}), Epoch + 1, nullptr, nullptr, 1, &rebooted), Result::Applied);
  EXPECT_EQ(rebootedHandler.ruleCount(millis()), 2);
}

TEST_F(NocFilterTest, OnlyAFreshSignedPartIsReportedVerified) {
  uint32_t verified = 0;
  ASSERT_EQ(send(all({0x13}), Epoch, &verified), Result::Applied);
  EXPECT_EQ(verified, Epoch);
  // Correctly signed, but already applied: a replay earns no exemption.
  EXPECT_EQ(send(all({0x13}), Epoch, &verified), Result::Replay);
  EXPECT_EQ(verified, 0u);
  EXPECT_EQ(send(all({0x13}), Epoch - 1, &verified), Result::Replay);
  EXPECT_EQ(verified, 0u);
  ASSERT_EQ(send(all({0x13}), Epoch + 1, &verified), Result::Applied);
  EXPECT_EQ(verified, Epoch + 1);
}

TEST_F(NocFilterTest, StalePartForAnotherNodeOrSchemaIsNotVerifiedOnceARevisionIsHeld) {
  const std::vector<uint8_t> anotherNode{3, 1, 0xC3, 0xB2, 0xA1, 0x13};
  uint32_t verified = 0;
  ASSERT_EQ(send(all({0x13}), Epoch + 5), Result::Applied);
  EXPECT_EQ(send(anotherNode, Epoch + 4, &verified), Result::NoTarget);
  EXPECT_EQ(verified, 0u);
  EXPECT_EQ(send(all({0x13}), Epoch + 4, &verified, nullptr, 3), Result::Unsupported);
  EXPECT_EQ(verified, 0u);
  EXPECT_EQ(send(anotherNode, Epoch + 6, &verified), Result::NoTarget);
  EXPECT_EQ(verified, Epoch + 6);
}

TEST_F(NocFilterTest, ChannelAliasesMatchOnlyTheirConfiguredLocalKeys) {
  const char* const names[] = {"Public", "#test", "#wardriving", "#ping", "#bot", "#testing", "#weather"};
  auto packet = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  const auto text = makeGroupText("BotName", "notice");
  ASSERT_NE(filter.addChannel("#public", nullptr), nullptr);
  for (int i = 6; i >= 0; --i) {
    // Channel store order differs from wire alias order.
    ASSERT_NE(filter.addChannel(names[i], i == 0 ? MESHCORE_PUBLIC_PSK_HEX : nullptr), nullptr);
  }
  const auto hashtagPublic = channelFromStore(filter, filter.indexOfChannel("#public"));
  for (uint8_t id = 1; id <= 7; ++id) {
    const std::vector<uint8_t> block{0, 16, 0xE0, 14, 0x30, 1, 1, id, 2, 8,
                                     '^', 'B', 'o', 't', 'N', 'a', 'm', 'e'};
    ASSERT_EQ(send(block, Epoch + id), Result::Applied);
    for (uint8_t channelId = 1; channelId <= 7; ++channelId) {
      const auto channel = channelFromStore(filter, filter.indexOfChannel(names[channelId - 1]));
      EXPECT_EQ(filter.checkContent(&packet, PAYLOAD_TYPE_GRP_TXT, channel, text.data, text.len, nullptr),
                id == channelId ? FILTER_ACT_DROP : FILTER_ACT_ALLOW);
    }
    EXPECT_EQ(filter.checkContent(&packet, PAYLOAD_TYPE_GRP_TXT, hashtagPublic, text.data, text.len, nullptr),
              FILTER_ACT_ALLOW);
  }
  leavesOut(all({0xE0, 7, 0x31, 1, 1, 0x08, 2, 1, 'a'}), Epoch + 8);   // an eighth alias
}

TEST_F(NocFilterTest, NamedChannelAndHashRulesUseSeparateMatchingPaths) {
  const int channelIndex = filter.getNumChannels();
  ASSERT_NE(filter.addChannel("#pesa", nullptr), nullptr);
  const auto keyed = channelFromStore(filter, channelIndex);
  auto text = makeGroupText("Alice", "notice");
  auto group = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  // Registry-independent channel name, plus a hop range starting at zero.
  ASSERT_EQ(send(all({0xE0, 12, 0x31, 7, 5, '#', 'p', 'e', 's', 'a', 5, 2, 0, 0xFF})), Result::Applied);
  EXPECT_EQ(filter.checkContent(&group, PAYLOAD_TYPE_GRP_TXT, keyed, text.data, text.len, nullptr),
            FILTER_ACT_DROP);
  mesh::GroupChannel wrong{};
  EXPECT_EQ(filter.checkContent(&group, PAYLOAD_TYPE_GRP_TXT, wrong, text.data, text.len, nullptr),
            FILTER_ACT_ALLOW);

  const auto hash = all({0xE0, 4, 0x32, 6, 1, 0xC3});
  ASSERT_EQ(send(hash, Epoch + 1), Result::Applied);
  filter.clearContentVerdict();
  group.payload[0] = 0xC3;
  EXPECT_EQ(filter.checkPacket(&group, millis(), nullptr), FILTER_ACT_DROP);
  group.payload[0] = 0x55;
  EXPECT_EQ(filter.checkPacket(&group, millis(), nullptr), FILTER_ACT_ALLOW);
  handler.setChannelHash(false);   // as `noc chanhash off` does
  group.payload[0] = 0xC3;
  EXPECT_EQ(filter.checkPacket(&group, millis(), nullptr), FILTER_ACT_ALLOW);
}

TEST_F(NocFilterTest, EntryRelayGroupRuleMatchesOnlyFirstFloodHopOnSelectedChannel) {
  ASSERT_NE(filter.addChannel("Public", MESHCORE_PUBLIC_PSK_HEX), nullptr);
  ASSERT_NE(filter.addChannel("#test", nullptr), nullptr);
  const auto publicChannel = channelFromStore(filter, filter.indexOfChannel("Public"));
  const auto otherChannel = channelFromStore(filter, filter.indexOfChannel("#test"));
  const auto text = makeGroupText("Alice", "notice");
  auto group = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 64, 1, 3);
  const auto verdict = [&](const mesh::GroupChannel& channel) {
    filter.clearContentVerdict();
    return filter.checkContent(&group, PAYLOAD_TYPE_GRP_TXT, channel, text.data, text.len, nullptr);
  };

  ASSERT_EQ(send(all({0xE0, 7, 0x36, 1, 1, 1, 0x0B, 1, 0x08})), Result::Applied);
  group.path[0] = 0x08;
  EXPECT_EQ(verdict(publicChannel), FILTER_ACT_DROP);
  EXPECT_EQ(verdict(otherChannel), FILTER_ACT_ALLOW);
  group.path[0] = 0xDD;
  group.path[1] = 0x08;
  EXPECT_EQ(verdict(publicChannel), FILTER_ACT_ALLOW);

  group.path[0] = 0x08;
  group.setPathHashSizeAndCount(1, 0);
  EXPECT_EQ(verdict(publicChannel), FILTER_ACT_ALLOW);
  group = makePacket(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_GRP_TXT, 64, 1, 1);
  group.path[0] = 0x08;
  EXPECT_EQ(verdict(publicChannel), FILTER_ACT_ALLOW);

  group = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 64, 2, 2);
  group.path[0] = 0x08;
  group.path[1] = 0x7F;
  EXPECT_EQ(verdict(publicChannel), FILTER_ACT_DROP);
  ASSERT_EQ(send(all({0xE0, 8, 0x36, 1, 1, 1, 0x0B, 2, 0x08, 0x7F}), Epoch + 1), Result::Applied);
  EXPECT_EQ(verdict(publicChannel), FILTER_ACT_DROP);
  group.path[1] = 0x80;
  EXPECT_EQ(verdict(publicChannel), FILTER_ACT_ALLOW);
  group.setPathHashSizeAndCount(1, 2);
  EXPECT_EQ(verdict(publicChannel), FILTER_ACT_ALLOW);
}

TEST_F(NocFilterTest, EntryRelayLeavesOutBadLengthsAndStillRequiresChannelOrType) {
  leavesOut(all({0xE0, 6, 0x36, 1, 1, 1, 0x0B, 0}), Epoch);
  leavesOut(all({0xE0, 10, 0x36, 1, 1, 1, 0x0B, 4, 1, 2, 3, 4}), Epoch + 1);
  EXPECT_EQ(send(all({0xE0, 10, 0x36, 1, 1, 1, 0x0B, 1, 0x08, 0x0B, 1, 0x09}), Epoch + 2), Result::Rejected);
  leavesOut(all({0xE0, 4, 0x36, 0x0B, 1, 0x08}), Epoch + 2);
  leavesOut(all({0xE3, 4, 0x36, 0x0B, 1, 0x08}), Epoch + 3);
  EXPECT_EQ(handler.ruleCount(millis()), 0);
  EXPECT_EQ(send(all({0x13}), Epoch + 4), Result::Applied);
}

TEST_F(NocFilterTest, EntryRelayPacketRuleCanBeUpdatedClearedAndExpired) {
  auto first = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, 64, 3, 1);
  auto second = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, 64, 4, 1);
  first.path[0] = second.path[0] = 0x08;
  first.path[1] = second.path[1] = 0x7F;
  first.path[2] = 0xAA;
  second.path[2] = 0xBB;
  auto advert = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64, 3, 1);
  memcpy(advert.path, first.path, 3);
  const auto verdict = [&](const mesh::Packet& packet) {
    return filter.checkPacket(&packet, millis(), nullptr);
  };
  const auto entryAA = all({0xE3, 10, 0x36, 8, 2, 1, 0, 0x0B, 3, 0x08, 0x7F, 0xAA});
  const auto entryBB = all({0xE3, 10, 0x36, 8, 2, 1, 0, 0x0B, 3, 0x08, 0x7F, 0xBB});
  ASSERT_EQ(send(entryAA), Result::Applied);
  EXPECT_EQ(verdict(first), FILTER_ACT_DROP);
  EXPECT_EQ(verdict(second), FILTER_ACT_ALLOW);
  EXPECT_EQ(verdict(advert), FILTER_ACT_ALLOW);
  ASSERT_EQ(send(entryBB, Epoch + 1), Result::Applied);
  EXPECT_EQ(verdict(first), FILTER_ACT_ALLOW);
  EXPECT_EQ(verdict(second), FILTER_ACT_DROP);
  ASSERT_EQ(send(all({0xE2, 1, 0x36}), Epoch + 2), Result::Applied);
  EXPECT_EQ(verdict(second), FILTER_ACT_ALLOW);
  ASSERT_EQ(send(entryBB, Epoch + 3), Result::Applied);
  g_mock_millis += mesh::noc::LeaseMillis;
  EXPECT_EQ(verdict(second), FILTER_ACT_ALLOW);
}

TEST_F(NocFilterTest, LaterSchemaVersionAppliesKnownRulesFromTheSamePart) {
  constexpr uint8_t schema = 1;
  const auto original = all({0xE3, 5, 0x36, 8, 2, 1, 0});
  const auto newer = all({0xE4, 1, 0xA5,
                         0xE3, 8, 0x36, 8, 2, 1, 0, 0xFE, 1, 0x07,
                         0x13});
  ASSERT_EQ(send(original, Epoch, nullptr, nullptr, schema), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_DROP);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_ALLOW);

  EXPECT_EQ(send(newer, Epoch + 1, nullptr, nullptr, schema, nullptr, 0, 0), Result::Unsupported);
  EXPECT_EQ(send(newer, Epoch + 1, nullptr, nullptr, 3, nullptr, 0, 2), Result::Unsupported);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_DROP);

  ASSERT_EQ(send(newer, Epoch + 1, nullptr, nullptr, schema, nullptr, 0, 2), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_ALLOW);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_DROP);
  EXPECT_EQ(send(original, Epoch, nullptr, nullptr, schema), Result::Replay);
  EXPECT_EQ(send(original, Epoch + 1, nullptr, nullptr, schema), Result::Replay);
}

TEST_F(NocFilterTest, UnsupportedRulesAndFutureRecordsDoNotRejectOtherRules) {
  ASSERT_EQ(send(all({0x13, 0xE3, 5, 0x36, 8, 2, 1, 0})), Result::Applied);
  ASSERT_EQ(send(all({0xE4, 2, 0x36, 0xFF,
                      0xE3, 8, 0x36, 8, 2, 1, 0, 0xFF, 1, 7,
                      0xE3, 8, 0x37, 8, 2, 1, 0, 0x14, 1, 0}),
                 Epoch + 1), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_ALLOW);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_DROP);

  // Broken framing later in the same part must preserve every old rule.
  EXPECT_EQ(send(all({0xE2, 1, 0x13, 0xE4, 3, 0x00}), Epoch + 2), Result::Rejected);
  EXPECT_EQ(send(all({0xE2, 1, 0x13, 0xE3, 10, 0x36, 8, 2, 1, 0, 0xFF, 0, 0x14, 2, 4}),
                 Epoch + 2), Result::Rejected);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_DROP);
  ASSERT_EQ(send(all({0xE0, 7, 0x38, 1, 1, 1, 0xFE, 1, 7, 0x12}), Epoch + 2), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_DROP);
}

TEST_F(NocFilterTest, PathChainsHonorAnchorsAndRequireCompleteHashes) {
  const auto pathRule = [](uint8_t flags) {
    return all({0xE3, 14, 0x38, 8, 2, 1, 0, 0x0E, 7, flags, 2, 0xA1, 0xA2, 2, 0xB1, 0xB2});
  };
  for (uint8_t flags = 0; flags < 4; ++flags) {
    ASSERT_EQ(send(pathRule(flags), Epoch + flags), Result::Applied);
    for (uint8_t before = 0; before < 2; ++before) {
      for (uint8_t after = 0; after < 2; ++after) {
        auto flood = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, 10, 2, before + 2 + after);
        const uint8_t chain[] = {0xA1, 0xA2, 0xB1, 0xB2};
        memcpy(flood.path + before * 2, chain, sizeof(chain));
        const bool match = (!(flags & 1) || !before) && (!(flags & 2) || !after);
        EXPECT_EQ(filter.checkPacket(&flood, millis(), nullptr), match ? FILTER_ACT_DROP : FILTER_ACT_ALLOW);
      }
    }
    auto tooShort = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, 10, 1, 2);
    tooShort.path[0] = 0xA1;
    tooShort.path[1] = 0xB1;
    EXPECT_EQ(filter.checkPacket(&tooShort, millis(), nullptr), FILTER_ACT_ALLOW);
  }
  leavesOut(all({0xE3, 13, 0x38, 8, 2, 1, 0, 0x0B, 1, 0xAA, 0x0E, 3, 0, 1, 0xAA}), Epoch + 4);
  leavesOut(all({0xE3, 12, 0x38, 8, 2, 1, 0, 0x0B, 2, 0xAA, 0xBB, 0x11, 1, 1}), Epoch + 5);
  ASSERT_EQ(send(all({0xE3, 12, 0x38, 8, 2, 1, 0, 0x11, 1, 2, 0x0B, 2, 0xAA, 0xBB}),
                 Epoch + 6), Result::Applied);
  auto flood = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, 10, 2, 1);
  flood.path[0] = 0xAA;
  flood.path[1] = 0xBB;
  EXPECT_EQ(filter.checkPacket(&flood, millis(), nullptr), FILTER_ACT_DROP);
  flood.setPathHashSizeAndCount(3, 1);
  EXPECT_EQ(filter.checkPacket(&flood, millis(), nullptr), FILTER_ACT_ALLOW);
}

TEST_F(NocFilterTest, LengthAndRegionMatchInConjunction) {
  const RegionEntry north{1, 0, 0, "North"};
  const RegionEntry south{2, 0, 0, "South"};
  ASSERT_EQ(send(all({0xE3, 16, 0x39, 8, 2, 1, 0, 0x0F, 2, 48, 0xFF,
                      0x10, 5, 'N', 'o', 'r', 't', 'h'})), Result::Applied);
  auto flood = makePacket(ROUTE_TYPE_TRANSPORT_FLOOD, PAYLOAD_TYPE_REQ, 48);
  EXPECT_EQ(filter.checkPacket(&flood, millis(), &north), FILTER_ACT_DROP);
  EXPECT_EQ(filter.checkPacket(&flood, millis(), &south), FILTER_ACT_ALLOW);
  EXPECT_EQ(filter.checkPacket(&flood, millis(), nullptr), FILTER_ACT_ALLOW);
  flood.payload_len = 47;
  EXPECT_EQ(filter.checkPacket(&flood, millis(), &north), FILTER_ACT_ALLOW);
  EXPECT_EQ(send(all({0xE3, 11, 0x39, 8, 2, 1, 0, 0x11, 1, 1, 0x11, 1, 1}),
                 Epoch + 1), Result::Rejected);
}

TEST_F(NocFilterTest, ForwardExemptsOnlyThisPublisherAndRespectsLocalRules) {
  ASSERT_TRUE(receiver.addPublisher(other.key));
  const auto ordered = [](uint8_t id, uint8_t action, uint8_t order) {
    return all({0xE3, 11, id, 8, 2, 1, 0, 0x0C, 1, action, 0x0D, 1, order});
  };
  ASSERT_EQ(send(ordered(0x32, 0, 0x30)), Result::Applied);
  ASSERT_EQ(send(ordered(0x31, 1, 0x10), Epoch + 1), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_ALLOW);
  ASSERT_EQ(send(ordered(0x32, 0, 0x10), Epoch + 2), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_ALLOW); // same order, lower rule ID wins
  ASSERT_EQ(send(ordered(0x32, 0, 0x00), Epoch + 3), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_DROP);
  ASSERT_EQ(send(ordered(0x32, 0, 0x30), Epoch + 4), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_ALLOW); // forward arrived first this time

  ASSERT_EQ(send(ordered(0x31, 0, 0x40), Epoch, nullptr, &other), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_DROP);
  auto* local = filter.addRule();
  ASSERT_NE(local, nullptr);
  local->type_mask = FILTER_TYPE_REQ;
  local->action = FILTER_ACT_FORWARD;
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_FORWARD);
  local->action = FILTER_ACT_DROP;
  ASSERT_TRUE(receiver.removePublisher(other.key));
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_DROP);
  EXPECT_EQ(filter.getNumRules(), 1);
  EXPECT_EQ(local->action, FILTER_ACT_DROP);
  EXPECT_EQ(send(all({0xE3, 12, 0x31, 8, 2, 1, 0, 0x0C, 1, 1, 4, 2, 60, 0}), Epoch + 5), Result::Rejected);
  EXPECT_EQ(send(all({0xE3, 14, 0x31, 8, 2, 0x10, 0, 0x0C, 1, 1, 4, 2, 60, 0, 0x0A, 0}), Epoch + 6), Result::Rejected);
}

TEST_F(NocFilterTest, LeaseEndpointsAndOrderOnlyRenewalKeepCountersAndThrottle) {
  const auto lease = [](uint8_t units) {
    return all({0xE3, 8, 0x31, 8, 2, 1, 0, 0x14, 1, units});
  };
  leavesOut(lease(0), Epoch - 2);
  leavesOut(lease(0x61), Epoch - 1);
  ASSERT_EQ(send(lease(1)), Result::Applied);
  g_mock_millis = 15 * 60 * 1000 - 1;
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_DROP);
  ++g_mock_millis;
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_ALLOW);
  ASSERT_EQ(send(lease(0x60), Epoch + 1), Result::Applied);
  g_mock_millis += 24 * 60 * 60 * 1000 - 1;
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_DROP);
  ++g_mock_millis;
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_ALLOW);

  const auto throttle = [](uint8_t order, uint8_t units) {
    return all({0xE3, 15, 0x31, 8, 2, 1, 0, 4, 2, 60, 0, 0x0D, 1, order, 0x14, 1, units});
  };
  ASSERT_EQ(send(throttle(0x80, 4), Epoch + 2), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_ALLOW);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_DROP);
  const auto hits = handler.hitsAt(0);
  ASSERT_EQ(send(throttle(0x20, 8), Epoch + 3), Result::Applied);
  EXPECT_EQ(handler.hitsAt(0), hits);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_DROP);
}

TEST_F(NocFilterTest, ExactNameAndNodeFieldsAreMatchedOrSkippedByCapability) {
  ASSERT_NE(filter.addChannel("Public", MESHCORE_PUBLIC_PSK_HEX), nullptr);
  const auto channel = channelFromStore(filter, filter.indexOfChannel("Public"));
  ASSERT_EQ(send(all({0xE3, 5, 0x3A, 8, 2, 0x10, 0,
                      0xE0, 8, 0x37, 1, 1, 1, 3, 2, '^', 'x'})), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_DROP);
  ASSERT_EQ(send(all({0xE3, 13, 0x3A, 8, 2, 0x10, 0, 0x13, 6, 1, 4, 0xA1, 0xB2, 0xC3, 0xD4,
                      0xE0, 11, 0x37, 1, 1, 1, 0x12, 5, 'A', 'l', 'i', 'c', 'e'}),
                 Epoch + 1, nullptr, nullptr, 1, nullptr, 0, 2), Result::Applied);
  auto advert = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
  auto group = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  const auto verdict = [&](const char* sender) {
    const auto text = makeGroupText(sender, "xyz");
    return filter.checkContent(&group, PAYLOAD_TYPE_GRP_TXT, channel, text.data, text.len, nullptr);
  };
  EXPECT_EQ(filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_ALLOW);
  const uint8_t prefix[] = {0xA1, 0xB2, 0xC3, 0xD4};
  memcpy(advert.payload, prefix, sizeof(prefix));
#ifdef FILTER_EXT_SRCNAME
  EXPECT_EQ(verdict("Alice"), FILTER_ACT_DROP);
  EXPECT_EQ(verdict("\xD0\x90" "lice"), FILTER_ACT_DROP); // Cyrillic lookalike
#else
  EXPECT_EQ(verdict("Alice"), FILTER_ACT_ALLOW);
#endif
  EXPECT_EQ(filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_DROP);
  EXPECT_EQ(verdict("Alice2"), FILTER_ACT_ALLOW);
  leavesOut(all({0xE0, 10, 0x37, 1, 1, 1, 2, 1, 'A', 0x12, 1, 'A'}), Epoch + 2);
  leavesOut(all({0xE3, 13, 0x3A, 8, 2, 0x10, 0, 6, 1, 1, 0x13, 3, 1, 1, 1}), Epoch + 3);
}

TEST_F(NocFilterTest, GeneralPacketRuleUsesFloodRouteHopRangeAndUnknownTypeBits) {
  // Request, TXT_MSG, PATH, TRACE and raw type 12. Match 2 or more hops.
  ASSERT_EQ(send(all({0xE3, 9, 0x30, 8, 2, 0x05, 0x13, 5, 2, 2, 0xFF})), Result::Applied);
  for (uint8_t type : {PAYLOAD_TYPE_REQ, PAYLOAD_TYPE_TXT_MSG, PAYLOAD_TYPE_PATH, PAYLOAD_TYPE_TRACE, 12}) {
    auto flood = makePacket(ROUTE_TYPE_FLOOD, type, 64, 1, 2);
    auto shortFlood = makePacket(ROUTE_TYPE_FLOOD, type, 64, 1, 1);
    auto direct = makePacket(ROUTE_TYPE_DIRECT, type, 64, 1, 2);
    EXPECT_EQ(filter.checkPacket(&flood, millis(), nullptr), FILTER_ACT_DROP) << unsigned(type);
    EXPECT_EQ(filter.checkPacket(&shortFlood, millis(), nullptr), FILTER_ACT_ALLOW);
    EXPECT_EQ(filter.checkPacket(&direct, millis(), nullptr), FILTER_ACT_ALLOW);
  }
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_ALLOW);
}

TEST_F(NocFilterTest, AdvertOriginRequiresExactVerifiedKeyAndCanHaveAHopRange) {
  std::vector<uint8_t> block{0, 45, 0xE3, 43, 0x31, 8, 2, 0x10, 0, 5, 2, 0, 0, 9, 32};
  block.insert(block.end(), signer.key, signer.key + sizeof(signer.key));
  ASSERT_EQ(send(block), Result::Applied);

  auto advert = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64);
  memcpy(advert.payload, signer.key, sizeof(signer.key));
  EXPECT_EQ(filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_ALLOW);
  handler.receiving(true);
  handler.advertVerified(&advert);   // as NocFeature::onAdvert does
  EXPECT_EQ(filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_DROP);
  handler.receiving(false);
  EXPECT_EQ(filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_ALLOW);   // only for its receive
  handler.receiving(true);
  memcpy(advert.payload, other.key, sizeof(other.key));
  handler.advertVerified(&advert);
  EXPECT_EQ(filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_ALLOW);

  auto relayed = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64, 1, 1);
  memcpy(relayed.payload, signer.key, sizeof(signer.key));
  handler.advertVerified(&relayed);
  EXPECT_EQ(filter.checkPacket(&relayed, millis(), nullptr), FILTER_ACT_ALLOW);
  handler.receiving(false);
}

TEST_F(NocFilterTest, ThrottlesVerifiedAdvertsPerOriginAndRequestsAsAnAggregate) {
  ASSERT_EQ(send(all({0xE3, 11, 0x31, 8, 2, 0x10, 0, 4, 2, 10, 0, 10, 0})), Result::Applied);
  ASSERT_EQ(send(all({0xE3, 9, 0x32, 8, 2, 0x81, 0, 4, 2, 10, 0}), Epoch + 1), Result::Applied);
  auto advert = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64);
  for (const auto* signerKey : {signer.key, other.key}) {
    memcpy(advert.payload, signerKey, PUB_KEY_SIZE);
    handler.advertVerified(&advert);
    EXPECT_EQ(filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_ALLOW);
    EXPECT_EQ(filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_DROP);
  }
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_ALLOW);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ANON_REQ), FILTER_ACT_DROP);
  // Move the request rule ahead of the advert rule in the evaluation order.
  // The advert budgets still belong to the original advert slot.
  ASSERT_EQ(send(all({0xE3, 12, 0x32, 8, 2, 0x81, 0, 4, 2, 10, 0, 0x0D, 1, 0x10}),
                 Epoch + 2), Result::Applied);
  EXPECT_EQ(filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_DROP);
  g_mock_millis += 10000;
  EXPECT_EQ(filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_ALLOW);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ANON_REQ), FILTER_ACT_ALLOW);
}

TEST_F(NocFilterTest, FeedCannotDropAnAuthenticatedNocPacket) {
  ASSERT_EQ(send(all({0xE3, 5, 0x31, 8, 2, 0x40, 0})), Result::Applied);
  auto packet = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_DATA, 64);
  EXPECT_EQ(filter.checkPacket(&packet, millis(), nullptr), FILTER_ACT_DROP);
  handler.receiving(true);
  handler.partChecked(&packet, {nullptr, 0, true, false});   // as NocFeature does for a fresh part
  EXPECT_EQ(filter.checkPacket(&packet, millis(), nullptr), FILTER_ACT_ALLOW);

  mesh::GroupChannel channel{};
  uint8_t data[MAX_PACKET_PAYLOAD] = {};
  EXPECT_EQ(filter.checkContent(&packet, PAYLOAD_TYPE_GRP_DATA, channel, data, 64, nullptr), FILTER_ACT_ALLOW);
  handler.receiving(false);
  filter.clearContentVerdict();
  EXPECT_EQ(filter.checkPacket(&packet, millis(), nullptr), FILTER_ACT_DROP);
}

TEST_F(NocFilterTest, LiteralAndNameListRequireDecryptedText) {
  ASSERT_NE(filter.addChannel("Public", MESHCORE_PUBLIC_PSK_HEX), nullptr);
  const auto channel = channelFromStore(filter, filter.indexOfChannel("Public"));
  constexpr char phrase[] = "a much longer literal with [brackets] and .dots";
  const auto assertion = [&](uint8_t mode) {
    std::vector<uint8_t> fields{0x31, 1, 1, 1, 0x17, 6, 2, 'A', 'l', 2, 'B', 'o',
                                0x16, sizeof(phrase), mode};
    fields.insert(fields.end(), phrase, phrase + strlen(phrase));
    std::vector<uint8_t> target{0, uint8_t(fields.size() + 2), 0xE0, uint8_t(fields.size())};
    target.insert(target.end(), fields.begin(), fields.end());
    return target;
  };
  ASSERT_EQ(send(assertion(2), Epoch, nullptr, nullptr, 1, nullptr, 0, 2), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_GRP_TXT), FILTER_ACT_ALLOW);
  const auto verdict = [&](const char* name, const char* message) {
    auto pkt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
    const auto body = makeGroupText(name, message);
    return filter.checkContent(&pkt, PAYLOAD_TYPE_GRP_TXT, channel, body.data, body.len, nullptr);
  };
  EXPECT_EQ(verdict("Al", phrase), FILTER_ACT_DROP);
  EXPECT_EQ(verdict("Bo", phrase), FILTER_ACT_DROP);
  EXPECT_EQ(verdict("al", phrase), FILTER_ACT_ALLOW);
  EXPECT_EQ(verdict("Alice", phrase), FILTER_ACT_ALLOW);
  const std::string quoted = std::string("Quote: ") + phrase;
  EXPECT_EQ(verdict("Al", quoted.c_str()), FILTER_ACT_ALLOW);
  ASSERT_EQ(send(assertion(1), Epoch + 1), Result::Applied);
  EXPECT_EQ(verdict("Al", quoted.c_str()), FILTER_ACT_DROP);
  EXPECT_EQ(verdict("Al", "a much longer literal with brackets and .dots"), FILTER_ACT_ALLOW);
  char reply[CLI_REPLY_BUFFER_MAX];
  handler.formatRuleStatus("1", reply);
  EXPECT_NE(strstr(reply, "schema=01 id=31 drops=1"), nullptr);
}

// Field 17's names share NocRuleMatch::data with 13, 09, 19 and 1A (and sit above 07's name).
// Sharing refuses no rule: the decoder already leaves out every rule that has 17 and one of
// those, for reasons of its own, and 07 with 17 at their longest keeps both whole.
TEST_F(NocFilterTest, FieldSeventeensNamesNeverShareARuleWithTheFieldsThatUseTheirSpace) {
  const std::vector<uint8_t> names{0x17, 4, 3, 'B', 'o', 'b'};
  const std::vector<uint8_t> key(32, 0x5A);
  std::vector<uint8_t> origin{0x09, 32};
  origin.insert(origin.end(), key.begin(), key.end());
  const std::vector<uint8_t> nodes{0x13, 3, 1, 1, 0xAB};
  const std::vector<uint8_t> blocks{0x19, 5, 4, 1, 2, 3, 4};
  std::vector<uint8_t> spared{0x1A, 6, 1, 4, '#', 'f', 'a', 'r'};
  const std::vector<uint8_t> tag{0x06, 1, 0x3F};
  const std::vector<uint8_t> text{0x08, 2, 0x20, 0};   // E3 on group text
  const auto rule = [](uint8_t kind, std::initializer_list<std::vector<uint8_t>> parts) {
    std::vector<uint8_t> fields{0x31};                 // id 31
    if (kind == 0xE0 && parts.begin()->front() != 0x06) fields = {0x31, 0x01, 1, 1};   // on Public
    for (const auto& part : parts) fields.insert(fields.end(), part.begin(), part.end());
    std::vector<uint8_t> target{0, uint8_t(fields.size() + 2), kind, uint8_t(fields.size())};
    target.insert(target.end(), fields.begin(), fields.end());
    return target;
  };
  uint32_t revision = Epoch;
  // Every placement the wire allows: 17 is a group-text field (E0 only), 13 and 09 are packet
  // fields (E3 only), 19 and 1A need the message unread, so never come with 17.
  for (const auto& target : {rule(0xE0, {names, nodes}), rule(0xE3, {text, names, nodes}),
                             rule(0xE0, {names, origin}), rule(0xE3, {text, names, origin}),
                             rule(0xE0, {tag, names, blocks}), rule(0xE0, {tag, blocks, names}),
                             rule(0xE0, {tag, names, spared}), rule(0xE0, {tag, spared, names}),
                             rule(0xE3, {text, tag, names, blocks}), rule(0xE3, {text, tag, spared, names})}) {
    leavesOut(target, revision++);
    EXPECT_EQ(handler.ruleCount(millis()), 0);
  }

  // 07 at its longest (31 bytes) and 17 at its longest (31 bytes) in one rule: both whole.
  std::string channelName = "#" + std::string(30, 'c');
  const std::string longName(30, 'N');
  std::vector<uint8_t> named{0x07, uint8_t(channelName.size())};
  named.insert(named.end(), channelName.begin(), channelName.end());
  std::vector<uint8_t> longest{0x17, 31, 30};
  longest.insert(longest.end(), longName.begin(), longName.end());
  std::vector<uint8_t> fields{0x31};
  fields.insert(fields.end(), named.begin(), named.end());
  fields.insert(fields.end(), longest.begin(), longest.end());
  std::vector<uint8_t> target{0, uint8_t(fields.size() + 2), 0xE0, uint8_t(fields.size())};
  target.insert(target.end(), fields.begin(), fields.end());
  ASSERT_EQ(send(target, revision++), Result::Applied);
  EXPECT_EQ(handler.skippedRules(), 0u);
  ASSERT_EQ(handler.ruleCount(millis()), 1);
  mesh::GroupChannel channel{};
  deriveChannelKey(channelName.c_str(), channel.secret, channel.hash);
  const auto verdict = [&](const char* name) {
    auto pkt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
    const auto body = makeGroupText(name, "hello");
    return filter.checkContent(&pkt, PAYLOAD_TYPE_GRP_TXT, channel, body.data, body.len, nullptr);
  };
#if NOC_HOST_JH2
  // Schema 2 reads a # channel the owner hasn't added with the name's key.
  EXPECT_EQ(verdict(longName.c_str()), FILTER_ACT_DROP);
  EXPECT_EQ(verdict((longName + "N").c_str()), FILTER_ACT_ALLOW);
  EXPECT_EQ(verdict(longName.substr(1).c_str()), FILTER_ACT_ALLOW);
  channelName[1] = 'd';   // the name the rule is for, not one like it (the native SHA-256 is a stand-in)
  deriveChannelKey(channelName.c_str(), channel.secret, channel.hash);
  EXPECT_EQ(verdict(longName.c_str()), FILTER_ACT_ALLOW);
#else
  // Schema 1 reads no channel the owner hasn't added, and no owner can add a name this long, so
  // the rule matches nothing (noc_schema2 reads it with the name's key: tested there).
  EXPECT_EQ(verdict(longName.c_str()), FILTER_ACT_ALLOW);
#endif
}

#if NOC_HOST_JH2
// Restored on noc_schema2 (card 10a-7c, design 10a section 6.1): field 15 needs the scorer (Schema 2 only).
TEST_F(NocFilterTest, ShadowFreshCountsOnlyAfterWarmupAndNeverDrops) {
  ASSERT_NE(filter.addChannel("Public", MESHCORE_PUBLIC_PSK_HEX), nullptr);
  const auto channel = channelFromStore(filter, filter.indexOfChannel("Public"));
  auto rule = all({0xE0, 6, 0x31, 1, 1, 1, 0x15, 0});
  ASSERT_EQ(send(rule), Result::Applied);
  const auto verdict = [&](const char* name) {
    auto pkt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
    const auto text = makeGroupText(name, "An ordinary chat message.");
    return filter.checkContent(&pkt, PAYLOAD_TYPE_GRP_TXT, channel, text.data, text.len, nullptr);
  };
  EXPECT_EQ(verdict("No memory"), FILTER_ACT_ALLOW);
  EXPECT_EQ(handler.hitsAt(0), 0u);
  filter.setSpamMode(1);
  EXPECT_EQ(verdict("Known"), FILTER_ACT_ALLOW);
  EXPECT_EQ(handler.hitsAt(0), 0u);
  g_mock_millis += (SPAM_WARMUP_S + 1) * 1000;
  EXPECT_EQ(verdict("Known"), FILTER_ACT_ALLOW);
  ASSERT_EQ(send(rule, Epoch + 1), Result::Applied);
  EXPECT_EQ(verdict("Known"), FILTER_ACT_ALLOW);
  EXPECT_EQ(handler.hitsAt(0), 0u);
  EXPECT_EQ(verdict("New name"), FILTER_ACT_ALLOW);
  EXPECT_EQ(handler.hitsAt(0), 1u);
  char reply[CLI_REPLY_BUFFER_MAX];
  handler.formatRuleStatus("", reply);
  EXPECT_NE(strstr(reply, "shadow=1"), nullptr);
}
#endif

TEST_F(NocFilterTest, InvalidAdditiveFieldsLeaveOutOnlyTheirOwnRule) {
  const std::vector<uint8_t> bad[] = {
    all({0x13, 0xE0, 8, 0x31, 1, 1, 1, 0x16, 2, 4, 'a'}),
    all({0x13, 0xE0, 8, 0x31, 1, 1, 1, 0x17, 2, 2, 'a'}),
    all({0x13, 0xE0, 8, 0x31, 1, 1, 1, 0x18, 2, 2, 1}),
  };
  uint32_t revision = Epoch;
  for (const auto& target : bad) {
    leavesOut(target, revision++);
    EXPECT_EQ(handler.ruleCount(millis()), 1);
    EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_DROP);
  }
  // A let-through that isn't accepted refuses the part: without it a block would reach further.
  EXPECT_EQ(send(all({0x13, 0xE0, 9, 0x31, 1, 1, 1, 0x15, 0, 0x0C, 1, 1}), revision, nullptr, nullptr, 1, nullptr, 0, 2),
            Result::Rejected);
}

TEST_F(NocFilterTest, ExactNameListFollowsExactNameRulesForControlBytesAndUtf8) {
  // One two-byte name inside tag 17, on an alias rule.
  const auto withName = [](uint8_t first, uint8_t second) {
    return all({0xE0, 9, 0x31, 1, 1, 1, 0x17, 3, 2, first, second});
  };
  uint32_t revision = Epoch - 10;
  for (const uint8_t bad : {uint8_t(0x09), uint8_t(0x0A), uint8_t(0x1F), uint8_t(0x7F)}) {
    leavesOut(withName('a', bad), revision++);
  }
  // Truncated and stray UTF-8 bytes.
  leavesOut(withName(0xC3, 'a'), revision++);
  leavesOut(withName('a', 0xFF), revision++);
  leavesOut(withName(0x80, 'a'), revision++);
  // A valid two-byte UTF-8 character and plain ASCII still apply.
  EXPECT_EQ(send(withName(0xC3, 0xAB), Epoch, nullptr, nullptr, 1, nullptr, 0, 2), Result::Applied);
  EXPECT_EQ(send(withName('A', 'l'), Epoch + 1, nullptr, nullptr, 1, nullptr, 0, 2), Result::Applied);
}

TEST_F(NocFilterTest, SelfRenewalRequiresActualDropsAndStopsAtTheSignedDeadline) {
  constexpr uint32_t unit = 15 * 60 * 1000;
  const auto rule = all({0xE3, 12, 0x31, 8, 2, 0x01, 0,
                         0x14, 1, 1, 0x18, 2, 1, 3});
  ASSERT_EQ(send(rule), Result::Applied);
  auto* local = filter.addRule();
  ASSERT_NE(local, nullptr);
  local->type_mask = FILTER_TYPE_REQ;
  local->action = FILTER_ACT_FORWARD;
  g_mock_millis = unit - 1;
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_FORWARD);
  g_mock_millis = unit;
  filter.clearRules();
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_ALLOW);
  ASSERT_EQ(send(rule, Epoch + 1), Result::Applied);
  for (unsigned i = 1; i <= 3; i++) {
    g_mock_millis = unit + i * (unit - 1);
    EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_DROP);
  }
  g_mock_millis = 4 * unit;
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_ALLOW);
  ASSERT_EQ(send(rule, Epoch + 2), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_DROP);
  ASSERT_EQ(send(all({0xE2, 1, 0x31}), Epoch + 3), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_ALLOW);
}

TEST_F(NocFilterTest, RefreshOfAnUnchangedRenewingRuleNeverShortensTheLease) {
  constexpr uint32_t unit = 15 * 60 * 1000;
  // Lease 1 unit, renewal 4 units per drop, at most 8 units after the latest signed assertion.
  const auto rule = all({0xE3, 12, 0x31, 8, 2, 0x01, 0,
                         0x14, 1, 1, 0x18, 2, 4, 8});
  ASSERT_EQ(send(rule), Result::Applied);
  g_mock_millis = unit - 1;
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_DROP);  // expiry is now 5 units - 1 ms
  g_mock_millis = unit;
  ASSERT_EQ(send(rule, Epoch + 1), Result::Applied);      // refresh would otherwise set 2 units
  g_mock_millis = 2 * unit + 1;                           // past the refresh's own 2 units
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_DROP);
}

TEST_F(NocFilterTest, RefreshThatChangesRenewalSettingsResetsTheLease) {
  constexpr uint32_t unit = 15 * 60 * 1000;
  ASSERT_EQ(send(all({0xE3, 12, 0x31, 8, 2, 0x01, 0, 0x14, 1, 1, 0x18, 2, 4, 8})), Result::Applied);
  g_mock_millis = unit - 1;
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_DROP);  // expiry 5 units - 1 ms
  g_mock_millis = unit;
  ASSERT_EQ(send(all({0xE3, 12, 0x31, 8, 2, 0x01, 0, 0x14, 1, 1, 0x18, 2, 2, 2}), Epoch + 1), Result::Applied);
  g_mock_millis = 2 * unit;                               // a changed rule gets its own 1 unit lease
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_ALLOW);
}

TEST_F(NocFilterTest, RefreshOfANonRenewingRuleStillResetsToItsOwnLease) {
  constexpr uint32_t unit = 15 * 60 * 1000;
  const auto rule = all({0xE3, 8, 0x31, 8, 2, 0x01, 0, 0x14, 1, 2});
  ASSERT_EQ(send(rule), Result::Applied);
  g_mock_millis = unit;
  const auto shorter = all({0xE3, 8, 0x31, 8, 2, 0x01, 0, 0x14, 1, 1});
  ASSERT_EQ(send(shorter, Epoch + 1), Result::Applied);
  g_mock_millis = 2 * unit;
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_ALLOW);
}


// A feed's let-through spares a packet only from its own publisher's later rules. Another
// publisher's block still applies, and the next packet starts without the let-through.
TEST_F(NocFilterTest, ALetThroughSparesOnlyItsOwnPublishersLaterRules) {
  ASSERT_TRUE(receiver.addPublisher(other.key));
  // Ours: requests that came from here are let through (order 10), every request is blocked (20).
  ASSERT_EQ(send(all({0xE3, 15, 0x01, 8, 2, 1, 0, 0x0C, 1, 1, 0x0D, 1, 0x10, 5, 2, 0, 0,
                      0xE3, 8, 0x02, 8, 2, 1, 0, 0x0D, 1, 0x20})), Result::Applied);
  // Theirs: every request is blocked (30).
  ASSERT_EQ(send(all({0xE3, 8, 0x03, 8, 2, 1, 0, 0x0D, 1, 0x30}), Epoch, nullptr, &other), Result::Applied);
  ASSERT_EQ(handler.ruleCount(millis()), 3);

  auto here = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, 10, 1, 0);
  EXPECT_EQ(filter.checkPacket(&here, millis(), nullptr, 10), FILTER_ACT_DROP);
  EXPECT_EQ(handler.hitsAt(0), 1u);   // the let-through
  EXPECT_EQ(handler.hitsAt(1), 0u);   // our block is spared
  EXPECT_EQ(handler.hitsAt(2), 1u);   // theirs is not

  auto relayed = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, 10, 1, 1);
  EXPECT_EQ(filter.checkPacket(&relayed, millis(), nullptr, 10), FILTER_ACT_DROP);
  EXPECT_EQ(handler.hitsAt(1), 1u);   // a new packet: our block applies again

  char reply[CLI_REPLY_BUFFER_MAX];
  handler.formatRuleStatus("1", reply);
  EXPECT_NE(std::string(reply).find("forwards=1"), std::string::npos) << reply;
}

// What the filter is handed for a rule on the message's content holds none of it: no
// channel set and no pattern. The literal and the names stay with the NOC, and before the
// message is read such a rule matches nothing.
TEST_F(NocFilterTest, ContentRulesNeverMatchBeforeTheMessageIsRead) {
  ASSERT_NE(filter.addChannel("Public", MESHCORE_PUBLIC_PSK_HEX), nullptr);
  ASSERT_EQ(send(all({0xE0, 11, 0x31, 1, 1, 1, 0x16, 5, 1, 's', 'p', 'a', 'm',
                      0xE0, 14, 0x32, 7, 5, '#', 't', 'e', 's', 't', 0x17, 4, 3, 'B', 'o', 'b'})),
            Result::Applied);
  ASSERT_EQ(handler.ruleCount(millis()), 2);
  for (int i = 0; i < 2; ++i) {
    const FilterRule* rule = handler.adapter().source().at(i);
    EXPECT_FALSE(rule->chan_flags & FILTER_CHANFLG_MASK_SET) << i;
    EXPECT_EQ(rule->chan_mask, 0u) << i;
    EXPECT_EQ(rule->sender[0], 0) << i;
    EXPECT_EQ(rule->text[0], 0) << i;
  }
  for (uint8_t tag : {uint8_t(0x11), uint8_t(0xD9)}) {
    auto unread = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 35);
    unread.payload[0] = tag;
    EXPECT_EQ(filter.checkPacket(&unread, millis(), nullptr, 10), FILTER_ACT_ALLOW) << int(tag);
  }
  EXPECT_EQ(handler.hitsAt(0), 0u);
  EXPECT_EQ(handler.hitsAt(1), 0u);
  // Read, the message meets them.
  const auto channel = channelFromStore(filter, filter.indexOfChannel("Public"));
  auto pkt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  const auto text = makeGroupText("Alice", "buy spam now");
  EXPECT_EQ(filter.checkContent(&pkt, PAYLOAD_TYPE_GRP_TXT, channel, text.data, text.len, nullptr), FILTER_ACT_DROP);
}

// ------------------------------------------------ alias channels the owner has not stored (card 10a-A1)

namespace {
struct AliasKey { const char* name; const char* hex; uint8_t tag; };
// Known answers from a real SHA-256 (the native build's is a stand-in), as the core's table has them.
const AliasKey PublicKey = {"Public", MESHCORE_PUBLIC_PSK_HEX, 0x11};
const AliasKey PingKey = {"#ping", "3cae16fd067ba9c32a98be22e9b98525", 0x28};

mesh::GroupChannel keyed(const AliasKey& key) {
  mesh::GroupChannel channel{};
  for (int i = 0; i < 16; ++i) {
    unsigned v;
    sscanf(key.hex + 2 * i, "%02x", &v);
    channel.secret[i] = uint8_t(v);
  }
  channel.hash[0] = key.tag;
  return channel;
}

// A flooded group text on the air, as the key and its tag give it.
mesh::Packet aliasOnAir(const AliasKey& key, const char* sender, const char* text) {
  const auto channel = keyed(key);
  auto packet = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 0, 1, 2);
  const auto body = makeGroupText(sender, text);
  packet.payload[0] = channel.hash[0];
  packet.payload_len = 1 + mesh::Utils::encryptThenMAC(channel.secret, &packet.payload[1], body.data, body.len);
  return packet;
}
}  // namespace

class NocAliasFilterTest : public NocFilterTest {
protected:
  uint32_t revision = Epoch;
  // Rule 31: a let-through for sender Bob on alias `alias`, ahead of rule 32, a block on all of it
  // (a length of any size: a block needs one condition besides the channel).
  Result feed(uint8_t alias) {
    return send(all({0xE0, 16, 0x31, 1, 1, alias, 2, 4, '^', 'B', 'o', 'b', 0x0C, 1, 1, 0x0D, 1, 0x10,
                     0xE0, 11, 0x32, 1, 1, alias, 0x0F, 2, 0, 0xFF, 0x0D, 1, 0x20}), ++revision);
  }
  std::string status(int n) {
    char reply[CLI_REPLY_BUFFER_MAX];
    handler.formatRuleStatus(std::to_string(n).c_str(), reply);
    return reply;
  }
  uint8_t verdictOf(mesh::Packet packet) { return filter.checkPacket(&packet, millis(), nullptr, 10); }
};

// Review gap 1 (card 10a-5d): Public stored under the owner's own key. The stored channel wins, the
// built-in key is not offered, and the feed's rules read the owner's traffic through it. Same on
// Minimal and on Plus.
TEST_F(NocAliasFilterTest, WithPublicStoredUnderTheOwnersKeyTheStoredKeyWinsAndTheBuiltInKeyIsNotOffered) {
  static const char OwnersKeyHex[] = "00112233445566778899aabbccddeeff";
  ASSERT_NE(filter.addChannel("Public", OwnersKeyHex), nullptr);
  ASSERT_EQ(feed(1), Result::Applied);
  ASSERT_EQ(handler.ruleCount(millis()), 2);
  const int index = filter.indexOfChannel("Public");
  const auto channel = channelFromStore(filter, index);
  ASSERT_NE(channel.hash[0], PublicKey.tag);   // the owner's key is not the built-in one
  // The built-in key's tag is offered nowhere: only the stored channel answers for its own tag.
  mesh::GroupChannel found[4];
  EXPECT_EQ(filter.searchChannelsByHash(keyed(PublicKey).hash, found, 4), 0);
  EXPECT_EQ(filter.searchChannelsByHash(&channel.hash[0], found, 4), 1);
  EXPECT_EQ(memcmp(found[0].secret, channel.secret, 16), 0);
  EXPECT_EQ(status(1).find("not-added"), std::string::npos) << status(1);
  // The rules read what the stored key reads: Bob is let through, Alice is blocked.
  auto packet = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  const auto bob = makeGroupText("Bob", "hi");
  const auto alice = makeGroupText("Alice", "hi");
  EXPECT_EQ(filter.checkContent(&packet, PAYLOAD_TYPE_GRP_TXT, channel, bob.data, bob.len, nullptr), FILTER_ACT_ALLOW);
  EXPECT_EQ(filter.checkContent(&packet, PAYLOAD_TYPE_GRP_TXT, channel, alice.data, alice.len, nullptr), FILTER_ACT_DROP);
  // A packet sealed with the built-in key is not the stored channel's: nothing reads it.
  const uint32_t hits = handler.hitsAt(0) + handler.hitsAt(1);
  EXPECT_EQ(verdictOf(aliasOnAir(PublicKey, "Alice", "hello")), FILTER_ACT_ALLOW);
  EXPECT_EQ(handler.hitsAt(0) + handler.hitsAt(1), hits);
}

// Review gap 2: with Public stored, an owner's rule that decides at the packet level still comes
// before the feed's alias rules (the stored-channel twin of the unstored test below).
TEST_F(NocAliasFilterTest, AnOwnersPacketRuleDecidesBeforeTheFeedOnAStoredPublic) {
  ASSERT_NE(filter.addChannel("Public", MESHCORE_PUBLIC_PSK_HEX), nullptr);
  ASSERT_EQ(feed(1), Result::Applied);
  expectOk(filter, "add type=txt action=forward");
  EXPECT_EQ(verdictOf(aliasOnAir(PublicKey, "Alice", "hello")), FILTER_ACT_FORWARD);   // the feed's block never ran
  EXPECT_EQ(handler.hitsAt(0), 0u);
  EXPECT_EQ(handler.hitsAt(1), 0u);
  filter.clearRules();
  expectOk(filter, "add type=txt action=drop");
  EXPECT_EQ(verdictOf(aliasOnAir(PublicKey, "Bob", "hello")), FILTER_ACT_DROP);        // the let-through never ran
  EXPECT_EQ(handler.hitsAt(0), 0u);
  EXPECT_EQ(handler.hitsAt(1), 0u);
}

#if NOC_HOST_JH2
// Plus and BBN: a rule on an alias reads it with the built-in key while the owner hasn't stored it.
TEST_F(NocAliasFilterTest, AnAliasRuleReadsAChannelTheOwnerDeletedAndOnlyForTheFeed) {
  for (const auto& key : {PublicKey, PingKey}) {
    ASSERT_EQ(feed(key.tag == 0x11 ? 1 : 4), Result::Applied) << key.name;
    ASSERT_EQ(handler.ruleCount(millis()), 2) << key.name;
    EXPECT_EQ(verdictOf(aliasOnAir(key, "Alice", "hello")), FILTER_ACT_DROP) << key.name;    // blocked
    EXPECT_EQ(verdictOf(aliasOnAir(key, "Bob", "hello")), FILTER_ACT_ALLOW) << key.name;     // let through
    EXPECT_EQ(status(1).find("not-added"), std::string::npos) << status(1);
    EXPECT_EQ(status(2).find("not-added"), std::string::npos) << status(2);
    // The key is the feed's alone: core is never offered it.
    mesh::GroupChannel found[4];
    EXPECT_EQ(filter.searchChannelsByHash(keyed(key).hash, found, 4), 0) << key.name;
  }
}

// Check 2: the owner's rules, the scorer and the counters see a message on such a channel as unread.
TEST_F(NocAliasFilterTest, TheOwnerStillSeesTheChannelAsUnread) {
  filter.setSpamMode(2);
  FilterRule* own = filter.addRule();
  ASSERT_NE(own, nullptr);
  own->type_mask = FILTER_TYPE_GRP_TXT;
  own->action = FILTER_ACT_DROP;
  strcpy(own->text, "hello");
  const uint32_t scored = filter.getSpamScored();
  ASSERT_EQ(feed(1), Result::Applied);
  EXPECT_EQ(verdictOf(aliasOnAir(PublicKey, "Alice", "hello")), FILTER_ACT_DROP);   // the feed's block
  EXPECT_EQ(own->hits, 0u);                       // the owner's text rule never saw the message
  EXPECT_EQ(filter.getSpamScored(), scored);      // nor did the scorer
  EXPECT_EQ(verdictOf(aliasOnAir(PublicKey, "Bob", "hello")), FILTER_ACT_ALLOW);   // the owner's rule can't drop it
  EXPECT_EQ(own->hits, 0u);
}

// Check 6, first half: the owner's let-through on Public (stored) still spares what a feed block on
// alias 01 would drop, and the feed's block never counts it.
TEST_F(NocAliasFilterTest, AnOwnersLetThroughOnPublicStillSparesTrafficTheFeedBlocks) {
  ASSERT_NE(filter.addChannel("Public", MESHCORE_PUBLIC_PSK_HEX), nullptr);
  expectOk(filter, "add chan=Public sender=^Carol action=forward");
  ASSERT_EQ(send(all({0xE0, 11, 0x32, 1, 1, 1, 0x0F, 2, 0, 0xFF, 0x0D, 1, 0x20}), ++revision), Result::Applied);
  const auto channel = channelFromStore(filter, filter.indexOfChannel("Public"));
  auto packet = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  const auto carol = makeGroupText("Carol", "hi");
  const auto alice = makeGroupText("Alice", "hi");
  EXPECT_EQ(filter.checkContent(&packet, PAYLOAD_TYPE_GRP_TXT, channel, carol.data, carol.len, nullptr), FILTER_ACT_FORWARD);
  EXPECT_EQ(handler.hitsAt(0), 0u);   // the feed's block saw nothing of Carol
  EXPECT_EQ(filter.checkContent(&packet, PAYLOAD_TYPE_GRP_TXT, channel, alice.data, alice.len, nullptr), FILTER_ACT_DROP);
  EXPECT_EQ(handler.hitsAt(0), 1u);
}

// Check 6, second half: on an alias channel the owner hasn't stored, a rule of the owner's that
// decides at the packet level (no content to read) comes before any feed rule.
TEST_F(NocAliasFilterTest, AnOwnersPacketRuleDecidesBeforeTheFeedOnAnUnstoredAliasChannel) {
  ASSERT_EQ(feed(1), Result::Applied);
  expectOk(filter, "add type=txt action=forward");
  EXPECT_EQ(verdictOf(aliasOnAir(PublicKey, "Alice", "hello")), FILTER_ACT_FORWARD);   // the feed's block never ran
  EXPECT_EQ(handler.hitsAt(0), 0u);
  EXPECT_EQ(handler.hitsAt(1), 0u);
  filter.clearRules();
  expectOk(filter, "add type=txt action=drop");
  EXPECT_EQ(verdictOf(aliasOnAir(PublicKey, "Bob", "hello")), FILTER_ACT_DROP);        // the let-through never ran
  EXPECT_EQ(handler.hitsAt(0), 0u);
  EXPECT_EQ(handler.hitsAt(1), 0u);
}
#else
// Minimal: the let-through can't be read, so the same feed is refused whole (card 10a-F6). A block
// alone is accepted, and matches nothing until the owner adds the channel.
TEST_F(NocAliasFilterTest, OnMinimalALetThroughOnADeletedAliasRefusesItsPartAndABlockMatchesNothing) {
  EXPECT_EQ(feed(1), Result::Rejected);
  EXPECT_EQ(handler.ruleCount(millis()), 0);
  ASSERT_EQ(send(all({0xE0, 11, 0x32, 1, 1, 1, 0x0F, 2, 0, 0xFF, 0x0D, 1, 0x20}), ++revision), Result::Applied);
  ASSERT_EQ(handler.ruleCount(millis()), 1);
  EXPECT_EQ(verdictOf(aliasOnAir(PublicKey, "Alice", "hello")), FILTER_ACT_ALLOW);
  EXPECT_NE(status(1).find("channel=not-added"), std::string::npos) << status(1);
}
#endif

// The shared NOC vector (card 10a-F6 check 2): one part holding a let-through on alias 01, a block
// on alias 01 and a clear of an unrelated rule, with Public not stored. Minimal can't read Public, so
// the part is refused and the rule it would clear stays. Plus and BBN Brew read it by its published
// key and apply the whole part.
TEST_F(NocAliasFilterTest, SharedVectorAnAliasLetThroughABlockAndAClearInOnePart) {
  ASSERT_EQ(send(all({0x13}), ++revision), Result::Applied);   // adverts dropped, rule 13
  ASSERT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_DROP);
  const auto part = all({0xE0, 16, 0x31, 1, 1, 1, 2, 4, '^', 'B', 'o', 'b', 0x0C, 1, 1, 0x0D, 1, 0x10,
                         0xE0, 11, 0x32, 1, 1, 1, 0x0F, 2, 0, 0xFF, 0x0D, 1, 0x20,
                         0xE2, 1, 0x13});
#if NOC_HOST_JH2
  ASSERT_EQ(send(part, ++revision), Result::Applied);
  EXPECT_EQ(handler.ruleCount(millis()), 2);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_ALLOW);                          // cleared
  EXPECT_EQ(verdictOf(aliasOnAir(PublicKey, "Alice", "hello")), FILTER_ACT_DROP);    // blocked
  EXPECT_EQ(verdictOf(aliasOnAir(PublicKey, "Bob", "hello")), FILTER_ACT_ALLOW);     // let through
#else
  EXPECT_EQ(send(part, ++revision), Result::Rejected);
  EXPECT_EQ(handler.ruleCount(millis()), 1);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_DROP);                           // not cleared
  EXPECT_EQ(verdictOf(aliasOnAir(PublicKey, "Alice", "hello")), FILTER_ACT_ALLOW);   // no block
#endif
}

}  // namespace
#endif  // NOC_HAS_FILTER
