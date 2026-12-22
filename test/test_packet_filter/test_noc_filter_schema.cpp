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
              mesh::noc::Receiver* destination = nullptr, uint8_t part = 0) {
    const Signer& key = publisher ? *publisher : signer;
    std::vector<uint8_t> message{0xB7, 0xFF, uint8_t(revision), uint8_t(revision >> 8),
                                uint8_t(revision >> 16), uint8_t(revision >> 24), part, schema, 1};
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
  EXPECT_EQ(send(all({0x13, 0xE0, 4, 0x31, 1, 1, 0xFF})), Result::Rejected);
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

TEST_F(NocFilterTest, TrustedTransitCanPassPauseWithoutApplyingRulesLocally) {
  const std::vector<uint8_t> anotherNode{3, 1, 0xC3, 0xB2, 0xA1, 0x13};
  auto control = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_DATA);
  auto chat = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  ASSERT_TRUE(filter.setForwardingPaused(true, millis()));
  uint32_t verified = 0;
  EXPECT_EQ(send(anotherNode, Epoch, &verified, &other), Result::Untrusted);
  EXPECT_EQ(verified, 0u);
  EXPECT_FALSE(filter.allowsForwardingDuringPause(&control, millis()));
  EXPECT_EQ(send(anotherNode, Epoch, &verified), Result::NoTarget);
  ASSERT_EQ(verified, Epoch);
  filter.allowAuthenticatedManagementForward(&control);
  EXPECT_TRUE(filter.allowsForwardingDuringPause(&control, millis()));
  EXPECT_FALSE(filter.allowsForwardingDuringPause(&chat, millis()));
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_ALLOW);
  filter.clearAuthenticatedForwardingSource();
  EXPECT_FALSE(filter.allowsForwardingDuringPause(&control, millis()));
  EXPECT_EQ(send(all({0x13}), Epoch, &verified, nullptr, 3), Result::Unsupported);
  EXPECT_EQ(verified, Epoch);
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
  EXPECT_EQ(send(all({0xE0, 7, 0x31, 1, 1, 0x08, 2, 1, 'a'}), Epoch + 8), Result::Rejected);
}
TEST_F(NocFilterTest, SpamControlsAreOptInAndExpireWithoutChangingLocalSettings) {
  filter.setSpamMode(SPAM_MODE_DROP);
  filter.setSpamThreshold(85);
  const auto shadow = all({0xE1, 2, 1, 20});
  const auto drop = all({0xE1, 2, 2, 70});
  EXPECT_EQ(send(drop, Epoch, nullptr, nullptr, 2), Result::Rejected);
  filter.setSpamFeed(true);
  EXPECT_EQ(send(drop), Result::Rejected);
  ASSERT_EQ(send(shadow, Epoch, nullptr, nullptr, 2), Result::Applied);

  uint8_t mode, threshold;
  filter.effectiveSpamPolicy(filter.uptimeMillis(millis()), mode, threshold);
  EXPECT_EQ(mode, SPAM_MODE_DROP);
  EXPECT_EQ(threshold, 85);
  ASSERT_EQ(send(drop, Epoch + 1, nullptr, nullptr, 2), Result::Applied);
  filter.effectiveSpamPolicy(filter.uptimeMillis(millis()), mode, threshold);
  EXPECT_EQ(threshold, 70);
  EXPECT_EQ(filter.getSpamThreshold(), 85);
  ASSERT_EQ(send(all({0xE1, 2, 0, 0}), Epoch + 2, nullptr, nullptr, 2), Result::Applied);
  filter.effectiveSpamPolicy(filter.uptimeMillis(millis()), mode, threshold);
  EXPECT_EQ(threshold, 85);
  ASSERT_EQ(send(drop, Epoch + 3, nullptr, nullptr, 2), Result::Applied);
  g_mock_millis += 3600001;
  filter.effectiveSpamPolicy(filter.uptimeMillis(millis()), mode, threshold);
  EXPECT_EQ(threshold, 85);
}

TEST_F(NocFilterTest, EitherSchemaCanUseMoreThanEightSlots) {
  std::vector<uint8_t> rules{0, 72};
  for (uint8_t id = 0x30; id < 0x38; ++id) {
    rules.insert(rules.end(), {0xE0, 7, id, 1, 1, 3, 2, 1, 'a'});
  }
  ASSERT_EQ(send(rules), Result::Applied);
  ASSERT_EQ(send(all({0x13}), Epoch + 1), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_DROP);
  EXPECT_EQ(send(rules, Epoch + 2, nullptr, nullptr, 2), Result::Rejected);
  EXPECT_EQ(send(all({0xE2, 1, 0x13}), Epoch + 2), Result::Applied);
  ASSERT_EQ(send(rules, Epoch + 3, nullptr, nullptr, 2), Result::Applied);
  EXPECT_EQ(send(all({0x13}), Epoch + 4, nullptr, nullptr, 2), Result::Rejected);
}
TEST_F(NocFilterTest, BbnForwardingConfigPersistsTheLocalOptInAndKeysOnly) {
  NativeFS fs;
  filter.begin(&fs);
  ASSERT_TRUE(filter.addForwardingKey(signer.key));
  ASSERT_TRUE(filter.setForwardingPaused(true, millis()));
  filter.setSpamFeed(true);
  g_mock_millis += LAZY_SAVE_DELAY_MS + 1;
  filter.loop(&fs);

  FilterRules restored;
  restored.begin(&fs);
  ASSERT_EQ(restored.forwardingKeyCount(), 1u);
  EXPECT_EQ(memcmp(restored.forwardingKey(0), signer.key, sizeof(signer.key)), 0);
  EXPECT_TRUE(restored.spamFeedEnabled());
  EXPECT_EQ(restored.forwardingPauseSeconds(millis()), 0u);
}
TEST_F(NocFilterTest, SignedClearTravelsThroughPausedRelayAndAppliesOnlyAtDestination) {
  FilterRules destinationFilter;
  NocFilterSchema destinationHandler(destinationFilter);
  destinationHandler.begin();
  mesh::noc::Receiver destination(verify);
  ASSERT_TRUE(destination.addHandler(destinationHandler));
  ASSERT_TRUE(destination.addPublisher(signer.key));
  const uint8_t key[32] = {0x11, 0x22, 0x33};
  destination.setLocalKey(key);

  const std::vector<uint8_t> update{3, 1, 0x11, 0x22, 0x33, 0x13};
  const std::vector<uint8_t> clear{3, 3, 0x11, 0x22, 0x33, 0xE2, 1, 0x13};
  ASSERT_EQ(send(update, Epoch, nullptr, nullptr, 1, &destination), Result::Applied);
  auto advert = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
  EXPECT_EQ(destinationFilter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_DROP);

  ASSERT_TRUE(filter.setForwardingPaused(true, millis()));
  auto control = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_DATA);
  uint32_t verified = 0;
  ASSERT_EQ(send(clear, Epoch + 1, &verified), Result::NoTarget);
  filter.allowAuthenticatedManagementForward(&control);
  ASSERT_TRUE(filter.allowsForwardingDuringPause(&control, millis()));
  ASSERT_EQ(send(clear, Epoch + 1, nullptr, nullptr, 1, &destination), Result::Applied);
  EXPECT_EQ(destinationFilter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_ALLOW);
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
  EXPECT_EQ(send(hash, Epoch + 1), Result::Rejected);
  filter.setNocChannelHashEnabled(true);
  ASSERT_EQ(send(hash, Epoch + 1), Result::Applied);
  filter.clearContentVerdict();
  group.payload[0] = 0xC3;
  EXPECT_EQ(filter.checkPacket(&group, millis(), nullptr), FILTER_ACT_DROP);
  group.payload[0] = 0x55;
  EXPECT_EQ(filter.checkPacket(&group, millis(), nullptr), FILTER_ACT_ALLOW);
  filter.setNocChannelHashEnabled(false);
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

TEST_F(NocFilterTest, SchemaTwoAcceptsGroupAndPacketEntryRelayRules) {
  const auto rules = all({0xE0, 7, 0x36, 1, 1, 1, 0x0B, 1, 0x08,
                          0xE3, 8, 0x37, 8, 2, 1, 0, 0x0B, 1, 0x08});
  ASSERT_EQ(send(rules, Epoch, nullptr, nullptr, 2), Result::Applied);
  auto request = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, 64, 1, 1);
  request.path[0] = 0x08;
  EXPECT_EQ(filter.checkPacket(&request, millis(), nullptr), FILTER_ACT_DROP);
}

TEST_F(NocFilterTest, EntryRelayRejectsMalformedFieldsAndStillRequiresChannelOrType) {
  EXPECT_EQ(send(all({0xE0, 6, 0x36, 1, 1, 1, 0x0B, 0})), Result::Rejected);
  EXPECT_EQ(send(all({0xE0, 10, 0x36, 1, 1, 1, 0x0B, 4, 1, 2, 3, 4})), Result::Rejected);
  EXPECT_EQ(send(all({0xE0, 10, 0x36, 1, 1, 1, 0x0B, 1, 0x08, 0x0B, 1, 0x09})), Result::Rejected);
  EXPECT_EQ(send(all({0xE0, 4, 0x36, 0x0B, 1, 0x08})), Result::Rejected);
  EXPECT_EQ(send(all({0xE3, 4, 0x36, 0x0B, 1, 0x08})), Result::Rejected);
  EXPECT_EQ(send(all({0x13})), Result::Applied);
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
  filter.recordAuthenticatedForwardingSource(&advert, signer.key);
  EXPECT_EQ(filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_DROP);
  filter.clearAuthenticatedForwardingSource();
  memcpy(advert.payload, other.key, sizeof(other.key));
  filter.recordAuthenticatedForwardingSource(&advert, other.key);
  EXPECT_EQ(filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_ALLOW);

  auto relayed = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64, 1, 1);
  memcpy(relayed.payload, signer.key, sizeof(signer.key));
  filter.recordAuthenticatedForwardingSource(&relayed, signer.key);
  EXPECT_EQ(filter.checkPacket(&relayed, millis(), nullptr), FILTER_ACT_ALLOW);
}

TEST_F(NocFilterTest, ThrottlesVerifiedAdvertsPerOriginAndRequestsAsAnAggregate) {
  ASSERT_EQ(send(all({0xE3, 11, 0x31, 8, 2, 0x10, 0, 4, 2, 10, 0, 10, 0})), Result::Applied);
  ASSERT_EQ(send(all({0xE3, 9, 0x32, 8, 2, 0x81, 0, 4, 2, 10, 0}), Epoch + 1), Result::Applied);
  auto advert = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64);
  for (const auto* signerKey : {signer.key, other.key}) {
    memcpy(advert.payload, signerKey, PUB_KEY_SIZE);
    filter.recordAuthenticatedForwardingSource(&advert, signerKey);
    EXPECT_EQ(filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_ALLOW);
    EXPECT_EQ(filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_DROP);
  }
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_ALLOW);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ANON_REQ), FILTER_ACT_DROP);
  g_mock_millis += 10000;
  EXPECT_EQ(filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_ALLOW);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ANON_REQ), FILTER_ACT_ALLOW);
}

TEST_F(NocFilterTest, FeedCannotDropAnAuthenticatedNocPacket) {
  ASSERT_EQ(send(all({0xE3, 5, 0x31, 8, 2, 0x40, 0})), Result::Applied);
  auto packet = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_DATA, 64);
  EXPECT_EQ(filter.checkPacket(&packet, millis(), nullptr), FILTER_ACT_DROP);
  filter.allowAuthenticatedManagementForward(&packet);
  EXPECT_EQ(filter.checkPacket(&packet, millis(), nullptr), FILTER_ACT_ALLOW);

  mesh::GroupChannel channel{};
  uint8_t data[MAX_PACKET_PAYLOAD] = {};
  EXPECT_EQ(filter.checkContent(&packet, PAYLOAD_TYPE_GRP_DATA, channel, data, 64, nullptr), FILTER_ACT_ALLOW);
  filter.clearAuthenticatedForwardingSource();
  filter.clearContentVerdict();
  EXPECT_EQ(filter.checkPacket(&packet, millis(), nullptr), FILTER_ACT_DROP);
}
}  // namespace
