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

TEST_F(NocFilterTest, ReplayedPartDoesNotPassTheForwardingPauseAtTheCaller) {
  // The caller (MyMesh::onGroupDataRecv) grants the pause bypass only for a nonzero verified revision.
  ASSERT_EQ(send(all({0x13}), Epoch), Result::Applied);
  ASSERT_TRUE(filter.setForwardingPaused(true, millis()));
  auto control = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_DATA);
  uint32_t verified = 0;
  ASSERT_EQ(send(all({0x13}), Epoch, &verified), Result::Replay);
  ASSERT_EQ(verified, 0u);
  EXPECT_FALSE(filter.allowsForwardingDuringPause(&control, millis()));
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

TEST_F(NocFilterTest, LaterSchemaVersionAppliesKnownRulesFromTheSamePart) {
  constexpr uint8_t schema = 2;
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
                      0xE3, 8, 0x37, 8, 2, 1, 0, 0x0C, 1, 2}),
                 Epoch + 1), Result::Applied);
  EXPECT_EQ(packet(PAYLOAD_TYPE_REQ), FILTER_ACT_ALLOW);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_DROP);

  // A malformed field later in the same part must preserve every old rule.
  EXPECT_EQ(send(all({0xE2, 1, 0x13, 0xE4, 3, 0x00}), Epoch + 2), Result::Rejected);
  EXPECT_EQ(send(all({0xE2, 1, 0x13, 0xE3, 10, 0x36, 8, 2, 1, 0, 0xFF, 0, 0x14, 1, 0}),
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
  EXPECT_EQ(send(all({0xE3, 13, 0x38, 8, 2, 1, 0, 0x0B, 1, 0xAA, 0x0E, 3, 0, 1, 0xAA}),
                 Epoch + 4), Result::Rejected);
  EXPECT_EQ(send(all({0xE3, 12, 0x38, 8, 2, 1, 0, 0x0B, 2, 0xAA, 0xBB, 0x11, 1, 1}),
                 Epoch + 4), Result::Rejected);
  ASSERT_EQ(send(all({0xE3, 12, 0x38, 8, 2, 1, 0, 0x11, 1, 2, 0x0B, 2, 0xAA, 0xBB}),
                 Epoch + 4), Result::Applied);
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
  EXPECT_EQ(send(all({0xE3, 12, 0x31, 8, 2, 1, 0, 0x0C, 1, 1, 4, 2, 60, 0}), Epoch + 5),
            Result::Rejected);
  EXPECT_EQ(send(all({0xE3, 14, 0x31, 8, 2, 0x10, 0, 0x0C, 1, 1, 4, 2, 60, 0, 0x0A, 0}), Epoch + 5),
            Result::Rejected);
}

TEST_F(NocFilterTest, LeaseEndpointsAndOrderOnlyRenewalKeepCountersAndThrottle) {
  const auto lease = [](uint8_t units) {
    return all({0xE3, 8, 0x31, 8, 2, 1, 0, 0x14, 1, units});
  };
  for (uint8_t units : {0, 0x61}) EXPECT_EQ(send(lease(units)), Result::Rejected);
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
  const auto hits = handler.ruleAt(0)->hits;
  ASSERT_EQ(send(throttle(0x20, 8), Epoch + 3), Result::Applied);
  EXPECT_EQ(handler.ruleAt(0)->hits, hits);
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
#ifdef FILTER_EXT_PEER
  EXPECT_EQ(filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_DROP);
#else
  EXPECT_EQ(filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_ALLOW);
#endif
  EXPECT_EQ(verdict("Alice2"), FILTER_ACT_ALLOW);
  EXPECT_EQ(send(all({0xE0, 10, 0x37, 1, 1, 1, 2, 1, 'A', 0x12, 1, 'A'}), Epoch + 2), Result::Rejected);
  EXPECT_EQ(send(all({0xE3, 13, 0x3A, 8, 2, 0x10, 0, 6, 1, 1, 0x13, 3, 1, 1, 1}), Epoch + 2),
            Result::Rejected);
}

TEST_F(NocFilterTest, FeedForwardLeavesOwnerSpamAndForwardingPauseInForce) {
  ASSERT_NE(filter.addChannel("Public", MESHCORE_PUBLIC_PSK_HEX), nullptr);
  const auto channel = channelFromStore(filter, filter.indexOfChannel("Public"));
  auto group = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 51, 1, 4);
  const char* message = "Join the new mesh at example dot invalid now.";
  group.payload[0] = filter.findChannel("Public")->hash;
  filter.setSpamMode(SPAM_MODE_DROP);
  filter.setSpamThreshold(1);
  filter.spamScorer().score(0, 0x21, 0x11, 3, 51, "Random", 6, "hello", 5);
  g_mock_millis = (SPAM_WARMUP_S + 1) * 1000;
  ASSERT_EQ(send(all({0xE0, 10, 0x36, 1, 1, 1, 0x0B, 1, group.path[0], 0x0C, 1, 1})),
            Result::Applied);
  int drops = 0;
  for (unsigned i = 0; i < 20; ++i) {
    char name[9];
    for (unsigned c = 0; c < 8; ++c) name[c] = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789"[(i * 7 + c * 13) % 34];
    name[8] = 0;
    const auto text = makeGroupText(name, message);
    memcpy(group.payload + 3, &i, sizeof(i));
    if (filter.checkContent(&group, PAYLOAD_TYPE_GRP_TXT, channel, text.data, text.len, nullptr) ==
        FILTER_ACT_DROP) ++drops;
    g_mock_millis += 20000;
  }
  EXPECT_GT(drops, 0);
  EXPECT_EQ(filter.getSpamMode(), SPAM_MODE_DROP);
  EXPECT_EQ(filter.getSpamThreshold(), 1);
  EXPECT_EQ(handler.ruleAt(0)->hits, 20u);
  filter.setSpamMode(SPAM_MODE_OFF);
  const auto text = makeGroupText("Random", message);
  ASSERT_TRUE(filter.setForwardingPaused(true, millis()));
  EXPECT_EQ(filter.checkContent(&group, PAYLOAD_TYPE_GRP_TXT, channel, text.data, text.len, nullptr),
            FILTER_ACT_ALLOW);
  EXPECT_FALSE(filter.allowsForwardingDuringPause(&group, millis()));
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
  filter.allowAuthenticatedManagementForward(&packet);
  EXPECT_EQ(filter.checkPacket(&packet, millis(), nullptr), FILTER_ACT_ALLOW);

  mesh::GroupChannel channel{};
  uint8_t data[MAX_PACKET_PAYLOAD] = {};
  EXPECT_EQ(filter.checkContent(&packet, PAYLOAD_TYPE_GRP_DATA, channel, data, 64, nullptr), FILTER_ACT_ALLOW);
  filter.clearAuthenticatedForwardingSource();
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

TEST_F(NocFilterTest, InvalidAdditiveFieldsRejectWholePart) {
  EXPECT_EQ(send(all({0x13, 0xE0, 8, 0x31, 1, 1, 1, 0x16, 2, 3, 'a'})), Result::Rejected);
  EXPECT_EQ(send(all({0x13, 0xE0, 8, 0x31, 1, 1, 1, 0x17, 2, 2, 'a'})), Result::Rejected);
  EXPECT_EQ(send(all({0x13, 0xE0, 8, 0x31, 1, 1, 1, 0x18, 2, 2, 1})), Result::Rejected);
  EXPECT_EQ(send(all({0x13, 0xE0, 9, 0x31, 1, 1, 1, 0x15, 0, 0x0C, 1, 1})), Result::Rejected);
  EXPECT_EQ(packet(PAYLOAD_TYPE_ADVERT), FILTER_ACT_ALLOW);
}

TEST_F(NocFilterTest, ExactNameListFollowsExactNameRulesForControlBytesAndUtf8) {
  // One two-byte name inside tag 17, on an alias rule.
  const auto withName = [](uint8_t first, uint8_t second) {
    return all({0xE0, 9, 0x31, 1, 1, 1, 0x17, 3, 2, first, second});
  };
  for (const uint8_t bad : {uint8_t(0x09), uint8_t(0x0A), uint8_t(0x1F), uint8_t(0x7F)}) {
    EXPECT_EQ(send(withName('a', bad), Epoch, nullptr, nullptr, 1, nullptr, 0, 2), Result::Rejected) << int(bad);
  }
  // Truncated and stray UTF-8 bytes.
  EXPECT_EQ(send(withName(0xC3, 'a'), Epoch, nullptr, nullptr, 1, nullptr, 0, 2), Result::Rejected);
  EXPECT_EQ(send(withName('a', 0xFF), Epoch, nullptr, nullptr, 1, nullptr, 0, 2), Result::Rejected);
  EXPECT_EQ(send(withName(0x80, 'a'), Epoch, nullptr, nullptr, 1, nullptr, 0, 2), Result::Rejected);
  // A valid two-byte UTF-8 character and plain ASCII still apply.
  EXPECT_EQ(send(withName(0xC3, 0xAB), Epoch, nullptr, nullptr, 1, nullptr, 0, 2), Result::Applied);
  EXPECT_EQ(send(withName('A', 'l'), Epoch + 1, nullptr, nullptr, 1, nullptr, 0, 2), Result::Applied);
}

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
  EXPECT_EQ(handler.ruleAt(0)->hits, 0u);
  filter.setSpamMode(1);
  EXPECT_EQ(verdict("Known"), FILTER_ACT_ALLOW);
  EXPECT_EQ(handler.ruleAt(0)->hits, 0u);
  g_mock_millis += (SPAM_WARMUP_S + 1) * 1000;
  EXPECT_EQ(verdict("Known"), FILTER_ACT_ALLOW);
  ASSERT_EQ(send(rule, Epoch + 1), Result::Applied);
  EXPECT_EQ(verdict("Known"), FILTER_ACT_ALLOW);
  EXPECT_EQ(handler.ruleAt(0)->hits, 0u);
  EXPECT_EQ(verdict("New name"), FILTER_ACT_ALLOW);
  EXPECT_EQ(handler.ruleAt(0)->hits, 1u);
  char reply[CLI_REPLY_BUFFER_MAX];
  handler.formatRuleStatus("", reply);
  EXPECT_NE(strstr(reply, "shadow=1"), nullptr);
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

}  // namespace
