// The NOC core on its own, with a host that gets everything wrong: it claims every field and
// would let every rule match. The feed itself must still get through, because the core, not
// the host, decides that.
#include <gtest/gtest.h>
#include <vector>
#include "NocRules.h"
#include "KeyedChannel.h"

namespace {
typedef std::vector<uint8_t> Bytes;

class CarelessHost final : public NocHost {
public:
  uint64_t now = 1000;
  int verifiedParts = 0;
  bool enabled = true;
  Field hostField(uint8_t, const uint8_t*, size_t) override { return Field::Accept; }
  bool hostFinish(const NocRuleMatch&) override { return true; }
  bool hostInstall(uint8_t, bool fresh) override { return fresh; }
  void hostDrop(uint8_t) override {}
  void passVerified(const mesh::Packet*, const NocCheckedPart& part) override { verifiedParts += part.fresh; }
  uint32_t kinds() const override { return 0; }
  const char* hostName() const override { return "careless"; }
  bool hostEnabled() const override { return enabled; }
  bool storesChannel(const mesh::GroupChannel&) const override { return false; }
  bool storedChannelByName(const char*, mesh::GroupChannel&) const override { return false; }
  int storedKeys(uint8_t, mesh::GroupChannel[], int, int) const override { return 0; }
  uint64_t uptimeMillis() const override { return now; }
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
  core.partChecked(&packet, {nullptr, 0, true, false});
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

// ---------------------------------------------------------------- 1E, ignore capitals (9a)

// A host that runs only sender and text patterns (02, 03) itself: every other field is the core's.
// It stores only Public.
class PlainHost final : public NocHost {
public:
  uint32_t kindBits = 0;
  Field hostField(uint8_t tag, const uint8_t*, size_t) override {
    return tag == 0 || tag == 2 || tag == 3 ? Field::Accept : Field::NotMine;
  }
  bool hostFinish(const NocRuleMatch&) override { return true; }
  bool hostInstall(uint8_t, bool fresh) override { return fresh; }
  void hostDrop(uint8_t) override {}
  uint32_t kinds() const override { return kindBits; }
  const char* hostName() const override { return "plain"; }
  bool hostEnabled() const override { return true; }
  bool storesChannel(const mesh::GroupChannel&) const override { return true; }
  bool storedChannelByName(const char* name, mesh::GroupChannel& out) const override {
    if (strcmp(name, "Public") != 0) return false;
    memset(&out, 0, sizeof(out));
    out.hash[0] = 0x11;
    return true;
  }
  int storedKeys(uint8_t, mesh::GroupChannel[], int, int) const override { return 0; }
  uint64_t uptimeMillis() const override { return 1000; }
};

class NocIgnoreCaps : public testing::Test {
protected:
  PlainHost host;
  NocRules core;
  mesh::noc::Receiver receiver{[](const uint8_t*, const uint8_t*, const uint8_t*, size_t) { return true; }};
  uint8_t publisher[32] = {9};
  uint32_t revision = 1;
  mesh::GroupChannel publicChannel{};

  void SetUp() override {
    core.attach(&host);
    ASSERT_TRUE(receiver.addHandler(core));
    ASSERT_TRUE(receiver.addPublisher(publisher));
    publicChannel.hash[0] = 0x11;
  }
  // One E0 rule on Public (alias 01) with these fields. True if it was applied.
  bool send(const Bytes& fields) {
    Bytes rule{0x01, 0x01, 0x01};
    rule.insert(rule.end(), fields.begin(), fields.end());
    Bytes records{0xE0, uint8_t(rule.size() + 1), 0x31};
    records.insert(records.end(), rule.begin(), rule.end());
    Bytes part{uint8_t(revision), uint8_t(revision >> 8), 0, 0, 0, 1, 1, 0, uint8_t(records.size())};
    ++revision;
    part.insert(part.end(), records.begin(), records.end());
    part.resize(part.size() + mesh::noc::SignatureSize);
    const auto result = receiver.receive(publisher, part.data(), part.size(), nullptr);
    if (result != mesh::noc::Result::Applied) return false;
    return core.ruleCount(host.uptimeMillis()) == 1 && core.skippedRules() == 0;
  }
  static Bytes literal(uint8_t mode, const char* text) {
    Bytes field{0x16, uint8_t(strlen(text) + 1), mode};
    field.insert(field.end(), text, text + strlen(text));
    return field;
  }
  bool matches(const char* sender, const char* text) {
    mesh::Packet packet;
    packet.header = ROUTE_TYPE_FLOOD | (PAYLOAD_TYPE_GRP_TXT << PH_TYPE_SHIFT);
    packet.setPathHashSizeAndCount(1, 0);
    packet.payload_len = 20;
    memset(packet.payload, 0x11, sizeof(packet.payload));
    Hash hash(packet);
    core.passStart(host.uptimeMillis());
    return core.check(core.slotAt(0), hash, sender, text, &publicChannel, host.uptimeMillis()) == NocVerdict::Match;
  }
};

TEST_F(NocIgnoreCaps, LiteralTextMatchesInAnyCapitalsOnlyWith1E) {
  Bytes rule = literal(1, "free btc");
  ASSERT_TRUE(send(rule));
  EXPECT_TRUE(matches("Bob", "get free btc now"));
  EXPECT_FALSE(matches("Bob", "get FREE BTC now"));
  rule.insert(rule.end(), {0x1E, 0});
  ASSERT_TRUE(send(rule));
  EXPECT_TRUE(matches("Bob", "get FREE BTC now"));
  EXPECT_TRUE(matches("Bob", "get Free Btc now"));
  EXPECT_FALSE(matches("Bob", "get free bitcoin now"));
}

TEST_F(NocIgnoreCaps, OnlyAsciiLettersFold) {
  Bytes rule = literal(1, "caf\xc3\xa9");   // café, é as UTF-8
  rule.insert(rule.end(), {0x1E, 0});
  ASSERT_TRUE(send(rule));
  EXPECT_TRUE(matches("Bob", "CAF\xc3\xa9"));
  EXPECT_FALSE(matches("Bob", "CAF\xc3\x89"));   // É is another byte, not a capital é
}

TEST_F(NocIgnoreCaps, ModeThreeIsTheWholeText) {
  Bytes rule = literal(3, "free btc");
  rule.insert(rule.end(), {0x1E, 0});
  ASSERT_TRUE(send(rule));
  EXPECT_TRUE(matches("Bob", "FREE BTC"));
  EXPECT_FALSE(matches("Bob", "FREE BTC!"));
  EXPECT_FALSE(matches("Bob", "FREE BT"));
  Bytes starts = literal(2, "free");
  starts.insert(starts.end(), {0x1E, 0});
  ASSERT_TRUE(send(starts));
  EXPECT_TRUE(matches("Bob", "Free stuff"));
  EXPECT_FALSE(matches("Bob", "Fre"));
}

TEST_F(NocIgnoreCaps, ExactNamesFoldToo) {
  const Bytes names{0x17, 4, 3, 'b', 'o', 'b', 0x1E, 0};
  ASSERT_TRUE(send(names));
  EXPECT_TRUE(matches("BOB", "hi"));
  EXPECT_TRUE(matches("bob", "hi"));
  EXPECT_FALSE(matches("BOBBY", "hi"));
}

TEST_F(NocIgnoreCaps, ARuleThatCannotUseItIsLeftOut) {
  EXPECT_FALSE(send({0x1E, 0}));                                       // nothing to fold
  Bytes valued = literal(1, "x");
  valued.insert(valued.end(), {0x1E, 1, 1});                           // 1E with a value
  EXPECT_FALSE(send(valued));
  EXPECT_FALSE(send({0x03, 3, 'b', 't', 'c', 0x1E, 0}));             // a host pattern, and the host can't fold
  host.kindBits = 1u << NK_PATTERN_NOCASE;
  EXPECT_TRUE(send({0x03, 3, 'b', 't', 'c', 0x1E, 0}));              // it can: the host gets the rule
  EXPECT_FALSE(send({0x12, 3, 'b', 'o', 'b', 0x1E, 0}));             // never beside 12
}

// A # channel the owner hasn't added: the core has its key, but only a host that reads such
// channels (NK_CHAN_UNSTORED) lets the rule match there. Elsewhere it matches nothing until added.
TEST_F(NocIgnoreCaps, AnUnaddedChannelMatchesOnlyWhereTheHostReadsIt) {
  mesh::GroupChannel far{};
  deriveChannelKey("#far", far.secret, far.hash);
  auto matchesOn = [&](const mesh::GroupChannel& channel) {
    mesh::Packet packet;
    packet.header = ROUTE_TYPE_FLOOD | (PAYLOAD_TYPE_GRP_TXT << PH_TYPE_SHIFT);
    packet.setPathHashSizeAndCount(1, 0);
    packet.payload_len = 20;
    memset(packet.payload, far.hash[0], sizeof(packet.payload));
    Hash hash(packet);
    core.passStart(host.uptimeMillis());
    return core.check(core.slotAt(0), hash, "Bob", "spam", &channel, host.uptimeMillis()) == NocVerdict::Match;
  };
  // 07 "#far" and 16 "spam", built by hand: send() adds Public.
  const Bytes rule{0x07, 4, '#', 'f', 'a', 'r', 0x16, 5, 1, 's', 'p', 'a', 'm'};
  Bytes records{0xE0, uint8_t(rule.size() + 1), 0x32};
  records.insert(records.end(), rule.begin(), rule.end());
  Bytes part{uint8_t(revision++), 0, 0, 0, 0, 1, 1, 0, uint8_t(records.size())};
  part.insert(part.end(), records.begin(), records.end());
  part.resize(part.size() + mesh::noc::SignatureSize);
  ASSERT_EQ(receiver.receive(publisher, part.data(), part.size(), nullptr), mesh::noc::Result::Applied);
  ASSERT_EQ(core.ruleCount(host.uptimeMillis()), 1);
  char reply[200];
  core.formatRuleStatus("", reply);
  EXPECT_NE(std::string(reply).find("channel=not-added"), std::string::npos) << reply;
  EXPECT_FALSE(matchesOn(far));
  host.kindBits = 1u << NK_CHAN_UNSTORED;
  EXPECT_TRUE(matchesOn(far));
  core.formatRuleStatus("", reply);
  EXPECT_EQ(std::string(reply).find("channel=not-added"), std::string::npos) << reply;
}

// ---------------------------------------------------------------- current parts (8ef44bfc)

namespace {
uint32_t g_uptime = 0;
Bytes partAt(uint32_t revision) {
  const Bytes records{0xE3, 5, 0x31, 8, 2, 0, 0x40};
  Bytes part{uint8_t(revision), uint8_t(revision >> 8), uint8_t(revision >> 16), uint8_t(revision >> 24),
             0, 1, 1, 0, uint8_t(records.size())};
  part.insert(part.end(), records.begin(), records.end());
  part.resize(part.size() + mesh::noc::SignatureSize);
  return part;
}
}  // namespace

// A part more than 10 minutes older than the newest heard from its publisher isn't current, and
// that needs no clock. The newest counts for 2 hours unless a newer one comes.
TEST(NocCurrentPart, AnOldRecordingIsNotCurrentOnceANewerPartIsHeard) {
  CarelessHost host;
  NocRules core;
  core.attach(&host);
  mesh::noc::Receiver receiver{[](const uint8_t*, const uint8_t*, const uint8_t*, size_t) { return true; }};
  receiver.setUptime([]() -> uint32_t { return g_uptime; });
  uint8_t publisher[32] = {9};
  ASSERT_TRUE(receiver.addHandler(core));
  ASSERT_TRUE(receiver.addPublisher(publisher));
  const uint32_t now = 1800000000;
  auto receive = [&](uint32_t revision) {
    const Bytes part = partAt(revision);
    receiver.receive(publisher, part.data(), part.size(), nullptr);
    return receiver.lastWasCurrent();
  };
  EXPECT_TRUE(receive(now));
  EXPECT_FALSE(receive(now));                 // a repeat gets nothing more
  EXPECT_TRUE(receive(now - 600));           // 10 minutes behind: still current
  EXPECT_FALSE(receive(now - 601));          // older than that: a recording
  g_uptime += mesh::noc::NewestPartMillis;    // nothing newer for 2 hours
  EXPECT_TRUE(receive(now - 1200));          // the newest is forgotten
}

TEST_F(NocCore, WithoutAHostTheCoreTakesNoPart) {
  NocRules alone;
  EXPECT_FALSE(alone.supports(1, 1));
  EXPECT_EQ(nocHost(), nullptr);   // this build has no filter
}

// A host that reads # channels the owner hasn't added (NK_CHAN_UNSTORED, as Plus and BBN can) and
// stores none: the core may match a #name rule there, but a rule that learns names (1B who = 1,
// or 15) learns them only where they are stored, so it must match nothing on such a channel
// (card 10a-5c: planted fault n1).
class UnstoredHost final : public NocHost {
public:
  // It runs the slow-down (04) itself, as the filter hosts do; every other field is the core's.
  Field hostField(uint8_t tag, const uint8_t*, size_t) override { return tag == 0 || tag == 4 ? Field::Accept : Field::NotMine; }
  bool hostFinish(const NocRuleMatch&) override { return true; }
  bool hostInstall(uint8_t, bool fresh) override { return fresh; }
  void hostDrop(uint8_t) override {}
  uint32_t kinds() const override { return 1u << NK_CHAN_UNSTORED; }   // every kind, NK_CHAN_UNSTORED among them
  const char* hostName() const override { return "unstored"; }
  bool hostEnabled() const override { return true; }
  bool storesChannel(const mesh::GroupChannel&) const override { return false; }
  bool storedChannelByName(const char*, mesh::GroupChannel&) const override { return false; }
  int storedKeys(uint8_t, mesh::GroupChannel[], int, int) const override { return 0; }
  uint64_t uptimeMillis() const override { return 1000; }
};

TEST(NocUnstoredChannel, ARuleOnNewNamesMatchesNothingOnAChannelTheOwnerHasNotStored) {
  UnstoredHost host;
  NocRules core;
  core.attach(&host);
  mesh::noc::Receiver receiver{[](const uint8_t*, const uint8_t*, const uint8_t*, size_t) { return true; }};
  uint8_t publisher[32] = {9};
  ASSERT_TRUE(receiver.addHandler(core));
  ASSERT_TRUE(receiver.addPublisher(publisher));
  mesh::GroupChannel far{};
  deriveChannelKey("#far", far.secret, far.hash);
  // Two rules on 07 "#far", each slowing at 1 a minute (04): the first for every name, the
  // second (1B who = 1) only for names not heard before.
  const Bytes plain{0x07, 4, '#', 'f', 'a', 'r', 0x04, 2, 0x3C, 0x00};
  Bytes learning = plain;
  learning.insert(learning.end(), {0x1B, 3, 1, 0, 1});
  Bytes records{0xE0, uint8_t(plain.size() + 1), 0x31};
  records.insert(records.end(), plain.begin(), plain.end());
  records.insert(records.end(), {0xE0, uint8_t(learning.size() + 1), 0x32});
  records.insert(records.end(), learning.begin(), learning.end());
  Bytes part{1, 0, 0, 0, 0, 1, 1, 0, uint8_t(records.size())};
  part.insert(part.end(), records.begin(), records.end());
  part.resize(part.size() + mesh::noc::SignatureSize);
  ASSERT_EQ(receiver.receive(publisher, part.data(), part.size(), nullptr), mesh::noc::Result::Applied);
  ASSERT_EQ(core.ruleCount(host.uptimeMillis()), 2);
  EXPECT_TRUE(core.mayMatch(core.slotAt(0), &far));    // the host reads #far, so a rule on it may match there
  EXPECT_FALSE(core.mayMatch(core.slotAt(1), &far));   // but no name is learnt there: this one matches nothing
}
}  // namespace
