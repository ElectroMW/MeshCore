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

// ---------------------------------------------------------------- alias keys (10a-A1)

// A host that stores only the aliases in `stored` (bit n for alias n+1), each under a key of its own,
// 0x55 all through, so a stored key is told from the built-in one.
class AliasHost final : public NocHost {
public:
  uint32_t kindBits = 1u << NK_CHAN_UNSTORED;
  unsigned stored = 0;
  static constexpr const char* Names[] = {"Public", "#test", "#wardriving", "#ping", "#bot", "#testing", "#weather"};
  Field hostField(uint8_t tag, const uint8_t*, size_t) override { return tag == 0 || tag == 0x0C ? Field::Accept : Field::NotMine; }   // 0C, the action, is the host's
  bool hostFinish(const NocRuleMatch&) override { return true; }
  bool hostInstall(uint8_t, bool fresh) override { return fresh; }
  void hostDrop(uint8_t) override {}
  uint32_t kinds() const override { return kindBits; }
  const char* hostName() const override { return "alias"; }
  bool hostEnabled() const override { return true; }
  bool storesChannel(const mesh::GroupChannel&) const override { return false; }
  bool storedChannelByName(const char* name, mesh::GroupChannel& out) const override {
    for (size_t i = 0; i < 7; ++i) {
      if (strcmp(name, Names[i]) != 0 || !(stored >> i & 1)) continue;
      memset(&out, 0, sizeof(out));
      memset(out.secret, 0x55, 16);
      out.hash[0] = 0x77;
      return true;
    }
    return false;
  }
  int storedKeys(uint8_t, mesh::GroupChannel[], int, int) const override { return 0; }
  uint64_t uptimeMillis() const override { return 1000; }
};
constexpr const char* AliasHost::Names[];

class NocAliasKeys : public testing::Test {
protected:
  AliasHost host;
  NocRules core;
  mesh::noc::Receiver receiver{[](const uint8_t*, const uint8_t*, const uint8_t*, size_t) { return true; }};
  uint8_t publisher[32] = {9};
  uint32_t revision = 1;

  void SetUp() override {
    core.attach(&host);
    ASSERT_TRUE(receiver.addHandler(core));
    ASSERT_TRUE(receiver.addPublisher(publisher));
  }
  // Rules, each [id, fields...]: every one an E0 group text rule.
  bool send(const std::vector<Bytes>& rules) {
    Bytes records;
    uint8_t id = 0x31;
    for (const Bytes& rule : rules) {
      records.push_back(0xE0);
      records.push_back(uint8_t(rule.size() + 1));
      records.push_back(id++);
      records.insert(records.end(), rule.begin(), rule.end());
    }
    Bytes part{uint8_t(revision++), 0, 0, 0, 0, 1, 1, 0, uint8_t(records.size())};
    part.insert(part.end(), records.begin(), records.end());
    part.resize(part.size() + mesh::noc::SignatureSize);
    return receiver.receive(publisher, part.data(), part.size(), nullptr) == mesh::noc::Result::Applied &&
           core.ruleCount(host.uptimeMillis()) == int(rules.size()) && core.skippedRules() == 0;
  }
  static Bytes block(Bytes aliases) {
    Bytes rule{0x01, uint8_t(aliases.size())};
    rule.insert(rule.end(), aliases.begin(), aliases.end());
    rule.insert(rule.end(), {0x16, 5, 1, 's', 'p', 'a', 'm', 0x0D, 1, 2});
    return rule;
  }
  static Bytes letThrough(Bytes aliases) {   // sender bob, ahead of the block
    Bytes rule{0x01, uint8_t(aliases.size())};
    rule.insert(rule.end(), aliases.begin(), aliases.end());
    rule.insert(rule.end(), {0x17, 4, 3, 'b', 'o', 'b', 0x0C, 1, 1, 0x0D, 1, 1});
    return rule;
  }
  // Known answers, worked out with a real SHA-256 (the native build's is a stand-in): each alias's
  // key as hex, and its on-air tag.
  struct Known { const char* name; const char* hex; uint8_t tag; };
  static const Known* known(const char* name) {
    static const Known table[] = {
    {"Public", "8b3387e9c5cdea6ac9e5edbaa115cd72", 0x11},
    {"#test", "9cd8fcf22a47333b591d96a2b848b73f", 0xd9},
    {"#wardriving", "e3c26491e9cd321e3a6be50d57d54acf", 0x81},
    {"#ping", "3cae16fd067ba9c32a98be22e9b98525", 0x28},
    {"#bot", "eb50a1bcb3e4e5d7bf69a57c9dada211", 0xca},
    {"#testing", "cde5e82cf515647dcb547a79a4f065d1", 0x59},
    {"#weather", "88f502554fee92a1625cfb311546e7cb", 0x03},
    };
    for (const Known& row : table) if (strcmp(row.name, name) == 0) return &row;
    return nullptr;
  }
  static mesh::GroupChannel keyOf(const char* name) {
    mesh::GroupChannel channel{};
    const Known* row = known(name);
    for (int i = 0; row && i < 16; ++i) {
      unsigned v;
      sscanf(row->hex + 2 * i, "%02x", &v);
      channel.secret[i] = uint8_t(v);
    }
    channel.hash[0] = row ? row->tag : 0;
    return channel;
  }
  // The verdict of the rule at `index` on a message from `sender` on `channel`.
  NocVerdict verdict(int index, const mesh::GroupChannel& channel, const char* sender, const char* text = "spam") {
    mesh::Packet packet;
    packet.header = ROUTE_TYPE_FLOOD | (PAYLOAD_TYPE_GRP_TXT << PH_TYPE_SHIFT);
    packet.setPathHashSizeAndCount(1, 0);
    packet.payload_len = 20;
    memset(packet.payload, channel.hash[0], sizeof(packet.payload));
    Hash hash(packet);
    const uint8_t slot = core.slotAt(index);
    if (!core.mayMatch(slot, &channel)) return NocVerdict::Pass;
    return core.check(slot, hash, sender, text, &channel, host.uptimeMillis());
  }
  // The whole pass over every rule, the way the host runs it: the first Match drops.
  bool dropped(const mesh::GroupChannel& channel, const char* sender) {
    core.passStart(host.uptimeMillis());
    for (int i = 0; i < core.ruleCount(host.uptimeMillis()); ++i) {
      const NocVerdict v = verdict(i, channel, sender);
      if (v == NocVerdict::Match) return true;
    }
    return false;
  }
};

// Every alias has its key and tag in the table, the same as the owner would store them, and the
// seven tags all differ (so the one key `unstoredChannel()` can give for a tag is the right one).
TEST_F(NocAliasKeys, EveryAliasKeyIsTheOneItsNameGives) {
  uint8_t seen[256] = {};
  for (uint8_t n = 1; n <= 7; ++n) {
    NocRules fresh;
    fresh.attach(&host);
    mesh::noc::Receiver rx{[](const uint8_t*, const uint8_t*, const uint8_t*, size_t) { return true; }};
    ASSERT_TRUE(rx.addHandler(fresh));
    ASSERT_TRUE(rx.addPublisher(publisher));
    const Bytes rule = block({n});
    Bytes records{0xE0, uint8_t(rule.size() + 1), 0x31};
    records.insert(records.end(), rule.begin(), rule.end());
    Bytes part{1, 0, 0, 0, 0, 1, 1, 0, uint8_t(records.size())};
    part.insert(part.end(), records.begin(), records.end());
    part.resize(part.size() + mesh::noc::SignatureSize);
    ASSERT_EQ(rx.receive(publisher, part.data(), part.size(), nullptr), mesh::noc::Result::Applied);
    const mesh::GroupChannel want = keyOf(AliasHost::Names[n - 1]);
    mesh::GroupChannel got{};
    if (n == 1) EXPECT_STREQ(known("Public")->hex, MESHCORE_PUBLIC_PSK_HEX);
    ASSERT_TRUE(fresh.unstoredChannel(0, want.hash[0], got)) << AliasHost::Names[n - 1];
    EXPECT_EQ(memcmp(got.secret, want.secret, sizeof(got.secret)), 0) << AliasHost::Names[n - 1];
    EXPECT_EQ(got.hash[0], want.hash[0]);
    EXPECT_FALSE(fresh.unstoredChannel(0, uint8_t(want.hash[0] + 1), got));   // another tag: no key
    EXPECT_EQ(seen[want.hash[0]]++, 0) << "two aliases share a tag";
  }
}

// One rule naming several aliases gives each one's key for its own tag.
TEST_F(NocAliasKeys, ARuleNamingSeveralAliasesGivesEachKeyForItsTag) {
  ASSERT_TRUE(send({block({1, 4, 7})}));
  for (const char* name : {"Public", "#ping", "#weather"}) {
    const mesh::GroupChannel want = keyOf(name);
    mesh::GroupChannel got{};
    ASSERT_TRUE(core.unstoredChannel(0, want.hash[0], got)) << name;
    EXPECT_EQ(memcmp(got.secret, want.secret, sizeof(got.secret)), 0) << name;
  }
  mesh::GroupChannel got{};
  EXPECT_FALSE(core.unstoredChannel(0, keyOf("#test").hash[0], got));   // not named by the rule
}

// Check 1: Public deleted, a block on Public and a let-through for bob: others are dropped, bob
// is forwarded. The same on #ping.
TEST_F(NocAliasKeys, WithPublicUnstoredABlockDropsOthersAndALetThroughSparesBob) {
  ASSERT_TRUE(send({letThrough({1}), block({1})}));
  const mesh::GroupChannel pub = keyOf("Public");
  EXPECT_TRUE(dropped(pub, "alice"));
  EXPECT_FALSE(dropped(pub, "bob"));
}

TEST_F(NocAliasKeys, TheSameOnAHashtagAlias) {
  ASSERT_TRUE(send({letThrough({4}), block({4})}));
  const mesh::GroupChannel ping = keyOf("#ping");
  EXPECT_TRUE(dropped(ping, "alice"));
  EXPECT_FALSE(dropped(ping, "bob"));
  EXPECT_FALSE(dropped(keyOf("Public"), "alice"));   // another channel: the rule isn't about it
}

// Check 3: a host that doesn't read unstored channels (Minimal) matches nothing, as today.
TEST_F(NocAliasKeys, WithoutTheKindNothingIsReadAndTheRuleLacksItsChannel) {
  host.kindBits = 0;
  EXPECT_FALSE(send({letThrough({1}), block({1})}));   // the let-through refuses its part (10a-F6)
  EXPECT_EQ(core.ruleCount(host.uptimeMillis()), 0);
  ASSERT_TRUE(send({block({1})}));
  mesh::GroupChannel got{};
  EXPECT_FALSE(core.unstoredChannel(0, keyOf("Public").hash[0], got));
  EXPECT_FALSE(dropped(keyOf("Public"), "alice"));
  char reply[200];
  core.formatRuleStatus("", reply);
  EXPECT_NE(std::string(reply).find("channel=not-added"), std::string::npos) << reply;
}

// Card 10a-F6: a let-through on a channel the build can't read refuses its part. Without the kind
// (Minimal) that is every alias and name the owner hasn't stored; with it (Plus and BBN Brew), only
// a name without #. Every alias a rule names counts. A stored channel is read on both.
TEST_F(NocAliasKeys, ALetThroughOnAChannelTheBuildCantReadRefusesItsPart) {
  const auto named = [](const char* name) {
    Bytes rule{0x07, uint8_t(strlen(name))};
    rule.insert(rule.end(), name, name + strlen(name));
    rule.insert(rule.end(), {0x17, 4, 3, 'b', 'o', 'b', 0x0C, 1, 1});
    return rule;
  };
  for (const uint32_t kinds : {uint32_t(0), uint32_t(1u << NK_CHAN_UNSTORED)}) {
    host.kindBits = kinds;
    const bool reads = kinds != 0;
    host.stored = 0;
    EXPECT_EQ(send({letThrough({1})}), reads) << kinds;
    EXPECT_EQ(send({letThrough({4})}), reads) << kinds;
    EXPECT_EQ(send({named("#far")}), reads) << kinds;
    EXPECT_FALSE(send({named("Local")})) << kinds;
    EXPECT_TRUE(send({block({1})})) << kinds;          // a block is kept on every build
    host.stored = 1;                                    // Public stored: read on both
    EXPECT_TRUE(send({letThrough({1})})) << kinds;
    EXPECT_EQ(send({letThrough({1, 4})}), reads) << kinds;   // #ping still unstored
    host.stored = 1 | 1u << 3;
    EXPECT_TRUE(send({letThrough({1, 4})})) << kinds;
  }
}

// A live let-through whose stored alias the owner removes is unread where the build can't read the
// alias unadded (Minimal), so the host ends its part; with the kind it is still read. A block isn't.
TEST_F(NocAliasKeys, ALetThroughLosesItsChannelOnlyWhereTheBuildCantReadIt) {
  for (const uint32_t kinds : {uint32_t(0), uint32_t(1u << NK_CHAN_UNSTORED)}) {
    host.kindBits = kinds;
    host.stored = 1;
    ASSERT_TRUE(send({letThrough({1}), block({1})})) << kinds;
    const uint8_t first = core.slotAt(0), second = core.slotAt(1);
    EXPECT_FALSE(core.letThroughUnread(first) || core.letThroughUnread(second)) << kinds;
    host.stored = 0;
    EXPECT_EQ(core.letThroughUnread(first) || core.letThroughUnread(second), kinds == 0) << kinds;
    EXPECT_FALSE(core.letThroughUnread(first) && core.letThroughUnread(second)) << kinds;   // the block isn't
  }
}

// Check 4: with Public stored, the stored key is the one that counts, and no key is given.
TEST_F(NocAliasKeys, AStoredChannelWinsOverTheBuiltInKey) {
  host.stored = 1;   // Public, under 0x55
  ASSERT_TRUE(send({block({1})}));
  mesh::GroupChannel got{};
  EXPECT_FALSE(core.unstoredChannel(0, keyOf("Public").hash[0], got));
  mesh::GroupChannel stored{};
  memset(stored.secret, 0x55, 16);
  stored.hash[0] = 0x77;
  EXPECT_TRUE(dropped(stored, "alice"));                    // read with the stored key: matches
  EXPECT_FALSE(dropped(keyOf("Public"), "alice"));          // the built-in key is not used
  char reply[200];
  core.formatRuleStatus("", reply);
  EXPECT_EQ(std::string(reply).find("channel=not-added"), std::string::npos) << reply;
}

// Check 5: where the key is known, `noc rules` doesn't say not-added.
TEST_F(NocAliasKeys, TheRuleListNoLongerSaysNotAddedWhereTheKeyIsKnown) {
  ASSERT_TRUE(send({block({1})}));
  char reply[200];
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

// ---------------------------------------------------------------- the feed time floor (10a-9)

// Clock option C: with the clock unset, a part is judged by the highest revision heard from its
// publisher since boot, in RAM only. Limits (a) to (d) of design 10a section 7.3.
namespace {
uint32_t g_floorUptime = 0;                     // milliseconds
uint32_t g_floorClock = 0;                      // the repeater's clock, UTC seconds
constexpr uint32_t Built = 1800000000;          // the build time: earlier counts as unset
constexpr uint32_t Unset = 1715770351;          // what a board without a clock chip starts at
constexpr uint32_t Hour = 3600;

// Runs the packet types (08) and let-through (0C) itself, and leaves leases (14, 18) to the core.
class FloorHost final : public NocHost {
public:
  Field hostField(uint8_t tag, const uint8_t*, size_t) override {
    return tag == 0 || tag == 8 || tag == 0x0C ? Field::Accept : Field::NotMine;
  }
  bool hostFinish(const NocRuleMatch&) override { return true; }
  bool hostInstall(uint8_t, bool fresh) override { return fresh; }
  void hostDrop(uint8_t) override {}
  uint32_t kinds() const override { return 0; }
  const char* hostName() const override { return "floor"; }
  bool hostEnabled() const override { return true; }
  bool storesChannel(const mesh::GroupChannel&) const override { return false; }
  bool storedChannelByName(const char*, mesh::GroupChannel&) const override { return false; }
  int storedKeys(uint8_t, mesh::GroupChannel[], int, int) const override { return 0; }
  uint64_t uptimeMillis() const override { return g_floorUptime; }
};

// Packet rules on adverts. A block with the default lease (1 hour), one with 24 hours (14 = 60),
// one that renews on drops (18) up to 24 hours, a let-through (0C = 1), and a clear (E2).
Bytes blockRule(uint8_t id) { return {0xE3, 5, id, 8, 2, 0x10, 0}; }
Bytes longRule(uint8_t id) { return {0xE3, 8, id, 8, 2, 0x10, 0, 0x14, 1, 0x60}; }
Bytes shortRule(uint8_t id) { return {0xE3, 8, id, 8, 2, 0x10, 0, 0x14, 1, 1}; }
Bytes renewingRule(uint8_t id) { return {0xE3, 9, id, 8, 2, 0x10, 0, 0x18, 2, 1, 0x60}; }
Bytes letThroughRule(uint8_t id) { return {0xE3, 8, id, 8, 2, 0x10, 0, 0x0C, 1, 1}; }
Bytes clearRule(uint8_t id) { return {0xE2, 1, id}; }
Bytes operator+(Bytes a, const Bytes& b) { a.insert(a.end(), b.begin(), b.end()); return a; }
}  // namespace

class NocFeedFloor : public testing::Test {
protected:
  FloorHost host;
  NocRules core;
  mesh::noc::Receiver receiver{[](const uint8_t*, const uint8_t*, const uint8_t*, size_t) { return true; }};
  uint8_t publisher[32] = {9};
  const uint32_t real = Built + 30 * 86400;   // the hub's time

  void SetUp() override {
    g_floorUptime = 1000;
    g_floorClock = Unset;
    core.attach(&host);
    ASSERT_TRUE(receiver.addHandler(core));
    ASSERT_TRUE(receiver.addPublisher(publisher));
    receiver.setUptime([]() -> uint32_t { return g_floorUptime; });
    receiver.setClock([](void*) -> uint32_t { return g_floorClock; }, nullptr, Built);
    receiver.setClockCheck(true);
    receiver.setFeedFloor(true);
  }
  // One part for everyone. `index` is the header byte: part number high, count minus one low.
  mesh::noc::Result send(uint32_t revision, const Bytes& records = blockRule(0x31), uint8_t index = 0) {
    Bytes part{uint8_t(revision), uint8_t(revision >> 8), uint8_t(revision >> 16), uint8_t(revision >> 24),
               index, 1, 1, 0, uint8_t(records.size())};
    part.insert(part.end(), records.begin(), records.end());
    part.resize(part.size() + mesh::noc::SignatureSize);
    return receiver.receive(publisher, part.data(), part.size(), nullptr);
  }
  int rules() { return core.ruleCount(g_floorUptime); }
  void pass(uint32_t seconds) { g_floorUptime += seconds * 1000; }
};

using mesh::noc::Result;

// Check 1: a verified part at or above build time - 2 h applies, each rule for 1200 s at most.
TEST_F(NocFeedFloor, APartFromAfterTheBuildAppliesForTwentyMinutesAtMost) {
  EXPECT_TRUE(receiver.provisional());
  EXPECT_EQ(mesh::noc::ProvisionalLeaseSeconds, 1200u);
  EXPECT_EQ(send(Built - 2 * Hour - 1, longRule(0x31)), Result::TooOld);
  EXPECT_EQ(rules(), 0);
  EXPECT_EQ(send(Built - 2 * Hour, longRule(0x31)), Result::Applied);
  EXPECT_EQ(rules(), 1);
  pass(1199);
  EXPECT_EQ(rules(), 1);
  pass(1);
  EXPECT_EQ(rules(), 0);
  // A shorter lease than that keeps its own length.
  EXPECT_EQ(send(Built - 2 * Hour + 1, shortRule(0x32)), Result::Applied);
  pass(899);
  EXPECT_EQ(rules(), 1);
  pass(1);
  EXPECT_EQ(rules(), 0);
}

// Check 1: field 18 doesn't renew a lease taken under the floor.
TEST_F(NocFeedFloor, DropsDoNotRenewALeaseTakenUnderTheFloor) {
  ASSERT_EQ(send(real, renewingRule(0x31)), Result::Applied);
  ASSERT_EQ(rules(), 1);
  for (int i = 0; i < 4; ++i) {
    pass(299);
    core.applied(core.slotAt(0), NocRules::Dropped, g_floorUptime);
  }
  EXPECT_EQ(rules(), 1);   // 1196 s
  pass(4);
  EXPECT_EQ(rules(), 0);   // 1200 s, however many drops
  // With the clock set, the same rule renews as before.
  g_floorClock = real;
  ASSERT_EQ(send(real, renewingRule(0x31)), Result::Applied);
  pass(3000);
  core.applied(core.slotAt(0), NocRules::Dropped, g_floorUptime);   // to 3900 s
  pass(799);
  EXPECT_EQ(rules(), 1);
}

// Check 2 (and the lead's test 1): a part with a let-through is refused whole, with today's reason.
TEST_F(NocFeedFloor, APartWithALetThroughIsRefusedWhole) {
  EXPECT_EQ(send(real, blockRule(0x31) + letThroughRule(0x32)), Result::Rejected);
  EXPECT_EQ(rules(), 0);   // neither the block nor the let-through
  EXPECT_EQ(send(real + 1, letThroughRule(0x32)), Result::Rejected);
  EXPECT_EQ(rules(), 0);
  // A part of blocks only applies, and once the clock is set the let-through does too.
  EXPECT_EQ(send(real + 2, blockRule(0x31)), Result::Applied);
  EXPECT_EQ(rules(), 1);
  g_floorClock = real + 3;
  EXPECT_EQ(send(real + 3, blockRule(0x31) + letThroughRule(0x32)), Result::Applied);
  EXPECT_EQ(rules(), 2);
}

// Check 3: the floor rises by at most the uptime since its last rise + 10 min. A part further
// ahead is too new and leaves the floor alone. Older than the floor is too old.
TEST_F(NocFeedFloor, TheFloorRisesNoFasterThanUptime) {
  ASSERT_EQ(send(real), Result::Applied);
  EXPECT_EQ(send(real + 601), Result::TooNew);
  EXPECT_EQ(send(UINT32_MAX), Result::TooNew);
  EXPECT_EQ(send(real + 600), Result::Applied);   // the floor is now real + 600
  pass(900);
  EXPECT_EQ(send(real + 600 + 900 + 601), Result::TooNew);
  EXPECT_EQ(send(real + 600 + 900 + 600), Result::Applied);
  // A recording from before the floor no longer applies: the first genuine part ends them.
  EXPECT_EQ(send(real + 2000), Result::TooOld);
  EXPECT_EQ(send(real), Result::TooOld);
  // A run of recordings advances at most uptime + 10 minutes a step.
  uint32_t floor = real + 2100;
  for (int i = 0; i < 10; ++i) {
    pass(60);
    floor += 60 + 600;
    EXPECT_EQ(send(floor), Result::Applied);
  }
  pass(60);
  EXPECT_EQ(send(floor + 60 + 601), Result::TooNew);   // agrees with no candidate
}

// Two parts that agree win (Sam, 31 Dec): a part refused as too new is the publisher's candidate,
// and a later one as far past it as the uptime between them (within 10 minutes) moves the floor.

// The lead's test 1: an old recording first, then two genuine parts 15 minutes apart.
TEST_F(NocFeedFloor, TwoGenuinePartsThatAgreeMoveAFloorStuckAtAnOldRecording) {
  const uint32_t old = real - 86400;
  ASSERT_EQ(send(old), Result::Applied);              // the floor is a day behind
  EXPECT_EQ(send(real), Result::TooNew);              // the candidate
  pass(900);
  EXPECT_EQ(send(real + 900, longRule(0x32)), Result::Applied);
  // The usual limits from there: a 20 minute lease, and older parts are refused.
  EXPECT_EQ(send(real + 900, longRule(0x32)), Result::Replay);
  EXPECT_EQ(send(real), Result::TooOld);
  EXPECT_EQ(send(old), Result::TooOld);
  EXPECT_EQ(send(real + 900 + 601), Result::TooNew);
  EXPECT_EQ(rules(), 2);                              // 0x31 from the old recording, until 1200 s
  pass(1199);
  EXPECT_EQ(rules(), 1);                              // 0x32, at most 1200 s from when it came
  pass(1);
  EXPECT_EQ(rules(), 0);
  EXPECT_EQ(send(real + 2100, letThroughRule(0x33)), Result::Rejected);
}

// The lead's test 2: one far-future part, then a genuine one. Neither moves the floor to the future.
TEST_F(NocFeedFloor, OneFarFuturePartNeverMovesTheFloorAlone) {
  ASSERT_EQ(send(real), Result::Applied);
  const uint32_t future = real + 30 * 86400;
  EXPECT_EQ(send(future), Result::TooNew);
  pass(900);
  EXPECT_EQ(send(real + 900), Result::Applied);       // within uptime + 10 minutes, as usual
  pass(60);
  EXPECT_EQ(send(future + 1), Result::TooNew);        // the candidate, then this, don't agree
  EXPECT_EQ(send(real + 960), Result::Applied);       // the floor is still the genuine one
}

// The lead's test 3: two parts whose gap is more than 10 minutes off the uptime between them.
TEST_F(NocFeedFloor, PartsWhoseGapDoesNotMatchTheUptimeDoNotJump) {
  ASSERT_EQ(send(real - 86400), Result::Applied);
  EXPECT_EQ(send(real), Result::TooNew);
  pass(900);
  EXPECT_EQ(send(real + 900 + 601), Result::TooNew);  // 601 s off
  pass(900);
  EXPECT_EQ(send(real + 1800), Result::TooNew);       // against the newer candidate: 601 s off the other way
  EXPECT_EQ(send(real - 86400 + 1), Result::Applied); // the floor hasn't moved
}

// The lead's test 4: setting the clock drops the candidate.
TEST_F(NocFeedFloor, SettingTheClockDropsTheCandidate) {
  ASSERT_EQ(send(real - 86400), Result::Applied);
  EXPECT_EQ(send(real), Result::TooNew);
  g_floorClock = real;
  EXPECT_EQ(send(real - 86400 + 2), Result::TooOld);  // strict, and the floor and candidate are gone
  g_floorClock = Unset;
  ASSERT_EQ(send(real - 86400 + 3), Result::Applied); // a fresh floor
  pass(900);
  EXPECT_EQ(send(real + 900), Result::TooNew);        // would have agreed with the dropped candidate
}

// Check 3: a refused far-future revision leaves the floor where it was.
TEST_F(NocFeedFloor, AFarFutureRevisionLeavesTheFloorAlone) {
  ASSERT_EQ(send(real), Result::Applied);
  pass(60);
  EXPECT_EQ(send(real + 30 * 86400), Result::TooNew);
  EXPECT_EQ(send(real + 60), Result::Applied);   // still judged from real, not the future
  EXPECT_EQ(send(real + 60 + 601), Result::TooNew);
}

// Check 4: the floor is forgotten 2 h after its last rise, and so is a revision applied under it,
// so that a poisoned future one stops the feed for 2 h at most.
TEST_F(NocFeedFloor, TheFloorIsForgottenTwoHoursAfterItsLastRise) {
  const uint32_t poisoned = real + 86400;
  ASSERT_EQ(send(poisoned), Result::Applied);   // the first part after a restart sets the floor
  EXPECT_EQ(send(real), Result::TooOld);
  pass(2 * Hour - 1);
  EXPECT_EQ(send(real), Result::TooOld);
  pass(1);
  EXPECT_EQ(send(real), Result::Applied);       // not a replay either
  EXPECT_EQ(send(real + 1), Result::Applied);
  // A repeat doesn't count as a rise.
  pass(2 * Hour - 1);
  EXPECT_EQ(send(real + 1), Result::Replay);
  pass(1);
  EXPECT_EQ(send(real - 100), Result::Applied);
}

// Check 4: once the clock is set the floor is gone, and the strict check is back.
TEST_F(NocFeedFloor, SettingTheClockBringsTheStrictCheckBack) {
  ASSERT_EQ(send(real), Result::Applied);
  g_floorClock = real + 3 * Hour;              // `time`
  EXPECT_FALSE(receiver.provisional());
  EXPECT_EQ(send(real + 1), Result::TooOld);   // above the floor, but more than 2 h old
  EXPECT_EQ(send(real + 3 * Hour + 601), Result::TooNew);
  EXPECT_EQ(send(real + 3 * Hour), Result::Applied);
  ASSERT_EQ(rules(), 1);
  pass(1200);
  EXPECT_EQ(rules(), 1);                       // a full lease again: one hour
  pass(2400);
  EXPECT_EQ(rules(), 0);
  // The clock lost again: the floor starts afresh, above the held revision.
  g_floorClock = Unset;
  EXPECT_TRUE(receiver.provisional());
  EXPECT_EQ(send(real + 3 * Hour - 1), Result::Replay);
  EXPECT_EQ(send(real + 3 * Hour + 1), Result::Applied);
}

// Check 5: strict keeps option A; off is unchanged.
TEST_F(NocFeedFloor, StrictAppliesNothingWhileTheClockIsUnsetAndOffAppliesEverything) {
  receiver.setFeedFloor(false);
  EXPECT_FALSE(receiver.provisional());
  EXPECT_EQ(send(real), Result::ClockUnset);
  EXPECT_EQ(rules(), 0);
  receiver.setFeedFloor(true);
  EXPECT_EQ(send(real), Result::Applied);
  receiver.setClockCheck(false);
  EXPECT_FALSE(receiver.provisional());
  EXPECT_EQ(send(real + 1, longRule(0x32)), Result::Applied);
  pass(3600);
  EXPECT_EQ(rules(), 1);   // the 24 hour lease, whole: nothing provisional with the check off
}

// A receiver with no clock at all stays strict.
TEST(NocFeedFloorNoClock, AReceiverWithoutAClockStaysStrict) {
  mesh::noc::Receiver receiver{[](const uint8_t*, const uint8_t*, const uint8_t*, size_t) { return true; }};
  receiver.setClockCheck(true);
  receiver.setFeedFloor(true);
  EXPECT_FALSE(receiver.provisional());
}

// The lead's test 2: a part holding only a clear of a rule applied under the floor applies. The
// rule is gone, and the floor and the other rule's lease are as they were.
TEST_F(NocFeedFloor, AClearUnderTheFloorEndsItsRuleAndChangesNothingElse) {
  ASSERT_EQ(send(real, blockRule(0x31) + longRule(0x32), 0x01), Result::Applied);   // part 1 of 2
  ASSERT_EQ(rules(), 2);
  pass(60);
  EXPECT_EQ(send(real, clearRule(0x31), 0x11), Result::Applied);                     // part 2 of 2
  EXPECT_EQ(rules(), 1);
  // The floor is still real, 60 s after its last rise.
  EXPECT_EQ(send(real - 1), Result::TooOld);
  EXPECT_EQ(send(real + 60 + 601), Result::TooNew);
  // The other rule keeps its 1200 s lease from when it came.
  pass(1139);
  EXPECT_EQ(rules(), 1);
  pass(1);
  EXPECT_EQ(rules(), 0);
  // A clear in a newer revision does the same.
  ASSERT_EQ(send(real + 1300, longRule(0x33)), Result::Applied);
  pass(60);
  EXPECT_EQ(send(real + 1360, clearRule(0x33)), Result::Applied);
  EXPECT_EQ(rules(), 0);
}
