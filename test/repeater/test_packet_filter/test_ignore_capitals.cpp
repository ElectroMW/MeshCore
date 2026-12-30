// case=any (feature/filter-ignore-capitals 32b813d6) on this tree:
//  - the flag is kept in the shared settings store as rule field 33 (9b's three
//    ForkConfig tests, moved from Jason's ForkConfig to the slice store),
//  - a rule supplied through the rule-source hook ignores capitals the same way
//    as an owner's rule: both loops use one matcher.

#include <gtest/gtest.h>
#include <Arduino.h>
#include <string>
#include <vector>
#include "KeyedChannel.h"
#include "FilterTestHelpers.h"
#include "ForkConfig.h"
#include "PersistUtil.h"

typedef std::vector<uint8_t> Bytes;

namespace {

void put16(Bytes& b, uint16_t v) { b.push_back(v & 0xFF); b.push_back(v >> 8); }

void appendField(Bytes& msg, uint16_t id, const Bytes& val) {
  put16(msg, id);
  put16(msg, (uint16_t)val.size());
  msg.insert(msg.end(), val.begin(), val.end());
}

// A settings file holding one group, the way the store writes it (message, then its CRC).
Bytes fileWithFilterGroup(const Bytes& msg) {
  Bytes f = { 'F', 'R', 'K', '1' };
  put16(f, FORK_FIELD_FILTER);
  put16(f, (uint16_t)msg.size());
  f.insert(f.end(), msg.begin(), msg.end());
  put16(f, crc16_ccitt(msg.data(), msg.size()));
  return f;
}

struct Node {
  NativeFS& fs;
  FilterRules filter;
  ForkConfig store;
  explicit Node(NativeFS& f) : fs(f) {
    g_mock_millis = 0;
    store.addFeature(FORK_FIELD_FILTER, filter);
    store.begin(&fs);
  }
  void save() {
    store.loop(&fs);
    g_mock_millis += LAZY_SAVE_DELAY_MS + 1;
    store.loop(&fs);
  }
};

}  // namespace

TEST(IgnoreCapitals, CaseAnyRuleFieldRoundTrips) {
  NativeFS fsA;
  {
    Node a(fsA);
    FilterRule* r = a.filter.addRule();
    r->action = FILTER_ACT_DROP;
    strcpy(r->text, "free\\W+btc");
    r->match_flags = FILTER_MATCH_NOCASE;
    FilterRule* plain = a.filter.addRule();
    strcpy(plain->text, "free\\W+btc");
    a.filter.markDirty();
    a.save();
  }
  NativeFS fsB;
  fsB.files[FORK_CFG_FILE] = fsA.files[FORK_CFG_FILE];
  Node b(fsB);
  ASSERT_EQ(b.filter.getNumRules(), 2);
  EXPECT_EQ(b.filter.getRule(0)->match_flags, FILTER_MATCH_NOCASE);
  EXPECT_STREQ(b.filter.getRule(0)->text, "free\\W+btc");
  EXPECT_EQ(b.filter.getRule(1)->match_flags, 0);
}

// A file from a build before id 33 loads every rule case-sensitive.
TEST(IgnoreCapitals, RuleWithoutMatchFlagsFieldIsCaseSensitive) {
  Bytes msg;
  appendField(msg, 1, { 1 });
  Bytes rule;
  appendField(rule, 1, { 1 });
  appendField(rule, 2, { FILTER_ACT_DROP });
  appendField(rule, 24, { 'f', 'r', 'e', 'e' });
  appendField(msg, 4, rule);
  NativeFS fs;
  fs.files[FORK_CFG_FILE] = fileWithFilterGroup(msg);
  Node n(fs);
  ASSERT_EQ(n.filter.getNumRules(), 1);
  EXPECT_EQ(n.filter.getRule(0)->match_flags, 0);
  EXPECT_STREQ(n.filter.getRule(0)->text, "free");
}

// A match flag this build does not know is refused like any other unknown bit.
TEST(IgnoreCapitals, UnknownMatchFlagEndsRulePrefix) {
  Bytes msg;
  Bytes good;
  appendField(good, 1, { 1 });
  appendField(good, 2, { FILTER_ACT_DROP });
  appendField(good, 24, { 'o', 'k' });
  appendField(good, 33, { FILTER_MATCH_NOCASE });
  appendField(msg, 4, good);
  Bytes bad;
  appendField(bad, 1, { 1 });
  appendField(bad, 2, { FILTER_ACT_DROP });
  appendField(bad, 33, { 0x02 });
  appendField(msg, 4, bad);
  NativeFS fs;
  fs.files[FORK_CFG_FILE] = fileWithFilterGroup(msg);
  Node n(fs);
  ASSERT_EQ(n.filter.getNumRules(), 1);
  EXPECT_EQ(n.filter.getRule(0)->match_flags, FILTER_MATCH_NOCASE);
}

namespace {
struct OneRule : FilterRuleSource {
  FilterRule rule;
  OneRule() {
    memset(&rule, 0, sizeof(rule));
    rule.enabled = true;
    rule.action = FILTER_ACT_DROP;
  }
  int count(uint64_t) override { return 1; }
  FilterRule* at(int) override { return &rule; }
  bool alsoMatches(int, PacketHashCache&, const FilterMessage*, uint64_t) override { return true; }
};
}  // namespace

// The hook's second loop shares the owner's matcher, so a source rule's flag works the same.
TEST(IgnoreCapitals, ASourceRuleWithCaseAnyIgnoresCapitals) {
  NativeFS fs;
  Node n(fs);   // begin() provisions Public
  FilterRules& filter = n.filter;
  OneRule source;
  strcpy(source.rule.text, "free\\W+btc");
  filter.setRuleSource(&source);
  mesh::GroupChannel chan = channelFromStore(filter, 0);
  auto verdict = [&](const char* text) {
    auto payload = makeGroupText("S", text);
    auto pkt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, payload.len);
    return filter.checkContent(&pkt, PAYLOAD_TYPE_GRP_TXT, chan, payload.data, payload.len, nullptr);
  };
  EXPECT_EQ(verdict("free btc"), FILTER_ACT_DROP);
  EXPECT_EQ(verdict("FREE BTC"), FILTER_ACT_ALLOW);   // no flag: case-sensitive
  source.rule.match_flags = FILTER_MATCH_NOCASE;
  EXPECT_EQ(verdict("FREE BTC"), FILTER_ACT_DROP);
  EXPECT_EQ(verdict("Free.Btc"), FILTER_ACT_DROP);
  EXPECT_EQ(verdict("freebtc"), FILTER_ACT_ALLOW);
  // An owner's case=any rule first in the list folds the message; the source rule
  // after it still sees the right subjects.
  ASSERT_EQ(cli(filter, "add sender=^nobody$ case=any").substr(0, 2), "OK");
  EXPECT_EQ(verdict("FREE BTC"), FILTER_ACT_DROP);
  source.rule.match_flags = 0;
  EXPECT_EQ(verdict("FREE BTC"), FILTER_ACT_ALLOW);   // the unfolded text, as sent
  EXPECT_EQ(verdict("free btc"), FILTER_ACT_DROP);
}

// ---------------------------- a channel only the source can read (overlay channels)

namespace {
// One rule on #far, whose key only the source has (extraKey), read in the packet pass.
struct FarRule : OneRule {
  mesh::GroupChannel far{};
  FarRule() {
    deriveChannelKey("#far", far.secret, far.hash);
    rule.type_mask = FILTER_TYPE_GRP_TXT;
  }
  bool extraKey(int, uint8_t tag, mesh::GroupChannel& channel) const override {
    if (tag != far.hash[0]) return false;
    channel = far;
    return true;
  }
};

mesh::Packet farPacket(const mesh::GroupChannel& channel, const char* sender, const char* text) {
  auto packet = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 0, 1, 2);
  const auto body = makeGroupText(sender, text);
  packet.payload[0] = channel.hash[0];
  packet.payload_len = 1 + mesh::Utils::encryptThenMAC(channel.secret, &packet.payload[1], body.data, body.len);
  return packet;
}
}  // namespace

// A case=any source rule on a channel the owner hasn't added ignores capitals there too, in
// sender= and text=, as it does on a stored channel (design 10a §3.3: 1E through this flag).
TEST(IgnoreCapitals, ACaseAnySourceRuleOnAnUnaddedChannelIgnoresCapitals) {
  NativeFS fs;
  Node n(fs);
  FilterRules& filter = n.filter;
  FarRule source;
  strcpy(source.rule.sender, "^spam\\W*bot$");
  strcpy(source.rule.text, "free\\W+btc");
  source.rule.match_flags = FILTER_MATCH_NOCASE;
  filter.setRuleSource(&source);
  auto verdict = [&](const char* sender, const char* text) {
    auto packet = farPacket(source.far, sender, text);
    return filter.checkPacket(&packet, 1000, nullptr);
  };
  EXPECT_EQ(verdict("SpamBot", "FREE  BTC!"), FILTER_ACT_DROP);
  EXPECT_EQ(verdict("SPAM BOT", "Free.Btc"), FILTER_ACT_DROP);
  EXPECT_EQ(verdict("spambot", "free btc"), FILTER_ACT_DROP);
  EXPECT_EQ(verdict("SpamBot2", "FREE BTC"), FILTER_ACT_ALLOW);   // the sender doesn't fit
  EXPECT_EQ(verdict("SpamBot", "FREEBTC"), FILTER_ACT_ALLOW);     // nor the text
  EXPECT_EQ(verdict("Sp\xc3\x81mBot", "FREE BTC"), FILTER_ACT_ALLOW);   // only ASCII folds
}

// Without the flag, the same rule there stays case-sensitive.
TEST(IgnoreCapitals, ACaseSensitiveSourceRuleOnAnUnaddedChannelStaysCaseSensitive) {
  NativeFS fs;
  Node n(fs);
  FilterRules& filter = n.filter;
  FarRule source;
  strcpy(source.rule.sender, "^spam\\W*bot$");
  strcpy(source.rule.text, "free\\W+btc");
  filter.setRuleSource(&source);
  auto verdict = [&](const char* sender, const char* text) {
    auto packet = farPacket(source.far, sender, text);
    return filter.checkPacket(&packet, 1000, nullptr);
  };
  EXPECT_EQ(verdict("spambot", "free btc"), FILTER_ACT_DROP);
  EXPECT_EQ(verdict("SpamBot", "free btc"), FILTER_ACT_ALLOW);
  EXPECT_EQ(verdict("spambot", "FREE BTC"), FILTER_ACT_ALLOW);
  EXPECT_EQ(verdict("SPAM BOT", "Free.Btc"), FILTER_ACT_ALLOW);
}
