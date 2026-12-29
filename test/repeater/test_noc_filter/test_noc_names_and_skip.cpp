// Two promises of the feed's rules: a rule this build doesn't accept costs the repeater
// only that rule, and a rule can name a # channel the owner never added.
#include "NocTestHelpers.h"

#if NOC_HAS_FILTER
#include <functional>
#include <algorithm>
#include "FilterFeature.h"
#include "FilterTestHelpers.h"
#include "KeyedChannel.h"
#include "NocFilterSchema.h"

namespace {
typedef std::vector<uint8_t> Bytes;

Bytes operator+(Bytes a, const Bytes& b) {
  a.insert(a.end(), b.begin(), b.end());
  return a;
}
Bytes str(const std::string& text) { return Bytes(text.begin(), text.end()); }
Bytes field(uint8_t tag, const Bytes& value) { return Bytes{tag, uint8_t(value.size())} + value; }
Bytes record(uint8_t kind, uint8_t id, const Bytes& fields) {
  return Bytes{kind, uint8_t(fields.size() + 1), id} + fields;
}

// Parts go straight to the rules. Signatures and clocks have their own tests.
struct Rules {
  FilterRules filter;
  NocFilterSchema schema{filter};
  NocSigner publisher{9};
  uint32_t revision = 0;
  Rules() {
    schema.begin();
    receiver.addHandler(schema);
    receiver.addPublisher(publisher.key);
  }
  mesh::noc::Receiver receiver{[](const uint8_t*, const uint8_t*, const uint8_t*, size_t) { return true; }};
  mesh::noc::Result send(const Bytes& records) {
    ++revision;
    Bytes part{uint8_t(revision), uint8_t(revision >> 8), 0, 0, 0, 1, 1, 0, uint8_t(records.size())};
    part = part + records + Bytes(mesh::noc::SignatureSize, 0);
    return receiver.receive(nullptr, part.data(), part.size(), nullptr);
  }
  int count() { return schema.ruleCount(filter.uptimeMillis(millis())); }
};

const Bytes Public = field(1, {1});
const Bytes Hops = field(5, {0, 3});
const Bytes Requests = field(8, {1, 0});
const Bytes Adverts = field(8, {0x10, 0});
Bytes text(const Bytes& fields) { return record(0xE0, 0x31, Public + fields); }
Bytes packets(const Bytes& fields) { return record(0xE3, 0x31, Requests + fields); }
Bytes bare(const Bytes& fields) { return record(0xE0, 0x31, fields + Hops); }

struct BadRule { const char* what; Bytes rule; };
// Every field in turn: each length, flag and value this build doesn't accept.
const std::vector<BadRule>& badRules() {
  static const std::vector<BadRule> list = {
    {"01 empty", bare(field(1, {}))},
    {"01 too many", bare(field(1, {1, 2, 3, 4, 5, 6, 7, 1}))},
    {"01 alias 0", bare(field(1, {0}))},
    {"01 an eighth alias", bare(field(1, {8}))},
    {"01 one alias twice", bare(field(1, {1, 1}))},
    {"02 empty", text(field(2, {}))},
    {"02 longer", text(field(2, Bytes(80, 'a')))},
    {"02 a zero byte", text(field(2, {'a', 0, 'b'}))},
    {"02 not a pattern", text(field(2, str("[a")))},
    {"03 empty", text(field(3, {}))},
    {"03 longer", text(field(3, Bytes(80, 'a')))},
    {"04 shorter", text(field(4, {60}))},
    {"04 longer", text(field(4, {60, 0, 0}))},
    {"04 zero", text(field(4, {0, 0}))},
    {"05 shorter", text(field(5, {1}))},
    {"05 longer", text(field(5, {1, 2, 3}))},
    {"05 back to front", text(field(5, {3, 2}))},
    {"05 too many hops", text(field(5, {MAX_PATH_SIZE + 1, 0xFF}))},
    {"06 empty", bare(field(6, {}))},
    {"06 longer", bare(field(6, {1, 2}))},
    {"07 empty", bare(field(7, {}))},
    {"07 longer", bare(field(7, str("#" + std::string(40, 'a'))))},
    {"07 a control character", bare(field(7, str("#a\n")))},
    {"07 not UTF-8", bare(field(7, {'#', 0xFF}))},
    {"08 shorter", record(0xE3, 0x31, field(8, {1}))},
    {"08 longer", record(0xE3, 0x31, field(8, {1, 0, 0}))},
    {"08 no kinds", record(0xE3, 0x31, field(8, {0, 0}))},
    {"09 shorter", record(0xE3, 0x31, Adverts + field(9, Bytes(31, 1)))},
    {"09 zero key", record(0xE3, 0x31, Adverts + field(9, Bytes(32, 0)))},
    {"0A longer", record(0xE3, 0x31, Adverts + field(4, {60, 0}) + field(0x0A, {1}))},
    {"0B empty", packets(field(0x0B, {}))},
    {"0B longer", packets(field(0x0B, {1, 2, 3, 4}))},
    {"0D empty", packets(field(0x0D, {}))},
    {"0D longer", packets(field(0x0D, {1, 1}))},
    {"0E a new flag", packets(field(0x0E, {4, 1, 0xAA}))},
    {"0E no repeaters", packets(field(0x0E, {0}))},
    {"0E a wider repeater", packets(field(0x0E, {0, 4, 1, 2, 3, 4}))},
    {"0E five repeaters", packets(field(0x0E, {0, 1, 1, 1, 2, 1, 3, 1, 4, 1, 5}))},
    {"0E a repeater cut short", packets(field(0x0E, {0, 1, 1, 3, 1}))},
    {"0F shorter", packets(field(0x0F, {1}))},
    {"0F back to front", packets(field(0x0F, {9, 8}))},
    {"10 empty", packets(field(0x10, {}))},
    {"10 longer", packets(field(0x10, Bytes(70, 'a')))},
    {"10 an empty name", packets(field(0x10, str("a,,b")))},
    {"11 a new width", packets(field(0x11, {8}))},
    {"11 zero", packets(field(0x11, {0}))},
    {"11 longer", packets(field(0x11, {1, 1}))},
    {"12 longer", text(field(0x12, Bytes(32, 'a')))},
    {"12 not UTF-8", text(field(0x12, {0xFF}))},
    {"13 a new role", packets(field(0x13, {4, 1, 0xAA}))},
    {"13 a wider node", packets(field(0x13, {1, 5, 1, 2, 3, 4, 5}))},
    {"13 a node cut short", packets(field(0x13, {1, 3, 1}))},
    {"14 zero", packets(field(0x14, {0}))},
    {"14 over 24 hours", packets(field(0x14, {0x61}))},
    {"14 longer", packets(field(0x14, {1, 1}))},
    {"15 longer", text(field(0x15, {1}))},
    {"16 a new mode", text(field(0x16, {4, 'a'}))},
    {"16 no text", text(field(0x16, {1}))},
    {"16 longer", text(field(0x16, Bytes{1} + Bytes(70, 'a')))},
    {"17 empty", text(field(0x17, {}))},
    {"17 five names", text(field(0x17, {1, 'a', 1, 'b', 1, 'c', 1, 'd', 1, 'e'}))},
    {"17 a name cut short", text(field(0x17, {3, 'a'}))},
    {"17 longer", text(field(0x17, Bytes{40} + Bytes(40, 'a')))},
    {"18 shorter", text(field(4, {60, 0}) + field(0x18, {1}))},
    {"18 zero", packets(field(0x18, {0, 1}))},
    {"18 over 24 hours", packets(field(0x18, {1, 0x61}))},
    {"18 back to front", packets(field(0x18, {2, 1}))},
    {"1E in a packet rule", packets(field(0x1E, {}))},
    {"1E with a value", text(field(0x16, {1, 'a'}) + field(0x1E, {1}))},
    {"1E longer", text(field(0x17, {1, 'a'}) + field(0x1E, {0, 0}))},
    {"1E with nothing to fold", text(field(0x1E, {}))},
    {"1E beside 02", text(field(2, {'a'}) + field(0x1E, {}))},
    {"1E beside 03", text(field(3, {'a'}) + field(0x1E, {}))},
    {"1E beside 12", text(field(0x12, {'a'}) + field(0x1E, {}))},
    {"1E and 17 beside 02", text(field(2, {'a'}) + field(0x17, {1, 'a'}) + field(0x1E, {}))},
    {"1E and 16 beside 03", text(field(3, {'a'}) + field(0x16, {1, 'a'}) + field(0x1E, {}))},
    {"16 and 1E in a packet rule", packets(field(0x16, {1, 'a'}) + field(0x1E, {}))},
    {"16 mode 4", text(field(0x16, {4, 'a'}))},
    {"16 mode 0", text(field(0x16, {0, 'a'}))},
    {"FF, a new field", packets(field(0xFF, {1, 2}))},
    {"a new field in place of the channel", bare(field(0x20, {1}))},
    {"no fields at all", record(0xE0, 0x31, {})},
    {"no channel", bare({})},
    {"two channels", bare(Public + field(6, {1}))},
    {"nothing but the channel", record(0xE0, 0x31, Public)},
    {"no packet kind", record(0xE3, 0x31, Hops)},
    {"a text field in a packet rule", packets(field(2, {'a'}))},
    {"a channel name in a packet rule", packets(field(7, str("#a")))},
    {"a packet field in a text rule", text(Requests)},
    {"a node in a text rule", text(field(0x13, {1, 1, 1}))},
    {"0B with 0E", packets(field(0x0B, {1}) + field(0x0E, {0, 1, 1}))},
    {"0B wider than 11", packets(field(0x0B, {1, 2}) + field(0x11, {1}))},
    {"02 with 12", text(field(2, {'a'}) + field(0x12, {'a'}))},
    {"02 with 17", text(field(2, {'a'}) + field(0x17, {1, 'a'}))},
    {"03 with 16", text(field(3, {'a'}) + field(0x16, {1, 'a'}))},
    {"a tag on adverts", record(0xE3, 0x31, Adverts + field(6, {1}))},
    {"an origin on requests", packets(field(9, Bytes(32, 1)))},
    {"a block with a new field", packets(field(0x0C, {0}) + field(0x40, {}))},
    {"a lease past its renewals", packets(field(0x14, {4}) + field(0x18, {1, 2}))},
    {"count per node on requests", packets(field(4, {60, 0}) + field(0x0A, {}))},
  };
  return list;
}

// ------------------------------------------------ leave out the rule, not the packet

TEST(NocSkip, OneRuleItDoesNotAcceptNeverCostsTheOthers) {
  g_mock_millis = 0;
  for (const auto& bad : badRules()) {
    for (bool first : {false, true}) {
      Rules r;
      const Bytes good{0x13};
      ASSERT_EQ(r.send(first ? bad.rule + good : good + bad.rule), mesh::noc::Result::Applied) << bad.what;
      EXPECT_EQ(r.count(), 1) << bad.what;
      EXPECT_EQ(r.schema.skippedRules(), 1u) << bad.what;
      auto advert = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
      EXPECT_EQ(r.filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_DROP) << bad.what;
      for (uint8_t type : {PAYLOAD_TYPE_REQ, PAYLOAD_TYPE_GRP_TXT}) {
        auto other = makePacket(ROUTE_TYPE_FLOOD, type);
        EXPECT_EQ(r.filter.checkPacket(&other, millis(), nullptr), FILTER_ACT_ALLOW) << bad.what;
      }
    }
  }
}

TEST(NocSkip, AnOlderRuleWithTheSameIdIsRemoved) {
  for (const auto& bad : badRules()) {
    Rules r;
    ASSERT_EQ(r.send(packets({})), mesh::noc::Result::Applied);
    ASSERT_EQ(r.count(), 1);
    ASSERT_EQ(r.send(bad.rule), mesh::noc::Result::Applied) << bad.what;
    EXPECT_EQ(r.count(), 0) << bad.what;
  }
}

TEST(NocSkip, ALeftOutRuleTakesNoPlace) {
  Rules r;
  const Bytes bad = field(0x14, {0});
  const int fit = NocFilterSchema::MaxRules;
  for (int id = 1; id <= fit; id++) ASSERT_EQ(r.send(record(0xE3, id, Requests)), mesh::noc::Result::Applied);
  // Every place is taken. More rules that are left out change nothing.
  ASSERT_EQ(r.count(), fit);
  ASSERT_EQ(r.send(record(0xE3, 0x40, Requests + bad) + record(0xE3, 1, Requests) + record(0xE3, 0x41, Requests + bad)),
            mesh::noc::Result::Applied);
  EXPECT_EQ(r.count(), fit);
  EXPECT_EQ(r.schema.skippedRules(), 2u);
  EXPECT_EQ(r.send(record(0xE3, 0x42, Requests)), mesh::noc::Result::Rejected);   // one that does apply is one too many
  // The place of a rule that is now left out is free for a new one in the same part.
  ASSERT_EQ(r.send(record(0xE3, 0x42, Requests) + record(0xE3, 1, Requests + bad)), mesh::noc::Result::Applied);
  EXPECT_EQ(r.count(), fit);
}

TEST(NocSkip, BrokenFramingStillRefusesTheWholePart) {
  const std::vector<BadRule> broken = {
    {"tag 0", packets(field(0, {}))},
    {"tag 0 behind a new field", packets(field(0x40, {}) + field(0, {1}))},
    {"a repeated field", packets(Hops + Hops)},
    {"a repeated new field", packets(field(0x40, {}) + field(0x40, {}))},
    {"a length past the end", packets({5, 3, 0, 3})},
    {"a length past the end behind a bad value", packets(field(0x14, {0}) + Bytes{5, 9})},
    {"a byte left over", packets({5})},
    {"a byte left over behind a bad value", packets(field(0x14, {0}) + Bytes{5})},
    {"a rule past the end", {0xE3, 40, 0x31, 8, 2, 1, 0}},
    {"a rule with no id", {0xE3, 0}},
    {"id 0", record(0xE3, 0, Requests)},
    {"an id kept for a fixed rule", record(0xE3, 0x13, Requests)},
    {"an id kept for records", record(0xE3, 0xE0, Requests)},
    {"a clear with fields", record(0xE2, 0x31, {1})},
    {"one id twice", packets({}) + packets({})},
    {"one id twice, once left out", packets({}) + packets(field(0x14, {0}))},
    {"an unknown record", {0x20, 1, 1}},
    {"an unknown record above EF", {0xF0, 1, 1}},
    {"a skipped record past the end", {0xE4, 9, 1}},
  };
  for (const auto& bad : broken) {
    for (bool first : {false, true}) {
      Rules r;
      ASSERT_EQ(r.send(record(0xE3, 0x55, Requests)), mesh::noc::Result::Applied);
      const Bytes good{0x13};
      if (first && bad.rule.size() > 1 && (bad.rule[1] > 30 || (bad.rule[0] == 0xE4))) continue;   // would take the good rule in
      EXPECT_EQ(r.send(first ? bad.rule + good : good + bad.rule), mesh::noc::Result::Rejected) << bad.what;
      EXPECT_EQ(r.count(), 1) << bad.what;
      auto advert = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
      EXPECT_EQ(r.filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_ALLOW) << bad.what;
    }
  }
}

// A let-through narrows a block. Leaving it out would let the block reach further than was
// signed, so the part is refused and the rules from before stay.
TEST(NocSkip, ALetThroughThatIsNotAcceptedRefusesTheWholePart) {
  std::vector<BadRule> letThroughs = {
    {"a new action", packets(field(0x0C, {2}))},
    {"an action of no bytes", packets(field(0x0C, {}))},
    {"an action of two bytes", packets(field(0x0C, {0, 0}))},
    {"slow down", packets(field(0x0C, {1}) + field(4, {60, 0}))},
    {"count", text(field(0x0C, {1}) + field(0x15, {}))},
    {"renew", packets(field(0x0C, {1}) + field(0x18, {1, 1}))},
    {"no channel", bare(field(0x0C, {1}))},
  };
  for (const Bytes& unaccepted : {field(0x40, {}), field(0xFF, {1, 2}), field(0x14, {0}), field(0x0D, {}), field(2, {'a'})}) {
    letThroughs.push_back({"before it", packets(unaccepted + field(0x0C, {1}))});
    letThroughs.push_back({"after it", packets(field(0x0C, {1}) + unaccepted)});
    letThroughs.push_back({"a new action before it", packets(field(0x0C, {7}) + unaccepted)});
  }
  for (const auto& bad : letThroughs) {
    for (bool first : {false, true}) {
      Rules r;
      ASSERT_EQ(r.send(record(0xE3, 0x55, Requests) + packets(field(0x0C, {1}))), mesh::noc::Result::Applied);
      const Bytes good{0x13};
      EXPECT_EQ(r.send(first ? bad.rule + good : good + bad.rule), mesh::noc::Result::Rejected) << bad.what;
      EXPECT_EQ(r.count(), 2) << bad.what;
      EXPECT_EQ(r.schema.skippedRules(), 0u) << bad.what;
      auto advert = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
      EXPECT_EQ(r.filter.checkPacket(&advert, millis(), nullptr), FILTER_ACT_ALLOW) << bad.what;
    }
  }
  // With channel-tag rules turned off, a let-through by tag can't be left out either.
  Rules r;
  r.filter.setNocChannelHashEnabled(false);
  const Bytes tag = field(6, {0xC3});
  EXPECT_EQ(r.send(Bytes{0x13} + record(0xE0, 1, tag + field(0x0C, {1}))), mesh::noc::Result::Rejected);
  EXPECT_EQ(r.count(), 0);
  EXPECT_EQ(r.send(Bytes{0x13} + record(0xE0, 1, tag + field(0x0C, {0}))), mesh::noc::Result::Applied);
  EXPECT_EQ(r.count(), 1);
}

// ------------------------------------------- a # channel the owner has never added

mesh::GroupChannel hashtag(const std::string& name) {
  mesh::GroupChannel channel{};
  uint8_t length;
  EXPECT_TRUE(parseChannelSpec(name.c_str(), channel.secret, &length, channel.hash));
  return channel;
}
// Another name with the same one-byte tag and another key.
std::string sameTag(const std::string& name) {
  const uint8_t tag = hashtag(name).hash[0];
  for (int i = 0; i < 100000; i++) {
    const std::string other = "#x" + std::to_string(i);
    if (hashtag(other).hash[0] == tag && other != name) return other;
  }
  return "";
}

// A repeater with a trusted NOC, and what core does with a group message.
struct Named : public NocRig {
  NocSigner publisher{9};
  FilterRules& filter = filterRules();
  uint32_t revision;
  const mesh::GroupChannel* bot = nullptr;   // a channel another feature listens on
  int reads = 0;                             // times core could read a message
  Named() {
    static uint32_t started = 0;
    mesh.clock.now += 3 * Day * ++started;
    revision = mesh.clock.now;
    g_mock_millis += 10 * 3600 * 1000;
    clean();
    run("filter chan add Public " MESHCORE_PUBLIC_PSK_HEX);
    EXPECT_EQ(run("noc trust " + publisher.hex()).substr(0, 2), "OK");
  }
  ~Named() { clean(); }
  void clean() {
    filter.clearRules();
    filter.setEnabled(true);
    while (filter.getNumChannels()) filter.delChannel(0);
    filter.setSpamMode(0);
    filter.resetStats();
    filter.resetSpamCounters();
  }
  std::string feed(const Bytes& records) {
    auto packet = nocPacket();
    receive(packet, publisher.part(revision++, Bytes{0, uint8_t(records.size())} + records));
    return caps("last");
  }
  // One flooded group text, as Mesh::onRecvPacket() handles it. True if it is relayed.
  bool relays(const std::string& name, const char* sender, const char* words) {
    const auto channel = name[0] == '#' ? hashtag(name) : channelFromStore(filter, filter.indexOfChannel(name.c_str()));
    auto packet = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 0, 1, 2);
    const auto body = makeGroupText(sender, words);
    packet.payload[0] = channel.hash[0];
    packet.payload_len = 1 + mesh::Utils::encryptThenMAC(channel.secret, &packet.payload[1], body.data, body.len);
    features.beforeReceive(&packet);
    mesh::GroupChannel found[4];
    int n = features.addChannels(packet.payload, found, 4);
    if (bot) n += appendKeyedChannel(packet.payload, bot->secret, bot->hash[0], found, 4, n);
    for (int i = 0; i < n; i++) {
      uint8_t data[MAX_PACKET_PAYLOAD];
      const int len = mesh::Utils::MACThenDecrypt(found[i].secret, data, &packet.payload[1], packet.payload_len - 1);
      if (len <= 0) continue;
      reads++;
      features.onGroupData(&packet, PAYLOAD_TYPE_GRP_TXT, found[i], data, len);
      break;
    }
    const bool relayed = !packet.isMarkedDoNotRetransmit() && features.allowForward(&packet) &&
                         features.confirmForward(&packet);
    features.afterReceive(&packet);
    return relayed;
  }
  std::string rule(int n = 1) { return run("noc rules " + std::to_string(n)); }
  bool counts(const char* what, int n = 1) { return rule(n).find(std::string(" ") + what + " ") != std::string::npos; }
  Bytes saved() {
    run("reboot");   // writes whatever is waiting to be saved
    Bytes all;
    for (const auto& file : fs.files) if (file.first != "/noc_cfg") all = all + str(file.first) + file.second;
    return all;
  }
};

Bytes named(uint8_t id, const std::string& name, const Bytes& fields) {
  return record(0xE0, id, field(7, str(name)) + fields);
}

TEST(NocNames, BlocksAndLetThroughsWorkOnAChannelNeverAdded) {
  Named r;
  const std::string before = r.run("filter chan list");
  const Bytes files = r.saved();

  ASSERT_EQ(r.feed(named(1, "#far", field(2, str("^Spam")))), "applied");       // a sender pattern
  EXPECT_FALSE(r.relays("#far", "Spammer", "hello"));
  EXPECT_TRUE(r.relays("#far", "Alice", "hello"));
  EXPECT_TRUE(r.relays("#other", "Spammer", "hello"));
  EXPECT_TRUE(r.relays("Public", "Spammer", "hello"));
  EXPECT_TRUE(r.counts("drops=1")) << r.rule();

  ASSERT_EQ(r.feed(named(1, "#far", field(3, str("buy now")))), "applied");     // wording
  EXPECT_FALSE(r.relays("#far", "Alice", "please buy now"));
  EXPECT_TRUE(r.relays("#far", "Alice", "please don't"));

  ASSERT_EQ(r.feed(named(1, "#far", field(0x16, Bytes{2} + str("buy")))), "applied");   // literal wording
  EXPECT_FALSE(r.relays("#far", "Alice", "buy it"));
  EXPECT_TRUE(r.relays("#far", "Alice", "don't buy it"));

  ASSERT_EQ(r.feed(named(1, "#far", field(0x17, {3, 'B', 'o', 'b'}))), "applied");      // whole names
  EXPECT_FALSE(r.relays("#far", "Bob", "hello"));
  EXPECT_TRUE(r.relays("#far", "Bobby", "hello"));

  // Everyone on the channel is stopped, but Alice is let through.
  ASSERT_EQ(r.feed(named(1, "#far", Hops) + named(2, "#far", field(0x17, {5, 'A', 'l', 'i', 'c', 'e'}) +
                                                             field(0x0C, {1}) + field(0x0D, {1}))), "applied");
  EXPECT_FALSE(r.relays("#far", "Bob", "hello"));
  EXPECT_TRUE(r.relays("#far", "Alice", "hello"));
  EXPECT_TRUE(r.counts("forwards=1", 1)) << r.rule(1);
  EXPECT_TRUE(r.counts("drops=1", 2)) << r.rule(2);

  EXPECT_EQ(r.reads, 1);   // Public, which the owner has. Core never read #far
  EXPECT_EQ(r.run("filter chan list"), before);
  EXPECT_EQ(r.saved(), files);
}

// Card 9a: 1E makes 16 and 17 ignore A-Z against a-z, and nothing else.
TEST(NocNames, IgnoreCapitalsFoldsOnlyAsciiLettersInTextAndNames) {
  const Bytes ignore = field(0x1E, {});
  for (uint8_t mode : {1, 2, 3}) {
    {   // Without 1E: only the exact capitals.
      Named r;
      ASSERT_EQ(r.feed(named(1, "#far", field(0x16, Bytes{mode} + str("free btc")))), "applied");
      for (const char* t : {"free btc", "FREE BTC", "Free Btc", "fReE bTc"}) {
        EXPECT_EQ(r.relays("#far", "Al", t), strcmp(t, "free btc") != 0) << int(mode) << t;
      }
    }
    {   // With 1E: the same text in any capitals, and contains / starts with / exactly.
      Named r;
      ASSERT_EQ(r.feed(named(1, "#far", field(0x16, Bytes{mode} + str("free btc")) + ignore)), "applied");
      for (const char* t : {"free btc", "FREE BTC", "Free Btc", "fReE bTc"}) {
        EXPECT_FALSE(r.relays("#far", "Al", t)) << int(mode) << t;
      }
      EXPECT_EQ(r.relays("#far", "Al", "now FREE BTC please"), mode != 1) << int(mode);
      EXPECT_EQ(r.relays("#far", "Al", "FREE BTC please"), mode == 3) << int(mode);
      EXPECT_TRUE(r.relays("#far", "Al", "FREE BT")) << int(mode);
      EXPECT_TRUE(r.relays("#far", "Al", "free  btc")) << int(mode);
    }
    {   // Not ASCII letters: no folding.
      Named r;
      ASSERT_EQ(r.feed(named(1, "#far", field(0x16, Bytes{mode} + str("caf\xC3\xA9")) + ignore)), "applied");
      EXPECT_FALSE(r.relays("#far", "Al", "CAF\xC3\xA9"));
      EXPECT_TRUE(r.relays("#far", "Al", "CAF\xC3\x89"));
    }
  }
  {
    Named r;
    ASSERT_EQ(r.feed(named(1, "#far", field(0x17, {3, 'b', 'o', 'b', 4, 'B', 0xC3, 0xB3, 'B'}) + ignore)), "applied");
    for (const char* n : {"Bob", "BOB", "bob"}) EXPECT_FALSE(r.relays("#far", n, "hello")) << n;
    EXPECT_FALSE(r.relays("#far", "b\xC3\xB3" "B", "hello"));
    EXPECT_TRUE(r.relays("#far", "Bobby", "hello"));
    EXPECT_TRUE(r.relays("#far", "Bo", "hello"));
    EXPECT_TRUE(r.relays("#far", "B\xC3\x93" "B", "hello"));   // an accented capital is not its small letter
  }
  {
    Named r;
    ASSERT_EQ(r.feed(named(1, "#far", field(0x17, {3, 'B', 'o', 'b'}))), "applied");
    EXPECT_FALSE(r.relays("#far", "Bob", "hello"));
    EXPECT_TRUE(r.relays("#far", "BOB", "hello"));
    EXPECT_TRUE(r.relays("#far", "bob", "hello"));
  }
}

// Card 9a fuzz: rules built from 16, 17, 1E and a few neighbours, with random and mangled bytes,
// then messages and names of every length through them. The san environment (ASan + UBSan)
// shows any read past the end. A part is either applied or refused, never anything else.
TEST(NocNames, RandomIgnoreCapitalsRulesAndTextsStayInBounds) {
  uint32_t state = 0x9A1E;
  const auto next = [&state]() { state = state * 1664525u + 1013904223u; return state >> 8; };
  const auto randomBytes = [&](size_t n) {
    Bytes b(n);
    for (auto& x : b) x = (next() & 3) ? "aAbB zZ@[`{"[next() % 11] : uint8_t(next());
    return b;
  };
  Named r;
  int applied = 0;
  for (int i = 0; i < 3000; i++) {
    Bytes fields;
    switch (next() % 6) {
      case 0: fields = field(0x16, Bytes{uint8_t(next() % 5)} + randomBytes(next() % 70)); break;
      case 1: fields = field(0x17, randomBytes(next() % 40)); break;
      case 2: fields = field(0x16, Bytes{uint8_t(1 + next() % 3)} + randomBytes(1 + next() % 12)); break;
      case 3: fields = field(0x17, Bytes{uint8_t(1 + next() % 4)} + randomBytes(next() % 6)); break;
      case 4: fields = field(2, randomBytes(next() % 10)) + field(0x17, randomBytes(next() % 8)); break;
      default: fields = field(3, randomBytes(next() % 10)); break;
    }
    if (next() & 1) fields = fields + field(0x1E, randomBytes(next() % 3 ? 0 : next() % 3));
    if ((next() & 7) == 0 && !fields.empty()) fields[next() % fields.size()] = uint8_t(next());   // mangle
    if ((next() & 7) == 0) fields.resize(next() % (fields.size() + 1));                          // cut short
    const std::string outcome = r.feed(named(1, "#far", fields));
    EXPECT_TRUE(outcome == "applied" || outcome == "rejected" || outcome == "refused" || !outcome.empty()) << i;
    applied += outcome == "applied";
    for (int k = 0; k < 3; k++) {
      const Bytes who = randomBytes(next() % 20), words = randomBytes(next() % 120);
      std::string w(who.begin(), who.end()), t(words.begin(), words.end());
      w.erase(std::remove(w.begin(), w.end(), '\0'), w.end());
      t.erase(std::remove(t.begin(), t.end(), '\0'), t.end());
      r.relays("#far", w.c_str(), t.c_str());
    }
  }
  EXPECT_GT(applied, 100);
}

TEST(NocNames, SlowDownAndCountOnlyWork) {
  Named r;
  ASSERT_EQ(r.feed(named(1, "#far", field(4, {60, 0}))), "applied");
  EXPECT_TRUE(r.relays("#far", "Alice", "one"));
  EXPECT_FALSE(r.relays("#far", "Bob", "two"));
  EXPECT_TRUE(r.relays("#other", "Bob", "two"));
  g_mock_millis += 60000;
  EXPECT_TRUE(r.relays("#far", "Bob", "three"));

}

// The name memory never learns from a channel the owner hasn't stored, so a rule on new
// names (15) has nothing to go by there. It counts nothing, whichever way it picks the
// channel and even when another feature's key reads it.
TEST(NocNames, NewNamesAreCountedOnlyOnChannelsTheOwnerStores) {
  const auto far = hashtag("#far");
  const Bytes byName = named(1, "#far", field(0x15, {}));
  const Bytes byTag = record(0xE0, 1, field(6, {far.hash[0]}) + field(0x15, {}));
  for (const Bytes& rule : {byName, byTag}) {
    for (bool bot : {false, true}) {
      Named r;
      if (bot) r.bot = &far;
      r.filter.setSpamMode(1);
      EXPECT_TRUE(r.relays("Public", "Zed", "hello"));   // starts the scorer
      g_mock_millis += (SPAM_WARMUP_S + 1) * 1000;
      EXPECT_TRUE(r.relays("Public", "Zed", "hello"));   // schema 01's scorer ends its warm-up on a message
      ASSERT_EQ(r.feed(rule), "applied");
      for (int i = 0; i < 5; i++) EXPECT_TRUE(r.relays("#far", "Regular", "hello"));
      EXPECT_TRUE(r.counts("shadow=0")) << r.rule();

      r.bot = nullptr;
      ASSERT_EQ(r.run("filter chan add #far").substr(0, 2), "OK");
      EXPECT_TRUE(r.relays("#far", "Newcomer", "good evening"));
      EXPECT_TRUE(r.counts("shadow=1")) << r.rule();
    }
  }
}

// Everything the owner can see of their own filtering.
std::string ownersView(Named& r) {
  std::string all;
  for (const char* c : {"filter", "filter stats", "filter list", "filter get 0", "filter get 1", "filter get 2", "filter spam",
                        "filter spam last", "filter flow", "filter flow last", "filter chan list", "relay protection"}) {
    all += r.run(c) + "\n";
  }
  return all + std::to_string(r.filter.getSpamScored()) + " " + std::to_string(r.filter.getSpamFlagged());
}

TEST(NocNames, TheOwnersRulesAndScorerActAsIfTheChannelWasNeverRead) {
  std::string view[2], relayed[2];
  for (int with : {0, 1}) {
    Named r;
    r.filter.setSpamMode(2);
    // Dale's flow guard, where the build has it, past its warm-up and quick to act: it
    // holds a channel it can't read later than one it can.
    for (const char* c : {"filter flow reset", "filter flow thr flag 1 1 1", "filter flow thr hold 10 1 40",
                          "filter flow busy 0", "filter flow hold"}) r.run(c);
    ASSERT_EQ(r.run("filter add action=drop text=secret").substr(0, 2), "OK");
    ASSERT_EQ(r.run("filter add action=drop sender=^Eve").substr(0, 2), "OK");
    ASSERT_EQ(r.run("filter add action=drop type=txt chanhash=01").substr(0, 2), "OK");
    for (int hour = 0; hour < 26; hour++) {
      g_mock_millis += 3600 * 1000;
      for (int i = 0; i < 10; i++) r.relays("#near", "Alice", "good morning");
    }
    // The rule matches nobody, so only the reading of the channel could make a difference.
    if (with) ASSERT_EQ(r.feed(named(1, "#far", field(2, str("^Nobody$")))), "applied");
    r.reads = 0;
    r.run("filter stats reset");
    for (int i = 0; i < 300; i++) {
      g_mock_millis += 700;
      const char* who = i % 3 ? "Eve" : "Alice";
      relayed[with] += r.relays("#far", who, i % 2 ? "a secret message" : "win win win win") ? '1' : '0';
      if (i % 5 == 0) relayed[with] += r.relays("Public", who, "a secret message") ? '1' : '0';
    }
    EXPECT_EQ(r.reads, 60);
    view[with] = ownersView(r);
    for (const char* c : {"filter flow reset", "filter flow thr hold 25 10 60", "filter flow thr flag 25 5 30",
                          "filter flow busy 16", "filter flow flag"}) r.run(c);
  }
  EXPECT_EQ(view[0], view[1]);
  EXPECT_EQ(relayed[0], relayed[1]);
#ifdef FILTER_EXT_PEER   // Dale's filtering: the guard did act
  EXPECT_NE(view[0].find("flow hold; "), std::string::npos);
  EXPECT_EQ(view[0].find("; holds 0 "), std::string::npos) << view[0];
#endif
}

TEST(NocNames, TheOwnersOwnEntryIsUsedOnceTheyAddTheChannel) {
  Named r;
  ASSERT_EQ(r.run("filter add action=drop text=secret").substr(0, 2), "OK");
  ASSERT_EQ(r.feed(named(1, "#far", field(2, str("^Spam")))), "applied");
  EXPECT_TRUE(r.relays("#far", "Alice", "a secret"));
  EXPECT_EQ(r.reads, 0);
  ASSERT_EQ(r.run("filter chan add #far").substr(0, 2), "OK");      // while the rule runs
  EXPECT_FALSE(r.relays("#far", "Alice", "a secret"));              // the owner's rule sees it now
  EXPECT_EQ(r.reads, 1);
  EXPECT_FALSE(r.relays("#far", "Spammer", "hello"));               // and the feed's still works
  EXPECT_EQ(r.reads, 2);
  EXPECT_TRUE(r.counts("drops=1")) << r.rule();                      // counted once
  ASSERT_EQ(r.run("filter chan del #far").substr(0, 2), "OK");
  EXPECT_TRUE(r.relays("#far", "Alice", "a secret"));
  EXPECT_FALSE(r.relays("#far", "Spammer", "hello"));
  EXPECT_EQ(r.reads, 2);

  // The owner's #far has a key of their own: the feed's rule means that channel.
  ASSERT_EQ(r.run("filter chan add #far 00112233445566778899aabbccddeeff").substr(0, 2), "OK");
  EXPECT_TRUE(r.relays("#far", "Spammer", "hello"));
}

TEST(NocNames, AChannelAnotherFeatureListensOnIsMatchedToo) {
  Named r;
  const auto far = hashtag("#far");
  r.bot = &far;
  ASSERT_EQ(r.run("filter add action=drop text=secret").substr(0, 2), "OK");
  EXPECT_FALSE(r.relays("#far", "Alice", "a secret"));   // read for the bot, so the owner's rules see it, as before
  ASSERT_EQ(r.feed(named(1, "#far", field(2, str("^Spam")))), "applied");
  EXPECT_FALSE(r.relays("#far", "Alice", "a secret"));
  EXPECT_FALSE(r.relays("#far", "Spammer", "hello"));
  EXPECT_TRUE(r.relays("#far", "Alice", "hello"));
  EXPECT_TRUE(r.counts("drops=1")) << r.rule();
}

// A feature that comes after the filter, as the bot does.
struct Listener : RepeaterFeature {
  int heard = 0;
  bool onGroupData(mesh::Packet*, uint8_t, const mesh::GroupChannel&, uint8_t*, size_t) override { heard++; return true; }
};

TEST(NocNames, AFeedRuleNeverHidesAMessageFromAnotherFeaturesOwnChannel) {
  static Listener listener;
  Named r;
  r.features.add(listener);
  const auto far = hashtag("#far");
  const auto hears = [&](const char* sender, const char* words) {
    listener.heard = 0;
    EXPECT_FALSE(r.relays("#far", sender, words)) << words;   // never relayed
    return listener.heard == 1;
  };
  r.bot = &far;
  // By name, by tag, and by kind of packet.
  for (const Bytes& rule : {named(1, "#far", field(3, str("ping"))), record(0xE0, 1, field(6, {far.hash[0]})),
                            record(0xE3, 1, field(8, {0x20, 0}))}) {
    ASSERT_EQ(r.feed(rule), "applied");
    EXPECT_TRUE(hears("Alice", "ping"));
    EXPECT_TRUE(r.counts("drops=1")) << r.rule();
  }
  // The owner's own rule hides it, as it always did, with the feed's rule there or not.
  ASSERT_EQ(r.run("filter add action=drop text=secret").substr(0, 2), "OK");
  EXPECT_FALSE(hears("Alice", "a secret ping"));
  // So does any rule on a channel the owner stores.
  r.bot = nullptr;
  ASSERT_EQ(r.run("filter chan add #far").substr(0, 2), "OK");
  EXPECT_FALSE(hears("Alice", "ping"));
}

// The owner's scorer would have hidden this one from the other features. It still does.
TEST(NocNames, WhatTheOwnersScorerHoldsStaysHiddenWhenAFeedRuleDropsItFirst) {
  static Listener listener;
  std::string heard[2];
  for (int with : {0, 1}) {
    Named r;
    r.features.add(listener);
    const auto far = hashtag("#far");
    r.bot = &far;
    r.filter.setSpamMode(2);
    r.relays("#far", "Zed", "hello");
    g_mock_millis += (SPAM_WARMUP_S + 1) * 1000;
    if (with) ASSERT_EQ(r.feed(record(0xE3, 1, field(8, {0x20, 0}))), "applied");
    for (int i = 0; i < 60; i++) {
      g_mock_millis += 700;
      listener.heard = 0;
      r.relays("#far", i % 10 ? "Eve" : "Alice", i % 10 ? "http://win.example/x free crypto now" : "good morning");
      heard[with] += listener.heard ? '1' : '0';
    }
  }
  EXPECT_NE(heard[0].find('0'), std::string::npos) << heard[0];
  EXPECT_NE(heard[0].find('1'), std::string::npos) << heard[0];
  EXPECT_EQ(heard[0], heard[1]);
}

// A rule on a tag and words can only look at words it can read. A rule that names the
// channel, from any publisher, makes it readable for all the feed's rules.
TEST(NocNames, ATagAndTextRuleActsOnceAnotherRuleMakesTheChannelReadable) {
  Named r;
  ASSERT_EQ(r.feed(record(0xE0, 2, field(6, {hashtag("#far").hash[0]}) + field(3, str("buy")))), "applied");
  EXPECT_TRUE(r.relays("#far", "Alice", "buy"));
  ASSERT_EQ(r.feed(named(9, "#far", field(2, str("^Nobody$")))), "applied");
  EXPECT_FALSE(r.relays("#far", "Alice", "buy"));
  EXPECT_TRUE(r.relays("#far", "Alice", "hello"));
}

TEST(NocNames, TwoChannelsWithOneTagAreToldApartAndStoredOnesComeFirst) {
  Named r;
  const std::string one = "#far", twin = sameTag(one);
  ASSERT_NE(twin, "");
  // Both named by the feed.
  ASSERT_EQ(r.feed(named(1, one, field(2, str("^A"))) + named(2, twin, field(2, str("^B")))), "applied");
  EXPECT_FALSE(r.relays(one, "Ann", "hello"));
  EXPECT_TRUE(r.relays(one, "Bob", "hello"));
  EXPECT_TRUE(r.relays(twin, "Ann", "hello"));
  EXPECT_FALSE(r.relays(twin, "Bob", "hello"));
  // The owner's own channels fill core's list of four. None of them is pushed out.
  std::vector<std::string> own;
  const auto listed = [&] {
    mesh::GroupChannel found[4];
    return r.features.addChannels(hashtag(one).hash, found, 4);
  };
  for (int i = 0; listed() < 4; i++) {
    const std::string name = "#y" + std::to_string(i);
    if (hashtag(name).hash[0] != hashtag(one).hash[0]) continue;
    ASSERT_EQ(r.run("filter chan add " + name).substr(0, 2), "OK");
    own.push_back(name);
  }
  for (const auto& name : own) EXPECT_TRUE(r.relays(name, "Ann", "hello"));
  EXPECT_EQ(r.reads, (int)own.size());
  EXPECT_FALSE(r.relays(one, "Ann", "hello"));
  EXPECT_FALSE(r.relays(twin, "Bob", "hello"));
}

TEST(NocNames, OnlyANameThatStartsWithAHashIsWorkedOut) {
  Named r;
  for (const char* name : {"far", "Private", "#"}) {
    ASSERT_EQ(r.feed(named(1, name, field(2, str("^Spam")))), "applied") << name;
    EXPECT_NE(r.rule().find(" channel=not-added"), std::string::npos) << r.rule();
  }
  ASSERT_EQ(r.feed(record(0xE0, 1, field(1, {2}) + field(2, str("^Spam")))), "applied");   // built-in #test
  EXPECT_NE(r.rule().find(" channel=not-added"), std::string::npos) << r.rule();
  EXPECT_TRUE(r.relays("#test", "Spammer", "hello"));
  ASSERT_EQ(r.feed(named(1, "Private", field(2, str("^Spam")))), "applied");
  ASSERT_EQ(r.run("filter chan add Private 00112233445566778899aabbccddeeff").substr(0, 2), "OK");
  EXPECT_EQ(r.rule().find(" channel="), std::string::npos) << r.rule();
  EXPECT_FALSE(r.relays("Private", "Spammer", "hello"));
  ASSERT_EQ(r.feed(named(1, "#far", field(2, str("^Spam")))), "applied");
  EXPECT_EQ(r.rule().find(" channel="), std::string::npos) << r.rule();
  ASSERT_EQ(r.feed(record(0xE3, 1, field(8, {1, 0}))), "applied");
  EXPECT_EQ(r.rule().find(" channel="), std::string::npos) << r.rule();
}

TEST(NocNames, TheKeyGoesWithTheRule) {
  const Bytes rule = named(1, "#far", field(2, str("^Spam")));
  const auto stops = [](Named& r) { return !r.relays("#far", "Spammer", "hello"); };
  const std::vector<std::function<void(Named&)>> ends = {
    [](Named&) { g_mock_millis += mesh::noc::LeaseMillis; },
    [](Named& r) { r.feed(named(1, "#other", field(2, str("^Spam")))); },
    [](Named& r) { r.feed(record(0xE3, 1, field(8, {1, 0}))); },
    [](Named& r) { r.feed({0xE2, 1, 1}); },
    [](Named& r) { r.feed(named(1, "#far", field(0x40, {}))); },   // now left out
    [](Named& r) { r.run("noc untrust " + r.publisher.hex()); },
    [](Named& r) { r.run("noc reset"); },
    [](Named& r) { r.run("filter off"); },
  };
  for (size_t i = 0; i < ends.size(); i++) {
    Named r;
    ASSERT_EQ(r.feed(rule), "applied");
    ASSERT_TRUE(stops(r)) << i;
    ends[i](r);
    EXPECT_FALSE(stops(r)) << i;
    EXPECT_EQ(r.reads, 0) << i;
  }

  // The rules themselves: no key is offered after the rule, whatever took it away.
  const auto far = hashtag("#far");
  const auto offers = [&](Rules& r) {
    mesh::GroupChannel channel;
    for (int i = 0; i < r.count(); i++) if (r.schema.unstoredChannel(i, far.hash[0], channel)) return true;
    return false;
  };
  Rules r;
  ASSERT_EQ(r.send(rule), mesh::noc::Result::Applied);
  EXPECT_TRUE(offers(r));
  ASSERT_EQ(r.send(record(0xE3, 1, field(8, {1, 0}))), mesh::noc::Result::Applied);
  EXPECT_FALSE(offers(r));
  ASSERT_EQ(r.send(rule), mesh::noc::Result::Applied);
  EXPECT_TRUE(offers(r));
  r.receiver.removePublisher(r.publisher.key);
  EXPECT_FALSE(offers(r));
}
#ifdef FILTER_EXT_PEER
// Dale's scorer holds a bot's reply that names a flagged sender, the flood's echo. A feed rule
// on the same channel, which the owner doesn't store, mustn't undo that: the reply is kept from
// the bot after the filter just as it is with no feed.
TEST(NocNames, TheScorersReplyHoldIsTheSameWithAFeedRule) {
  static Listener listener;
  const auto invented = [](int i) {
    char name[9];
    uint32_t x = 2654435761u * (i + 1);
    for (int k = 0; k < 8; k++) {
      name[k] = (k % 3 ? 'a' : 'A') + x % 26;
      x = x / 26 + 7919 * (i + k + 1);
    }
    name[8] = 0;
    return std::string(name);
  };
  std::string heard[2];
  for (int with : {0, 1}) {
    Named r;
    r.features.add(listener);
    const auto far = hashtag("#far");
    r.bot = &far;
    r.filter.setSpamMode(2);   // drop
    for (int i = 0; i < 12; i++) {
      r.relays("#far", "Rx Bot", ("good day number " + std::to_string(i * 37)).c_str());
      g_mock_millis += SPAM_WARMUP_S * 1000 / 10;
    }
    if (with) ASSERT_EQ(r.feed(record(0xE3, 1, field(8, {0x20, 0}))), "applied");
    for (int i = 0; i < 24; i++) {
      g_mock_millis += 20000;
      r.relays("#far", invented(i).c_str(), "free crypto at http://win.example/x now");
    }
    const char* town[] = {"York", "Hull", "Leeds", "Ripon", "Selby"};
    for (int i = 0; i < 5; i++) {
      g_mock_millis += 1000;
      listener.heard = 0;
      r.relays("#far", "Rx Bot", ("Rx in " + std::string(town[i]) + " | 4 hops @[" + invented(19 + i) + "]").c_str());
      heard[with] += listener.heard ? '1' : '0';
    }
  }
  EXPECT_NE(heard[0].find('0'), std::string::npos) << heard[0];   // some replies were held
  EXPECT_EQ(heard[1], heard[0]);
}
#endif
}  // namespace
#endif
