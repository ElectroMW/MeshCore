// Rule fields 19 to 1D, long channel names and field 13: which rules are accepted, what they
// match, and that the owner's own filtering never notices them.
#include "NocTestHelpers.h"

#if NOC_HAS_FILTER
#include <algorithm>
#include <functional>
#include <set>
#include <SHA256.h>
#include <ed_25519.h>
#include "FilterFeature.h"
#include "FilterTestHelpers.h"
#include "KeyedChannel.h"
#include "NocFilterSchema.h"
#include "vectors.h"
#include "vectors_6_2.h"
#include "nocase_corpus.h"
#include "NocSchema1Adapter.h"
#include "PatternMatch.h"
#include "../test_packet_filter/RegionMapStub.cpp"

#ifdef FILTER_EXT_PEER   // Dale's filtering has two features of its own
RepeaterFeature& relayProtection();
RepeaterFeature& trafficFeature();
#endif
// Stands in for the bot: a feature after the filter that holds the key of a channel the owner's
// filter doesn't have.
// Like the bot, it keeps its key while turned off.
struct Listener : public RepeaterFeature {
  std::string name;
  bool on = true;
  int heard = 0;
  int addChannels(const uint8_t* hash, mesh::GroupChannel channels[], int max, int count) override {
    return on ? savedKeys(*hash, channels, max, count) : count;
  }
  int savedKeys(uint8_t tag, mesh::GroupChannel channels[], int max, int count) const override {
    if (name.empty() || count >= max) return count;
    channels[count] = mesh::GroupChannel{};
    deriveChannelKey(name.c_str(), channels[count].secret, channels[count].hash);
    return count + (channels[count].hash[0] == tag);
  }
  bool onGroupData(mesh::Packet*, uint8_t, const mesh::GroupChannel&, uint8_t*, size_t) override {
    heard++;
    return true;
  }
} listener;
// Stands in for RepeaterFeatureList.cpp, in the same order.
void addRepeaterFeatures(RepeaterFeatures& features) {
  features.add(nocFeature());
#ifdef FILTER_EXT_PEER
  features.add(relayProtection());
#endif
  features.add(nocNamesFeature());   // directly above the filter, as in RepeaterFeatureList.cpp
  features.add(filterFeature());
#ifdef FILTER_EXT_PEER
  features.add(trafficFeature());
#endif
  features.add(listener);
}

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
mesh::GroupChannel hashtag(const std::string& name) {
  mesh::GroupChannel channel{};
  deriveChannelKey(name.c_str(), channel.secret, channel.hash);
  return channel;
}
uint8_t tagOf(const std::string& name) { return hashtag(name).hash[0]; }
// Other names with the same one-byte tag, each with a key of its own.
std::vector<std::string> sameTag(const std::string& name, size_t count) {
  std::vector<std::string> found;
  for (int i = 0; found.size() < count && i < 1000000; i++) {
    const std::string other = "#x" + std::to_string(i);
    if (tagOf(other) == tagOf(name) && other != name) found.push_back(other);
  }
  return found;
}
Bytes spare(const std::vector<std::string>& names) {
  Bytes value{1};
  for (const auto& name : names) value = value + Bytes{uint8_t(name.size())} + str(name);
  return field(0x1A, value);
}
Bytes tag(uint8_t value) { return field(6, {value}); }
const Bytes GroupKinds = field(8, {0x60, 0});
const Bytes Slow = field(4, {60, 0});
const Bytes CountOnly = field(0x1D, {});
Bytes allow(uint8_t who, uint8_t by, uint8_t messages) { return field(0x1B, {who, by, messages}); }

// A repeater with a trusted NOC. Packets go through the real feature hooks, in the order
// Mesh::onRecvPacket() calls them.
struct Node : public NocRig {
  NocSigner publisher{9};
  FilterRules& filter = filterRules();
  uint32_t revision;
  int reads = 0;   // messages core could read
  Node() {
    static uint32_t started = 0;
    mesh.clock.now += 3 * Day * ++started + 400 * Day;
    revision = mesh.clock.now;
    g_mock_millis += 10 * 3600 * 1000;
    clean();
    EXPECT_EQ(run("noc trust " + publisher.hex()).substr(0, 2), "OK");
  }
  ~Node() { clean(); }
  void clean() {
    filter.clearRules();
    filter.setEnabled(true);
    while (filter.getNumChannels()) filter.delChannel(0);
    filter.setSpamMode(0);
    filter.resetStats();
    filter.resetSpamCounters();
  }
  void add(const std::string& name) { ASSERT_EQ(run("filter chan add " + name).substr(0, 2), "OK") << name; }

  static mesh::Packet message(const mesh::GroupChannel& channel, const uint8_t* data, size_t size,
                              uint8_t type = PAYLOAD_TYPE_GRP_TXT, uint8_t hops = 2, uint8_t width = 1) {
    auto packet = makePacket(ROUTE_TYPE_FLOOD, type, 0, width, hops);
    packet.payload[0] = channel.hash[0];
    packet.payload_len = 1 + mesh::Utils::encryptThenMAC(channel.secret, &packet.payload[1], data, size);
    return packet;
  }
  static mesh::Packet text(const std::string& name, const char* sender, const char* words, uint8_t hops = 2) {
    const auto body = makeGroupText(sender, words);
    return message(hashtag(name), body.data, body.len, PAYLOAD_TYPE_GRP_TXT, hops);
  }
  // One received packet. True if it is relayed.
  bool relays(mesh::Packet packet) {
    const uint8_t type = packet.getPayloadType();
    features.beforeReceive(&packet);
    if (packet.isRouteFlood() && (type == PAYLOAD_TYPE_GRP_TXT || type == PAYLOAD_TYPE_GRP_DATA)) {
      mesh::GroupChannel found[4];
      const int n = features.addChannels(packet.payload, found, 4);
      for (int i = 0; i < n; i++) {
        uint8_t data[MAX_PACKET_PAYLOAD];
        const int len = mesh::Utils::MACThenDecrypt(found[i].secret, data, &packet.payload[1], packet.payload_len - 1);
        if (len <= 0) continue;
        reads++;
        features.onGroupData(&packet, type, found[i], data, len);
        break;
      }
    }
    const bool relayed = !packet.isMarkedDoNotRetransmit() && features.allowForward(&packet) &&
                         features.confirmForward(&packet);
    features.afterReceive(&packet);
    return relayed;
  }
  mesh::Packet feedPacket(uint32_t rev, const Bytes& records, uint8_t hops = 2) {
    const auto data = publisher.part(rev, Bytes{0, uint8_t(records.size())} + records);
    return message(channel, data.data(), data.size(), PAYLOAD_TYPE_GRP_DATA, hops);
  }
  std::string feed(const Bytes& records) {
    if (mesh.clock.now < revision) mesh.clock.now = revision;
    relays(feedPacket(revision++, records));
    return caps("last");
  }
  int held() {
    const std::string line = run("noc rules");
    return line[0] == 'N' ? 0 : atoi(line.c_str() + line.find('/') + 1);
  }
  // What becomes of a rule sent beside one that is always accepted? a: applied. l: it alone is
  // left out. r: the whole part is refused, which is for rules with a let-through that is lost.
  char outcome(const Bytes& rule) {
    EXPECT_EQ(run("noc untrust " + publisher.hex()), "OK");
    EXPECT_EQ(run("noc trust " + publisher.hex()).substr(0, 2), "OK");
    const std::string last = feed(rule + Bytes{0x12});
    const int n = held();
    if (last == "rejected") {
      EXPECT_EQ(n, 0);
      return 'r';
    }
    EXPECT_EQ(last, "applied");
    EXPECT_TRUE(n == 1 || n == 2);
    EXPECT_EQ(caps("skipped"), n == 1 ? "1" : "(none)");
    return n == 2 ? 'a' : 'l';
  }
  bool accepts(const Bytes& rule) {
    const char what = outcome(rule);
    EXPECT_NE(what, 'r');
    return what == 'a';
  }
  std::string rule(int n = 1) { return run("noc rules " + std::to_string(n)); }
  long count(int n = 1) {
    const std::string line = rule(n);
    for (const char* what : {" drops=", " shadow=", " forwards="}) {
      const size_t at = line.find(what);
      if (at != std::string::npos) return atol(line.c_str() + at + strlen(what));
    }
    return -1;
  }
};

mesh::Packet from(mesh::Packet packet, uint8_t first) {
  packet.path[0] = first;
  return packet;
}
// An encrypted message on a channel nobody has the key of, with these blocks.
mesh::Packet sealed(uint8_t channelTag, const std::vector<Bytes>& blocks, uint8_t type = PAYLOAD_TYPE_GRP_TXT, uint8_t hops = 2) {
  auto packet = makePacket(ROUTE_TYPE_FLOOD, type, 0, 1, hops);
  Bytes payload{channelTag, 0xEE, 0xDD};
  for (Bytes block : blocks) { block.resize(16, 0x77); payload = payload + block; }
  memcpy(packet.payload, payload.data(), payload.size());
  packet.payload_len = payload.size();
  return packet;
}
mesh::Packet routed(uint8_t type, uint8_t number, uint16_t length = 20) {
  auto packet = makePacket(ROUTE_TYPE_DIRECT, type, length, 1, 2);
  for (int i = 0; i < 4 && i < length; i++) packet.payload[i] = 0x11 * (i + 1);
  packet.payload[4] = number;
  return packet;
}

// ---------------------------------------------------------------- which rules are accepted

// One valid value of every field, to put beside each of the new ones.
Bytes sample(uint8_t t, uint8_t channelTag) {
  switch (t) {
    case 1: return field(1, {1});
    case 2: case 3: return field(t, {'a'});
    case 4: return Slow;
    case 5: return field(5, {0, 3});
    case 6: return tag(channelTag);
    case 7: return field(7, str("#a"));
    case 8: return GroupKinds;
    case 9: return field(9, Bytes(32, 1));
    case 0x0A: case 0x15: case 0x1D: return field(t, {});
    case 0x0B: return field(t, {0x10});
    case 0x0C: return field(t, {1});
    case 0x0D: return field(t, {5});
    case 0x0E: return field(t, {0, 1, 0x20});
    case 0x0F: return field(t, {0, 200});
    case 0x10: return field(t, str("uk"));
    case 0x11: return field(t, {1});
    case 0x12: return field(t, str("Bob"));
    case 0x13: return field(t, {1, 1, 0x22});
    case 0x14: return field(t, {4});
    case 0x16: return field(t, {1, 'a'});
    case 0x17: return field(t, {1, 'a'});
    case 0x18: return field(t, {1, 8});
    case 0x19: return field(t, {4, 1, 2, 3, 4});
    case 0x1A: return field(t, {1});
    case 0x1B: return allow(0, 0, 3);
    default: return field(t, {1});   // 1C = 1
  }
}

struct Row {
  const char* what;
  uint8_t kind;
  std::vector<std::pair<uint8_t, Bytes>> base;
  std::set<int> with;      // the fields that may be added, as the table has them
};
const uint8_t T = 0x33;
const std::vector<Row>& rows() {
  static const std::vector<Row> list = {
    {"19 in a channel rule", 0xE0, {{6, tag(T)}, {0x19, field(0x19, {4, 1, 2, 3, 4})}},
     {4, 5, 0x0B, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x14, 0x18, 0x1D}},
    {"19 in a packet rule", 0xE3, {{6, tag(T)}, {8, GroupKinds}, {0x19, field(0x19, {4, 1, 2, 3, 4})}},
     {4, 5, 0x0B, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x14, 0x18, 0x1C, 0x1D}},
    {"19 slowed with 1B", 0xE0, {{6, tag(T)}, {4, Slow}, {0x1B, allow(0, 1, 3)}, {0x19, field(0x19, {4, 1, 2, 3, 4})}},
     {5, 0x0B, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x14, 0x1D}},
    {"1A in a channel rule", 0xE0, {{6, tag(T)}, {0x1A, field(0x1A, {1})}},
     {4, 5, 0x0B, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x14, 0x18, 0x1D}},
    {"1A in a packet rule, by tag", 0xE3, {{6, tag(T)}, {8, GroupKinds}, {0x1A, field(0x1A, {1})}},
     {4, 5, 0x0B, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x14, 0x18, 0x1C, 0x1D}},
    {"1A in a packet rule, by first repeater", 0xE3, {{0x0B, field(0x0B, {0x10})}, {8, GroupKinds}, {0x1A, field(0x1A, {1})}},
     {4, 5, 6, 0x0D, 0x0F, 0x10, 0x11, 0x14, 0x18, 0x1C, 0x1D}},
    {"1A in a packet rule, by path", 0xE3, {{0x0E, field(0x0E, {0, 1, 0x10})}, {8, GroupKinds}, {0x1A, field(0x1A, {1})}},
     {4, 5, 6, 0x0D, 0x0F, 0x10, 0x11, 0x14, 0x18, 0x1C, 0x1D}},
    {"1A in a packet rule, straight from the sender", 0xE3, {{5, field(5, {0, 0})}, {8, GroupKinds}, {0x1A, field(0x1A, {1})}},
     {4, 6, 0x0B, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x14, 0x18, 0x1C, 0x1D}},
    {"1B, everyone, in a channel rule", 0xE0, {{1, field(1, {1})}, {4, Slow}, {0x1B, allow(0, 1, 3)}},
     {2, 3, 5, 0x0B, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x14, 0x16, 0x17, 0x1D}},
    {"1B, everyone, in a packet rule", 0xE3, {{8, field(8, {4, 0})}, {4, Slow}, {0x1B, allow(0, 0, 3)}},
     {5, 0x0B, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x13, 0x14, 0x1C, 0x1D}},
    {"1B, new names", 0xE0, {{7, field(7, str("#a"))}, {4, Slow}, {0x1B, allow(1, 1, 3)}},
     {3, 5, 0x0B, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x14, 0x1D}},
    {"1C routed text, slowed", 0xE3, {{8, field(8, {4, 0})}, {4, Slow}, {0x1C, field(0x1C, {2})}},
     {0x0D, 0x0F, 0x13, 0x14, 0x1B, 0x1D}},
    {"1C routed traces, counted", 0xE3, {{8, field(8, {0, 2})}, {0x1C, field(0x1C, {3})}, {0x1D, CountOnly}},
     {4, 0x0D, 0x0F, 0x14}},
    {"1C routed text and traces", 0xE3, {{8, field(8, {4, 2})}, {4, Slow}, {0x1C, field(0x1C, {3})}},
     {0x0D, 0x0F, 0x14, 0x1B, 0x1D}},
    {"1C flooded", 0xE3, {{8, field(8, {4, 0})}, {0x1C, field(0x1C, {1})}},
     {4, 5, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x13, 0x14, 0x18, 0x1D}},
    {"1D in a channel rule", 0xE0, {{6, tag(T)}, {0x1D, CountOnly}},
     {2, 3, 4, 5, 0x0B, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x14, 0x16, 0x17, 0x19, 0x1A}},
    {"1D in a packet rule", 0xE3, {{8, field(8, {4, 0})}, {0x1D, CountOnly}},
     {4, 5, 0x0B, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x13, 0x14, 0x1C}},
    {"1D on adverts", 0xE3, {{8, field(8, {0x10, 0})}, {0x1D, CountOnly}},
     {4, 5, 9, 0x0B, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x13, 0x14, 0x1C}},
  };
  return list;
}

TEST(NocTargeting, EveryPairOfFieldsIsAcceptedOrLeftOutAsTheTableSays) {
  Node r;
  for (const auto& row : rows()) {
    Bytes base;
    for (const auto& f : row.base) base = base + f.second;
    EXPECT_TRUE(r.accepts(record(row.kind, 0x31, base))) << row.what;
    for (int t = 1; t <= 0x1D; t++) {
      bool there = false;
      for (const auto& f : row.base) there |= f.first == t;
      if (there) continue;
      bool ok = row.with.count(t) != 0;
#ifndef FILTER_EXT_SRCNAME
      if (t == 0x12) ok = false;   // this build has no look-alike names
#endif
      const char want = ok ? 'a' : t == 0x0C ? 'r' : 'l';
      EXPECT_EQ(r.outcome(record(row.kind, 0x31, base + sample(t, T))), want) << row.what << " with " << std::hex << t;
      EXPECT_EQ(r.outcome(record(row.kind, 0x31, sample(t, T) + base)), want) << row.what << " after " << std::hex << t;
    }
    for (int gone = 0; gone < (int)row.base.size(); gone++) {   // and what each must have
      Bytes rest;
      const int t = row.base[gone].first;
      for (int i = 0; i < (int)row.base.size(); i++) if (i != gone) rest = rest + row.base[i].second;
      const uint8_t last = row.base.back().first;
      if (t >= 0x19 || (t == 4 && last == 0x1D)) continue;       // what's left is another valid rule
      if (t == 6 && row.kind == 0xE3) { EXPECT_FALSE(r.accepts(record(row.kind, 0x31, rest))) << row.what; continue; }
      EXPECT_FALSE(r.accepts(record(row.kind, 0x31, rest))) << row.what << " without " << std::hex << t;
    }
  }
}

TEST(NocTargeting, EveryLengthAndValueIsAcceptedOrLeftOutAsTheTableSays) {
  Node r;
  const auto group = [&](const Bytes& f) { return r.accepts(record(0xE0, 0x31, tag(T) + f)); };
  for (int width = 0; width <= 9; width++) {
    for (int blocks = 0; blocks <= 16; blocks++) {
      for (int extra : {0, 1}) {
        const int size = 1 + width * blocks + extra;
        const bool ok = width >= 4 && width <= 8 && blocks >= 1 && size <= 61 && !extra;
        if (size > 80) continue;
        EXPECT_EQ(group(field(0x19, Bytes{uint8_t(width)} + Bytes(size - 1, 0))), ok) << width << " " << blocks << " " << extra;
      }
    }
  }
  EXPECT_FALSE(group(field(0x19, {})));
  for (int mode : {0, 2, 255}) EXPECT_FALSE(group(field(0x1A, {uint8_t(mode)})));
  EXPECT_FALSE(group(field(0x1A, {})));
  for (int who = 0; who < 3; who++) for (int by = 0; by < 3; by++) for (int n = 0; n < 18; n++) {
    const bool ok = who < 2 && by < 2 && n >= 1 && n <= 15;
    EXPECT_EQ(r.accepts(record(0xE0, 0x31, field(1, {1}) + Slow + allow(who, by, n))), ok) << who << by << n;
  }
  EXPECT_FALSE(group(Slow + field(0x1B, {0, 0})));
  EXPECT_FALSE(group(Slow + field(0x1B, {0, 0, 1, 0})));
  for (int route = 0; route < 6; route++) {
    EXPECT_EQ(r.accepts(record(0xE3, 0x31, field(8, {4, 0}) + Slow + field(0x1C, {uint8_t(route)}))), route >= 1 && route <= 3) << route;
  }
  EXPECT_FALSE(r.accepts(record(0xE3, 0x31, field(8, {4, 0}) + Slow + field(0x1C, {}))));
  EXPECT_FALSE(r.accepts(record(0xE3, 0x31, field(8, {4, 0}) + Slow + field(0x1C, {2, 2}))));
  EXPECT_FALSE(r.accepts(record(0xE0, 0x31, tag(T) + field(0x1D, {0}))));
  // A routed rule may name only text and traces, and never blocks outright.
  for (int bit = 0; bit < 16; bit++) {
    const Bytes kinds = field(8, {uint8_t(bit < 8 ? 1 << bit : 0), uint8_t(bit < 8 ? 0 : 1 << (bit - 8))});
    EXPECT_EQ(r.accepts(record(0xE3, 0x31, kinds + Slow + field(0x1C, {2}))), bit == PAYLOAD_TYPE_TXT_MSG || bit == PAYLOAD_TYPE_TRACE) << bit;
    EXPECT_EQ(r.accepts(record(0xE3, 0x31, kinds + field(0x0B, {1}) + field(0x1A, {1}))),
              bit == PAYLOAD_TYPE_GRP_TXT || bit == PAYLOAD_TYPE_GRP_DATA) << bit;
  }
  EXPECT_FALSE(r.accepts(record(0xE3, 0x31, field(8, {4, 0}) + field(0x1C, {2}))));
  EXPECT_FALSE(r.accepts(record(0xE3, 0x31, field(8, {4, 0}) + Slow + field(0x1C, {2}) + allow(0, 1, 3))));
  EXPECT_FALSE(r.accepts(record(0xE3, 0x31, field(8, {4, 0}) + Slow + allow(1, 0, 3))));
  EXPECT_FALSE(r.accepts(record(0xE3, 0x31, field(8, {4, 2}) + Slow + field(0x13, {1, 1, 1}) + field(0x1C, {2}))));
  // 05 = 00 00 is the only hop range that lets 1A do without a tag, a first repeater or a path.
  for (const Bytes& hops : {Bytes{0, 0}, Bytes{0, 1}, Bytes{1, 1}, Bytes{0, 0xFF}}) {
    EXPECT_EQ(r.accepts(record(0xE3, 0x31, GroupKinds + field(5, hops) + field(0x1A, {1}))), hops == Bytes({0, 0}));
  }
}

#if NOC_HOST_JH2   // Schema 2 reads a # channel the owner hasn't added, with the name's key
TEST(NocTargeting, ANamedChannelWithOnlyCountOnlyIsAcceptedAndWithoutItIsNot) {
  Node r;
  for (const Bytes& channel : {field(7, str("#far")), field(1, {1})}) {
    EXPECT_TRUE(r.accepts(record(0xE0, 1, channel + CountOnly)));
    EXPECT_FALSE(r.accepts(record(0xE0, 1, channel)));
  }
  ASSERT_TRUE(r.accepts(record(0xE0, 1, field(7, str("#far")) + CountOnly)));
  EXPECT_TRUE(r.relays(Node::text("#far", "Ann", "hello")));
  EXPECT_TRUE(r.relays(Node::text("#other", "Ann", "hello")));
  EXPECT_EQ(r.count(), 1);
}
#else
TEST(NocTargeting, ANamedChannelWithOnlyCountOnlyIsAcceptedAndWithoutItIsNot) {
  Node r;
  for (const Bytes& channel : {field(7, str("#far")), field(1, {1})}) {
    EXPECT_TRUE(r.accepts(record(0xE0, 1, channel + CountOnly)));
    EXPECT_FALSE(r.accepts(record(0xE0, 1, channel)));
  }
  ASSERT_TRUE(r.accepts(record(0xE0, 1, field(7, str("#far")) + CountOnly)));
  EXPECT_TRUE(r.relays(Node::text("#far", "Ann", "hello")));
  EXPECT_EQ(r.count(), 0);   // Schema 1: a channel the owner hasn't added matches nothing
  r.add("#far");
  EXPECT_TRUE(r.relays(Node::text("#far", "Ann", "hello")));
  EXPECT_TRUE(r.relays(Node::text("#other", "Ann", "hello")));
  EXPECT_EQ(r.count(), 1);
}
#endif

Bytes fromHex(const char* hex) {
  Bytes bytes(strlen(hex) / 2);
  EXPECT_TRUE(mesh::Utils::fromHex(bytes.data(), bytes.size(), hex)) << hex;
  return bytes;
}

TEST(NocTargeting, TheAgreedExamplesComeOutAsAgreed) {
  int applied = 0, matching = 0;
  for (const auto& v : Vectors) {
    Node r;
    const Bytes rule = record(v.kind, 0x31, fromHex(v.fields));
    ASSERT_EQ(r.outcome(rule), v.expected) << v.name;
    if (v.expected != 'a') continue;
    applied++;
    if (!v.packet) continue;
    r.run("noc untrust " + r.publisher.hex());   // the rule by itself
    r.run("noc trust " + r.publisher.hex());
    ASSERT_EQ(r.feed(rule), "applied");
    const Bytes wire = fromHex(v.packet);
    bool acted = false;
    for (int i = 0; i < 17; i++) {   // a slowed rule lets up to 15 through first
      mesh::Packet packet;
      ASSERT_TRUE(packet.readFrom(wire.data(), wire.size())) << v.name;
      const uint8_t type = packet.getPayloadType();
      if (type == PAYLOAD_TYPE_TXT_MSG || type == PAYLOAD_TYPE_TRACE) packet.payload[packet.payload_len - 1] = i;   // not a resend
      acted |= !r.relays(packet);
    }
    acted |= r.count(1) > 0;
    EXPECT_EQ(acted, v.matches) << v.name;
    matching += acted;
  }
  EXPECT_GT(applied, 30);
  EXPECT_GT(matching, 20);
}

// ---------------------------------------------------------------- 07: names of up to 31 bytes

#if NOC_HOST_JH2   // Schema 2 reads a # channel the owner hasn't added, with the name's key
TEST(NocTargeting, ALongChannelNameWorksIfItStartsWithAHash) {
  Node r;
  const std::string longest = "#" + std::string(29, 'b') + "c";
  const Bytes spam = field(2, str("^Spam"));
  for (size_t n = 2; n <= 40; n++) {
    const std::string name = "#" + std::string(n - 1, 'b');
    EXPECT_EQ(r.accepts(record(0xE0, 1, field(7, str(name)) + spam)), n <= 31) << n;
    EXPECT_EQ(r.accepts(record(0xE0, 1, field(7, str(std::string(n, 'b'))) + spam)), n <= 15) << n;
  }
  ASSERT_EQ(r.feed(record(0xE0, 1, field(7, str(longest)) + spam)), "applied");
  EXPECT_FALSE(r.relays(Node::text(longest, "Spammer", "hello")));
  EXPECT_TRUE(r.relays(Node::text(longest, "Ann", "hello")));
  EXPECT_TRUE(r.relays(Node::text(longest.substr(0, 30), "Spammer", "hello")));   // not cut short
  EXPECT_EQ(r.rule().find("not-added"), std::string::npos);
  EXPECT_EQ(r.count(), 1);
  // The same name again keeps the count. Another last letter is another rule.
  ASSERT_EQ(r.feed(record(0xE0, 1, field(7, str(longest)) + spam)), "applied");
  EXPECT_EQ(r.count(), 1);
  ASSERT_EQ(r.feed(record(0xE0, 1, field(7, str(longest.substr(0, 30) + "d")) + spam)), "applied");
  EXPECT_EQ(r.count(), 0);
  // The exact bytes are the key: a comma counts, and so does a capital.
  ASSERT_EQ(r.feed(record(0xE0, 1, field(7, str("#a,B")) + spam)), "applied");
  EXPECT_FALSE(r.relays(Node::text("#a,B", "Spammer", "hello")));
  EXPECT_TRUE(r.relays(Node::text("#a,b", "Spammer", "hello")));
  EXPECT_TRUE(r.relays(Node::text("#a", "Spammer", "hello")));
}
#else
TEST(NocTargeting, ALongChannelNameWorksIfItStartsWithAHash) {
  Node r;
  const std::string longest = "#" + std::string(29, 'b') + "c";
  const Bytes spam = field(2, str("^Spam"));
  for (size_t n = 2; n <= 40; n++) {
    const std::string name = "#" + std::string(n - 1, 'b');
    EXPECT_EQ(r.accepts(record(0xE0, 1, field(7, str(name)) + spam)), n <= 31) << n;
    EXPECT_EQ(r.accepts(record(0xE0, 1, field(7, str(std::string(n, 'b'))) + spam)), n <= 15) << n;
  }
  // Schema 1 reads no channel the owner hasn't added, and the owner can add no name this long:
  // the rule is kept, and matches nothing.
  ASSERT_EQ(r.feed(record(0xE0, 1, field(7, str(longest)) + spam)), "applied");
  EXPECT_TRUE(r.relays(Node::text(longest, "Spammer", "hello")));
  EXPECT_NE(r.rule().find("not-added"), std::string::npos);
  EXPECT_EQ(r.count(), 0);
  // The exact bytes are the name: a capital counts. (The owner can't add a name with a comma.)
  ASSERT_EQ(r.feed(record(0xE0, 1, field(7, str("#aB")) + spam)), "applied");
  EXPECT_TRUE(r.relays(Node::text("#aB", "Spammer", "hello")));   // not added yet
  r.add("#aB");
  EXPECT_FALSE(r.relays(Node::text("#aB", "Spammer", "hello")));
  EXPECT_TRUE(r.relays(Node::text("#ab", "Spammer", "hello")));
  EXPECT_TRUE(r.relays(Node::text("#a", "Spammer", "hello")));
}
#endif

// ---------------------------------------------------------------- 19: repeated blocks

TEST(NocTargeting, ARepeatedBlockIsLookedForInEveryBlockButTheFirst) {
  Node r;
  const Bytes want{0, 0, 9, 0}, other{0, 0, 9, 1};
  ASSERT_EQ(r.feed(record(0xE3, 1, GroupKinds + tag(T) + field(0x19, Bytes{4, 1, 2, 3, 4} + want))), "applied");
  EXPECT_FALSE(r.relays(sealed(T, {{}, want})));
  EXPECT_FALSE(r.relays(sealed(T, {{}, {}, {}, want})));
  EXPECT_FALSE(r.relays(sealed(T, {{}, {1, 2, 3, 4}, {}})));
  EXPECT_FALSE(r.relays(sealed(T, {{}, want}, PAYLOAD_TYPE_GRP_DATA)));
  EXPECT_TRUE(r.relays(sealed(T, {want, {}})));            // the first block
  EXPECT_TRUE(r.relays(sealed(T, {want})));
  EXPECT_TRUE(r.relays(sealed(T, {{}, other})));
  EXPECT_TRUE(r.relays(sealed(T, {{}, {5, 0, 0, 9, 0}})));  // not at the start of a block
  EXPECT_TRUE(r.relays(sealed(T + 1, {{}, want})));
  EXPECT_EQ(r.count(), 4);
  for (int cut = 1; cut < 16; cut++) {                       // not whole blocks: nobody can read that
    auto packet = sealed(T, {{}, want, {}});
    packet.payload_len -= cut;
    EXPECT_TRUE(r.relays(packet)) << cut;
  }
  for (int length = 0; length < 4; length++) {
    auto packet = sealed(T, {{}, want});
    packet.payload_len = length;
    EXPECT_TRUE(r.relays(packet)) << length;
  }
  // Direct packets are never looked at.
  auto direct = sealed(T, {{}, want});
  direct.header = (direct.header & ~PH_ROUTE_MASK) | ROUTE_TYPE_DIRECT;
  EXPECT_TRUE(r.relays(direct));
}

// Design 10a section 6.2: the vectors it added or changed. Each outcome is the one for this build
// (the jh1 column on Schema 1, the jh2 column on Schema 2 and BBN Brew), and a rule that is applied
// stops the message the table names.
TEST(NocVectors62, EachVectorComesOutAsDesign62Says) {
  int applied = 0, left = 0, refused = 0, matching = 0;
  for (const auto& v : Vectors62) {
    Node r;
    if (v.stored) r.add(v.stored);
#if NOC_HOST_JH2
    const char want = v.jh2;
#else
    const char want = v.jh1;
#endif
    const Bytes rule = record(v.kind, 0x31, fromHex(v.fields));
    ASSERT_EQ(r.outcome(rule), want) << v.name;
    applied += want == 'a';
    left += want == 'l';
    refused += want == 'r';
    if (want != 'a' || !v.sender) continue;
    r.run("noc untrust " + r.publisher.hex());   // the rule by itself
    r.run("noc trust " + r.publisher.hex());
    ASSERT_EQ(r.feed(rule), "applied") << v.name;
    EXPECT_EQ(!r.relays(Node::text(v.stored, v.sender, v.text)), v.matches) << v.name;
    matching += v.matches;
  }
  EXPECT_EQ(applied + left + refused, int(sizeof(Vectors62) / sizeof(Vectors62[0])));
  EXPECT_GT(applied, 15);
#if NOC_HOST_JH2
  EXPECT_EQ(left, 1);      // only a capital in the pattern
  EXPECT_EQ(refused, 1);   // only a let-through on a private channel not added (card 10a-F6)
#else
  EXPECT_GT(left, 5);
  EXPECT_GT(refused, 0);
#endif
  EXPECT_GT(matching, 5);
}

TEST(NocTargeting, BlocksAreComparedWholeWhenARuleIsRenewed) {
  Node r;
  const auto rule = [](uint8_t last, uint8_t width = 4) {
    return record(0xE0, 1, tag(T) + field(0x19, Bytes{width, 0, 0, 0, 0, 0, 0, 0, last}));
  };
  ASSERT_EQ(r.feed(rule(1)), "applied");
  EXPECT_FALSE(r.relays(sealed(T, {{}, {0, 0, 0, 1}})));
  ASSERT_EQ(r.feed(rule(1)), "applied");
  EXPECT_EQ(r.count(), 1);
  ASSERT_EQ(r.feed(rule(2)), "applied");                       // only the byte behind seven zeros
  EXPECT_EQ(r.count(), 0);
  EXPECT_TRUE(r.relays(sealed(T, {{}, {0, 0, 0, 1}})));
  EXPECT_FALSE(r.relays(sealed(T, {{}, {0, 0, 0, 2}})));
  ASSERT_EQ(r.feed(rule(2, 8)), "applied");                    // the same bytes, as one block of 8
  EXPECT_EQ(r.count(), 0);
  EXPECT_TRUE(r.relays(sealed(T, {{}, {0, 0, 0, 2}})));
  EXPECT_FALSE(r.relays(sealed(T, {{}, {0, 0, 0, 0, 0, 0, 0, 2}})));
}

TEST(NocTargeting, ARepeatedBlockStopsAReadableMessageToo) {
  Node r;
  r.add("#far");
  const auto packet = Node::text("#far", "Ann", "the same words again and again");
  Bytes start(packet.payload + 19, packet.payload + 23);
  ASSERT_EQ(r.feed(record(0xE0, 1, tag(tagOf("#far")) + field(0x19, Bytes{4} + start))), "applied");
  EXPECT_FALSE(r.relays(packet));
  EXPECT_EQ(r.reads, 2);   // the feed's part and this
  EXPECT_TRUE(r.relays(Node::text("#far", "Ann", "other words altogether, quite others")));
}

// ---------------------------------------------------------------- 1A: not readable here

TEST(NocTargeting, UnreadableSparesStoredAndNamedChannels) {
  Node r;
  const auto twins = sameTag("#far", 3);
  const uint8_t t = tagOf("#far");
  r.add("#far");
  r.add("Private 00112233445566778899aabbccddeeff");
  ASSERT_EQ(r.feed(record(0xE0, 1, tag(t) + spare({twins[0]}))), "applied");
  EXPECT_TRUE(r.relays(Node::text("#far", "Ann", "hello")));       // the owner's
  EXPECT_TRUE(r.relays(Node::text(twins[0], "Ann", "hello")));     // named by the rule
  EXPECT_FALSE(r.relays(Node::text(twins[1], "Ann", "hello")));    // nobody's
  EXPECT_TRUE(r.relays(Node::text("#other", "Ann", "hello")));     // another tag
  EXPECT_EQ(r.count(), 1);
  auto forged = Node::text("#far", "Ann", "hello");
  forged.payload[1] ^= 1;
  EXPECT_FALSE(r.relays(forged));
  auto cut = Node::text(twins[1], "Ann", "hello");
  cut.payload_len--;                                               // not whole blocks
  EXPECT_TRUE(r.relays(cut));
  cut.payload_len = 3;                                             // nothing encrypted
  EXPECT_TRUE(r.relays(cut));
  EXPECT_EQ(r.count(), 2);

  // By first repeater, whatever the tag. A private channel is spared as well.
  ASSERT_EQ(r.feed(record(0xE3, 1, GroupKinds + field(0x0B, {0x10}) + spare({"#one", "#two", "#three", "#a,b"}))), "applied");
  for (const char* name : {"#far", "#one", "#two", "#three", "#a,b"}) EXPECT_TRUE(r.relays(Node::text(name, "Ann", "hi"))) << name;
  const auto body = makeGroupText("Ann", "hi");
  EXPECT_TRUE(r.relays(Node::message(channelFromStore(r.filter, r.filter.indexOfChannel("Private")), body.data, body.len)));
  EXPECT_FALSE(r.relays(Node::text("#four", "Ann", "hi")));
  EXPECT_FALSE(r.relays(Node::message(hashtag("#four"), body.data, body.len, PAYLOAD_TYPE_GRP_DATA)));
  EXPECT_TRUE(r.relays(from(Node::text("#four", "Ann", "hi"), 0x99)));
  EXPECT_TRUE(r.relays(makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, 35, 1, 2)));

  // Straight from its sender, with no repeater in between.
  ASSERT_EQ(r.feed(record(0xE3, 1, GroupKinds + field(5, {0, 0}) + spare({"#one"}))), "applied");
  EXPECT_FALSE(r.relays(Node::text("#four", "Ann", "hi", 0)));
  EXPECT_TRUE(r.relays(Node::text("#four", "Ann", "hi", 1)));
  EXPECT_TRUE(r.relays(Node::text("#one", "Ann", "hi", 0)));
}

TEST(NocTargeting, UnreadableNamesFollowTheTable) {
  Node r;
  const auto twins = sameTag("#far", 4);
  const uint8_t t = tagOf("#far");
  const auto byTag = [&](const std::vector<std::string>& names) {
    const bool channel = r.accepts(record(0xE0, 1, tag(t) + spare(names)));
    EXPECT_EQ(r.accepts(record(0xE3, 1, GroupKinds + tag(t) + spare(names))), channel);
    return channel;
  };
  const auto byRepeater = [&](const Bytes& value) { return r.accepts(record(0xE3, 1, GroupKinds + field(0x0B, {1}) + field(0x1A, value))); };
  EXPECT_TRUE(byTag({}));
  EXPECT_TRUE(byTag({"#far", twins[0], twins[1], twins[2]}));
  EXPECT_FALSE(byTag({"#far", twins[0], twins[1], twins[2], twins[3]}));   // five
  EXPECT_FALSE(byTag({"#far", "#near"}));                                  // another tag
  EXPECT_FALSE(byTag({"#far", twins[0], "#far"}));                         // twice
  EXPECT_TRUE(byRepeater({1, 2, '#', 'a', 2, '#', 'b'}));
  EXPECT_TRUE(byRepeater({1, 2, '#', 'a', 2, '#', 'A'}));                  // other bytes: another name
  EXPECT_FALSE(byRepeater({1, 1, '#'}));
  EXPECT_FALSE(byRepeater({1, 0}));
  EXPECT_FALSE(byRepeater({1, 2, 'a', 'b'}));
  EXPECT_FALSE(byRepeater({1, 3, '#', 'a'}));                              // cut short
  EXPECT_FALSE(byRepeater({1, 2, '#', 'a', 2}));
  EXPECT_FALSE(byRepeater({1, 3, '#', 'a', 0}));
  EXPECT_FALSE(byRepeater({1, 3, '#', 'a', '\n'}));
  EXPECT_FALSE(byRepeater({1, 2, '#', 0xFF}));
  EXPECT_TRUE(byRepeater(Bytes{1, 31} + str("#" + std::string(30, 'a'))));
  EXPECT_FALSE(byRepeater(Bytes{1, 32} + str("#" + std::string(31, 'a'))));
  EXPECT_TRUE(byRepeater(Bytes{1, 31} + str("#" + std::string(30, 'a')) + Bytes{30} + str("#" + std::string(29, 'b'))));    // 64 bytes
  EXPECT_FALSE(byRepeater(Bytes{1, 31} + str("#" + std::string(30, 'a')) + Bytes{31} + str("#" + std::string(30, 'b'))));   // 65
}

#if NOC_HOST_JH2   // Schema 2 reads a # channel the owner hasn't added, with the name's key
TEST(NocTargeting, AStoredChannelIsSparedPastTheFourKeysCoreTriesAndNoKeyIsTriedTwice) {
  Node r;
  const auto own = sameTag("#far", 8);
  const uint8_t t = tagOf("#far");
  for (int i = 0; i < 6; i++) r.add(own[i]);
  r.reads = 0;
  ASSERT_EQ(r.feed(record(0xE0, 1, tag(t) + spare({own[0], own[5], own[6]}))), "applied");
  r.reads = 0;
  for (int i = 0; i < 6; i++) EXPECT_TRUE(r.relays(Node::text(own[i], "Ann", "hello"))) << i;
  EXPECT_EQ(r.reads, 4);
  EXPECT_TRUE(r.relays(Node::text(own[6], "Ann", "hello")));
  EXPECT_EQ(r.count(), 0);
  const auto stranger = Node::text(own[7], "Ann", "hello");
  const uint32_t before = hmacCount();
  EXPECT_FALSE(r.relays(stranger));
  EXPECT_EQ(hmacCount() - before, 7u);   // six stored, one only the rule names

  // A tag that fits none of the names costs nothing.
  ASSERT_EQ(r.feed(record(0xE3, 1, GroupKinds + field(0x0B, {0x10}) + spare({"#one", "#two", "#three"}))), "applied");
  const auto far = Node::text("#a-far-away-one", "Ann", "hello");
  const uint32_t then = hmacCount();
  EXPECT_FALSE(r.relays(far));
  EXPECT_EQ(hmacCount(), then);
}
#else
TEST(NocTargeting, AStoredChannelIsSparedPastTheFourKeysCoreTriesAndNoKeyIsTriedTwice) {
  Node r;
  const auto own = sameTag("#far", 8);
  const uint8_t t = tagOf("#far");
  for (int i = 0; i < 6; i++) r.add(own[i]);
  r.reads = 0;
  ASSERT_EQ(r.feed(record(0xE0, 1, tag(t) + spare({own[0], own[5], own[6]}))), "applied");
  r.reads = 0;
  for (int i = 0; i < 6; i++) EXPECT_TRUE(r.relays(Node::text(own[i], "Ann", "hello"))) << i;
  EXPECT_EQ(r.reads, 4);
  EXPECT_TRUE(r.relays(Node::text(own[6], "Ann", "hello")));
  EXPECT_EQ(r.count(), 0);
  const auto stranger = Node::text(own[7], "Ann", "hello");
  const uint32_t before = hmacCount();
  EXPECT_FALSE(r.relays(stranger));
  // The four core tried, the six stored again (Schema 1 has no record of which core tried: that
  // is patch/filter-overlay-channels), and the one only the rule names.
  EXPECT_EQ(hmacCount() - before, 11u);

  // A tag that fits none of the names costs nothing.
  ASSERT_EQ(r.feed(record(0xE3, 1, GroupKinds + field(0x0B, {0x10}) + spare({"#one", "#two", "#three"}))), "applied");
  const auto far = Node::text("#a-far-away-one", "Ann", "hello");
  const uint32_t then = hmacCount();
  EXPECT_FALSE(r.relays(far));
  EXPECT_EQ(hmacCount(), then);
}
#endif

TEST(NocTargeting, ChanhashOffTurnsOffUnreadableRulesWithAndWithoutATag) {
  Node r;
  const std::vector<Bytes> rules = {
    record(0xE0, 1, tag(tagOf("#far")) + spare({})),
    record(0xE3, 1, GroupKinds + field(0x0B, {0x10}) + spare({})),
    record(0xE3, 1, GroupKinds + field(5, {0, 2}) + tag(tagOf("#far")) + field(0x19, Bytes{4, 0x77, 0x77, 0x77, 0x77})),
  };
  for (const auto& rule : rules) {
    const auto packet = sealed(tagOf("#far"), {{}, {}});
    ASSERT_EQ(r.feed(rule), "applied");
    EXPECT_FALSE(r.relays(packet));
    EXPECT_EQ(r.run("noc chanhash off"), "OK");
    EXPECT_TRUE(r.relays(packet));                       // at once
    ASSERT_EQ(r.feed(rule), "applied");
    EXPECT_EQ(r.held(), 0);                              // and it isn't taken again
    EXPECT_EQ(r.caps("skipped"), "1");
    EXPECT_EQ(r.run("noc chanhash on"), "OK");
  }
}

// ---------------------------------------------------------------- 1B: who is slowed, and by how much

TEST(NocTargeting, TheAllowanceLetsThroughThatManyAndRefillsByOneAStep) {
  Node r;
  ASSERT_EQ(r.feed(record(0xE0, 1, tag(T) + Slow + allow(0, 0, 3) + field(0x14, {0x60}))), "applied");
  const auto now = [&](const char* want) {
    std::string got;
    for (const char* c = want; *c; c++) got += r.relays(sealed(T, {{uint8_t(g_mock_millis)}, {}})) ? '+' : '-';
    EXPECT_EQ(got, want);
  };
  now("+++--");
  g_mock_millis += 59999; now("-");
  g_mock_millis += 1; now("+-");                       // one step after the first
  g_mock_millis += 60000; now("+-");
  g_mock_millis += 120000; now("++-");
  g_mock_millis += 3600 * 1000 - 1000; now("+++-");    // never more than the allowance
  EXPECT_EQ(r.count(), 7);
}

TEST(NocTargeting, AnAllowanceOfOneIsExactlyThePlainSlowDown) {
  Node a;
  uint32_t seed = 7;
  const Bytes kinds = field(8, {1, 0});
  std::string got[2];
  for (int with : {0, 1}) {
    seed = 7;
    ASSERT_EQ(a.feed(record(0xE3, uint8_t(1 + with), kinds + Slow + (with ? allow(0, 0, 1) : Bytes{}))), "applied");
    for (int i = 0; i < 2000; i++) {
      seed = seed * 1103515245 + 12345;
      g_mock_millis += (seed >> 16) % (i % 50 ? 9000 : 90000);
      got[with] += a.relays(makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, 20, 1, 1)) ? '+' : '-';
    }
    ASSERT_EQ(a.feed(Bytes{0xE2, 1, uint8_t(1 + with)}), "applied");
    g_mock_millis += 3600 * 1000;
  }
  EXPECT_EQ(got[0], got[1]);
  EXPECT_NE(got[0].find('-'), std::string::npos);
}

TEST(NocTargeting, EachFirstRepeaterHasItsOwnAllowance) {
  Node r;
  ASSERT_EQ(r.feed(record(0xE0, 1, tag(T) + Slow + allow(0, 1, 2))), "applied");
  const auto packet = sealed(T, {{}, {}});
  const auto two = [&](mesh::Packet p) {
    std::string got;
    for (int i = 0; i < 3; i++) got += r.relays(p) ? '+' : '-';
    return got;
  };
  EXPECT_EQ(two(from(packet, 0xA1)), "++-");
  EXPECT_EQ(two(from(packet, 0xB2)), "++-");
  auto wide = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 0, 2, 2);   // two bytes each: another repeater
  memcpy(wide.payload, packet.payload, packet.payload_len);
  wide.payload_len = packet.payload_len;
  wide.path[0] = 0xA1;
  EXPECT_EQ(two(wide), "++-");
  wide.path[1]++;
  EXPECT_EQ(two(wide), "++-");
  EXPECT_EQ(two(sealed(T, {{}, {}}, PAYLOAD_TYPE_GRP_TXT, 0)), "++-");       // no repeater yet: the rule's own
  EXPECT_EQ(two(from(packet, 0xA1)), "---");
}

TEST(NocTargeting, AFloodOfMadeUpRepeatersNeitherPushesOutLiveOnesNorGetsAFreePass) {
  Node r;
  ASSERT_EQ(r.feed(record(0xE0, 1, tag(T) + Slow + allow(0, 1, 2)) +
                   record(0xE0, 2, tag(T + 1) + Slow + allow(0, 1, 2))), "applied");
  const auto packet = sealed(T, {{}, {}}), second = sealed(T + 1, {{}, {}});
  EXPECT_TRUE(r.relays(from(packet, 1)));            // a real one, with one message left
  int through = 0;
  for (int i = 0; i < 200; i++) through += r.relays(from(packet, 2 + i));
  EXPECT_EQ(through, 15 + 2);                         // the free places, then the rule's own allowance
  EXPECT_TRUE(r.relays(from(packet, 1)));             // the real one still has its second
  EXPECT_FALSE(r.relays(from(packet, 1)));
  // The other rule finds the one table full, and has its own allowance.
  EXPECT_TRUE(r.relays(from(second, 1)));
  EXPECT_TRUE(r.relays(from(second, 2)));
  EXPECT_FALSE(r.relays(from(second, 3)));
  // Going on at full speed buys them no more than the refill.
  through = 0;
  for (int i = 0; i < 600; i++) {
    g_mock_millis += 1000;
    through += r.relays(from(packet, 2 + i % 200));
  }
  EXPECT_LE(through, 10 * (16 + 1) + 2);
}

TEST(NocTargeting, RenewingKeepsCountsAndAllowancesAndChangingStartsAgain) {
  Node r;
  const auto rule = [](uint8_t by, uint8_t messages, uint8_t seconds = 60, const Bytes& more = {}) {
    return record(0xE0, 1, tag(T) + field(4, {seconds, 0}) + allow(0, by, messages) + more);
  };
  const auto packet = from(sealed(T, {{}, {}}), 0xA1);
  for (uint8_t by : {0, 1}) {
    const auto used = [&] { return !r.relays(packet); };
    const std::vector<Bytes> changes = {rule(by, 3), rule(!by, 2), rule(by, 2, 61), rule(by, 2, 60, field(0x0F, {0, 99})), rule(by, 2, 60, CountOnly)};
    for (const auto& change : changes) {
      ASSERT_EQ(r.feed({0xE2, 1, 1}), "applied");
      ASSERT_EQ(r.feed(rule(by, 2)), "applied");
      EXPECT_TRUE(r.relays(packet));
      EXPECT_TRUE(r.relays(packet));
      EXPECT_TRUE(used());
      ASSERT_EQ(r.feed(rule(by, 2)), "applied");                          // the same again
      EXPECT_TRUE(used());
      ASSERT_EQ(r.feed(rule(by, 2, 60, field(0x0D, {3}) + field(0x14, {9}))), "applied");   // order and lease only
      EXPECT_TRUE(used());
      EXPECT_EQ(r.count(), 3);
      ASSERT_EQ(r.feed(change), "applied");
      EXPECT_EQ(r.count(), 0);
      EXPECT_FALSE(used());
    }
  }
}

// ---------------------------------------------------------------- 1B who = 1: names heard

NocFilterSchema& nameRules() { return *static_cast<NocFilterSchema*>(nocFilterAttach()); }
Bytes newNamesRule(uint8_t perRepeater, uint8_t messages, const char* channel = "#far", uint8_t id = 1) {
  return record(0xE0, id, field(7, str(channel)) + Slow + allow(1, perRepeater, messages) + field(0x14, {0x60}));
}
// One message from `who` through the first repeater `first`. True if it is relayed.
bool speaks(Node& r, const std::string& who, uint8_t first = 1, const char* channel = "#far") {
  static int said = 0;
  const std::string words = "hello " + std::to_string(++said);
  return r.relays(from(Node::text(channel, who.c_str(), words.c_str()), first));
}
void pauseFor(uint32_t seconds) { g_mock_millis += seconds * 1000; }
std::string regular(int i) { return "reg" + std::to_string(i); }

TEST(NocTargeting, OnlyNewNamesAreSlowedAndOnlyOnceNamesAreKnown) {
  Node r;
  r.add("#far");
  ASSERT_EQ(r.feed(newNamesRule(0, 2)), "applied");
  EXPECT_TRUE(speaks(r, "Ann"));       // new: one of the two
  EXPECT_TRUE(speaks(r, "Bob"));       // new: the other
  EXPECT_FALSE(speaks(r, "Cy"));
  EXPECT_FALSE(speaks(r, "Ann"));      // on probation, not 2 minutes yet
  pauseFor(125);                       // the allowance is full again
  EXPECT_TRUE(speaks(r, "Dee"));
  EXPECT_TRUE(speaks(r, "Eve"));
  EXPECT_TRUE(speaks(r, "Ann"));       // 2 minutes on probation: heard before
  EXPECT_TRUE(speaks(r, "Bob"));
  EXPECT_FALSE(speaks(r, "Fay"));
  EXPECT_EQ(nameRules().names().established(), 0);
  pauseFor(60);
  EXPECT_TRUE(speaks(r, "Ann"));       // 3 minutes after the first time: established
  EXPECT_EQ(nameRules().names().established(), 1);
  for (int i = 0; i < 5; i++) EXPECT_TRUE(speaks(r, "Ann"));
  EXPECT_EQ(r.count(), 3);             // Cy, Ann on probation, Fay

  // On a channel the owner hasn't stored, no name is ever learned: the rule leaves everyone alone.
  ASSERT_EQ(r.feed(newNamesRule(0, 1, "#unstored", 2)), "applied");
  for (int i = 0; i < 20; i++) EXPECT_TRUE(speaks(r, "Regular", 1, "#unstored")) << i;
  for (int i = 0; i < 20; i++) EXPECT_TRUE(speaks(r, "x" + std::to_string(i), 1, "#unstored")) << i;
  EXPECT_EQ(r.count(2), 0);
  r.add("#unstored");                                     // from now on names are learned
  EXPECT_TRUE(speaks(r, "Regular", 1, "#unstored"));      // new: the one allowed
  EXPECT_FALSE(speaks(r, "Stranger", 1, "#unstored"));
  pauseFor(125);
  EXPECT_TRUE(speaks(r, "Stranger2", 1, "#unstored"));
  EXPECT_TRUE(speaks(r, "Regular", 1, "#unstored"));      // heard before
  EXPECT_FALSE(speaks(r, "Stranger3", 1, "#unstored"));
}

// The memory is the NOC's own: the spam scorer, on or off, changes nothing.
TEST(NocTargeting, TheSpamScorerMakesNoDifferenceToWhoIsNew) {
  std::string first;
  for (int mode = 0; mode < 3; mode++) {   // off, shadow, drop
    Node r;
    r.add("#far");
    r.filter.setSpamMode(mode);
    ASSERT_EQ(r.feed(newNamesRule(0, 2)), "applied");
    std::string got;
    const auto say = [&](const char* who) { got += speaks(r, who) ? '+' : '-'; };
    for (const char* who : {"Ann", "Bob", "Cy", "Ann"}) say(who);
    pauseFor(125);
    for (const char* who : {"Dee", "Ann", "Cy", "Eve"}) say(who);
    pauseFor(60);
    for (const char* who : {"Ann", "Gil", "Hal", "Bob"}) say(who);
    got += std::to_string(r.count());
    if (!mode) first = got;
    EXPECT_EQ(got, first) << "spam mode " << mode;
  }
  EXPECT_EQ(first, "++--++++++-+3");   // Cy is heard before at 125 s, Hal is the one too many
}

// For an hour after a start no name is new, as everyone is. Names are learned all the same.
TEST(NocTargeting, NothingIsNewInTheFirstHourAfterAStart) {
  Node r;
  r.add("#far");
  ASSERT_EQ(r.feed(newNamesRule(0, 1)), "applied");
  nameRules().startNames(&r.mesh.rng);   // a restart, as far as names go
  const uint64_t started = g_mock_millis;
  EXPECT_TRUE(speaks(r, "Ann"));
  pauseFor(200);
  EXPECT_TRUE(speaks(r, "Ann"));         // established
  for (int i = 0; i < 28; i++) {
    EXPECT_TRUE(speaks(r, "n" + std::to_string(i))) << i;
    pauseFor(120);
  }
  EXPECT_EQ(r.count(), 0);
  g_mock_millis = started + (NocNameMemory::WarmUp + 1) * 1000;
  EXPECT_TRUE(speaks(r, "Ann"));
  EXPECT_TRUE(speaks(r, "n3"));          // heard once, in the first hour
  EXPECT_TRUE(speaks(r, "new1"));        // the one allowed
  EXPECT_FALSE(speaks(r, "new2"));
  EXPECT_EQ(r.count(), 1);
}

TEST(NocTargeting, ARestartForgetsEveryName) {
  Node r;
  r.add("#far");
  ASSERT_EQ(r.feed(newNamesRule(0, 1)), "applied");
  speaks(r, "Ann");
  pauseFor(200);
  speaks(r, "Ann");
  speaks(r, "Bob");
  pauseFor(130);
  ASSERT_EQ(nameRules().names().established(), 1);
  nameRules().startNames(&r.mesh.rng);
  EXPECT_EQ(nameRules().names().established(), 0);
  pauseFor(NocNameMemory::WarmUp + 1);
  EXPECT_TRUE(speaks(r, "Ann"));         // new again: the one allowed
  EXPECT_FALSE(speaks(r, "Bob"));
  EXPECT_EQ(r.count(), 1);
}

TEST(NocTargeting, NoNameIsLearnedWhileTheFilterIsOff) {
  Node r;
  r.add("#far");
  ASSERT_EQ(r.feed(newNamesRule(0, 1)), "applied");
  ASSERT_EQ(r.run("filter off").substr(0, 2), "OK");
  EXPECT_TRUE(speaks(r, "Ann"));
  EXPECT_TRUE(speaks(r, "Bob"));         // nothing acts while it is off
  pauseFor(200);
  EXPECT_TRUE(speaks(r, "Ann"));
  ASSERT_EQ(r.run("filter on").substr(0, 2), "OK");
  EXPECT_EQ(nameRules().names().established(), 0);
  pauseFor(130);
  EXPECT_TRUE(speaks(r, "Zed"));
  EXPECT_FALSE(speaks(r, "Ann"));        // never learned
}

// Jason's #71 (72694598): `filter off` turns off the owner's rules and the feed's together, and
// `filter on` brings both back; the spam scorer keeps to its own setting and still reads.
TEST(NocTargeting, FilterOffStopsTheOwnersAndTheFeedsRulesButNotTheScorer) {
  Node r;
  r.add("#far");
  ASSERT_EQ(r.feed(record(0xE0, 1, field(7, str("#far")) + field(3, str("feedword")))), "applied");
  ASSERT_EQ(r.run("filter add text=ownerword").substr(0, 2), "OK");
  ASSERT_EQ(r.run("filter spam shadow").substr(0, 2), "OK");
  EXPECT_FALSE(r.relays(Node::text("#far", "Ann", "a feedword here")));
  EXPECT_FALSE(r.relays(Node::text("#far", "Ann", "an ownerword here")));
  const long feedDrops = r.count();
  ASSERT_EQ(r.run("filter off").substr(0, 2), "OK");
  const uint32_t scored = r.filter.getSpamScored();
  EXPECT_TRUE(r.relays(Node::text("#far", "Ann", "a feedword again")));
  EXPECT_TRUE(r.relays(Node::text("#far", "Ann", "an ownerword again")));
  EXPECT_EQ(r.count(), feedDrops);                      // the feed's rule didn't act
  EXPECT_EQ(r.filter.getSpamScored(), scored + 2);      // the scorer read both
  ASSERT_EQ(r.run("filter on").substr(0, 2), "OK");
  EXPECT_FALSE(r.relays(Node::text("#far", "Ann", "a feedword once more")));
  EXPECT_FALSE(r.relays(Node::text("#far", "Ann", "an ownerword once more")));
}

// Time comes from the filter's 64-bit uptime, so the 49.7-day wrap of millis() changes nothing.
TEST(NocTargeting, NamesKeepTheirAgeAcrossTheMillisWrap) {
  Node r;
  r.add("#far");
  while (0xFFFFFFFFu - g_mock_millis > 0x20000000u) { g_mock_millis += 0x20000000u; r.filter.loop(&r.fs); }
  g_mock_millis = 0xFFFFFFFFu - 400000;
  r.filter.loop(&r.fs);
  ASSERT_EQ(r.feed(newNamesRule(0, 1)), "applied");
  speaks(r, "Ann");
  pauseFor(200);
  speaks(r, "Ann");
  ASSERT_EQ(nameRules().names().established(), 1);
  pauseFor(100);
  EXPECT_TRUE(speaks(r, "Cy"));          // 100 s before the wrap: new, the one allowed
  pauseFor(110);                         // past the wrap
  ASSERT_LT(g_mock_millis, 100000u);
  EXPECT_TRUE(speaks(r, "X"));           // the allowance again
  EXPECT_FALSE(speaks(r, "Cy"));         // 110 s on probation: still new
  EXPECT_TRUE(speaks(r, "Ann"));         // established before the wrap
  pauseFor(15);
  EXPECT_TRUE(speaks(r, "Cy"));          // 125 s: heard before
  pauseFor(60);
  speaks(r, "Cy");
  EXPECT_EQ(nameRules().names().established(), 2);
}

// Each name twice, 200 seconds apart, through one first repeater: established.
void establish(Node& r, int count, const char* prefix, uint8_t first) {
  for (int round = 0; round < 2; round++) {
    for (int i = 0; i < count; i++) speaks(r, prefix + std::to_string(i), first);
    pauseFor(200);
  }
}

// A start draws the name memory's key from the board's random source.
TEST(NocTargeting, EachStartDrawsANewKeyForTheNames) {
  Node r;
  const size_t before = r.mesh.rng.drawn;
  nameRules().startNames(&r.mesh.rng);
  EXPECT_EQ(r.mesh.rng.drawn - before, 16u);
}

// For an hour after a start, a new name isn't new: ten at once all pass an allowance of one.
TEST(NocTargeting, NoNameIsNewInTheFirstHourEvenTenAtOnce) {
  Node r;
  r.add("#far");
  nameRules().startNames(&r.mesh.rng);
  ASSERT_EQ(r.feed(newNamesRule(1, 1)), "applied");
  int early = 0, late = 0;
  for (int i = 0; i < 10; i++) early += speaks(r, "w" + std::to_string(i), 9);
  pauseFor(NocNameMemory::WarmUp - 2);
  for (int i = 0; i < 10; i++) early += speaks(r, "x" + std::to_string(i), 9);
  pauseFor(2);
  for (int i = 0; i < 10; i++) late += speaks(r, "y" + std::to_string(i), 9);
  EXPECT_EQ(early, 20);
  EXPECT_EQ(late, 1);
}

// Names are learned with no rule loaded, so regulars aren't new when the first who = 1 rule arrives.
TEST(NocTargeting, NamesAreLearnedBeforeAnyRuleArrives) {
  Node r;
  r.add("#far");
  for (int i = 0; i < 20; i++) speaks(r, "early" + std::to_string(i), 1 + i % 3);
  pauseFor(130);
  ASSERT_EQ(r.feed(newNamesRule(1, 1)), "applied");
  int passed = 0;
  for (int i = 0; i < 20; i++) passed += speaks(r, "early" + std::to_string(i), 1 + i % 3);
  EXPECT_EQ(passed, 20);
}

// With 96 established, at most 8 an hour are pushed out.
TEST(NocTargeting, AtMostEightEstablishedNamesAnHourArePushedOut) {
  Node r;
  r.add("#far");
  ASSERT_EQ(r.feed(newNamesRule(1, 1)), "applied");
  establish(r, 96, "e", 1);
  ASSERT_EQ(nameRules().names().established(), 96);
  establish(r, 16, "atk", 9);
  const uint32_t now = r.filter.uptimeMillis(millis()) / 1000;
  int kept = 0;
  for (int i = 0; i < 96; i++) kept += nameRules().names().known(("e" + std::to_string(i)).c_str(), now);
  EXPECT_EQ(kept, 88);
}

// The 4-a-repeater cap keeps a newcomer through another repeater, routed or direct, for hours of flood.
TEST(NocTargeting, ANewcomerByAnotherRepeaterSurvivesHoursOfFlood) {
  for (bool direct : {false, true}) {
    Node r;
    r.add("#far");
    ASSERT_EQ(r.feed(newNamesRule(1, 1)), "applied");
    r.relays(from(Node::text("#far", "Visitor", "hello", direct ? 0 : 2), 5));
    pauseFor(130);
    for (int k = 0; k < 20000; k++) {
      g_mock_millis += 500;
      speaks(r, "z" + std::to_string(k), 9);
    }
    const uint32_t now = r.filter.uptimeMillis(millis()) / 1000;
    EXPECT_TRUE(nameRules().names().known("Visitor", now)) << "direct " << direct;
  }
}

// The flood: invented names through one first repeater, about 1,000 a minute. Each step is 30
// seconds; `turn` says who else speaks in it.
struct Flood {
  Node& r;
  long made = 0;
  void step(int count, uint8_t first, bool forged = false) {
    for (int k = 0; k < count; k++) {
      g_mock_millis += 30000 / count;
      const uint8_t through = forged ? uint8_t(made * 2654435761u >> 24) : first;
      r.relays(from(Node::text("#far", ("z" + std::to_string(made++)).c_str(), "buy now"), through));
    }
  }
};
// 40 regulars through three first repeaters, each heard twice 4 minutes apart.
void regularsArrive(Node& r) {
  for (int round = 0; round < 2; round++) {
    for (int i = 0; i < 40; i++) {
      speaks(r, regular(i), 1 + i % 3);
      pauseFor(6);
    }
  }
}

TEST(NocTargeting, RegularsLoseNothingInAFloodOfInventedNames) {
  Node r;
  r.add("#far");
  ASSERT_EQ(r.feed(newNamesRule(1, 2)), "applied");
  regularsArrive(r);
  for (int i = 0; i < 12; i++) {         // (a): every 10 minutes for 2 hours before the flood
    EXPECT_TRUE(speaks(r, "Steady", 1));
    pauseFor(600);
  }
  Flood flood{r};
  int regularsLost = 0, steadyLost = 0;
  std::string newcomer, stranger;
  for (int turn = 0; turn < 4 * 120; turn++) {   // 4 hours
    flood.step(500, 1);
    regularsLost += !speaks(r, regular(turn % 40), 1 + turn % 40 % 3);   // each every 20 minutes
    if (turn % 20 == 0) {
      steadyLost += !speaks(r, "Steady", 1);
      newcomer += speaks(r, "Newcomer", 2) ? '+' : '-';     // first heard in the flood, another repeater
      stranger += speaks(r, "Stranger", 1) ? '+' : '-';     // (b): first heard in the flood, through it
    }
  }
  printf("flood of %ld names: regulars lost %d, steady lost %d\n  newcomer by another repeater %s\n"
         "  newcomer through the flooding repeater %s\n", flood.made, regularsLost, steadyLost,
         newcomer.c_str(), stranger.c_str());
  EXPECT_EQ(regularsLost, 0);
  EXPECT_EQ(steadyLost, 0);
  EXPECT_LE(std::count(newcomer.begin(), newcomer.end(), '-'), 2);
}

// The path's first entry can be forged, so a flood with invented first repeaters can fill every
// place on probation. It still can't touch an established name.
TEST(NocTargeting, AFloodWithForgedFirstRepeatersIsNoWorseThanWithoutTheCap) {
  Node r;
  r.add("#far");
  ASSERT_EQ(r.feed(newNamesRule(1, 2)), "applied");
  regularsArrive(r);
  Flood flood{r};
  int regularsLost = 0;
  std::string newcomer;
  for (int turn = 0; turn < 2 * 120; turn++) {
    flood.step(500, 0, true);
    regularsLost += !speaks(r, regular(turn % 40), 1 + turn % 40 % 3);
    if (turn % 20 == 0) newcomer += speaks(r, "Newcomer", 2) ? '+' : '-';
  }
  printf("forged first repeaters: regulars lost %d, newcomer %s\n", regularsLost, newcomer.c_str());
  EXPECT_EQ(regularsLost, 0);
  EXPECT_EQ(nameRules().names().established(), 40);
}

// An attacker can establish names of its own, one new name every 30 seconds, each heard twice.
// It fills the free room, then can push out at most 8 an hour, and only the names heard longest ago.
TEST(NocTargeting, ASlowAttackerFillsOnlyTheFreeRoom) {
  Node r;
  r.add("#far");
  ASSERT_EQ(r.feed(newNamesRule(1, 2)), "applied");
  regularsArrive(r);
  ASSERT_EQ(nameRules().names().established(), 40);
  int regularsLost = 0, made = 0;
  const auto attacker = [](int i) { return "atk" + std::to_string(i); };
  for (int turn = 0; turn < 6 * 120; turn++) {   // 6 hours
    pauseFor(30);
    speaks(r, attacker(made++), 7);
    if (made > 6) speaks(r, attacker(made - 7), 7);   // its second time, 3.5 minutes on
    regularsLost += !speaks(r, regular(turn % 40), 1 + turn % 40 % 3);
    if (turn % 120 == 0) ASSERT_EQ(r.feed(newNamesRule(1, 2)), "applied");
  }
  int held = 0;
  const uint32_t now = r.filter.uptimeMillis(millis()) / 1000;
  for (int i = 0; i < made; i++) held += nameRules().names().known(attacker(i).c_str(), now);
  Flood flood{r};
  for (int turn = 0; turn < 60; turn++) {        // then half an hour of flood
    flood.step(500, 7);
    regularsLost += !speaks(r, regular(turn % 40), 1 + turn % 40 % 3);
  }
  printf("slow attacker: %d names, %d still known, %d established places of %d taken; regulars lost %d\n", made,
         held, nameRules().names().established() - 40, NocNameMemory::MostEstablished, regularsLost);
  EXPECT_EQ(regularsLost, 0);
  for (int i = 0; i < 40; i++) EXPECT_TRUE(nameRules().names().known(regular(i).c_str(), now)) << i;
  EXPECT_LE(nameRules().names().established(), NocNameMemory::MostEstablished);
}

// ---------------------------------------------------------------- 1C: routed packets

TEST(NocTargeting, ARoutedRuleSeesOnlyWhatItNames) {
  for (uint8_t route : {1, 2, 3}) {
    Node r;
    ASSERT_EQ(r.feed(record(0xE3, 1, field(8, {4, 2}) + CountOnly + field(0x1C, {route}))), "applied");
    for (uint8_t type = 0; type < 16; type++) {
      const long before = r.count();
      EXPECT_TRUE(r.relays(routed(type, 1)));
      const bool named = type == PAYLOAD_TYPE_TXT_MSG || type == PAYLOAD_TYPE_TRACE;
      EXPECT_EQ(r.count() - before, named && (route & 2) ? 1 : 0) << int(type);
      auto flooded = routed(type, 2);
      flooded.header = (flooded.header & ~PH_ROUTE_MASK) | ROUTE_TYPE_FLOOD;
      EXPECT_TRUE(r.relays(flooded));
      EXPECT_EQ(r.count() - before, named ? (route == 3 ? 2 : 1) : 0) << int(type);
    }
  }
  // Without the field, flooded only.
  Node r;
  ASSERT_EQ(r.feed(record(0xE3, 1, field(8, {4, 0}))), "applied");
  EXPECT_TRUE(r.relays(routed(PAYLOAD_TYPE_TXT_MSG, 1)));
}

TEST(NocTargeting, ARoutedPacketSentAgainCountsOnce) {
  Node r;
  const Bytes kinds = field(8, {4, 2});
  for (const Bytes& extra : {Bytes{}, allow(0, 0, 1)}) {
    ASSERT_EQ(r.feed({0xE2, 1, 1}), "applied");
    ASSERT_EQ(r.feed(record(0xE3, 1, kinds + Slow + field(0x1C, {2}) + extra)), "applied");
    for (uint8_t type : {PAYLOAD_TYPE_TXT_MSG, PAYLOAD_TYPE_TRACE}) {
      g_mock_millis += 600000;
      const long before = r.count();
      EXPECT_TRUE(r.relays(routed(type, 1)));
      EXPECT_TRUE(r.relays(routed(type, 1)));      // passed on to the mesh, which knows it for a repeat
      EXPECT_FALSE(r.relays(routed(type, 2)));     // the one message allowed was not used twice
      EXPECT_TRUE(r.relays(routed(type, 1)));
      EXPECT_EQ(r.count() - before, 1);
      g_mock_millis += 60000;
      EXPECT_TRUE(r.relays(routed(type, 2)));      // a stopped one may try again
      EXPECT_FALSE(r.relays(routed(type, 1)));     // and an old one is no free pass
    }
  }
  // Three allowed: repeats use none of them.
  ASSERT_EQ(r.feed(record(0xE3, 1, kinds + Slow + field(0x1C, {3}) + allow(0, 0, 3))), "applied");
  for (uint8_t n : {1, 1, 2, 1, 2, 3, 3, 2, 1}) EXPECT_TRUE(r.relays(routed(PAYLOAD_TYPE_TXT_MSG, n)));
  EXPECT_FALSE(r.relays(routed(PAYLOAD_TYPE_TXT_MSG, 4)));
  // Counted only.
  ASSERT_EQ(r.feed(record(0xE3, 1, kinds + CountOnly + field(0x1C, {2}))), "applied");
  for (uint8_t n : {1, 1, 2, 1, 2}) EXPECT_TRUE(r.relays(routed(PAYLOAD_TYPE_TXT_MSG, n)));
  EXPECT_EQ(r.count(), 2);
  // A trace that comes back along its path is not the same packet.
  auto trace = routed(PAYLOAD_TYPE_TRACE, 1);
  EXPECT_TRUE(r.relays(trace));
  trace.path_len++;
  EXPECT_TRUE(r.relays(trace));
  EXPECT_EQ(r.count(), 4);
  // Two rules each count it once.
  ASSERT_EQ(r.feed(record(0xE3, 2, kinds + CountOnly + field(0x1C, {2}))), "applied");
  for (uint8_t n : {7, 7, 8}) EXPECT_TRUE(r.relays(routed(PAYLOAD_TYPE_TXT_MSG, n)));
  EXPECT_EQ(r.count(1), 6);
  EXPECT_EQ(r.count(2), 2);
}

// ---------------------------------------------------------------- 1D: count only

TEST(NocTargeting, CountOnlyLeavesThePacketToTheLaterRules) {
  Node r;
  const auto packet = sealed(T, {{}, {}});
  const Bytes first = field(0x0D, {1});
  ASSERT_EQ(r.feed(record(0xE0, 1, tag(T) + CountOnly + first)), "applied");
  EXPECT_TRUE(r.relays(packet));
  EXPECT_NE(r.rule().find(" shadow=1 "), std::string::npos) << r.rule();
  ASSERT_EQ(r.feed(record(0xE0, 2, tag(T))), "applied");              // a later one stops it
  EXPECT_FALSE(r.relays(packet));
  EXPECT_EQ(r.count(1), 2);
  EXPECT_EQ(r.count(2), 1);
  ASSERT_EQ(r.feed(record(0xE0, 3, tag(T) + field(0x0C, {1}) + field(0x0D, {2}))), "applied");   // or lets it through
  EXPECT_TRUE(r.relays(packet));
  EXPECT_EQ(r.count(1), 3);
  EXPECT_EQ(r.count(3), 1);
  // It has no part in the owner's figures.
  ASSERT_EQ(r.feed({0xE2, 1, 2, 0xE2, 1, 3}), "applied");
  r.filter.resetStats();
  EXPECT_TRUE(r.relays(packet));
  EXPECT_EQ(r.filter.getAirSavedMs(), 0u);
}

TEST(NocTargeting, CountOnlyCountsWhatWouldHaveBeenSlowed) {
  Node r;
  const auto packet = sealed(T, {{}, {}});
  for (const Bytes& slow : {Slow, Slow + allow(0, 0, 1), Slow + allow(0, 1, 3)}) {
    std::string real;
    const uint32_t start = g_mock_millis += 3600 * 1000;
    long counted = 0;
    for (bool dry : {false, true}) {
      g_mock_millis = start + dry * 7200 * 1000;
      ASSERT_EQ(r.feed({0xE2, 1, 1}), "applied");
      ASSERT_EQ(r.feed(record(0xE0, 1, tag(T) + slow + (dry ? CountOnly : Bytes{}) + field(0x14, {0x60}))), "applied");
      for (int i = 0; i < 100; i++) {
        g_mock_millis += 17000;
        EXPECT_TRUE(r.relays(packet) || !dry);
      }
      if (!dry) counted = r.count(); else EXPECT_EQ(r.count(), counted);
    }
    EXPECT_GT(counted, 0);
  }
}

TEST(NocTargeting, OnePacketCountsOnceHoweverItsChannelIsKnown) {
  // The filter can look at a message as readable text, as a # channel only the feed names, and as
  // a packet nobody can read. Whichever of them it goes through, each rule sees it once.
  const uint8_t t = tagOf("#far");
  for (int stored : {0, 1}) for (int named : {0, 1}) for (int slowed : {0, 1}) {
    Node r;
    r.add("#near");
    if (stored) r.add("#far");
    if (named) ASSERT_EQ(r.feed(record(0xE0, 1, field(7, str("#far")) + field(2, str("^Nobody")) + field(0x0D, {1}))), "applied");
    const Bytes kind = slowed ? Slow + allow(0, 0, 15) + field(0x0D, {2}) : CountOnly + field(0x0D, {2});
    ASSERT_EQ(r.feed(record(0xE0, 2, tag(t) + kind)), "applied");
    ASSERT_EQ(r.feed(record(0xE3, 3, GroupKinds + tag(t) + kind)), "applied");
    ASSERT_EQ(r.feed(record(0xE3, 4, GroupKinds + field(0x0B, {0x10}) + kind)), "applied");
    r.filter.resetStats();
    for (int i = 0; i < 15; i++) EXPECT_TRUE(r.relays(Node::text("#far", "Ann", "hello"))) << stored << named << slowed;
    if (slowed) { EXPECT_FALSE(r.relays(Node::text("#far", "Ann", "hello"))) << stored << named; continue; }
    for (int n = 1 + named; n <= 3 + named; n++) EXPECT_EQ(r.count(n), 15) << stored << named << r.rule(n);
  }
}

// ---------------------------------------------------------------- the feed itself

TEST(NocTargeting, ACurrentFeedPartIsExemptFromEveryKindOfRuleAndSoIsARepeat) {
  const uint8_t t = hashtag("#noc").hash[0];
  const Bytes data = field(8, {0x40, 0});
  for (int kind = 0; kind < 20; kind++) {
    Node r;
    const Bytes other = record(0xE3, 9, field(8, {0, 0x80}));        // what the parts say
    auto part = r.feedPacket(r.revision + 20, other);
    const Bytes block(part.payload + 19, part.payload + 23);
    auto old = r.feedPacket(r.revision + 1, other);
    const Bytes oldBlock(old.payload + 19, old.payload + 23);
    const std::vector<Bytes> rules = {
      data, data + tag(t), data + Slow, data + field(0x0B, {0x10}), data + field(0x0E, {0, 1, 0x20}), data + field(5, {0, 9}),
      data + field(0x0F, {0, 255}), data + field(0x11, {1}), data + field(0x18, {1, 8}),
      data + tag(t) + field(0x19, Bytes{4} + block + oldBlock), data + tag(t) + field(0x19, Bytes{4} + block + oldBlock) + Slow,
      data + field(0x0B, {0x10}) + field(0x1A, {1}), data + tag(t) + field(0x1A, {1}),
      data + Slow + allow(0, 0, 1), data + Slow + allow(0, 1, 1), data + field(0x1C, {1}), data + CountOnly,
      data + Slow + CountOnly, data + tag(t) + field(0x19, Bytes{4} + block + oldBlock) + CountOnly,
      data + field(0x0C, {1}),
    };
    ASSERT_EQ(rules.size(), 20u);
    ASSERT_EQ(r.feed(record(0xE3, 1, rules[kind])), "applied") << kind;
    r.revision += 10;
    ASSERT_EQ(r.feed({0x12}), "applied");                             // the held revision
    const uint32_t held = r.revision - 1;
    EXPECT_EQ(r.count(1), 0) << kind;
    for (int i = 0; i < 5; i++) {
      EXPECT_TRUE(r.relays(r.feedPacket(held, {0x12}))) << kind;       // repeats of it
      EXPECT_EQ(r.caps("last"), "replay");
      const auto elsewhere = r.publisher.part(held, Bytes{0x02, 1, 0xAB, 0xCD, 0x13});   // the same revision, for another node
      EXPECT_TRUE(r.relays(Node::message(r.channel, elsewhere.data(), elsewhere.size(), PAYLOAD_TYPE_GRP_DATA))) << kind;
    }
    EXPECT_TRUE(r.relays(part)) << kind;                              // and a newer one
    EXPECT_TRUE(r.relays(part)) << kind;
    EXPECT_EQ(r.count(1), 0) << kind;
    // An old recording has no such protection, nor has someone else's part. 1A can't act on
    // it all the same: the repeater reads that channel.
    int counted = 0, through = 0;
    for (int i = 0; i < 3; i++) through += r.relays(old);
    counted = r.count(1);
    const bool unreadable = kind == 11 || kind == 12;
    EXPECT_EQ(counted > 0, !unreadable) << kind << r.rule(1);
    EXPECT_EQ(through == 3, unreadable || (kind >= 16)) << kind;
    const auto forged = NocSigner(77).part(r.revision + 50, Bytes{0, 1, 0x12});
    for (int i = 0; i < 3; i++) r.relays(Node::message(r.channel, forged.data(), forged.size(), PAYLOAD_TYPE_GRP_DATA));
    if (!unreadable && kind != 9 && kind != 10 && kind != 18) EXPECT_GT(r.count(1), counted) << kind;
  }
}

// ---------------------------------------------------------------- nothing else notices

std::string ownersView(Node& r) {
  // What the relay guard protected is counted from the start of the program: the figure since the last look.
  static long before = 0;
  const std::string guard = r.run("relay protection");
  const size_t at = guard.find("noc protected ");
  const long now = at == std::string::npos ? 0 : atol(guard.c_str() + at + 14);
  std::string all = std::to_string(now - before) + "\n";
  before = now;
  for (const char* c : {"filter", "filter stats", "filter list", "filter get 0", "filter get 1", "filter get 2", "filter spam",
                        "filter spam last", "filter flow", "filter flow last", "filter chan list"}) {
    all += r.run(c) + "\n";
  }
  return all + std::to_string(r.filter.getSpamScored()) + " " + std::to_string(r.filter.getSpamFlagged()) + " " +
         std::to_string(r.filter.getAirEvaluatedMs());
}

TEST(NocTargeting, TheOwnersFiltersScorerAndCountersNeverNotice) {
  const uint8_t t = tagOf("#far");
  const auto twins = sameTag("#far", 6);
  std::string view[2], relayed[2];
  int read[2];
  for (int with : {0, 1}) {
    Node r;
    r.filter.setSpamMode(2);
    for (const char* c : {"filter flow reset", "filter flow thr flag 1 1 1", "filter flow thr hold 10 1 40",
                          "filter flow busy 0", "filter flow hold"}) r.run(c);
    r.add("#near");
    for (int i = 0; i < 5; i++) r.add(twins[i]);   // one more than core tries
    ASSERT_EQ(r.run("filter add action=drop text=secret").substr(0, 2), "OK");
    ASSERT_EQ(r.run("filter add action=drop sender=^Eve").substr(0, 2), "OK");
    ASSERT_EQ(r.run("filter add action=drop type=txt chanhash=01").substr(0, 2), "OK");
    for (int hour = 0; hour < 26; hour++) {
      g_mock_millis += 3600 * 1000;
      for (int i = 0; i < 10; i++) r.relays(Node::text("#near", "Ann", "good morning"));
    }
    ownersView(r);
    // Every new field, each looking at all of the traffic and stopping none of it. The other time
    // round, parts of the same size whose rules have nothing to do with this traffic.
    const uint8_t on = with ? t : t ^ 1;
    r.feed(record(0xE0, 1, tag(on) + spare({"#far", twins[5]}) + CountOnly));
    r.feed(record(0xE3, 2, GroupKinds + field(0x0B, {uint8_t(with ? 0x10 : 0x99)}) + spare({"#far", "#near"}) + CountOnly));
    r.feed(record(0xE0, 3, tag(on) + field(0x19, {4, 1, 2, 3, 4})));
    r.feed(record(0xE0, 4, field(7, str(with ? "#near" : "#neat")) + Slow + allow(1, 1, 1) + CountOnly));
    r.feed(record(0xE3, 5, field(8, {uint8_t(with ? 4 : 0), uint8_t(with ? 0 : 2)}) + Slow + CountOnly + field(0x1C, {3})));
    ASSERT_EQ(r.held(), with ? 5 : 4);   // the names of rule 1 don't fit the other tag
    r.reads = 0;
    r.run("filter stats reset");
    for (int i = 0; i < 300; i++) {
      g_mock_millis += 700;
      const char* who = i % 3 ? "Eve" : "Ann";
      const char* words = i % 2 ? "a secret message" : "win win win win";
      const std::string on[] = {"#far", "#near", twins[0], twins[4], twins[5], "#nobody"};
      relayed[with] += r.relays(Node::text(on[i % 6], who, words)) ? '1' : '0';
      if (i % 10 == 0) relayed[with] += r.relays(routed(PAYLOAD_TYPE_TXT_MSG, i)) ? '1' : '0';
    }
    read[with] = r.reads;
    view[with] = ownersView(r);
    if (with) {
      EXPECT_GT(r.count(2), 0);   // the rules did look
      EXPECT_GT(r.count(5), 0);
    }
    for (const char* c : {"filter flow reset", "filter flow thr hold 25 10 60", "filter flow thr flag 25 5 30",
                          "filter flow busy 16", "filter flow flag"}) r.run(c);
  }
  EXPECT_EQ(view[0], view[1]);
  EXPECT_EQ(relayed[0], relayed[1]);
  EXPECT_EQ(read[0], read[1]);
#ifdef FILTER_EXT_PEER   // Dale's filtering: the guard did act
  EXPECT_EQ(view[0].find("; holds 0 "), std::string::npos) << view[0];
#endif
}

// A key the owner has saved for any feature counts, whether that feature is on or off.
TEST(NocTargeting, AKeyAFeatureHasSavedSparesItsChannelWhileTheFeatureIsOff) {
  const uint8_t t = tagOf("#bots");
  for (bool on : {true, false}) {
    Node r;
    listener.name = "#bots";
    listener.on = on;
    ASSERT_EQ(r.feed(record(0xE0, 1, tag(t) + spare({}))), "applied");
    EXPECT_TRUE(r.relays(Node::text("#bots", "Ann", "hello"))) << on;
    EXPECT_FALSE(r.relays(sealed(t, {{}, {}}))) << on;   // what nobody here can read
    listener.name = "";
    listener.on = true;
  }
}

// Core tries four keys at most. A feature's channel behind four stored ones with its tag isn't
// offered to core, and the NOC tries the feature's saved key itself.
TEST(NocTargeting, AFeaturesChannelBehindFourStoredTwinsIsReadable) {
  Node r;
  for (const auto& twin : sameTag("#bots", 4)) r.add(twin);
  listener.name = "#bots";
  ASSERT_EQ(r.feed(record(0xE0, 1, tag(tagOf("#bots")) + spare({}))), "applied");
  EXPECT_TRUE(r.relays(Node::text("#bots", "Ann", "hello")));
  listener.name = "";
}

// The message check is two bytes, and both are compared.
TEST(NocTargeting, AKeyFitsOnlyIfBothBytesOfTheCheckDo) {
  Node r;
  const uint8_t t = tagOf("#far");
  ASSERT_EQ(r.feed(record(0xE0, 1, tag(t) + spare({"#far"}))), "applied");
  const auto good = Node::text("#far", "Ann", "hello");
  EXPECT_TRUE(r.relays(good));
  for (int byte : {1, 2}) {
    auto bad = good;
    bad.payload[byte] ^= 0x01;
    EXPECT_FALSE(r.relays(bad)) << "check byte " << byte;
  }
}

// Each first repeater's allowance is told apart by its path width too.
TEST(NocTargeting, TheSameFirstBytesAtAnotherPathWidthHaveTheirOwnAllowance) {
  Node r;
  const uint8_t t = tagOf("#far");
  ASSERT_EQ(r.feed(record(0xE0, 1, tag(t) + spare({}) + Slow + allow(0, 1, 1))), "applied");
  const auto through = [&](uint8_t width) {
    auto packet = sealed(t, {{}, {}});
    auto wide = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 0, width, 2);
    memcpy(wide.payload, packet.payload, packet.payload_len);
    wide.payload_len = packet.payload_len;
    for (uint8_t i = 0; i < width * 2; i++) wide.path[i] = i < width ? 0x11 * (i + 1) : 0x55;
    return r.relays(wide);
  };
  EXPECT_TRUE(through(2));
  EXPECT_TRUE(through(1));    // the same first byte, but another repeater
  EXPECT_FALSE(through(1));
  EXPECT_FALSE(through(2));
}

// A message read by a stored key marks that packet only, not the next one in the same place.
TEST(NocTargeting, TheMarkThatAMessageWasReadEndsWithIt) {
  Node r;
  r.add("#far");
  const uint8_t t = tagOf("#far");
  ASSERT_EQ(r.feed(record(0xE0, 1, tag(t) + spare({}))), "applied");
  for (int i = 0; i < 3; i++) {
    EXPECT_TRUE(r.relays(Node::text("#far", "Ann", "hello"))) << i;
    EXPECT_FALSE(r.relays(sealed(t, {{}, {}}))) << i;
  }
}

// Only a part that passes the clock check is exempt: one too old for it is not, though no
// newer part has been seen.
TEST(NocTargeting, AFeedPartTooOldForTheClockIsNotExempt) {
  Node r;
  ASSERT_EQ(r.feed(record(0xE3, 1, field(8, {0x40, 0}))), "applied");
  EXPECT_EQ(r.count(), 0);
  const uint32_t next = r.revision + 5;
  r.mesh.clock.now = next + mesh::noc::MaxPartAgeSeconds + 3600;
  EXPECT_FALSE(r.relays(r.feedPacket(next, {0x12})));
  EXPECT_EQ(r.caps("last"), "tooold");
  EXPECT_EQ(r.count(), 1);
  EXPECT_TRUE(r.relays(r.feedPacket(r.mesh.clock.now, {0x12})));   // a current one
  EXPECT_EQ(r.caps("last"), "applied");
}

// `noc rules` says when a rule that learns names has no channel the owner stores to learn on.
#if NOC_HOST_JH2   // Schema 2 reads a # channel the owner hasn't added, with the name's key
TEST(NocTargeting, ARuleThatLearnsNamesSaysItsChannelIsNotAdded) {
  for (const Bytes& what : {Slow + allow(1, 0, 2), field(0x15, {})}) {
    Node r;
    ASSERT_EQ(r.feed(record(0xE0, 1, field(7, str("#far")) + what)), "applied");
    EXPECT_NE(r.rule().find(" channel=not-added"), std::string::npos) << r.rule();
    r.add("#far");
    EXPECT_EQ(r.rule().find("not-added"), std::string::npos) << r.rule();
  }
  Node r;
  ASSERT_EQ(r.feed(record(0xE0, 1, field(7, str("#far")) + Slow + allow(0, 0, 2))), "applied");
  EXPECT_EQ(r.rule().find("not-added"), std::string::npos) << r.rule();   // it acts there all the same
}
#else
TEST(NocTargeting, ARuleThatLearnsNamesSaysItsChannelIsNotAdded) {
  for (const Bytes& what : {Slow + allow(1, 0, 2)}) {
    Node r;
    ASSERT_EQ(r.feed(record(0xE0, 1, field(7, str("#far")) + what)), "applied");
    EXPECT_NE(r.rule().find(" channel=not-added"), std::string::npos) << r.rule();
    r.add("#far");
    EXPECT_EQ(r.rule().find("not-added"), std::string::npos) << r.rule();
  }
  Node r;
  ASSERT_EQ(r.feed(record(0xE0, 1, field(7, str("#far")) + Slow + allow(0, 0, 2))), "applied");
  // Schema 1: it doesn't act on a channel the owner hasn't added, whatever it does.
  EXPECT_NE(r.rule().find(" channel=not-added"), std::string::npos) << r.rule();
}
#endif

// ---------------------------------------------------------------- 13: sender or recipient

TEST(NocTargeting, NodesMatchTheSameInEveryBuild) {
  Node r;
  const uint16_t all = 0x01FF & ~(1 << PAYLOAD_TYPE_ACK);
  const auto rule = [&](const Bytes& nodes, uint16_t kinds, const Bytes& more = {}) {
    return record(0xE3, 1, field(8, {uint8_t(kinds), uint8_t(kinds >> 8)}) + field(0x13, nodes) + more);
  };
  const auto packet = [](uint8_t type, const Bytes& start) {
    auto p = makePacket(ROUTE_TYPE_FLOOD, type, 40, 1, 1);
    memcpy(p.payload, start.data(), start.size());
    return p;
  };
  struct Case { Bytes nodes; uint8_t type; Bytes start; bool match; };
  const std::vector<Case> cases = {
    {{1, 1, 0x22}, PAYLOAD_TYPE_TXT_MSG, {0x11, 0x22}, true},
    {{1, 1, 0x11}, PAYLOAD_TYPE_TXT_MSG, {0x11, 0x22}, false},
    {{2, 1, 0x11}, PAYLOAD_TYPE_TXT_MSG, {0x11, 0x22}, true},
    {{2, 1, 0x22}, PAYLOAD_TYPE_TXT_MSG, {0x11, 0x22}, false},
    {{3, 1, 0x22}, PAYLOAD_TYPE_REQ, {0x11, 0x22}, true},
    {{3, 1, 0x11}, PAYLOAD_TYPE_RESPONSE, {0x11, 0x22}, true},
    {{3, 1, 0x33}, PAYLOAD_TYPE_PATH, {0x11, 0x22}, false},
    {{1, 4, 0x22, 9, 9, 9}, PAYLOAD_TYPE_PATH, {0x11, 0x22, 1, 2, 3}, true},        // one byte on the air
    {{2, 3, 0x11, 9, 9}, PAYLOAD_TYPE_ANON_REQ, {0x11, 0xA1, 0xB2, 0xC3, 0xD4}, true},
    {{1, 4, 0xA1, 0xB2, 0xC3, 0xD4}, PAYLOAD_TYPE_ANON_REQ, {0x11, 0xA1, 0xB2, 0xC3, 0xD4}, true},
    {{1, 4, 0xA1, 0xB2, 0xC3, 0xD5}, PAYLOAD_TYPE_ANON_REQ, {0x11, 0xA1, 0xB2, 0xC3, 0xD4}, false},
    {{1, 4, 0xA1, 0xB2, 0xC3, 0xD4}, PAYLOAD_TYPE_ADVERT, {0xA1, 0xB2, 0xC3, 0xD4}, true},
    {{1, 3, 0xA1, 0xB2, 0xC4}, PAYLOAD_TYPE_ADVERT, {0xA1, 0xB2, 0xC3, 0xD4}, false},
    {{1, 2, 0xA1, 0xB2}, PAYLOAD_TYPE_ADVERT, {0xA1, 0xB2, 0xC3, 0xD4}, true},
    {{2, 1, 0xA1}, PAYLOAD_TYPE_ADVERT, {0xA1, 0xB2, 0xC3, 0xD4}, false},             // an advert has no recipient
    {{3, 1, 0x11}, PAYLOAD_TYPE_GRP_TXT, {0x11, 0x11}, false},                        // names nobody
    {{1, 1, 1, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 4, 1, 5, 2, 6, 6, 3, 7, 7, 7, 4, 0xA1, 0, 0, 1}, PAYLOAD_TYPE_ADVERT, {0xA1, 0, 0, 1}, true},
    {{1, 1, 1, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 4, 1, 5, 2, 6, 6, 3, 7, 7, 7, 4, 0xA1, 0, 0, 1}, PAYLOAD_TYPE_ADVERT, {0xA1, 0, 0, 2}, false},
    {{1, 1, 1, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 4, 1, 5, 2, 6, 6, 3, 7, 7, 7, 4, 0xA1, 0, 0, 1}, PAYLOAD_TYPE_ADVERT, {7, 7, 7, 9}, true},
    {{1, 1, 1, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 4, 1, 5, 2, 6, 6, 3, 7, 7, 7, 4, 0xA1, 0, 0, 1}, PAYLOAD_TYPE_ADVERT, {2, 3, 7, 9}, false},
  };
  for (size_t i = 0; i < cases.size(); i++) {
    const auto& c = cases[i];
    ASSERT_EQ(r.feed(rule(c.nodes, all)), "applied") << i;
    ASSERT_EQ(r.held(), 1) << i;
    EXPECT_EQ(!r.relays(packet(c.type, c.start)), c.match) << i;
    auto tiny = packet(c.type, c.start);
    tiny.payload_len = 4;
    EXPECT_TRUE(r.relays(tiny)) << i;
  }
  // Let-through, slowed and routed.
  ASSERT_EQ(r.feed(record(0xE3, 2, field(8, {4, 0}) + field(0x0D, {0x90})) + rule({1, 1, 0x22}, 4, field(0x0C, {1}))), "applied");
  EXPECT_TRUE(r.relays(packet(PAYLOAD_TYPE_TXT_MSG, {0x11, 0x22})));
  EXPECT_FALSE(r.relays(packet(PAYLOAD_TYPE_TXT_MSG, {0x11, 0x23})));
  ASSERT_EQ(r.feed(Bytes{0xE2, 1, 2} + rule({2, 1, 0x11}, 4, Slow + field(0x1C, {2}))), "applied");
  EXPECT_TRUE(r.relays(routed(PAYLOAD_TYPE_TXT_MSG, 1)));
  EXPECT_FALSE(r.relays(routed(PAYLOAD_TYPE_TXT_MSG, 2)));
  auto elsewhere = routed(PAYLOAD_TYPE_TXT_MSG, 3);
  elsewhere.payload[0]++;
  EXPECT_TRUE(r.relays(elsewhere));
  EXPECT_TRUE(r.relays(elsewhere));
  EXPECT_EQ(r.count(), 1);
  // Renewing keeps the count; any other node, width or role starts again.
  ASSERT_EQ(r.feed(rule({2, 1, 0x11}, 4, Slow + field(0x1C, {2}))), "applied");
  EXPECT_EQ(r.count(), 1);
  for (const Bytes& other : {Bytes{3, 1, 0x11}, Bytes{3, 2, 0x11, 0}, Bytes{3, 2, 0x11, 1}, Bytes{3, 2, 0x11, 1, 1, 0}}) {
    ASSERT_EQ(r.feed(rule(other, 4)), "applied");
    EXPECT_EQ(r.count(), 0);
    EXPECT_FALSE(r.relays(packet(PAYLOAD_TYPE_TXT_MSG, {0x11, 0x99})));
    EXPECT_EQ(r.count(), 1);
  }
}

TEST(NocTargeting, AnAdvertTheNodesDoNotFitUsesNoAllowance) {
  Node r;
  ASSERT_EQ(r.feed(record(0xE3, 1, field(8, {0x10, 0}) + Slow + field(0x0A, {}) + field(0x13, {1, 2, 0xA1, 0xB2}))), "applied");
  const auto advert = [&](uint8_t second, uint8_t last) {
    auto p = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 100, 1, 1);
    p.payload[0] = 0xA1; p.payload[1] = second; p.payload[9] = last;
    r.features.beforeReceive(&p);
    mesh::Identity id(p.payload);
    r.features.onAdvert(&p, id, 1);
    const bool relayed = r.features.allowForward(&p);
    r.features.afterReceive(&p);
    return relayed;
  };
  for (int i = 0; i < 40; i++) EXPECT_TRUE(advert(0xFF, i));   // others: more than the table holds
  EXPECT_TRUE(advert(0xB2, 1));
  EXPECT_FALSE(advert(0xB2, 1));
  EXPECT_TRUE(advert(0xB2, 2));                                 // each origin by itself
  EXPECT_FALSE(advert(0xB2, 2));
}

// ---------------------------------------------------------------- room for 16 rules, and a restart

TEST(NocTargeting, SixteenRulesAreHeldAndTheSeventeenthIsRefused) {
  Node r;
  for (int i = 1; i <= 16; i++) ASSERT_EQ(r.feed(record(0xE0, i, tag(i) + CountOnly)), "applied") << i;
  EXPECT_EQ(r.held(), 16);
  EXPECT_EQ(r.feed(record(0xE0, 17, tag(17) + CountOnly)), "rejected");
  for (int i = 1; i <= 16; i++) {
    EXPECT_TRUE(r.relays(sealed(i, {{}, {}})));
    EXPECT_EQ(r.count(i), 1) << i;
  }
  EXPECT_LT(r.rule(16).size(), size_t(CLI_REPLY_MAX));
}

TEST(NocTargeting, ARestartForgetsRulesAndSavesNothingOfThem) {
  const auto files = [](NativeFS& fs) { auto all = fs.files; all.erase("/noc_cfg"); return all; };
  Node r;
  r.run("reboot");
  const auto before = files(r.fs);
  ASSERT_EQ(r.feed(record(0xE0, 1, tag(T) + spare({}) + Slow + allow(0, 1, 2))), "applied");
  EXPECT_TRUE(r.relays(sealed(T, {{}, {}})));
  r.run("reboot");
  EXPECT_TRUE(files(r.fs) == before);
  FilterRules filter;
  NocFilterSchema fresh(filter);
  EXPECT_EQ(fresh.ruleCount(filter.uptimeMillis(millis())), 0);
}
}  // namespace

#else

TEST(NocTargeting, NeedsThePacketFilter) { GTEST_SKIP() << "this branch has no packet filter"; }
void addRepeaterFeatures(RepeaterFeatures& features) { features.add(nocFeature()); }

#endif

mesh::Identity::Identity() { memset(pub_key, 0, sizeof(pub_key)); }
bool mesh::Identity::verify(const uint8_t* signature, const uint8_t* message, int length) const {
  return ed25519_verify(signature, message, length, pub_key) != 0;
}

// ---------------------------------------------------------------- Schema 1 (design 10a §3.1, §3.2)

const Bytes LetThrough = field(0x0C, {1});
const Bytes IgnoreCaps = field(0x1E, {});

#if !NOC_HOST_JH2   // jh1 only: noc_schema2 has its own below
// A let-through on a # channel the owner hasn't added would match nothing, while the blocks
// beside it go on: the whole part is refused. Added, it applies.
TEST(NocSchema1, ALetThroughOnAnUnaddedChannelRefusesItsWholePart) {
  const Bytes rule = record(0xE0, 1, field(7, str("#vec-one")) + field(2, str("^Ann")) + LetThrough);
  Node r;
  EXPECT_EQ(r.outcome(rule), 'r');
  EXPECT_EQ(r.caps("last"), "rejected");
  EXPECT_EQ(r.held(), 0);
  EXPECT_TRUE(r.relays(Node::text("#vec-one", "Ann", "hello")));
  r.add("#vec-one");
  EXPECT_EQ(r.outcome(rule), 'a');
  // A block or slow-down there is kept, and matches nothing until the channel is added.
  Node s;
  const Bytes block = record(0xE0, 1, field(7, str("#vec-one")) + field(2, str("^Ann")));
  EXPECT_EQ(s.outcome(block), 'a');
  EXPECT_NE(s.rule().find(" channel=not-added"), std::string::npos) << s.rule();
  EXPECT_TRUE(s.relays(Node::text("#vec-one", "Ann", "hello")));
  s.add("#vec-one");
  EXPECT_FALSE(s.relays(Node::text("#vec-one", "Ann", "hello")));
  // The same for a name without # and a built-in channel (card 10a-F6): neither is read unadded.
  for (const Bytes& channel : {field(7, str("Local")), field(1, {1})}) {
    Node u;
    EXPECT_EQ(u.outcome(record(0xE0, 1, channel + field(2, str("^Ann")) + LetThrough)), 'r');
    EXPECT_EQ(u.caps("last"), "rejected");
    u.add(channel[0] == 7 ? "Local 00112233445566778899aabbccddeeff" : "Public " MESHCORE_PUBLIC_PSK_HEX);
    EXPECT_EQ(u.outcome(record(0xE0, 1, channel + field(2, str("^Ann")) + LetThrough)), 'a');
  }
}
#endif

#if !NOC_HOST_JH2   // jh1 only: noc_schema2 has its own below
// The owner removes the channel a live let-through names: every rule of that part ends, and
// `noc rules` no longer lists them. Rules from other parts stay.
TEST(NocSchema1, RemovingTheChannelOfALiveLetThroughEndsItsPart) {
  Node r;
  r.add("#far");
  r.add("#near");
  ASSERT_EQ(r.feed(record(0xE0, 1, field(7, str("#far")) + field(2, str("^Ann")) + LetThrough) + Bytes{0x13}), "applied");
  ASSERT_EQ(r.held(), 2);
  EXPECT_FALSE(r.relays(makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT)));
  EXPECT_TRUE(r.relays(Node::text("#far", "Ann", "hello")));
  // Removing another channel changes nothing.
  ASSERT_EQ(r.run("filter chan del #near").substr(0, 2), "OK");
  EXPECT_TRUE(r.relays(Node::text("#far", "Bob", "hello")));
  EXPECT_EQ(r.held(), 2);
  ASSERT_EQ(r.run("filter chan del #far").substr(0, 2), "OK");
  EXPECT_TRUE(r.relays(Node::text("#far", "Bob", "hello")));   // the filter's next pass
  EXPECT_EQ(r.held(), 0);
  EXPECT_EQ(r.run("noc rules"), "NOC has no active rules");
  EXPECT_TRUE(r.relays(makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT)));   // the block went with it

  // The same for a built-in channel (01) the owner stores (card 10a-F6).
  Node p;
  p.add("Public " MESHCORE_PUBLIC_PSK_HEX);
  ASSERT_EQ(p.feed(record(0xE0, 1, field(1, {1}) + field(2, str("^Ann")) + LetThrough) + Bytes{0x13}), "applied");
  ASSERT_EQ(p.held(), 2);
  ASSERT_EQ(p.run("filter chan del Public").substr(0, 2), "OK");
  EXPECT_TRUE(p.relays(Node::text("#far", "Bob", "hello")));   // the filter's next pass
  EXPECT_EQ(p.held(), 0);
  EXPECT_TRUE(p.relays(makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT)));

  // A block on a stored channel isn't watched: removing the channel keeps it (matching nothing).
  Node b;
  b.add("#far");
  ASSERT_EQ(b.feed(record(0xE0, 1, field(7, str("#far")) + field(2, str("^Ann"))) + Bytes{0x13}), "applied");
  ASSERT_EQ(b.run("filter chan del #far").substr(0, 2), "OK");
  EXPECT_TRUE(b.relays(Node::text("#far", "Ann", "hello")));
  EXPECT_EQ(b.held(), 2);
}
#endif

#if !NOC_HOST_JH2   // jh1 only: noc_schema2 has its own below
// 15 needs Jason's scorer to know unfamiliar names, which it doesn't: the rule is left out.
TEST(NocSchema1, FieldFifteenIsLeftOut) {
  Node r;
  r.add("#far");
  EXPECT_EQ(r.outcome(record(0xE0, 1, field(7, str("#far")) + field(0x15, {}))), 'l');
  EXPECT_EQ(r.outcome(record(0xE0, 1, tag(tagOf("#far")) + field(0x15, {}))), 'l');
  EXPECT_EQ(r.outcome(record(0xE0, 1, field(7, str("#far")) + field(0x15, {}) + LetThrough)), 'r');
}
#endif

TEST(NocSchema1, FoldExpandsEachLowercaseLetterAndCopiesTheRest) {
  char out[64];
  ASSERT_TRUE(foldPatternForJason(out, sizeof(out), "ab1"));
  EXPECT_STREQ(out, "[aA][bB]1");
  ASSERT_TRUE(foldPatternForJason(out, sizeof(out), "\\\\w"));     // \\w: a backslash, then w
  EXPECT_STREQ(out, "\\\\[wW]");
  ASSERT_TRUE(foldPatternForJason(out, sizeof(out), "\\\\\\w"));   // \\\w: a backslash, then \w
  EXPECT_STREQ(out, "\\\\\\w");
  ASSERT_TRUE(foldPatternForJason(out, sizeof(out), "^x\\d+\\S|y.*$"));
  EXPECT_STREQ(out, "^[xX]\\d+\\S|[yY].*$");
  ASSERT_TRUE(foldPatternForJason(out, 32, "abcdefg"));
  EXPECT_STREQ(out, "[aA][bB][cC][dD][eE][fF][gG]");
  strcpy(out, "spam");
  ASSERT_TRUE(foldPatternForJason(out, sizeof(out), out));          // in place
  EXPECT_STREQ(out, "[sS][pP][aA][mM]");
}

TEST(NocSchema1, FoldSkipsEachCaseItCannotRewrite) {
  char out[64] = "unchanged";
  for (const char* skip : {"[a]", "x[0-9]", "\\A", "\\b", "\\x", "a\\Q", "Spam", "spaM"}) {
    EXPECT_FALSE(foldPatternForJason(out, sizeof(out), skip)) << skip;
  }
  EXPECT_FALSE(foldPatternForJason(out, 32, "abcdefgh"));              // 33 bytes with the zero
  EXPECT_FALSE(foldPatternForJason(out, sizeof(out), "abcdefghijklmnop"));   // 65
  // 14 letters fit 64 bytes (56) but not TinyRegex's 40-byte class buffer: patternValid() on the result.
  EXPECT_TRUE(foldPatternForJason(out, sizeof(out), "abcdefghijklm"));
  EXPECT_FALSE(foldPatternForJason(out, sizeof(out), "abcdefghijklmn"));
  char reason[PATTERN_ERR_MAX];
  EXPECT_TRUE(patternValid("abcdefghijklmn", reason, sizeof(reason)));   // the original is valid
}

std::string lowerAscii(std::string text) {
  for (char& c : text) if (c >= 'A' && c <= 'Z') c = char(c - 'A' + 'a');
  return text;
}

// The Schema 1 side of the equivalence test (§3.2). Its Schema 2 side waits for card 10a-6.
TEST(NocSchema1, TheFoldMatchesWhatTheLowercasePatternMatchesInLowercaseText) {
  int pairs = 0;
  for (const NocaseCase& c : NocaseCorpus) {
    char out[64];
    const bool folded = foldPatternForJason(out, c.field == 2 ? FILTER_SENDER_PATTERN_LEN : FILTER_TEXT_PATTERN_LEN, c.pattern);
    ASSERT_EQ(folded, c.accepted) << c.pattern << " " << c.why;
    if (!folded) continue;
    for (const char* text : NocaseTexts) {
      EXPECT_EQ(patternMatches(out, text), patternMatches(c.pattern, lowerAscii(text).c_str()))
          << c.pattern << " on \"" << text << "\"";
      pairs++;
    }
  }
  EXPECT_GT(pairs, 400);
}

#if !NOC_HOST_JH2   // jh1 only: noc_schema2 has its own below
// Through the feed: 1E with 02 or 03 runs, and a let-through whose fold is skipped refuses its part.
TEST(NocSchema1, IgnoreCapsOnPatternsRunsThroughTheFold) {
  Node r;
  r.add("#far");
  const Bytes text = record(0xE0, 1, tag(tagOf("#far")) + field(3, str("buy now")) + IgnoreCaps);
  ASSERT_EQ(r.outcome(text), 'a');
  EXPECT_FALSE(r.relays(Node::text("#far", "Ann", "BUY NOW")));
  EXPECT_FALSE(r.relays(Node::text("#far", "Ann", "please Buy Now")));
  EXPECT_TRUE(r.relays(Node::text("#far", "Ann", "buy later")));
  ASSERT_EQ(r.outcome(record(0xE0, 1, tag(tagOf("#far")) + field(2, str("^bot")) + IgnoreCaps)), 'a');
  EXPECT_FALSE(r.relays(Node::text("#far", "BOT-7", "hi")));
  EXPECT_TRUE(r.relays(Node::text("#far", "Robot", "hi")));
  for (const char* skipped : {"[a-z]uy", "\\Abuy", "abcdefghijklmnop"}) {
    const Bytes block = record(0xE0, 1, tag(tagOf("#far")) + field(3, str(skipped)) + IgnoreCaps);
    EXPECT_EQ(r.outcome(block), 'l') << skipped;
  }
}
#endif

#if !NOC_HOST_JH2   // jh1 only: noc_schema2 has its own below
TEST(NocSchema1, ASkippedIgnoreCapsLetThroughRefusesItsPart) {
  Node r;
  r.add("#far");
  for (const char* skipped : {"[a-z]uy", "\\Abuy", "abcdefghijklmnop"}) {
    EXPECT_EQ(r.outcome(record(0xE0, 1, tag(tagOf("#far")) + field(3, str(skipped)) + IgnoreCaps + LetThrough)), 'r')
        << skipped;
    EXPECT_EQ(r.caps("last"), "rejected");
  }
  EXPECT_EQ(r.outcome(record(0xE0, 1, tag(tagOf("#far")) + field(3, str("buy")) + IgnoreCaps + LetThrough)), 'a');
}
#endif

#if !NOC_HOST_JH2   // jh1 only: noc_schema2 has its own below
// `noc caps` names the host and the condition kinds it runs itself (design 10a §4), and each kind's bit
// agrees with what the host does with one rule of that kind: a kind in the mask is accepted, one
// outside it leaves the rule out (a let-through or a spam record refuses its part). Kinds the core runs for any host
// (NK_NODE_LIST_NATIVE, NK_LOOKALIKE_NAME) have no rule of their own to probe here.
TEST(NocSchema1, CapsNamesTheHostAndEachKindBitAgreesWithOneRuleOfThatKind) {
  Node r;
  r.add("#far");
  EXPECT_EQ(r.caps("host"), "jh1");
  EXPECT_EQ(r.caps("kinds"), "00003F7F");
  EXPECT_EQ(r.caps("fields"), "1E");
  EXPECT_EQ(r.caps("schemas"), "01");   // no NK_SCHEMA2
  const uint32_t kinds = strtoul(r.caps("kinds").c_str(), nullptr, 16);
  const Bytes far = tag(tagOf("#far"));
  const Bytes path = field(0x0E, {0, 1, 0x10});
  struct Probe { NocKind kind; Bytes rule; char outcome; };   // the outcome when the bit is clear
  const std::vector<Probe> probes = {
      {NK_TYPES, record(0xE3, 1, far + GroupKinds), 'l'},
      {NK_ROUTE_FLOOD, record(0xE3, 1, path + GroupKinds + field(0x1C, {1})), 'l'},
      {NK_ROUTE_DIRECT, record(0xE3, 1, field(8, {4, 0}) + Slow + field(0x1C, {2})), 'l'},
      {NK_HOPS, record(0xE0, 1, far + field(5, {1, 3})), 'l'},
      {NK_LEN, record(0xE0, 1, far + field(0x0F, {1, 80})), 'l'},
      {NK_CHAN_TAG, record(0xE0, 1, far), 'l'},
      {NK_CHAN_STORED, record(0xE0, 1, field(7, str("#far")) + field(2, str("^Ann"))), 'l'},
      {NK_CHAN_UNSTORED, record(0xE0, 1, field(7, str("#vec-one")) + field(2, str("^Ann")) + LetThrough), 'r'},
      {NK_SENDER_PATTERN, record(0xE0, 1, far + field(2, str("^Ann"))), 'l'},
      {NK_TEXT_PATTERN, record(0xE0, 1, far + field(3, str("buy"))), 'l'},
      {NK_PATTERN_NOCASE, record(0xE0, 1, far + field(3, str("buy")) + IgnoreCaps), 'l'},
      {NK_FIRST_REPEATER, record(0xE3, 1, path + GroupKinds), 'l'},
      {NK_THROTTLE, record(0xE0, 1, far + Slow), 'l'},
      {NK_LET_THROUGH, record(0xE0, 1, far + field(2, str("^Ann")) + LetThrough), 'r'},
      {NK_UNFAMILIAR, record(0xE0, 1, far + field(0x15, {})), 'l'},
      {NK_SPAM_POLICY, record(0xE1, 1, field(1, {1})), 'r'},
  };
  for (const Probe& probe : probes) {
    const bool set = kinds >> probe.kind & 1;
    const char outcome = r.outcome(probe.rule);
    if (set) EXPECT_EQ(outcome, 'a') << "kind " << int(probe.kind);
    else EXPECT_EQ(outcome, probe.outcome) << "kind " << int(probe.kind);
  }
  EXPECT_FALSE(kinds >> NK_SCHEMA2 & 1);
  EXPECT_FALSE(kinds >> NK_NODE_LIST_NATIVE & 1);
  EXPECT_FALSE(kinds >> NK_LOOKALIKE_NAME & 1);
}
#endif

// ---------------------------------------------------------------- Schema 2 (design 10a §3.1 to §3.3)
#if NOC_HOST_JH2
// Restored on noc_schema2 (card 10a-7c, design 10a section 6.1): Minimal reads no channel only another
// feature holds (the overlay channels left it with 409dae37), Schema 2 does.
TEST(NocTargeting, AFeedRuleStopsTheRelayButNotTheBotOnAChannelTheOwnerDoesNotStore) {
  const auto packet = Node::text("#bots", "Ann", "the same words again and again");
  const uint8_t t = tagOf("#bots");
  const Bytes block(packet.payload + 19, packet.payload + 23);
  struct { Bytes rule; bool relayed; } cases[] = {
    {record(0xE0, 1, tag(t) + field(0x19, Bytes{4} + block)), false},
    {record(0xE3, 1, GroupKinds + tag(t) + field(0x19, Bytes{4} + block)), false},
    {record(0xE0, 1, field(7, str("#bots")) + field(2, str("Ann"))), false},
    {record(0xE0, 1, tag(t) + Slow + allow(0, 1, 1)), false},
    {record(0xE0, 1, tag(t) + CountOnly), true},
    {record(0xE0, 1, tag(t) + spare({})), true},                       // the bot's key reads it
    {record(0xE3, 1, GroupKinds + field(0x0B, {0x10}) + spare({})), true},
  };
  for (const auto& c : cases) {
    Node r;
    listener.name = "#bots";
    ASSERT_EQ(r.feed(c.rule), "applied");
    if (c.rule[6] == 4) r.relays(packet);                              // the one the allowance lets through
    listener.heard = 0;
    EXPECT_EQ(r.relays(packet), c.relayed) << (&c - cases);
    EXPECT_EQ(listener.heard, 1) << (&c - cases);
    listener.name = "";
  }
}

// §3.1: a Schema 1 part applies here as on Schema 1, and the one Schema 1 refuses, a let-through on
// #vec-one which the owner hasn't added, is applied: the channel is read with its name's key.
TEST(NocSchema2, TheLetThroughPartSchema1RefusesIsAppliedHere) {
  Node r;
  const Bytes letThrough = record(0xE0, 1, field(7, str("#vec-one")) + field(2, str("^Ann")) + LetThrough);
  EXPECT_EQ(r.outcome(letThrough), 'a');
  // It exempts its own publisher's block beside it, and only for what it matches.
  ASSERT_EQ(r.feed(letThrough + record(0xE0, 2, field(7, str("#vec-one")) + field(3, str("hello")))), "applied");
  EXPECT_TRUE(r.relays(Node::text("#vec-one", "Ann", "hello")));
  EXPECT_FALSE(r.relays(Node::text("#vec-one", "Bob", "hello")));
  // A block there acts at once, as before the split.
  Node s;
  EXPECT_EQ(s.outcome(record(0xE0, 1, field(7, str("#vec-one")) + field(2, str("^Ann")))), 'a');
  EXPECT_FALSE(s.relays(Node::text("#vec-one", "Ann", "hello")));
}

// Card 10a-F6 on Plus and BBN Brew: a let-through on a built-in channel the owner hasn't added is
// read by its published key and applied (card 10a-A1). One on a name without # can't be read, so
// its part is refused, as on Schema 1. Added, it applies.
TEST(NocSchema2, ALetThroughOnAnUnaddedPrivateChannelRefusesItsPartAndABuiltInOneIsApplied) {
  Node r;
  EXPECT_EQ(r.outcome(record(0xE0, 1, field(1, {1}) + field(2, str("^Ann")) + LetThrough)), 'a');
  const Bytes mine = record(0xE0, 1, field(7, str("Local")) + field(2, str("^Ann")) + LetThrough);
  EXPECT_EQ(r.outcome(mine), 'r');
  EXPECT_EQ(r.caps("last"), "rejected");
  EXPECT_EQ(r.outcome(record(0xE0, 1, field(7, str("Local")) + field(2, str("^Ann")))), 'a');   // a block is kept
  r.add("Local 00112233445566778899aabbccddeeff");
  EXPECT_EQ(r.outcome(mine), 'a');
}

// The owner removes the channel of a live let-through. A # channel is still read with its name's
// key, so its part stays. A channel without # can't be, so, as on Schema 1, its part ends.
TEST(NocSchema2, RemovingTheChannelOfALiveLetThroughEndsItsPartOnlyWithoutAHash) {
  Node r;
  r.add("#far");
  ASSERT_EQ(r.feed(record(0xE0, 1, field(7, str("#far")) + field(2, str("^Ann")) + LetThrough) + Bytes{0x13}), "applied");
  ASSERT_EQ(r.held(), 2);
  ASSERT_EQ(r.run("filter chan del #far").substr(0, 2), "OK");
  EXPECT_TRUE(r.relays(Node::text("#far", "Bob", "hello")));   // the filter's next pass
  EXPECT_EQ(r.held(), 2);
  EXPECT_FALSE(r.relays(makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT)));

  // A built-in channel (01) is read by its published key (card 10a-A1), so its part stays too.
  Node p;
  p.add("Public " MESHCORE_PUBLIC_PSK_HEX);
  ASSERT_EQ(p.feed(record(0xE0, 1, field(1, {1}) + field(2, str("^Ann")) + LetThrough) + Bytes{0x13}), "applied");
  ASSERT_EQ(p.run("filter chan del Public").substr(0, 2), "OK");
  EXPECT_TRUE(p.relays(Node::text("#far", "Bob", "hello")));
  EXPECT_EQ(p.held(), 2);

  Node u;
  ASSERT_EQ(u.run("filter chan add mine 00112233445566778899aabbccddeeff").substr(0, 2), "OK");
  ASSERT_EQ(u.feed(record(0xE0, 1, field(7, str("mine")) + field(2, str("^Ann")) + LetThrough) + Bytes{0x13}), "applied");
  ASSERT_EQ(u.held(), 2);
  ASSERT_EQ(u.run("filter chan del mine").substr(0, 2), "OK");
  EXPECT_TRUE(u.relays(Node::text("#far", "Bob", "hello")));
  EXPECT_EQ(u.held(), 0);
  EXPECT_TRUE(u.relays(makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT)));
}

// 15 runs through the scorer's unfamiliar names (jhubert_custom).
TEST(NocSchema2, FieldFifteenRuns) {
  Node r;
  r.add("#far");
  EXPECT_EQ(r.outcome(record(0xE0, 1, field(7, str("#far")) + field(0x15, {}))), 'a');
  EXPECT_EQ(r.outcome(record(0xE0, 1, tag(tagOf("#far")) + field(0x15, {}))), 'a');
}

// 1E with 02 or 03 runs through 9b's case=any: classes and long patterns too. A capital in the
// pattern could never match, so that rule is left out, as the command line refuses it.
TEST(NocSchema2, IgnoreCapsOnPatternsRunsThroughCaseAny) {
  Node r;
  r.add("#far");
  ASSERT_EQ(r.outcome(record(0xE0, 1, tag(tagOf("#far")) + field(3, str("buy now")) + IgnoreCaps)), 'a');
  EXPECT_FALSE(r.relays(Node::text("#far", "Ann", "please Buy Now")));
  EXPECT_TRUE(r.relays(Node::text("#far", "Ann", "buy later")));
  ASSERT_EQ(r.outcome(record(0xE0, 1, tag(tagOf("#far")) + field(2, str("^bot")) + IgnoreCaps)), 'a');
  EXPECT_FALSE(r.relays(Node::text("#far", "BOT-7", "hi")));
  EXPECT_TRUE(r.relays(Node::text("#far", "Robot", "hi")));
  ASSERT_EQ(r.outcome(record(0xE0, 1, tag(tagOf("#far")) + field(3, str("[a-z]uy")) + IgnoreCaps)), 'a');
  EXPECT_FALSE(r.relays(Node::text("#far", "Ann", "BUY")));
  ASSERT_EQ(r.outcome(record(0xE0, 1, tag(tagOf("#far")) + field(3, str("abcdefghijklmnop")) + IgnoreCaps)), 'a');
  EXPECT_FALSE(r.relays(Node::text("#far", "Ann", "ABCDEFGHIJKLMNOP")));
  EXPECT_EQ(r.outcome(record(0xE0, 1, tag(tagOf("#far")) + field(3, str("Buy")) + IgnoreCaps)), 'l');
  EXPECT_EQ(r.outcome(record(0xE0, 1, tag(tagOf("#far")) + field(2, str("^Bot")) + IgnoreCaps)), 'l');
}

// §3.2: a let-through whose expansion Schema 1 skips (so refuses its part) is applied here.
TEST(NocSchema2, AnIgnoreCapsLetThroughSchema1SkipsIsApplied) {
  Node r;
  r.add("#far");
  for (const char* pattern : {"[a-z]uy", "abcdefghijklmnop"}) {
    EXPECT_EQ(r.outcome(record(0xE0, 1, tag(tagOf("#far")) + field(3, str(pattern)) + IgnoreCaps + LetThrough)), 'a')
        << pattern;
  }
}

// §3.2, the Schema 2 side of the equivalence test, on the corpus Schema 1 uses. For every pattern
// Schema 1 accepts, Jason's matcher on its expansion agrees with 9b's patternMatches(pattern,
// patternFold(text)) on every text; every pattern it refuses is one of §3.2's Skip cases. And
// through the feed on this build (1E as case=any), the rule drops exactly what 9b's matcher matches.
TEST(NocSchema2, TheEquivalenceCorpusAgreesWithNineBsMatcher) {
  const std::set<std::string> skipCases = {
      "longer than the field", "over TinyRegex's 40-byte class buffer (patternValid on the result)", "a class",
      "an escaped letter other than s S w W d D", "a capital"};
  int pairs = 0, fed = 0;
  for (const NocaseCase& c : NocaseCorpus) {
    SCOPED_TRACE(c.pattern);
    const size_t size = c.field == 2 ? FILTER_SENDER_PATTERN_LEN : FILTER_TEXT_PATTERN_LEN;
    char out[64];
    const bool folded = foldPatternForJason(out, size, c.pattern);
    ASSERT_EQ(folded, c.accepted);
    if (!folded) EXPECT_EQ(skipCases.count(c.why), 1u) << c.why;
    Node r;
    r.add("#far");
    ASSERT_EQ(r.feed(record(0xE0, 1, tag(tagOf("#far")) + field(c.field, str(c.pattern)) + IgnoreCaps)), "applied");
    const bool runs = strlen(c.pattern) < size && patternLowercase(c.pattern);
    ASSERT_EQ(r.held(), runs ? 1 : 0);
    for (const char* text : NocaseTexts) {
      char lowered[64];
      patternFold(lowered, sizeof(lowered), text);
      const bool nineB = patternMatches(c.pattern, lowered);
      if (folded) {
        EXPECT_EQ(patternMatches(out, text), nineB) << "Schema 1 on \"" << text << "\"";
        pairs++;
      }
      if (!runs || (c.field == 2 && !text[0])) continue;   // a message always has a sender
      const auto message = c.field == 2 ? Node::text("#far", text, "hello") : Node::text("#far", "Ann", text);
      EXPECT_EQ(!r.relays(message), nineB) << "Schema 2 on \"" << text << "\"";
      fed++;
    }
  }
  EXPECT_GT(pairs, 400);
  EXPECT_GT(fed, 700);
}

// `noc caps` names jh2 and its kinds, and each kind's bit agrees with one rule of that kind. E1
// comes only in a schema 02 part: test_noc_filter's NocSpamPolicy tests.
TEST(NocSchema2, CapsNamesTheHostAndEachKindBitAgreesWithOneRuleOfThatKind) {
  Node r;
  r.add("#far");
  EXPECT_EQ(r.caps("host"), "jh2");
  EXPECT_EQ(r.caps("kinds"), "0007FFFF");
  EXPECT_EQ(r.caps("fields"), "1E");
  EXPECT_EQ(r.caps("schemas"), "01,02");
  const uint32_t kinds = strtoul(r.caps("kinds").c_str(), nullptr, 16);
  EXPECT_EQ(kinds, (1u << NK_COUNT) - 1);
  const Bytes far = tag(tagOf("#far"));
  const Bytes path = field(0x0E, {0, 1, 0x10});
  const std::vector<std::pair<NocKind, Bytes>> probes = {
      {NK_TYPES, record(0xE3, 1, far + GroupKinds)},
      {NK_ROUTE_FLOOD, record(0xE3, 1, path + GroupKinds + field(0x1C, {1}))},
      {NK_ROUTE_DIRECT, record(0xE3, 1, field(8, {4, 0}) + Slow + field(0x1C, {2}))},
      {NK_HOPS, record(0xE0, 1, far + field(5, {1, 3}))},
      {NK_LEN, record(0xE0, 1, far + field(0x0F, {1, 80}))},
      {NK_CHAN_TAG, record(0xE0, 1, far)},
      {NK_CHAN_STORED, record(0xE0, 1, field(7, str("#far")) + field(2, str("^Ann")))},
      {NK_CHAN_UNSTORED, record(0xE0, 1, field(7, str("#vec-one")) + field(2, str("^Ann")) + LetThrough)},
      {NK_SENDER_PATTERN, record(0xE0, 1, far + field(2, str("^Ann")))},
      {NK_TEXT_PATTERN, record(0xE0, 1, far + field(3, str("buy")))},
      {NK_PATTERN_NOCASE, record(0xE0, 1, far + field(3, str("[a-z]uy")) + IgnoreCaps)},
      {NK_FIRST_REPEATER, record(0xE3, 1, path + GroupKinds)},
      {NK_THROTTLE, record(0xE0, 1, far + Slow)},
      {NK_LET_THROUGH, record(0xE0, 1, far + field(2, str("^Ann")) + LetThrough)},
      {NK_NODE_LIST_NATIVE, record(0xE3, 1, field(8, {1, 0}) + field(0x13, {1, 2, 0xA1, 0xB2}))},
      {NK_LOOKALIKE_NAME, record(0xE0, 1, far + field(0x12, str("Bob")))},
      {NK_UNFAMILIAR, record(0xE0, 1, far + field(0x15, {}))},
  };
  for (const auto& probe : probes) EXPECT_EQ(r.outcome(probe.second), 'a') << "kind " << int(probe.first);
}
#endif  // NOC_HOST_JH2

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
