// noc_trace: the side-by-side check of card 10a-1 (design 6.3). The whole repeater, as
// test_noc_targeting builds it, is fed four corpora with a fixed seed, and writes one line per
// event: the agreed vectors, the targeting packets, random packets and fuzzed feed parts. The
// same file is built in the old tree and the new one, and the two traces must not differ.
//
// NOC_TRACE_OUT=<file>: the full trace, written there. Unset: a short smoke pass.
#include "NocTestHelpers.h"

#if NOC_HAS_FILTER
#include <stdarg.h>
#include <stdio.h>
#include <SHA256.h>
#include <ed_25519.h>
#include "FilterFeature.h"
#include "FilterTestHelpers.h"
#include "KeyedChannel.h"
#include "noc_trace_shim.h"
#include "vectors.h"
#include "../test_packet_filter/RegionMapStub.cpp"

#ifdef FILTER_EXT_PEER   // Dale's filtering has two features of its own
RepeaterFeature& relayProtection();
RepeaterFeature& trafficFeature();
#endif

// Stands in for the bot: a feature after the filter that holds a key the owner's filter hasn't.
struct TraceListener : public RepeaterFeature {
  std::string name;
  int heard = 0;
  int addChannels(const uint8_t* hash, mesh::GroupChannel channels[], int max, int count) override {
    return savedKeys(*hash, channels, max, count);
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
} traceListener;

void addRepeaterFeatures(RepeaterFeatures& features) {
  features.add(nocFeature());
#ifdef FILTER_EXT_PEER
  features.add(relayProtection());
#endif
  features.add(filterFeature());
#ifdef FILTER_EXT_PEER
  features.add(trafficFeature());
#endif
  features.add(traceListener);
}

mesh::Identity::Identity() { memset(pub_key, 0, sizeof(pub_key)); }
bool mesh::Identity::verify(const uint8_t* signature, const uint8_t* message, int length) const {
  return ed25519_verify(signature, message, length, pub_key) != 0;
}

namespace {
typedef std::vector<uint8_t> Bytes;

Bytes operator+(Bytes a, const Bytes& b) {
  a.insert(a.end(), b.begin(), b.end());
  return a;
}

// A fixed generator, the same on every machine.
struct Random {
  uint64_t state;
  explicit Random(uint64_t seed) : state(seed * 0x9E3779B97F4A7C15ull + 1) {}
  uint32_t next() {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return uint32_t(state >> 16);
  }
  uint32_t below(uint32_t n) { return n ? next() % n : 0; }
  bool chance(uint32_t percent) { return below(100) < percent; }
  uint8_t byte() { return uint8_t(next()); }
};

std::string hex(const uint8_t* bytes, size_t size) {
  std::string text(size * 2, '0');
  static const char digits[] = "0123456789ABCDEF";
  for (size_t i = 0; i < size; ++i) {
    text[2 * i] = digits[bytes[i] >> 4];
    text[2 * i + 1] = digits[bytes[i] & 15];
  }
  return text;
}
std::string hex(const Bytes& bytes) { return hex(bytes.data(), bytes.size()); }
Bytes fromHex(const char* text) {
  Bytes bytes(strlen(text) / 2);
  mesh::Utils::fromHex(bytes.data(), bytes.size(), text);
  return bytes;
}

mesh::GroupChannel hashtag(const std::string& name) {
  mesh::GroupChannel channel{};
  if (name == "Public") {
    mesh::Utils::fromHex(channel.secret, 16, MESHCORE_PUBLIC_PSK_HEX);
    mesh::Utils::sha256(channel.hash, sizeof(channel.hash), channel.secret, 16);
  } else {
    deriveChannelKey(name.c_str(), channel.secret, channel.hash);
  }
  return channel;
}

const char* const Channels[] = {"Public", "#test", "#far", "#ping", "#wardriving", "#bot", "#weather", "#other"};
const char* const Senders[] = {"Alice", "Bob", "Ann", "Spammer", "Zed", "Visitor", "B\xD0\xBE\x62", "x"};
const char* const Words[] = {"hello", "free stuff now", "spam spam spam", "ping", "buy spam now",
                             "An ordinary chat message.", "free", "test 123"};

class Trace : public NocRig {
public:
  FILE* out;
  NocSigner first{9}, second{10};
  FilterRules& filter = filterRules();
  uint32_t revision;
  long events = 0;

  explicit Trace(FILE* file) : out(file) {
    // A fixed time, not one from the build, so that two builds write the same trace.
    revision = mesh.clock.now = 1900000000;
    g_mock_millis = 10 * 3600 * 1000;
    clean();
    say("trust %s", run("noc trust " + first.hex()).c_str());
    say("trust %s", run("noc trust " + second.hex()).c_str());
  }
  ~Trace() { clean(); }

  void say(const char* format, ...) {
    va_list args;
    va_start(args, format);
    fprintf(out, "%06ld ", events++);
    vfprintf(out, format, args);
    fputc('\n', out);
    va_end(args);
  }

  void clean() {
    filter.clearRules();
    filter.setEnabled(true);
    while (filter.getNumChannels()) filter.delChannel(0);
    filter.setSpamMode(0);
    filter.resetStats();
    filter.resetSpamCounters();
    traceListener.name.clear();
  }

  static mesh::Packet message(const mesh::GroupChannel& channel, const uint8_t* data, size_t size,
                              uint8_t type, uint8_t hops, uint8_t width = 1) {
    auto packet = makePacket(ROUTE_TYPE_FLOOD, type, 0, width, hops);
    packet.payload[0] = channel.hash[0];
    packet.payload_len = 1 + mesh::Utils::encryptThenMAC(channel.secret, &packet.payload[1], data, size);
    return packet;
  }
  static mesh::Packet text(const std::string& channel, const char* sender, const char* words, uint8_t hops = 2) {
    const auto body = makeGroupText(sender, words);
    return message(hashtag(channel), body.data, body.len, PAYLOAD_TYPE_GRP_TXT, hops);
  }

  // One received packet, through the feature hooks in the order Mesh::onRecvPacket() calls them.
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
        features.onGroupData(&packet, type, found[i], data, len);
        break;
      }
    }
    const bool relayed = !packet.isMarkedDoNotRetransmit() && features.allowForward(&packet) &&
                         features.confirmForward(&packet);
    features.afterReceive(&packet);
    return relayed;
  }

  void packet(const char* what, const mesh::Packet& packet) {
    uint8_t wire[MAX_TRANS_UNIT + 8];
    const uint8_t size = packet.writeTo(wire);
    const int heard = traceListener.heard;
    const bool relayed = relays(packet);
    say("pkt %s %s relayed=%d heard=%d", what, hex(wire, size).c_str(), relayed, traceListener.heard - heard);
  }

  // A feed part, signed as the NOC signs it.
  Bytes part(const NocSigner& by, uint32_t rev, uint8_t schema, const Bytes& target) const {
    Bytes bytes{0xB7, 0xFF, uint8_t(rev), uint8_t(rev >> 8), uint8_t(rev >> 16), uint8_t(rev >> 24), 0, schema, 1};
    bytes = bytes + target;
    uint8_t signature[64];
    ed25519_sign(signature, bytes.data(), bytes.size(), by.key, by.secret);
    Bytes payload{0xB7, 0xFF, uint8_t(bytes.size() - 2 + sizeof(signature))};
    payload.insert(payload.end(), bytes.begin() + 2, bytes.end());
    payload.insert(payload.end(), signature, signature + sizeof(signature));
    payload.resize((payload.size() + 15) & ~size_t(15));
    return payload;
  }

  std::string feed(const Bytes& records, const NocSigner* by = nullptr, uint8_t schema = 1) {
    if (mesh.clock.now < revision) mesh.clock.now = revision;
    if (revision < mesh.clock.now) revision = mesh.clock.now;   // a current part, not an old one
    const Bytes data = part(by ? *by : first, revision++, schema, Bytes{0, uint8_t(records.size())} + records);
    if (data.size() > MAX_PACKET_PAYLOAD - 1) return "too-big";
    relays(message(channel, data.data(), data.size(), PAYLOAD_TYPE_GRP_DATA, 2));
    return caps("last");
  }

  int held() {
    const std::string line = run("noc rules");
    return line[0] == 'N' ? 0 : atoi(line.c_str() + line.find('/') + 1);
  }

  // Everything the NOC and the filter show of their state.
  void state(const char* why) {
    say("state %s caps=[%s]", why, run("noc caps").c_str());
    const int n = held();
    for (int i = 1; i <= n; ++i) say("rule %s", run("noc rules " + std::to_string(i)).c_str());
    say("filter-stats %s", run("filter stats").c_str());
    say("filter-spam %s", run("filter spam").c_str());
    say("filter-spam-feed %s", run("filter spam feed").c_str());
    say("filter-list %s", run("filter list").c_str());
  }

  void retrust() {
    say("untrust %s", run("noc untrust " + first.hex()).c_str());
    say("trust %s", run("noc trust " + first.hex()).c_str());
  }

  void advance(uint32_t seconds) {
    g_mock_millis += seconds * 1000;
    mesh.clock.now += seconds;
  }
};

// ---------------------------------------------------------------- corpus 1: the agreed vectors

// The packets test_noc_targeting sends, and more of the same kind.
std::vector<std::pair<std::string, mesh::Packet>> targetingPackets() {
  std::vector<std::pair<std::string, mesh::Packet>> list;
  for (const char* channel : Channels) {
    for (int s = 0; s < 4; ++s) {
      for (uint8_t hops : {uint8_t(0), uint8_t(2)}) {
        list.push_back({std::string("text ") + channel, Trace::text(channel, Senders[s], Words[(s * 3 + hops) % 8], hops)});
      }
    }
  }
  for (uint8_t first : {uint8_t(0x11), uint8_t(0x22)}) {
    auto relayed = Trace::text("#far", "Ann", "hello", 2);
    relayed.path[0] = first;
    list.push_back({"text #far from", relayed});
  }
  const uint8_t prefix[4] = {0xC0, 0xC1, 0xC2, 0xC3};
  list.push_back({"advert", makeAdvert(prefix, 0)});
  for (uint8_t type : {uint8_t(PAYLOAD_TYPE_REQ), uint8_t(PAYLOAD_TYPE_ANON_REQ), uint8_t(PAYLOAD_TYPE_TXT_MSG),
                       uint8_t(PAYLOAD_TYPE_PATH), uint8_t(PAYLOAD_TYPE_RESPONSE)}) {
    for (uint8_t route : {uint8_t(ROUTE_TYPE_FLOOD), uint8_t(ROUTE_TYPE_DIRECT)}) {
      auto packet = makePacket(route, type, 20, 1, 2);
      for (int i = 0; i < 20; ++i) packet.payload[i] = uint8_t(0xA0 + i);
      list.push_back({"type " + std::to_string(type) + " route " + std::to_string(route), packet});
    }
  }
  auto trace = makePacket(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_TRACE, 12, 1, 1);
  list.push_back({"trace", trace});
  auto data = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_DATA, 35, 1, 1);
  data.payload[0] = hashtag("#test").hash[0];
  list.push_back({"unreadable group data", data});
  auto unread = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 35, 1, 1);
  unread.payload[0] = 0x3F;
  list.push_back({"unreadable group text", unread});
  return list;
}

void vectors(Trace& t, int setting) {
  const auto packets = targetingPackets();
  for (const auto& v : Vectors) {
    t.clean();
    if (setting & 1) {
      t.run("filter chan add Public");
      t.run("filter chan add #test");
    }
    if (setting & 2) t.run("filter spam shadow");
    if (setting & 4) traceListener.name = "#far";
    if (setting & 8) t.run("filter add type=txt sender=^Spam");
    t.retrust();
    const Bytes rule = Bytes{v.kind, uint8_t(strlen(v.fields) / 2 + 1), 0x31} + fromHex(v.fields);
    t.say("vector [%s] setting=%d", v.name, setting);
    t.say("outcome last=%s", t.feed(rule + Bytes{0x12}).c_str());
    t.state("outcome");
    t.retrust();
    t.say("alone last=%s", t.feed(rule).c_str());
    if (v.packet) {
      const Bytes wire = fromHex(v.packet);
      for (int i = 0; i < 17; i++) {   // a slowed rule lets up to 15 through first
        mesh::Packet packet;
        packet.readFrom(wire.data(), wire.size());
        const uint8_t type = packet.getPayloadType();
        if (type == PAYLOAD_TYPE_TXT_MSG || type == PAYLOAD_TYPE_TRACE) packet.payload[packet.payload_len - 1] = i;
        t.packet("vector", packet);
      }
    }
    for (const auto& p : packets) t.packet(p.first.c_str(), p.second);
    t.state("after");
    t.advance(61);
  }
}

// ---------------------------------------------------------------- corpus 2: random packets

mesh::Packet randomPacket(Random& r) {
  static const uint8_t Types[] = {PAYLOAD_TYPE_REQ, PAYLOAD_TYPE_RESPONSE, PAYLOAD_TYPE_TXT_MSG, PAYLOAD_TYPE_ACK,
                                  PAYLOAD_TYPE_ADVERT, PAYLOAD_TYPE_GRP_TXT, PAYLOAD_TYPE_GRP_DATA,
                                  PAYLOAD_TYPE_ANON_REQ, PAYLOAD_TYPE_PATH, PAYLOAD_TYPE_TRACE};
  const uint8_t type = Types[r.below(sizeof(Types))];
  const uint8_t route = r.chance(75) ? ROUTE_TYPE_FLOOD : ROUTE_TYPE_DIRECT;
  const uint8_t width = 1 + r.below(3), hops = r.below(5);
  if (type == PAYLOAD_TYPE_GRP_TXT && r.chance(70)) {
    auto packet = Trace::text(Channels[r.below(8)], Senders[r.below(8)], Words[r.below(8)], hops);
    packet.header = (route & PH_ROUTE_MASK) | (packet.header & ~PH_ROUTE_MASK);
    if (hops) packet.path[0] = r.chance(50) ? 0x11 : r.byte();
    return packet;
  }
  if (type == PAYLOAD_TYPE_ADVERT && r.chance(50)) {
    uint8_t prefix[4] = {0xC0, 0xC1, 0xC2, uint8_t(r.chance(50) ? 0xC3 : r.byte())};
    return makeAdvert(prefix, 0);
  }
  auto packet = makePacket(route, type, 3 + r.below(90), width, hops);
  for (int i = 0; i < packet.payload_len; ++i) packet.payload[i] = r.chance(30) ? uint8_t(0xA0 + i) : r.byte();
  for (int i = 0; i < hops * width; ++i) packet.path[i] = r.chance(50) ? uint8_t(0x11 * (i + 1)) : r.byte();
  if ((type == PAYLOAD_TYPE_GRP_TXT || type == PAYLOAD_TYPE_GRP_DATA) && r.chance(50)) packet.payload[0] = 0x3F;
  return packet;
}

// ---------------------------------------------------------------- corpus 3: fuzzed parts

Bytes fuzzedRecord(Random& r) {
  const Vector& v = Vectors[r.below(sizeof(Vectors) / sizeof(Vectors[0]))];
  Bytes fields = fromHex(v.fields);
  uint8_t kind = v.kind;
  const int changes = r.below(4);
  for (int c = 0; c < changes; ++c) {
    switch (r.below(7)) {
      case 0: if (!fields.empty()) fields[r.below(fields.size())] = r.byte(); break;
      case 1: if (!fields.empty()) fields[r.below(fields.size())] ^= uint8_t(1u << r.below(8)); break;
      case 2: {   // another field, whole
        const uint8_t tag = r.below(0x21), length = r.below(5);
        Bytes extra{tag, length};
        for (int i = 0; i < length; ++i) extra.push_back(r.byte());
        fields = fields + extra;
        break;
      }
      case 3: if (!fields.empty()) fields.resize(r.below(fields.size())); break;
      case 4: {   // a field from another vector
        const Vector& w = Vectors[r.below(sizeof(Vectors) / sizeof(Vectors[0]))];
        const Bytes more = fromHex(w.fields);
        if (more.size() >= 2 && more[1] + 2u <= more.size()) fields = fields + Bytes(more.begin(), more.begin() + 2 + more[1]);
        break;
      }
      case 5: kind = r.chance(50) ? 0xE0 : 0xE3; break;
      default: break;
    }
  }
  if (fields.size() > 200) fields.resize(200);
  static const uint8_t Ids[] = {1, 2, 3, 0x31, 0x32};
  const uint8_t id = Ids[r.below(sizeof(Ids))];
  switch (r.below(20)) {
    case 0: return Bytes{0x12};
    case 1: return Bytes{0x13};
    case 2: return Bytes{0xE2, 1, id};
    case 3: return Bytes{0xE1, 2, uint8_t(r.below(4)), uint8_t(r.chance(70) ? r.below(101) : r.byte())};
    case 4: return Bytes{0xE5, 1, r.byte()};
    default: return Bytes{kind, uint8_t(fields.size() + 1), id} + fields;
  }
}

void fuzz(Trace& t, Random& r, long parts) {
  t.clean();
  t.run("filter chan add Public");
  t.run("filter chan add #test");
  traceListener.name = "#far";
  for (long n = 0; n < parts; ++n) {
    if (n % 5000 == 0) {
      // The owner's own mode, or none: only then can a feed's E1 setting change anything.
      static const char* const Spam[] = {"filter spam off", "filter spam shadow", "filter spam default"};
      t.say("spam %s", t.run(Spam[(n / 5000) % 3]).c_str());
      t.run(std::string("filter spam feed ") + (n % 15000 ? "on" : "off"));
      t.run(std::string("noc chanhash ") + (n % 20000 ? "on" : "off"));
    }
    Bytes records;
    const int count = 1 + r.below(3);
    for (int i = 0; i < count; ++i) records = records + fuzzedRecord(r);
    if (r.chance(2) && !records.empty()) records[r.below(records.size())] = r.byte();
    const NocSigner* by = r.chance(70) ? &t.first : &t.second;
    const uint8_t schema = r.chance(80) ? 1 : 2;
    const std::string last = t.feed(records, by, schema);
    t.say("part %ld by=%d schema=%d rec=%s last=%s held=%d skipped=%s", n, by == &t.first ? 1 : 2, schema,
          hex(records).c_str(), last.c_str(), t.held(), t.caps("skipped").c_str());
    for (int i = 0; i < 2; ++i) t.packet("fuzz", randomPacket(r));
    if (n % 97 == 0) t.state("fuzz");
    if (r.chance(5)) t.advance(r.below(1200));
    if (r.chance(1)) t.retrust();
  }
  t.state("end");
}

TEST(NocTrace, WritesTheTrace) {
  const char* path = getenv("NOC_TRACE_OUT");
  FILE* out = path ? fopen(path, "w") : tmpfile();
  ASSERT_NE(out, nullptr);
  {
    Trace t(out);
    t.state("start");
    for (int setting : path ? std::vector<int>{0, 1, 3, 5, 9, 15} : std::vector<int>{1}) vectors(t, setting);
    Random r(20261229);
    t.clean();
    for (int setting = 0; setting < 2; ++setting) {
      if (setting) {
        t.run("filter chan add Public");
        t.run("filter spam shadow");
      }
      for (int i = 0; i < (path ? 20000 : 200); ++i) t.packet("random", randomPacket(r));
      t.state("random");
    }
    fuzz(t, r, path ? 100000 : 300);
  }
  fclose(out);
}
}  // namespace
#else
TEST(NocTrace, NeedsTheFilter) { GTEST_SKIP() << "this branch has no packet filter"; }
#endif  // NOC_HAS_FILTER
