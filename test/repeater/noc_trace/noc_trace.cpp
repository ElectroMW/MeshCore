// noc_trace: the side-by-side check of card 10a-1 (design 6.3). The whole repeater, as
// test_noc_targeting builds it, is fed four corpora with a fixed seed, and writes one line per
// event: the agreed vectors, the targeting packets, random packets and fuzzed feed parts. The
// same file is built in the old tree and the new one, and the two traces must not differ.
//
// Units (card 10a-5c): the trace is cut into units, each on a fresh repeater (a new rig, the
// filter at its defaults, the clock and uptime back at the start) with a random generator of its
// own. Every line starts with its unit's name (section-number), which depends only on the driver,
// never on what a tree replied, so a difference in one unit can't move the lines or the state of
// any other. Each unit checks that it starts from the same state as the first one did, and fails
// the run if not. A fuzzed feed part is a unit of its own.
//
// NOC_TRACE_OUT=<file>: the full trace, written there. Unset: a short smoke pass.
#include "NocTestHelpers.h"

#if NOC_HAS_FILTER
#include <algorithm>
#include <new>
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

static bool g_x = false;
static bool g_unverified = false;   // the next adverts' signatures don't check out
// Public's key isn't derived from its name, so it is added with the key.
static const char* const AddPublic = "filter chan add Public " MESHCORE_PUBLIC_PSK_HEX;
static std::vector<std::pair<uint8_t, std::string>> g_extra;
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
#ifdef NOC_NAMES_FEATURE   // the new trees: the NOC learns names through its own feature, above the filter's
  features.add(nocNamesFeature());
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

// The start of every unit: a fixed time, not one from the build, so that two builds write the
// same trace, and the same for every unit.
const uint32_t StartTime = 1900000000;
const uint32_t StartMillis = 10 * 3600 * 1000;

class Trace : public NocRig {
public:
  FILE* out;
  std::string unit;   // this unit's name, at the start of each of its lines
  NocSigner first{9}, second{10};
  FilterRules& filter = filterRules();
  uint32_t revision;
  unsigned newcomers = 0;   // burst()'s names never heard before
  // The NOC keeps the result of the last part it heard for `noc caps` (last=, rev=, ago=, skipped=),
  // and its single object outlives the rig. Until this unit has sent a part of its own, those are
  // an earlier unit's: last= is written as "last=(earlier-unit)" and the others are left out.
  mutable bool sentPart = false;
  std::string own(const std::string& reply) const {
    if (sentPart) return reply;
    std::string out, word;
    for (size_t i = 0; i <= reply.size(); ++i) {
      if (i < reply.size() && reply[i] != ' ') { word += reply[i]; continue; }
      bool drop = false;
      if (word.compare(0, 5, "last=") == 0) word = "last=(earlier-unit)";
      for (const char* name : {"rev=", "ago=", "skipped="}) drop = drop || word.compare(0, strlen(name), name) == 0;
      if (!drop && !word.empty()) out += (out.empty() ? "" : " ") + word;
      word.clear();
    }
    return out;
  }

  Trace(FILE* file, const std::string& name) : out(file), unit(name) {
    revision = mesh.clock.now = StartTime;
    g_mock_millis = StartMillis;
    clean();
    quiet("noc trust " + first.hex());
    quiet("noc trust " + second.hex());
    checkStart();
  }
  ~Trace() { clean(); }

  // One line: the unit's name, then the text. A reply of more than one line stays on this one,
  // each line break written as " \n ", so that every line of the trace has its unit's name.
  void say(const char* format, ...) const {
    char text[4096];
    va_list args;
    va_start(args, format);
    vsnprintf(text, sizeof(text), format, args);
    va_end(args);
    std::string line = unit + " ";
    for (const char* c = text; *c; ++c) {
      if (*c == '\n') line += " \\n ";
      else if (*c != '\r') line += *c;
    }
    fprintf(out, "%s\n", line.c_str());
  }

  // The channels the owner has stored in this unit, in the order added, from the driver's own
  // commands (no unit deletes one). Each signed part's line names them.
  std::vector<std::string> stored;
  std::string run(const std::string& command) {
    const std::string reply = NocRig::run(command);
    if (command.compare(0, 16, "filter chan add ") == 0 && reply.compare(0, 2, "OK") == 0) {
      const std::string name = command.substr(16, command.find(' ', 16) - 16);
      stored.push_back(name);
    }
    return reply;
  }
  std::string storedList() const {
    std::string list;
    for (const auto& name : stored) list += (list.empty() ? "" : ",") + name;
    return list.empty() ? "(none)" : list;
  }

  // A command whose reply is written only if it doesn't start with OK.
  void quiet(const std::string& command) {
    const std::string reply = run(command);
    if (reply.compare(0, 2, "OK") != 0) say("%s: %s", command.c_str(), reply.c_str());
  }

  // Every unit must start where the first one did: no rule held, nothing in the filter, the same
  // `noc caps` and filter status. If not, a unit could carry something into the next, and the
  // run fails.
  void checkStart() {
    static std::vector<std::string> firstStart;
    const char* const What[] = {"noc rules", "noc caps", "noc caps last", "filter list", "filter stats",
                                "filter spam", "filter spam feed"};
    std::vector<std::string> now;
    for (const char* command : What) now.push_back(own(run(command)));
    if (firstStart.empty()) firstStart = now;
    std::string differs;
    for (size_t i = 0; i < now.size(); ++i) if (now[i] != firstStart[i]) differs += std::string(" [") + What[i] + "]";
    if (!differs.empty()) {
      say("UNIT START DIFFERS from the first unit's:%s", differs.c_str());
      ADD_FAILURE() << unit << " does not start from the first unit's state:" << differs;
    }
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
    if (g_x && !g_unverified && type == PAYLOAD_TYPE_ADVERT) { mesh::Identity id(packet.payload); features.onAdvert(&packet, id, 1); }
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
  // Every part the driver signs is written first, with the records it holds and the channels
  // stored at the time: the gate reader finds the causes of expected differences from these.
  Bytes part(const NocSigner& by, uint32_t rev, uint8_t schema, const Bytes& target) const {
    sentPart = true;
    say("signed by=%d rev=+%ld schema=%d stored=%s rec=%s", &by == &first ? 1 : 2, long(rev) - long(StartTime), schema,
        storedList().c_str(), target.size() > 2 ? hex(target.data() + 2, target.size() - 2).c_str() : "");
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
    const bool sent = sentPart;
    const Bytes data = part(by ? *by : first, revision++, schema, Bytes{0, uint8_t(records.size())} + records);
    if (data.size() > MAX_PACKET_PAYLOAD - 1) { sentPart = sent; return "too-big"; }
    relays(message(channel, data.data(), data.size(), PAYLOAD_TYPE_GRP_DATA, 2));
    return caps("last");
  }

  int held() {
    const std::string line = run("noc rules");
    return line[0] == 'N' ? 0 : atoi(line.c_str() + line.find('/') + 1);
  }

  // `noc caps` and `noc caps last` as one list: the first word, then the key=value tokens sorted,
  // so the order a tree writes them in doesn't matter. A tree with no `noc caps last` (its reply
  // starts with Err) gives the token caps-last=Err.
  std::string capsTokens() {
    std::vector<std::string> words;
    auto split = [&](const std::string& text) {
      std::string word;
      for (size_t i = 0; i <= text.size(); ++i) {
        if (i < text.size() && text[i] != ' ') { word += text[i]; continue; }
        if (!word.empty()) words.push_back(word);
        word.clear();
      }
    };
    split(own(NocRig::run("noc caps")));
    const std::string last = own(NocRig::run("noc caps last"));
    if (last.compare(0, 3, "Err") == 0) words.push_back("caps-last=Err");
    else split(last);
    if (words.size() > 1) std::sort(words.begin() + 1, words.end());
    std::string out;
    for (const auto& word : words) out += (out.empty() ? "" : " ") + word;
    return out;
  }

  // Everything the NOC and the filter show of their state.
  void state(const char* why) {
    say("state %s caps=[%s]", why, capsTokens().c_str());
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

// One unit: <section>-<number>, on a fresh repeater. The filter's single object is made again in
// its place first, as at boot (rules, channels, scorer, advert limiter, counters, uptime:
// everything it holds; it can't be assigned), then a new rig starts the features as a boot does
// (the NOC hands the filter its rule source again), and the Trace checks the start.
FILE* g_out = nullptr;
// Settled (all but the vectors): the unit first lets an hour and a second go by, as a repeater
// that has been up a while, past the NOC's warm-up for names (no name counts as new for an hour
// after a start). The vectors run straight after the start, so the warm-up is covered too.
template <class Body> void unit(const std::string& section, long number, Body body, bool settled = true) {
  FilterRules& filter = filterRules();
  filter.~FilterRules();
  new (&filter) FilterRules();
  g_mock_millis = StartMillis;
  traceListener.name.clear();
  g_unverified = false;
  char name[64];
  snprintf(name, sizeof(name), "%s-%06ld", section.c_str(), number);
  Trace t(g_out, name);
  if (settled) t.advance(3601);
  body(t);
}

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

// Each vector is a unit, per setting.
void vectors(int setting) {
  const auto packets = targetingPackets();
  long number = 0;
  for (const auto& v : Vectors) unit("vec" + std::to_string(setting), number++, [&](Trace& t) {
    if (setting & 1) {
      t.run(AddPublic);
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
  }, false);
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
  if (g_x && r.chance(50)) { const auto& e = g_extra[r.below(g_extra.size())]; kind = e.first; fields = fromHex(e.second.c_str()); }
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


std::string hx(const char* text) { return hex(reinterpret_cast<const uint8_t*>(text), strlen(text)); }
Bytes rec(uint8_t kind, uint8_t id, const std::string& fields) {
  const Bytes f = fromHex(fields.c_str());
  return Bytes{kind, uint8_t(f.size() + 1), id} + f;
}
void burst(Trace& t, const char* why) {
  const char* const long_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab";
  for (const char* ch : {"Public", "#test", "#far", "#other"}) {
    for (const char* who : {"Alice", "Ann", "Bob", "Spammer", "Zed"}) {
      for (const char* words : {"hello", "free spam", long_a}) t.packet((std::string(why) + " " + ch + " " + who).c_str(), Trace::text(ch, who, words, 2));
    }
  }
  for (uint8_t last : {uint8_t(0xC3), uint8_t(0xC4), uint8_t(0xC5)}) {
    const uint8_t prefix[4] = {0xC0, 0xC1, 0xC2, last};
    for (int i = 0; i < 3; ++i) t.packet("advert", makeAdvert(prefix, 0));
  }
  // Names never heard before, a few of them on each stored channel: for 15 and 1B's who = 1.
  for (const char* ch : {"Public", "#test"}) {
    for (int i = 0; i < 4; ++i) {
      char who[16];
      snprintf(who, sizeof(who), "New%u", t.newcomers++);
      t.packet((std::string(why) + " " + ch + " new").c_str(), Trace::text(ch, who, i & 1 ? "free spam" : "hello", 2));
    }
  }
  // The same adverts with a signature the mesh hasn't verified: rules on their origin can't use it.
  g_unverified = true;
  for (uint8_t last : {uint8_t(0xC3), uint8_t(0xC4)}) {
    const uint8_t prefix[4] = {0xC0, 0xC1, 0xC2, last};
    t.packet("advert unverified", makeAdvert(prefix, 0));
  }
  g_unverified = false;
  for (uint8_t type : {uint8_t(PAYLOAD_TYPE_REQ), uint8_t(PAYLOAD_TYPE_TXT_MSG), uint8_t(PAYLOAD_TYPE_PATH)}) {
    for (uint8_t hops : {uint8_t(0), uint8_t(1), uint8_t(4)}) {
      auto packet = makePacket(ROUTE_TYPE_FLOOD, type, 20, 1, hops);
      for (int i = 0; i < 20; ++i) packet.payload[i] = uint8_t(0xA0 + i);
      t.packet("typed", packet);
    }
  }
}
void pause();
void names();
void leases();
void collide();
void extras() {
  const uint8_t prefix[4] = {0xC0, 0xC1, 0xC2, 0xC3};
  const auto advert = makeAdvert(prefix, 0);
  const std::string key = hex(advert.payload, 32);
  g_extra = {
    {0xE3, "08021000" "0920" + key},
    {0xE3, "08021000" "04023C00" "0A00"},
    {0xE3, "08021000" "04020A00" "0A00" "13060104C0C1C2C3"},
    {0xE0, "010102" "0304" + hx("spam")},
    {0xE0, "010101" "0204" + hx("^Ali")},
    {0xE0, "010102" "0204" + hx("^Ali") + "0C0101" "0D0110"},
    {0xE0, "010102" "0301" + hx("e") + "0D0120"},
    {0xE0, "0704" + hx("#far") + "0301" + hx("l")},
    {0xE0, "0704" + hx("#far") + "0204" + hx("^Ann") + "0C0101" "0D0110"},
    {0xE0, "010101" "160501" + hx("spam")},
    {0xE0, "010101" "170403" + hx("Bob")},
    {0xE0, "010101" "171A" "03" + hx("Bob") + "05" + hx("Alice") + "07" + hx("Spammer") + "07" + hx("Visitor")},
    {0xE0, "010101" "1500"},
    {0xE3, "08020400" "0B0111"},
    {0xE0, "010102" "0311" + hx("a*a*a*a*a*a*a*a*c")},
    {0xE0, "010102" "0311" + hx("a*a*a*a*a*a*a*a*c") + "0D0130"},
    {0xE3, "08020100" "140101" "18020102"},
    {0xE3, "08020100" "0C0101" "05020000" "0D0110"},
    {0xE3, "08020100" "0D0120"},
    {0xE0, "010101" "04023C00" "1B03010003"},   // 1B who = 1: only names not heard before are slowed
    {0xE0, "010101" "04023C00" "1B03000103"},   // and each first repeater with an allowance of its own
    {0xE0, "0704" + hx("#far") + "04023C00" "1B03010003"},   // the same two on a channel only the listener
    {0xE0, "0704" + hx("#far") + "1500"},                    // holds: no name is learnt there
  };
  // Each extra rule alone, with and without stored channels, the scorer's shadow (for 15) and an
  // owner's rule, adverts verified.
  for (int setting : {0, 1, 5, 9, 3}) {
    for (size_t i = 0; i < g_extra.size(); ++i) unit("extra" + std::to_string(setting), i, [&](Trace& t) {
      if (setting & 1) { t.run(AddPublic); t.run("filter chan add #test"); }
      if (setting & 2) {   // the scorer starts afresh, and has to warm up (6 hours) before 15 acts
        t.run("filter spam shadow");
        t.packet("warm", Trace::text("Public", "Zed", "hello"));
        t.advance(6 * 3600 + 1);
        t.packet("warm", Trace::text("Public", "Zed", "hello"));
      }
      if (setting & 4) traceListener.name = "#far";
      if (setting & 8) t.run("filter add action=forward type=txt sender=^Zed");
      t.retrust();
      t.say("extra %zu setting=%d last=%s", i, setting, t.feed(rec(g_extra[i].first, 0x31, g_extra[i].second)).c_str());
      burst(t, "one");
      t.state("extra");
      t.advance(31);
      burst(t, "again");
      t.state("extra again");
    });
  }
  // Two publishers: a let-through and a block from one, a block from the other; on a stored channel,
  // on one only the listener holds, and at packet level; then with the owner's rules in front.
  for (int owner = 0; owner < 3; ++owner) unit("two", owner, [&](Trace& t) {
    t.run(AddPublic); t.run("filter chan add #test");
    traceListener.name = "#far";
    if (owner == 1) t.run("filter add action=forward type=txt sender=^Zed");
    if (owner == 2) { t.run("filter add action=forward type=txt,req,msg,path,advert"); }
    t.retrust();
    t.say("two last=%s", t.feed(rec(0xE0, 1, g_extra[5].second) + rec(0xE0, 2, g_extra[6].second) + rec(0xE0, 3, g_extra[8].second)).c_str());
    t.say("two last=%s", t.feed(rec(0xE0, 4, g_extra[7].second) + rec(0xE3, 5, g_extra[16].second) + rec(0xE3, 6, g_extra[17].second)).c_str());
    t.say("two last=%s", t.feed(rec(0xE0, 7, g_extra[14].second)).c_str());
    t.say("two last=%s", t.feed(rec(0xE0, 1, "010102" "0301" + hx("l") + "0D0115") + rec(0xE3, 2, "08020100" "0D0115") +
                                rec(0xE0, 3, "0704" + hx("#far") + "0301" + hx("h") + "0D0115"), &t.second).c_str());
    t.state("two");
    burst(t, "two");
    t.state("two after");
    // Leases end while only the owner's rules decide packets (owner == 2): then 16 new rules must fit.
    t.advance(3700);
    burst(t, "late");
    Bytes many;
    for (uint8_t id = 0x21; id < 0x21 + 9; ++id) many = many + rec(0xE3, id, "08020100" "0D01" + hex(&id, 1));
    t.say("many last=%s", t.feed(many).c_str());
    many.clear();
    for (uint8_t id = 0x41; id < 0x41 + 7; ++id) many = many + rec(0xE3, id, "08020100" "0D01" + hex(&id, 1));
    t.say("many last=%s", t.feed(many).c_str());
    t.state("many");
    burst(t, "many");
    t.state("many after");
    t.say("off %s", t.run("filter off").c_str());
    burst(t, "off");
    t.state("off");
    t.say("on %s", t.run("filter on").c_str());
    // A repeat of a current part, and an old one, with a rule that stops group data.
    t.retrust();
    t.say("data last=%s", t.feed(rec(0xE3, 1, "08024000")).c_str());
    for (int back : {1, 1, 2, 0}) {
      t.revision -= back;
      const uint32_t was = t.revision;
      t.say("again last=%s", t.feed(rec(0xE3, 1, "08024000")).c_str());
      const Bytes one = rec(0xE3, 1, "08024000");
      const Bytes data = t.part(t.first, was, 1, Bytes{0, uint8_t(one.size())} + one);
      t.packet("part itself", Trace::message(t.channel, data.data(), data.size(), PAYLOAD_TYPE_GRP_DATA, 2));
      t.packet("part itself", Trace::message(t.channel, data.data(), data.size(), PAYLOAD_TYPE_GRP_DATA, 3));
    }
    t.state("data");
    // A live channel-tag rule, then `noc chanhash off`, then on again.
    t.retrust();
    t.say("tag last=%s", t.feed(rec(0xE0, 9, "06013F") + rec(0xE3, 10, "08022000" "06013F" "0D0190")).c_str());
    for (const char* set : {"", "noc chanhash off", "noc chanhash on"}) {
      if (*set) t.say("chanhash %s", t.run(set).c_str());
      for (uint8_t tag : {uint8_t(0x3F), uint8_t(0x40)}) {
        auto unread = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 35, 1, 1);
        unread.payload[0] = tag;
        t.packet("tagged", unread);
      }
      t.state("tag");
    }
  });
  // A let-through and a block from one publisher, on stored channels only, and a block from the
  // other; then with the owner's rules in front (card 10a-5c). "two" shows the same on schema-01
  // only in part: there a let-through on a channel not stored refuses its whole part.
  for (int owner = 0; owner < 3; ++owner) unit("exempt", owner, [&](Trace& t) {
    t.run(AddPublic); t.run("filter chan add #test");
    traceListener.name = "#far";
    if (owner == 1) t.run("filter add action=forward type=txt sender=^Zed");
    if (owner == 2) t.run("filter add action=forward type=txt,req,msg,path,advert");
    t.retrust();
    t.say("exempt last=%s", t.feed(rec(0xE0, 1, g_extra[5].second) + rec(0xE0, 2, g_extra[6].second)).c_str());
    t.say("exempt last=%s", t.feed(rec(0xE0, 3, g_extra[6].second), &t.second).c_str());
    burst(t, "exempt");
    t.state("exempt");
  });
  pause();
  leases();
  names();
  collide();
}

// Names heard while no feed rule is active, and names heard only on a channel the owner hasn't
// stored; then a 1B who = 1 rule on Public. The first are known, the second are new.
void names() {
  unit("names", 0, [&](Trace& t) {
  t.run(AddPublic); t.run("filter chan add #test");
  traceListener.name = "#far";
  t.retrust();
  t.say("names untrust %s", t.run("noc untrust " + t.second.hex()).c_str());
  t.say("names trust %s", t.run("noc trust " + t.second.hex()).c_str());
  t.say("names held=%d", t.held());
  for (int round = 0; round < 2; ++round) {
    for (int i = 0; i < 4; ++i) {
      t.packet("names quiet", Trace::text("Public", ("Quiet" + std::to_string(i)).c_str(), "hello"));
      t.packet("names far", Trace::text("#far", ("Far" + std::to_string(i)).c_str(), "hello"));
    }
    t.advance(181);
  }
  t.say("names last=%s", t.feed(rec(0xE0, 0x31, "010101" "04023C00" "1B03010001")).c_str());
  for (int i = 0; i < 4; ++i) {
    t.packet("names quiet", Trace::text("Public", ("Quiet" + std::to_string(i)).c_str(), "hello again"));
    t.packet("names far", Trace::text("Public", ("Far" + std::to_string(i)).c_str(), "hello again"));
  }
  t.state("names");
  });
}

// Six stored channels on one tag: the mesh tries four keys, and the core reads with the rest
// itself, for a rule on messages no stored channel can read (1A).
void collide() {
  const uint8_t tag = hashtag("#test").hash[0];
  std::vector<std::string> names;
  for (int i = 0; names.size() < 6; ++i) {
    const std::string name = "#c" + std::to_string(i);
    if (hashtag(name).hash[0] == tag) names.push_back(name);
  }
  unit("collide", 0, [&](Trace& t) {
  for (const auto& name : names) t.say("collide %s %s", name.c_str(), t.run("filter chan add " + name).c_str());
  t.retrust();
  t.say("collide last=%s", t.feed(rec(0xE0, 0x31, "0601" + hex(&tag, 1) + "1A0101")).c_str());
  for (const auto& name : names) t.packet(("collide " + name).c_str(), Trace::text(name, "Alice", "hello"));
  t.packet("collide other", Trace::text("#test", "Alice", "hello"));
  t.state("collide");
  });
}

// The owner's forwarding pause: only a fresh part passes it. Not a repeat of the newest, not an
// older part that is still current (on schema 02 its relay is protected from Dale's filtering),
// not an old one, and nothing else. Then the same parts again with the pause off. With a feed rule
// that stops flood requests, and one that stops group data, where only the core's exemption helps.
void pause() {
  long number = 0;
  for (const Bytes& one : {Bytes{0x12}, rec(0xE3, 1, "08024000")})
  for (uint8_t schema : {uint8_t(1), uint8_t(2)}) unit("pause", number++, [&](Trace& t) {
    t.run(AddPublic); t.run("filter chan add #test");
    t.retrust();
    if (t.mesh.clock.now < t.revision) t.mesh.clock.now = t.revision;
    const uint32_t newest = t.mesh.clock.now;
    t.say("pause rule last=%s", t.feed(one, &t.first, schema).c_str());
    uint32_t top = newest;
    for (const char* set : {"filter pause on", "filter pause off"}) {
      t.say("pause [%s] %s", set, t.run(set).c_str());
      ++top;   // fresh, a repeat of it (not current), current, current, not current, too old
      for (uint32_t back : {0u, 0u, 1u, 300u, 700u, 8000u}) {
        const Bytes data = t.part(t.first, top - back, schema, Bytes{0, uint8_t(one.size())} + one);
        t.packet("pause part", Trace::message(t.channel, data.data(), data.size(), PAYLOAD_TYPE_GRP_DATA, 2));
        t.say("pause back=%u last=%s", back, t.caps("last").c_str());
      }
      const Bytes data = t.part(t.second, top, schema, Bytes{0, uint8_t(one.size())} + one);
      t.packet("pause other", Trace::message(t.channel, data.data(), data.size(), PAYLOAD_TYPE_GRP_DATA, 2));
      t.packet("pause chat", Trace::text("Public", "Alice", "hello"));
      t.say("pause state [filter pause] %s", t.run("filter pause").c_str());
    }
    t.state("pause");
  });
}

// The feed's spam settings (E1: mode, threshold), on both schemas, the scorer's mode left to the
// feed's spam setting on (card 10a-5c: the trace saw these before only through the fuzzed parts'
// leases piling up across the whole run). A threshold alone, then a mode, each held for its own
// time; then the publisher is no longer trusted, which ends its leases, and trusted again.
void leases() {
  long number = 0;
  for (uint8_t schema : {uint8_t(1), uint8_t(2)}) unit("lease", number++, [&](Trace& t) {
    t.quiet(AddPublic);
    t.quiet("filter chan add #test");
    t.quiet("filter spam default");   // the owner leaves the mode to the feed
    t.quiet("filter spam feed on");
    t.say("lease threshold last=%s", t.feed(Bytes{0xE1, 2, 0x00, 50}, &t.first, schema).c_str());
    t.state("lease threshold");
    t.advance(600);
    t.say("lease mode last=%s", t.feed(Bytes{0xE1, 2, 0x02, 0xFF}, &t.first, schema).c_str());
    t.state("lease mode");
    t.say("lease untrust %s", t.run("noc untrust " + t.first.hex()).c_str());
    t.state("lease untrusted");
    t.say("lease trust %s", t.run("noc trust " + t.first.hex()).c_str());
    t.state("lease trusted");
  });
}

// Each fuzzed part is a unit of its own, with a generator of its own: the part, then the packets
// after it, so what one part does can't change what any other does. The setting a unit runs in
// comes from its number alone: the owner's three rules, the filter off in some, the scorer's mode
// (warmed up in about half of those where it is on), the feed's spam setting and chanhash. The
// unit's first line says which.
void fuzzUnit(long n) {
  unit("fuzz", n, [&](Trace& t) {
    Random r(0xF0220000ull + uint64_t(n));
    static const char* const Spam[] = {"off", "shadow", "default"};
    const long block = n / 5000 * 5000;
    const bool off = n % 3000 >= 1500 && n % 3000 < 1700;
    const char* spam = Spam[(n / 5000) % 3];
    const bool feed = block % 15000 != 0, chanhash = block % 20000 != 0;
    const bool warm = spam != Spam[0] && r.chance(50);
    t.say("unit chans=Public,#test listener=#far own=3 filter=%s spam=%s warm=%d feed=%s chanhash=%s",
          off ? "off" : "on", spam, warm, feed ? "on" : "off", chanhash ? "on" : "off");
    t.quiet(AddPublic);
    t.quiet("filter chan add #test");
    traceListener.name = "#far";
    t.quiet("filter add action=forward type=txt sender=^Zed");
    t.quiet("filter add type=req hops=3-");
    t.quiet("filter add action=forward type=path");
    t.quiet(std::string("filter spam ") + spam);
    t.quiet(std::string("filter spam feed ") + (feed ? "on" : "off"));
    t.quiet(std::string("noc chanhash ") + (chanhash ? "on" : "off"));
    if (warm) {   // the scorer has to warm up (6 hours) before it acts
      t.packet("warm", Trace::text("Public", "Zed", "hello"));
      t.advance(6 * 3600 + 1);
      t.packet("warm", Trace::text("Public", "Zed", "hello"));
    }
    if (off) t.quiet("filter off");
    Bytes records;
    const int count = 1 + r.below(3);
    for (int i = 0; i < count; ++i) records = records + fuzzedRecord(r);
    if (r.chance(2) && !records.empty()) records[r.below(records.size())] = r.byte();
    const NocSigner* by = r.chance(70) ? &t.first : &t.second;
    const uint8_t schema = r.chance(80) ? 1 : 2;
    const std::string last = t.feed(records, by, schema);
    const int held = t.held();
    t.say("part by=%d schema=%d rec=%s last=%s held=%d skipped=%s", by == &t.first ? 1 : 2, schema,
          hex(records).c_str(), last.c_str(), held, t.sentPart ? t.caps("skipped").c_str() : "(earlier-unit)");
    for (int i = 1; i <= held; ++i) t.say("rule %s", t.run("noc rules " + std::to_string(i)).c_str());
    for (int i = 0; i < 3; ++i) t.packet("fuzz", randomPacket(r));
    if (r.chance(5)) {   // later: a lease may have ended
      t.advance(r.below(1200));
      t.packet("fuzz later", randomPacket(r));
    }
    if (n % 97 == 0) t.state("fuzz");
  });
}

TEST(NocTrace, WritesTheTrace) {
  const char* path = getenv("NOC_TRACE_OUT");
  g_out = path ? fopen(path, "w") : tmpfile();
  ASSERT_NE(g_out, nullptr);
  unit("start", 0, [](Trace& t) { t.state("start"); });
  // The base's vector sweep, with and without stored channels, the shadow, the listener's key
  // and an owner's rule. Then the extras, which also see verified adverts.
  for (int setting : path ? std::vector<int>{0, 1, 3, 5, 9, 15} : std::vector<int>{1}) vectors(setting);
  g_x = true;
  extras();
  // Random packets, 200 to a unit, with no stored channel and then with Public and the shadow.
  for (int setting = 0; setting < 2; ++setting) {
    for (long n = 0; n < (path ? 100 : 1); ++n) unit("random" + std::to_string(setting), n, [&](Trace& t) {
      Random r(0xA0D00000ull + uint64_t(setting) * 1000 + uint64_t(n));
      if (setting) {
        t.quiet(AddPublic);
        t.quiet("filter spam shadow");
      }
      for (int i = 0; i < 200; ++i) t.packet("random", randomPacket(r));
      t.state("random");
    });
  }
#ifndef NOC_TRACE_FUZZ_PARTS
#define NOC_TRACE_FUZZ_PARTS 100000
#endif
  for (long n = 0; n < (path ? NOC_TRACE_FUZZ_PARTS : 300); ++n) fuzzUnit(n);
  fclose(g_out);
}
}  // namespace
#else
TEST(NocTrace, NeedsTheFilter) { GTEST_SKIP() << "this branch has no packet filter"; }
#endif  // NOC_HAS_FILTER
