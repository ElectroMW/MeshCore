// Card 10a-6a item 3 (design 10a §2.5): Plus and BBN Brew learn names for the NOC's 1B who = 1
// through a feature directly above the filter in the list (noc_schema1's nocNamesFeature), not
// through 81885a28's call inside checkContent(). That is only the same if the feature hears
// every group text checkContent() reads, on this branch's filter (jhubert_custom: Jason's files,
// the hook, case=any and the overlay channels). These tests put such a feature above the real
// filterFeature() in a real RepeaterFeatures list and compare.

#include <gtest/gtest.h>
#include <string>
#include <vector>
#include "FilterTestHelpers.h"
#include "FakeMyMesh.h"
#include "FilterFeature.h"
#include "KeyedChannel.h"
#include "RepeaterFeatures.h"

// RepeaterFeatures::begin() calls this; these tests add their features by hand instead.
void addRepeaterFeatures(RepeaterFeatures&) {}

namespace {

// As nocNamesFeature() with NocRules::groupText(): a sender on a channel the owner stores,
// while the filter is on. Never stops a message.
struct Names : RepeaterFeature {
  std::vector<std::string> heard;
  bool onGroupData(mesh::Packet*, uint8_t type, const mesh::GroupChannel& channel, uint8_t* data,
                   size_t len) override {
    FilterRules& f = filterRules();
    if (type != PAYLOAD_TYPE_GRP_TXT || !f.isEnabled() || !f.storesChannel(channel)) return true;
    char sender[MAX_PACKET_PAYLOAD + 1];
    char text[1];
    bool hasText = false, hasSender = false;
    parseGroupText(data, len, sender, sizeof(sender), text, sizeof(text), &hasText, &hasSender);
    if (hasSender) heard.push_back(sender);
    return true;
  }
};

// What checkContent() read: one source rule, asked first with the message (mayMatch). It never
// matches, so it changes no verdict. With no manual rule deciding, it is asked on every pass.
struct Reads : FilterRuleSource {
  FilterRule rule;
  std::vector<std::string> senders;
  mesh::GroupChannel far{};   // a channel only this source has the key of
  Reads() {
    memset(&rule, 0, sizeof(rule));
    rule.enabled = true;
    rule.action = FILTER_ACT_DROP;
    deriveChannelKey("#far", far.secret, far.hash);
  }
  int count(uint64_t) override { return 1; }
  FilterRule* at(int) override { return &rule; }
  bool mayMatch(int, const FilterMessage* msg) override {
    if (msg && msg->sender && filterRules().storesChannel(*msg->channel)) senders.push_back(msg->sender);
    return false;
  }
  bool alsoMatches(int, PacketHashCache&, const FilterMessage*, uint64_t) override { return false; }
  bool extraKey(int, uint8_t tag, mesh::GroupChannel& channel) const override {
    if (tag != far.hash[0]) return false;
    channel = far;
    return true;
  }
};

struct Stop : RepeaterFeature {
  bool on = false;
  bool onGroupData(mesh::Packet*, uint8_t, const mesh::GroupChannel&, uint8_t*, size_t) override { return !on; }
};

struct Rig {
  NativeFS fs;
  MyMesh mesh;
  ForkConfig store;
  RepeaterFeatures features;
  Stop stop;
  Names names;
  Reads reads;
  FilterRules& filter = filterRules();
  Rig() {
    g_mock_millis = 1000;
    filter.clearRules();
    filter.setEnabled(true);
    filter.setSpamMode(0);
    filter.setAdvertRatelimit(0);
    while (filter.getNumChannels()) filter.delChannel(0);
    filterFeature().setup(mesh, store);
    store.begin(&fs);
    filterFeature().begin(&fs);
    filter.addChannel("Public", MESHCORE_PUBLIC_PSK_HEX);
    filter.addChannel("#near", nullptr);
    features.add(stop);
    features.add(names);           // directly above the filter, as in RepeaterFeatureList.cpp
    features.add(filterFeature());
    filter.setRuleSource(&reads);
  }
  ~Rig() { filter.setRuleSource(nullptr); }
  // One flooded group text through the list, as MyMesh does: offer keys, read with the first
  // that fits, tell the features, then ask about the relay.
  void receive(const mesh::GroupChannel& channel, const char* sender, const char* text,
               uint8_t type = PAYLOAD_TYPE_GRP_TXT) {
    auto packet = makePacket(ROUTE_TYPE_FLOOD, type, 0, 1, 2);
    const auto body = makeGroupText(sender, text);
    packet.payload[0] = channel.hash[0];
    packet.payload_len = 1 + mesh::Utils::encryptThenMAC(channel.secret, &packet.payload[1], body.data, body.len);
    features.beforeReceive(&packet);
    mesh::GroupChannel found[4];
    const int n = features.addChannels(packet.payload, found, 4);
    for (int i = 0; i < n; i++) {
      uint8_t data[MAX_PACKET_PAYLOAD];
      const int len = mesh::Utils::MACThenDecrypt(found[i].secret, data, &packet.payload[1], packet.payload_len - 1);
      if (len <= 0) continue;
      features.onGroupData(&packet, type, found[i], data, len);
      break;
    }
    if (!packet.isMarkedDoNotRetransmit()) features.allowForward(&packet);
    features.afterReceive(&packet);
  }
};

mesh::GroupChannel stored(FilterRules& f, const char* name) { return channelFromStore(f, f.indexOfChannel(name)); }

}  // namespace

// Every sender checkContent() reads on a stored channel, the feature above it hears too, with
// the scorer off, shadowing or dropping, and with case=any rules in the list.
TEST(NamesAboveTheFilter, HearsEverySenderTheFilterReadsOnAStoredChannel) {
  Rig r;
  const char* who[] = {"Alice", "BOB", "carol", "Dave Smith", "\xc3\x89mile"};
  ASSERT_EQ(cli(r.filter, "add action=drop sender=^nobody$ case=any").substr(0, 2), "OK");   // matches none
  for (int mode = 0; mode < 3; mode++) {
    r.filter.setSpamMode(mode);
    for (const char* name : who) {
      g_mock_millis += 5000;
      r.receive(stored(r.filter, "Public"), name, "hello there");
      r.receive(stored(r.filter, "#near"), name, "FREE BTC now");
    }
  }
  ASSERT_EQ(r.reads.senders.size(), 30u);
  EXPECT_EQ(r.names.heard, r.reads.senders);
}

// Where checkContent() hears nothing on a stored channel, nor does it: filter off, group data,
// a feature above that stops the message. A channel only a source can read (overlay channels,
// read in the packet pass) and a channel the owner doesn't store aren't names to learn, as with
// 81885a28.
TEST(NamesAboveTheFilter, HearsNothingTheFilterWouldNotHaveTold) {
  Rig r;
  r.receive(r.reads.far, "Alice", "read for the source only");
  mesh::GroupChannel other{};
  deriveChannelKey("#other", other.secret, other.hash);
  r.receive(other, "Bob", "no key here");
  r.receive(stored(r.filter, "Public"), "Carol", "data", PAYLOAD_TYPE_GRP_DATA);
  r.stop.on = true;
  r.receive(stored(r.filter, "Public"), "Dave", "stopped above");
  r.stop.on = false;
  ASSERT_EQ(cli(r.filter, "off").substr(0, 2), "OK");
  r.filter.setSpamMode(2);   // the scorer still reads it (#71), but the NOC is off with the filter
  r.receive(stored(r.filter, "Public"), "Eve", "filter off");
  EXPECT_TRUE(r.names.heard.empty());
  EXPECT_TRUE(r.reads.senders.empty());
}

// 81885a28 told every sender whether or not a rule decided: an owner's rule that drops the
// message stops the source being asked, but the feature above has already heard it.
TEST(NamesAboveTheFilter, HearsASenderAnOwnersRuleDrops) {
  Rig r;
  ASSERT_EQ(cli(r.filter, "add action=drop text=^spam").substr(0, 2), "OK");
  r.receive(stored(r.filter, "Public"), "Mallory", "spam spam");
  r.receive(stored(r.filter, "Public"), "Alice", "hello");
  EXPECT_EQ(r.names.heard, (std::vector<std::string>{"Mallory", "Alice"}));
  EXPECT_EQ(r.reads.senders, (std::vector<std::string>{"Alice"}));
  EXPECT_EQ(r.filter.getRule(0)->hits, 1u);
}
