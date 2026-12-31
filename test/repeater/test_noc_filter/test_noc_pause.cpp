// BBN Brew only: the forwarding pause and the NOC feed, through the real wiring files (NocFeature.cpp,
// the BBN adapter in NocBbnAdapter.h, FilterFeature.cpp). Plus and Minimal have no pause (Sam, 30 Dec:
// "keep on bbn only").
//
// The first seven are BBN Brew 0.7.0's pause tests (design 10a §6.1), which the join lost (card
// 10a-7b). Those from test_noc_filter_schema.cpp and test_noc_clock_check.cpp called the filter by
// hand there; here they go through the wiring, as test_noc_filter_link.cpp's did. The rest are the
// replay fix (card 10a-P, Sam, 30 Dec: "add it to 0.8"): a verified part the receiver doesn't record
// (unsupported, not for this node) passes the pause once, not on every replay.
#include "NocTestHelpers.h"

#if NOC_HAS_FILTER
#include "FilterFeature.h"
#include "FilterTestHelpers.h"
#include "KeyedChannel.h"

namespace {
const std::vector<uint8_t> AnotherNode{3, 1, 0xC3, 0xB2, 0xA1, 0x13};   // a node prefix that isn't ours

// A feed part with its header in full: `parts` in the revision, this one `index`, and `schema`.
std::vector<uint8_t> signedPart(const NocSigner& signer, uint32_t revision, const std::vector<uint8_t>& target,
                                uint8_t index = 0, uint8_t parts = 1, uint8_t schema = 1) {
  std::vector<uint8_t> bytes{0xB7, 0xFF, uint8_t(revision), uint8_t(revision >> 8), uint8_t(revision >> 16),
                             uint8_t(revision >> 24), uint8_t(index << 4 | (parts - 1)), schema, 1};
  bytes.insert(bytes.end(), target.begin(), target.end());
  uint8_t signature[64];
  ed25519_sign(signature, bytes.data(), bytes.size(), signer.key, signer.secret);
  std::vector<uint8_t> payload{0xB7, 0xFF, uint8_t(bytes.size() - 2 + sizeof(signature))};
  payload.insert(payload.end(), bytes.begin() + 2, bytes.end());
  payload.insert(payload.end(), signature, signature + sizeof(signature));
  payload.resize((payload.size() + 15) & ~size_t(15));
  return payload;
}

struct Paused : public NocRig {
  NocSigner publisher{9};
  FilterRules& filter = filterRules();
  Paused() {
    filter.clearRules();
    filter.setEnabled(true);
    filter.setAdvertRatelimit(0);
    run("filter pause off");
    run("noc trust " + publisher.hex());
  }
  ~Paused() { run("filter pause off"); }
  bool hear(uint32_t revision, const std::vector<uint8_t>& target = AllDropAdverts) {
    auto packet = nocPacket();
    return receive(packet, publisher.part(revision, target));
  }
  bool hearPart(uint32_t revision, const std::vector<uint8_t>& target, uint8_t index = 0, uint8_t parts = 1,
                uint8_t schema = 1) {
    auto packet = nocPacket();
    return receive(packet, signedPart(publisher, revision, target, index, parts, schema));
  }
  bool relaysChat() {
    auto chat = nocPacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
    return receive(chat, std::vector<uint8_t>(32, 0));
  }
  // Every part of one revision once, then every part again: each passes once.
  void partsOfOneRevisionPassOnce(uint8_t parts, const std::vector<uint8_t>& target, uint8_t schema,
                                  const char* last) {
    const uint32_t revision = mesh.clock.now;
    ASSERT_EQ(run("filter pause on"), "OK - forwarding pause on");
    for (uint8_t i = 0; i < parts; ++i) {
      EXPECT_TRUE(hearPart(revision, target, i, parts, schema)) << int(i);
      EXPECT_EQ(caps("last"), last);
    }
    for (uint8_t i = 0; i < parts; ++i) {
      EXPECT_FALSE(hearPart(revision, target, i, parts, schema)) << "replay of part " << int(i);
      EXPECT_EQ(caps("last"), last);
    }
    EXPECT_FALSE(relaysChat());
  }
};

// ---- BBN Brew 0.7.0's seven (design §6.1)

TEST(NocFilterLink, AFreshPartPassesThePauseAndNothingElseDoes) {
  Paused r;
  const uint32_t now = r.mesh.clock.now;
  ASSERT_EQ(r.run("filter pause on"), "OK - forwarding pause on");
  auto chat = nocPacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  EXPECT_FALSE(r.features.allowForward(&chat));
  EXPECT_TRUE(r.hear(now));
  EXPECT_FALSE(r.hear(now));                                         // a replay
  EXPECT_EQ(r.caps("last"), "replay");
  EXPECT_FALSE(r.hear(now - mesh::noc::MaxPartAgeSeconds - 1));      // too old
  EXPECT_FALSE(r.hear(now + mesh::noc::MaxPartAheadSeconds + 1));    // too new
  auto stranger = nocPacket();
  EXPECT_FALSE(r.receive(stranger, NocSigner(10).part(now + 1)));    // not trusted
  EXPECT_TRUE(r.hear(now + 1, AnotherNode));                         // for another node: carried
  EXPECT_EQ(r.caps("last"), "notarget");
}

TEST(NocFilterLink, ThePauseExemptionEndsWithThePacket) {
  Paused r;
  r.run("filter pause on");
  auto part = nocPacket();
  auto data = r.publisher.part(r.mesh.clock.now);
  auto other = nocPacket();
  // Cleared after a packet. The pool reuses packet objects, so the address may come back.
  r.features.beforeReceive(&part);
  r.features.onGroupData(&part, PAYLOAD_TYPE_GRP_DATA, r.channel, data.data(), data.size());
  EXPECT_TRUE(r.features.allowForward(&part));
  EXPECT_FALSE(r.features.allowForward(&other));
  r.features.afterReceive(&part);
  EXPECT_FALSE(r.features.allowForward(&part));
  // And before one.
  data = r.publisher.part(r.mesh.clock.now + 1);
  r.features.onGroupData(&part, PAYLOAD_TYPE_GRP_DATA, r.channel, data.data(), data.size());
  EXPECT_TRUE(r.features.allowForward(&part));
  r.features.beforeReceive(&part);
  EXPECT_FALSE(r.features.allowForward(&part));
  r.features.afterReceive(&part);
}

TEST(NocFilterLink, WithTheClockUnsetTheFeedPassesThePauseAndAppliesNothing) {
  Paused r;
  // `noc clockgate strict` (option A): the default judges parts by the feed time floor (card 10a-9).
  ASSERT_EQ(r.run("noc clockgate strict"), "OK");
  const uint32_t revision = r.mesh.clock.now;
  r.mesh.clock.now = 1715770351;
  r.run("filter pause on");
  EXPECT_TRUE(r.hear(revision));
  EXPECT_EQ(r.caps("last"), "noclock");
  EXPECT_EQ(r.run("noc rules"), "NOC has no active rules");
}

TEST(NocFilterLink, TheNocKeyComesFirstWhetherPausedOrNot) {
  Paused r;
  // Another channel with the NOC channel's tag byte.
  char spec[65];
  uint8_t secret[32], length, tag;
  bool found_key = false;
  for (unsigned i = 1; i < 0x10000 && !found_key; ++i) {
    snprintf(spec, sizeof(spec), "%04x%028x", i, 1u);
    ASSERT_TRUE(parseChannelSpec(spec, secret, &length, &tag));
    found_key = tag == r.channel.hash[0];
  }
  ASSERT_TRUE(found_key);
  ASSERT_EQ(r.run(std::string("filter chan add same ") + spec).substr(0, 2), "OK");
  for (const char* pause : {"filter pause off", "filter pause on"}) {
    r.run(pause);
    mesh::GroupChannel found[4];
    ASSERT_EQ(r.channelsFor(found), 2) << pause;
    EXPECT_EQ(memcmp(found[0].secret, r.channel.secret, 32), 0) << pause;
    EXPECT_EQ(memcmp(found[1].secret, secret, 32), 0) << pause;
  }
  EXPECT_EQ(r.run("filter chan del same").substr(0, 2), "OK");
}

// Was NocFilterTest's (test_noc_filter_schema.cpp): a trusted part for another node, or for a
// schema this node can't apply, is carried through the pause, and nothing in it applies here.
TEST(NocFilterLink, TrustedTransitCanPassPauseWithoutApplyingRulesLocally) {
  Paused r;
  const uint32_t now = r.mesh.clock.now;
  ASSERT_EQ(r.run("filter pause on"), "OK - forwarding pause on");
  auto stranger = nocPacket();
  EXPECT_FALSE(r.receive(stranger, NocSigner(10).part(now, AnotherNode)));   // not trusted
  EXPECT_EQ(r.caps("last"), "untrusted");
  EXPECT_FALSE(r.relaysChat());
  EXPECT_TRUE(r.hear(now, AnotherNode));
  EXPECT_EQ(r.caps("last"), "notarget");
  EXPECT_EQ(r.run("noc rules"), "NOC has no active rules");
  EXPECT_FALSE(r.relaysChat());                                 // the exemption was that packet's
  EXPECT_TRUE(r.hearPart(now, {0, 1, 0x13}, 0, 1, 3));          // schema 3: not supported here
  EXPECT_EQ(r.caps("last"), "unsupported");
  EXPECT_EQ(r.run("noc rules"), "NOC has no active rules");
}

// Was NocFilterTest's: a part already applied, heard again, earns no exemption.
TEST(NocFilterLink, ReplayedPartDoesNotPassTheForwardingPauseAtTheCaller) {
  Paused r;
  ASSERT_TRUE(r.hear(r.mesh.clock.now));
  ASSERT_EQ(r.caps("last"), "applied");
  ASSERT_EQ(r.run("filter pause on"), "OK - forwarding pause on");
  EXPECT_FALSE(r.hear(r.mesh.clock.now));
  EXPECT_EQ(r.caps("last"), "replay");
}

// Was NocClockCheck's (test_noc_clock_check.cpp): an applied part's repeat, and an older part,
// are refused by the receiver and don't pass the pause.
TEST(NocFilterLink, RepeatsAreRefusedAndEarnNoPauseExemption) {
  Paused r;
  const uint32_t real = r.mesh.clock.now;
  ASSERT_EQ(r.run("filter pause on"), "OK - forwarding pause on");
  EXPECT_TRUE(r.hear(real));
  EXPECT_FALSE(r.hear(real));
  EXPECT_EQ(r.caps("last"), "replay");
  EXPECT_FALSE(r.hear(real - 1));
  EXPECT_EQ(r.caps("last"), "replay");
}

// ---- the replay fix (card 10a-P)

TEST(NocPauseReplay, AnUnsupportedPartPassesThePauseOnceAndItsReplayDoesNot) {
  Paused r;
  const uint32_t now = r.mesh.clock.now;
  ASSERT_EQ(r.run("filter pause on"), "OK - forwarding pause on");
  EXPECT_TRUE(r.hearPart(now, {0, 1, 0x13}, 0, 1, 3));
  EXPECT_EQ(r.caps("last"), "unsupported");
  for (int replay = 0; replay < 3; ++replay) {
    EXPECT_FALSE(r.hearPart(now, {0, 1, 0x13}, 0, 1, 3)) << replay;
    EXPECT_EQ(r.caps("last"), "unsupported");   // the receiver still verifies it
  }
}

TEST(NocPauseReplay, ANotForThisNodePartPassesThePauseOnceAndItsReplayDoesNot) {
  Paused r;
  const uint32_t now = r.mesh.clock.now;
  ASSERT_EQ(r.run("filter pause on"), "OK - forwarding pause on");
  EXPECT_TRUE(r.hear(now, AnotherNode));
  EXPECT_EQ(r.caps("last"), "notarget");
  for (int replay = 0; replay < 3; ++replay) {
    EXPECT_FALSE(r.hear(now, AnotherNode)) << replay;
    EXPECT_EQ(r.caps("last"), "notarget");
  }
}

TEST(NocPauseReplay, ANewerPartFromTheSamePublisherStillPasses) {
  Paused r;
  const uint32_t now = r.mesh.clock.now;
  ASSERT_EQ(r.run("filter pause on"), "OK - forwarding pause on");
  EXPECT_TRUE(r.hear(now, AnotherNode));
  EXPECT_TRUE(r.hearPart(now, {0, 1, 0x13}, 0, 1, 3));
  r.mesh.clock.now += 600;
  EXPECT_TRUE(r.hear(now + 600, AnotherNode));
  EXPECT_TRUE(r.hearPart(now + 600, {0, 1, 0x13}, 0, 1, 3));
  EXPECT_TRUE(r.hear(now + 600));                    // and one this node applies
  EXPECT_EQ(r.caps("last"), "applied");
  EXPECT_FALSE(r.hear(now, AnotherNode));            // the older ones stay refused
  EXPECT_FALSE(r.hearPart(now, {0, 1, 0x13}, 0, 1, 3));
}

// The hub sends up to 5 parts a refresh (Sam, 30 Dec, through meshcore-noc); the receiver takes 16.
TEST(NocPauseReplay, TheFivePartsOfOneRefreshAreToldApart) {
  Paused r;
  r.partsOfOneRevisionPassOnce(5, AnotherNode, 1, "notarget");
}

TEST(NocPauseReplay, SixteenPartsOfOneRevisionAreToldApart) {
  Paused r;
  r.partsOfOneRevisionPassOnce(16, AnotherNode, 1, "notarget");
}

TEST(NocPauseReplay, SixteenUnsupportedPartsOfOneRevisionAreToldApart) {
  Paused r;
  r.partsOfOneRevisionPassOnce(16, {0, 1, 0x13}, 3, "unsupported");
}
}  // namespace

#endif
