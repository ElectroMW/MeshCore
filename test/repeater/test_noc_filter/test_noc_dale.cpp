// The NOC and Dale's filtering in one repeater, through the real wiring files:
// a checked NOC part is relayed whatever airtime control is doing, within a
// limit, and nothing the NOC sends overrides what the owner has set.
#include "NocTestHelpers.h"

#if NOC_HAS_FILTER
#include "FilterFeature.h"
#include "FilterTestHelpers.h"
#include "QosShadow.h"
#include "RelayProtection.h"

RepeaterFeature& relayProtection();
RepeaterFeature& trafficFeature();
extern bool withDale;   // the feature list of this suite: test_noc_filter_link.cpp

namespace {
typedef std::vector<uint8_t> Bytes;

struct WithDale { WithDale() { withDale = true; } ~WithDale() { withDale = false; } };
struct Busy : private WithDale, public NocRig {
  NocSigner publisher{9};
  FilterRules& filter = filterRules();
  uint32_t revision;

  Busy() {
    static uint32_t started = 0;
    mesh.clock.now += 3 * Day * ++started;   // what has had its turn is remembered: no two tests use the same parts
    revision = mesh.clock.now;
    g_mock_millis += 40 * RELAY_PROTECT_REFILL_MS;   // the allowance is full again
    relayProtection().loop(&fs);
    filter.clearRules();
    filter.setEnabled(true);
    run("filter spam default");
    run("filter spam feed off");
    run("noc trust " + publisher.hex());
  }
  ~Busy() {
    for (const char* c : { "qos off", "req off", "filter flow flag", "filter spam default", "filter spam feed off", "filter clear" }) run(c);
  }

  bool full = false;
  void pass(int seconds) {
    auto other = nocPacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG);
    for (int s = 0; s < seconds; s++) {
      g_mock_millis += 1000;
      mesh.airtime_ms = 600;
      if (full) trafficFeature().onSent(&other, 60);
      mesh.airtime_ms = 100;
      trafficFeature().loop(&fs);
      relayProtection().loop(&fs);
    }
  }
  // Airtime control at its highest level, the air 60% full.
  void fillTheAir() {
    ASSERT_EQ(run("qos active"), "OK - qos active");
    ASSERT_EQ(run("filter flow hold").substr(0, 2), "OK");
    full = true;
    pass(900);
    ASSERT_NE(run("qos").find("L2 busy"), std::string::npos) << run("qos");
  }

  struct Relay { bool accepted; int delay_factor; bool sent; };
  // One part from 13 hops away, heard from several neighbours while it waits: the
  // relay airtime control delays most and is surest to cancel.
  Relay relay(Bytes data, uint8_t type = PAYLOAD_TYPE_GRP_DATA) {
    auto packet = nocPacket(ROUTE_TYPE_FLOOD, type);
    memcpy(packet.payload, data.data(), 60);   // stands in for the encrypted form: different for each part
    memcpy(&packet.payload[60], &data[data.size() - 40], 4);
    packet.setPathHashSizeAndCount(1, 13);
    packet._snr = 40;
    for (int i = 0; i < 8; i++) {
      packet.path[12] = 0x20 + i % 3;
      features.onHeard(&packet, 80);
    }
    Relay r{};
    r.accepted = receive(packet, data);
    packet.setPathHashSizeAndCount(1, 14);
    packet.path[13] = mesh.self_id.pub_key[0];
    pass(2);
    r.delay_factor = features.relayDelayFactor(&packet);
    r.sent = r.accepted && features.beforeTransmit(&packet);
    if (r.sent) features.onSent(&packet, 80);
    EXPECT_FALSE(features.relayProtected(&packet) && r.sent) << "protection ends when it is sent";
    return r;
  }
  // Hears a part, says whether its relay is protected, and sends it. It is always relayed.
  bool isProtected(const Bytes& data) {
    auto packet = nocPacket();
    memcpy(packet.payload, data.data(), 60);
    EXPECT_TRUE(receive(packet, data));
    const bool is = features.relayProtected(&packet);
    features.onSent(&packet, 80);
    return is;
  }
  // Time passes with nothing on the air.
  void wait(uint32_t seconds) {
    g_mock_millis += seconds * 1000;
    mesh.clock.now += seconds;
    relayProtection().loop(&fs);
  }
  Bytes next(const Bytes& target = AllDropAdverts) { return publisher.part(revision++, target); }
};

const Bytes ForAnotherNode{3, 1, 0xC3, 0xB2, 0xA1, 0x13};

// ------------------------------------------------------------ relay protection

TEST(RelayProtection, ANocPartIsRelayedOnTimeWhileAirtimeControlIsAtItsLimit) {
  Busy r;
  r.fillTheAir();
  // The same shape of packet from someone else waits, and then isn't sent at all.
  auto other = r.relay(NocSigner(10).part(r.revision));
  EXPECT_EQ(other.delay_factor, QOS_DELAY_MULT);
  EXPECT_FALSE(other.sent);
  for (const Bytes& target : { AllDropAdverts, ForAnotherNode }) {
    auto part = r.relay(r.next(target));
    EXPECT_TRUE(part.accepted);
    EXPECT_EQ(part.delay_factor, 1);
    EXPECT_TRUE(part.sent);
  }
}

// NocSchema2Adapter::passVerified(): a current part's relay is protected (relayProtected()), so
// with spam9 dropping, the flow guard holding and airtime control at its limit, it is neither
// scored nor held and goes out at once. A stranger's part of the same shape is held. (Spam9 reads
// only group text, so no NOC part is scored either way; how it leaves a protected message alone is
// in Dale's suites, test_dale_filtering and test_dale_wiring.)
TEST(RelayProtection, PassVerifiedKeepsAPartFromSpam9AndTheFlowGuard) {
  Busy r;
  ASSERT_EQ(r.run("filter spam drop").substr(0, 2), "OK");
  r.fillTheAir();
  const uint32_t scored = r.filter.getSpamScored();
  auto part = r.relay(r.next());
  EXPECT_TRUE(part.accepted);
  EXPECT_EQ(part.delay_factor, 1);
  EXPECT_TRUE(part.sent);
  EXPECT_EQ(r.filter.getSpamScored(), scored);
  EXPECT_FALSE(r.relay(NocSigner(10).part(r.revision)).sent);
}

TEST(RelayProtection, OnlyAGenuineFreshPartGetsIt) {
  Busy r;
  r.fillTheAir();
  auto forged = r.next();
  forged[20] ^= 1;                                                    // the signature no longer fits
  EXPECT_FALSE(r.relay(forged).sent);
  EXPECT_FALSE(r.relay(NocSigner(10).part(r.revision)).sent);         // a stranger's
  EXPECT_FALSE(r.relay(r.publisher.part(r.revision - 3 * 3600)).sent);   // an old one
  auto part = r.next();
  EXPECT_FALSE(r.relay(part, PAYLOAD_TYPE_GRP_TXT).sent);             // not where parts travel
  EXPECT_TRUE(r.relay(part).sent);
  EXPECT_FALSE(r.relay(part).sent);                                   // again: a replay
  EXPECT_NE(r.run("relay protection").find("over limit 0"), std::string::npos);
}

// A part that is current but not fresh (behind the newest, within the lag) has its relay
// protected too. Plus has no forwarding pause (BBN Brew only), so nothing else is opened.
TEST(RelayProtection, ACurrentPartIsProtectedEvenWhenNotFresh) {
  Busy r;
  const Bytes older = r.next(), newer = r.next();
  EXPECT_TRUE(r.isProtected(newer));
  EXPECT_TRUE(r.isProtected(older));   // current, not fresh
}

TEST(RelayProtection, AsManyWaitTogetherAsTheAllowanceLetsIn) {
  Busy r;
  std::vector<mesh::Packet> waiting(RELAY_PROTECT_BURST);
  for (auto& p : waiting) {
    const Bytes part = r.next(ForAnotherNode);
    p = nocPacket();
    memcpy(p.payload, part.data(), 60);
    ASSERT_TRUE(r.receive(p, part));
  }
  EXPECT_NE(r.run("relay protection").find("left 0 | fleet"), std::string::npos) << r.run("relay protection");
  for (auto& p : waiting) EXPECT_TRUE(r.features.relayProtected(&p)) << &p - &waiting[0];
}

TEST(RelayProtection, OneThatWaitsLongIsNotPushedOutByOnesAlreadySent) {
  Busy r;
  auto slow = nocPacket();
  Bytes part = r.next(ForAnotherNode);
  memcpy(slow.payload, part.data(), 60);
  ASSERT_TRUE(r.receive(slow, part));
  for (int i = 0; i < 40; i++) {
    r.pass(RELAY_PROTECT_REFILL_MS / 1000);
    ASSERT_TRUE(r.relay(r.next(ForAnotherNode)).sent);
  }
  EXPECT_TRUE(r.features.relayProtected(&slow));
}

TEST(RelayProtection, SendingAPartAgainInAnotherWrappingGetsNothing) {
  Busy r;
  r.fillTheAir();
  // Not for this node, so the receiver doesn't record it and sees it as fresh every time.
  auto part = r.next(ForAnotherNode);
  EXPECT_TRUE(r.relay(part).sent);
  EXPECT_FALSE(r.relay(part).sent);
  auto longer = part;
  longer.resize(part.size() + 16);                                    // more padding: another packet on the air
  EXPECT_FALSE(r.relay(longer).sent);
}

TEST(RelayProtection, ThereIsALimitAndPastItAPartIsOrdinaryTraffic) {
  Busy r;
  r.fillTheAir();
  int sent = 0;
  const uint32_t start = g_mock_millis;
  for (int i = 0; i < 150; i++) sent += r.relay(r.next(ForAnotherNode)).sent;   // 2 s apart
  const uint32_t took = g_mock_millis - start - 2000;   // up to the last one's arrival
  EXPECT_EQ(sent, RELAY_PROTECT_BURST + (int)(took / RELAY_PROTECT_REFILL_MS));
  const std::string status = r.run("relay protection");
  EXPECT_NE(status.find("left 0 | fleet"), std::string::npos) << status;

  // Not dropped for being over: with nothing else in its way it's relayed as usual.
  r.run("qos off");
  EXPECT_TRUE(r.relay(r.next(ForAnotherNode)).sent);

  // An hour later: never more than the burst at once.
  r.wait(3600);
  sent = 0;
  r.revision += 3600;
  for (int i = 0; i < 60; i++) sent += r.isProtected(r.next(ForAnotherNode));
  EXPECT_EQ(sent, RELAY_PROTECT_BURST);
}

TEST(RelayProtection, FleetHasAnAllowanceOfItsOwn) {
  Busy r;
  auto p = nocPacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  for (uint8_t i = 0; i < 40; i++) { const uint8_t id[] = { 'n', i }; protectRelay(&p, RELAY_NOC, id, 2); }
  const uint8_t fleet[] = { 'f', 1 };
  EXPECT_TRUE(protectRelay(&p, RELAY_FLEET, fleet, 2));
  EXPECT_TRUE(r.features.relayProtected(&p));
  EXPECT_FALSE(protectRelay(&p, RELAY_FLEET, fleet, 2));   // the same one again
}

TEST(RelayProtection, AReusedPacketObjectIsNotProtected) {
  Busy r;
  auto p = nocPacket();
  ASSERT_TRUE(r.receive(p, r.next(ForAnotherNode)));
  ASSERT_TRUE(r.features.relayProtected(&p));
  p.payload[5] ^= 1;                      // the pool handed the object to another packet
  EXPECT_FALSE(r.features.relayProtected(&p));
  p.payload[5] ^= 1;
  EXPECT_TRUE(r.features.relayProtected(&p));
  r.features.beforeReceive(&p);
  EXPECT_FALSE(r.features.relayProtected(&p));
}

// Someone replays more old parts than the allowance has room for. None has been heard
// here before, as after a restart.
TEST(RelayProtection, OldPartsCannotUseUpTheAllowance) {
  struct { const char* name; bool clock, gate; uint32_t age; } cases[] = {
    { "clock not set", false, true, 20 * NocRig::Day },
    { "clock set", true, true, 3000 },
    { "clock check off", true, false, 20 * NocRig::Day },
  };
  for (auto& c : cases) {
    SCOPED_TRACE(c.name);
    Busy r;
    if (!c.clock) r.mesh.clock.now = 1000;
    if (!c.gate) r.run("noc clockgate off");
    for (const Bytes& target : { ForAnotherNode, AllDropAdverts }) {
      EXPECT_TRUE(r.isProtected(r.next(target)));
      for (int i = 0; i < 30; i++) EXPECT_FALSE(r.isProtected(r.publisher.part(r.revision - c.age + i, ForAnotherNode))) << i;
      EXPECT_TRUE(r.isProtected(r.next(target)));
    }
  }
}

TEST(RelayProtection, APartThatComesLateIsStillProtected) {
  Busy r;
  EXPECT_TRUE(r.isProtected(r.publisher.part(r.revision, ForAnotherNode)));
  EXPECT_TRUE(r.isProtected(r.publisher.part(r.revision - 600, ForAnotherNode)));
  EXPECT_FALSE(r.isProtected(r.publisher.part(r.revision - 601, ForAnotherNode)));
}

// Each publisher has its own newest part, and `noc untrust` forgets it.
TEST(RelayProtection, OnePublishersPartsDoNotAgeAnothers) {
  Busy r;
  NocSigner second(10);
  r.run("noc trust " + second.hex());
  EXPECT_TRUE(r.isProtected(second.part(r.revision, ForAnotherNode)));
  EXPECT_TRUE(r.isProtected(r.publisher.part(r.revision - 3000, ForAnotherNode)));
  EXPECT_FALSE(r.isProtected(second.part(r.revision - 3000, ForAnotherNode)));
  r.run("noc untrust " + second.hex());
  r.run("noc trust " + second.hex());
  EXPECT_TRUE(r.isProtected(second.part(r.revision - 2999, ForAnotherNode)));
}

// The publisher's clock was once wrong, and it signed a part from next year.
TEST(RelayProtection, APartFromTheFutureDoesNotTakeProtectionAwayForGood) {
  const uint32_t year = 365 * NocRig::Day;
  for (const Bytes& target : { ForAnotherNode, AllDropAdverts }) {
    {
      SCOPED_TRACE("the clock is right: it counts for nothing");
      Busy r;
      EXPECT_FALSE(r.isProtected(r.publisher.part(r.revision + year, target)));
      EXPECT_TRUE(r.isProtected(r.next(target)));
    }
    {
      SCOPED_TRACE("the clock is set after it came");
      Busy r;
      const uint32_t now = r.mesh.clock.now;
      r.mesh.clock.now = 1000;
      r.isProtected(r.publisher.part(r.revision + year, target));
      EXPECT_FALSE(r.isProtected(r.next(target)));
      r.mesh.clock.now = now;
      EXPECT_TRUE(r.isProtected(r.next(target)));
    }
    for (bool gate : { true, false }) {
      SCOPED_TRACE(gate ? "no clock" : "clock check off");
      Busy r;
      if (gate) r.mesh.clock.now = 1000;
      else r.run("noc clockgate off");
      const Bytes ahead = r.publisher.part(r.revision + year, target);
      r.isProtected(ahead);
      EXPECT_FALSE(r.isProtected(r.next(target)));
      r.wait(3600);
      EXPECT_FALSE(r.isProtected(ahead));   // a repeat doesn't make it last longer
      EXPECT_FALSE(r.isProtected(r.next(target)));
      r.wait(3600);
      EXPECT_TRUE(r.isProtected(r.next(target)));
      EXPECT_TRUE(r.isProtected(r.next(target)));
    }
  }
}

TEST(RelayProtection, TheOwnersOwnRuleStillStopsAPart) {
  Busy r;
  ASSERT_EQ(r.run("filter add type=data").substr(0, 2), "OK");
  EXPECT_FALSE(r.relay(r.next()).accepted);
}

// ---------------------------------------------------------- schema 02, admin wins

Bytes part02(Busy& r, const Bytes& records, uint32_t revision) {
  Bytes bytes{0xB7, 0xFF, uint8_t(revision), uint8_t(revision >> 8), uint8_t(revision >> 16), uint8_t(revision >> 24), 0, 2, 1,
              0, uint8_t(records.size())};
  bytes.insert(bytes.end(), records.begin(), records.end());
  uint8_t signature[64];
  ed25519_sign(signature, bytes.data(), bytes.size(), r.publisher.key, r.publisher.secret);
  Bytes payload{0xB7, 0xFF, uint8_t(bytes.size() - 2 + sizeof(signature))};
  payload.insert(payload.end(), bytes.begin() + 2, bytes.end());
  payload.insert(payload.end(), signature, signature + sizeof(signature));
  payload.resize((payload.size() + 15) & ~size_t(15));
  return payload;
}
std::string noc(Busy& r, const Bytes& records) {
  r.relay(part02(r, records, r.revision++));
  return r.caps("last");
}
std::string policy(Busy& r) {
  r.filter.loop(&r.fs);
  const std::string s = r.run("filter spam feed");
  const size_t at = s.find("effective ");
  const std::string shown = s.substr(at + 10, s.find(';', s.find("threshold")) - at - 10);
  char running[48];
  snprintf(running, sizeof running, "%s; threshold %u", r.filter.spamScorer().getMode() == 0 ? "off" : r.filter.spamScorer().getMode() == 1 ? "shadow" : "drop",
           r.filter.spamScorer().getThreshold());
  EXPECT_EQ(shown, running);
  return running;
}
const Bytes Drop40{0xE1, 2, 2, 40}, Shadow30{0xE1, 2, 1, 30}, Clear{0xE1, 2, 0, 0};

TEST(NocSpamPolicy, CapsAndTheSwitch) {
  Busy r;
  EXPECT_EQ(r.caps("schemas"), "01,02");
  EXPECT_EQ(r.caps("spamfeed"), "off");
  EXPECT_EQ(noc(r, {0xE1, 2, 2, 40, 0x13}), "applied");   // only the spam setting is left out
  EXPECT_EQ(r.caps("skipped"), "1");
  EXPECT_EQ(policy(r), "off; threshold 90");
  EXPECT_NE(r.run("noc rules").find("id=13"), std::string::npos);
  EXPECT_EQ(r.run("filter spam feed on"), "OK - spam feed on");
  EXPECT_EQ(r.caps("spamfeed"), "on");
  EXPECT_EQ(policy(r), "off; threshold 90");              // the one left out isn't kept for later
  EXPECT_EQ(noc(r, Drop40), "applied");
  EXPECT_EQ(policy(r), "drop; threshold 40");
  EXPECT_EQ(noc(r, Clear), "applied");
  EXPECT_EQ(policy(r), "off; threshold 90");
}

TEST(NocSpamPolicy, AdminBeforeNoc) {
  Busy r;
  r.run("filter spam feed on");
  for (const char* own : { "off", "shadow", "drop" }) {
    r.run(std::string("filter spam ") + own);
    for (const Bytes& e1 : { Drop40, Shadow30, Clear, Bytes{0xE1, 2, 0xFF, 1}, Bytes{0xE1, 2, 2, 0xFF} }) {
      EXPECT_EQ(noc(r, e1), "applied");
      EXPECT_EQ(policy(r), std::string(own) + "; threshold 90");
    }
  }
}

TEST(NocSpamPolicy, NocBeforeAdmin) {
  Busy r;
  r.run("filter spam feed on");
  for (const char* own : { "off", "shadow", "drop" }) {
    r.run("filter spam default");
    noc(r, Drop40);
    ASSERT_EQ(policy(r), "drop; threshold 40");
    r.run(std::string("filter spam ") + own);
    EXPECT_EQ(policy(r), std::string(own) + "; threshold 90");
  }
  r.run("filter spam default");
  r.run("filter spam threshold 97");
  EXPECT_EQ(policy(r), "drop; threshold 97");   // the mode wasn't chosen, the threshold was
}

TEST(NocSpamPolicy, WhenTheLeaseEndsOrThePublisherGoes) {
  Busy r;
  r.run("filter spam feed on");
  noc(r, Drop40);
  g_mock_millis += mesh::noc::LeaseMillis - 5000;
  EXPECT_EQ(policy(r), "drop; threshold 40");
  g_mock_millis += 5000;
  EXPECT_EQ(policy(r), "off; threshold 90");
  noc(r, Drop40);
  r.run("filter spam shadow");
  g_mock_millis += mesh::noc::LeaseMillis;
  EXPECT_EQ(policy(r), "shadow; threshold 90");
  r.run("filter spam default");
  noc(r, Drop40);
  EXPECT_EQ(policy(r), "drop; threshold 40");
  r.run("noc untrust " + r.publisher.hex());
  EXPECT_EQ(policy(r), "off; threshold 90");
}

TEST(NocSpamPolicy, TurningTheFeedOffEndsIt) {
  Busy r;
  r.run("filter spam feed on");
  noc(r, Drop40);
  r.run("filter spam feed off");
  EXPECT_EQ(policy(r), "off; threshold 90");
  r.run("filter spam feed on");
  EXPECT_EQ(policy(r), "off; threshold 90");
}

// Card 10a-E1: `filter off` stops a NOC's spam setting like its rules. The lease stays and runs
// out as it would; `filter on` brings it back while it is current. The owner's own setting is
// not touched.
TEST(NocSpamPolicy, FilterOffStopsTheLeasedSettingAndOnBringsItBack) {
  Busy r;
  r.run("filter spam feed on");
  ASSERT_EQ(noc(r, Drop40), "applied");
  EXPECT_EQ(policy(r), "drop; threshold 40");
  EXPECT_EQ(r.run("filter off"), "OK - filter off");
  EXPECT_EQ(policy(r), "off; threshold 90");           // the owner's own
  EXPECT_EQ(r.filter.spamScorer().getMode(), SPAM_MODE_OFF);
  EXPECT_EQ(r.run("filter on"), "OK - filter on");
  EXPECT_EQ(policy(r), "drop; threshold 40");          // the lease was kept
}

TEST(NocSpamPolicy, ALeaseThatEndsWithTheFilterOffDoesNotComeBack) {
  Busy r;
  r.run("filter spam feed on");
  ASSERT_EQ(noc(r, Drop40), "applied");
  r.run("filter off");
  g_mock_millis += mesh::noc::LeaseMillis + 1000;      // the lease runs out meanwhile
  EXPECT_EQ(policy(r), "off; threshold 90");
  r.run("filter on");
  EXPECT_EQ(policy(r), "off; threshold 90");
}

// Card 10a-12b: under the feed time floor (clock unset) a part's leases are at most
// ProvisionalLeaseSeconds, and E1's spam setting is no exception. A part applied with the clock
// set still gets the whole hour.
TEST(NocSpamPolicy, AProvisionalPartsSettingLastsAtMostTheProvisionalLease) {
  Busy r;
  r.run("filter spam feed on");
  const uint32_t real = r.mesh.clock.now;
  r.mesh.clock.now = 1715770351;   // what a board without a clock chip starts at
  ASSERT_EQ(r.caps("clock"), "feed");
  const uint64_t cap = uint64_t(mesh::noc::ProvisionalLeaseSeconds) * 1000;
  ASSERT_LT(cap, mesh::noc::LeaseMillis);
  ASSERT_EQ(noc(r, Drop40), "applied");
  EXPECT_EQ(policy(r), "drop; threshold 40");
  g_mock_millis += cap - 5000;
  EXPECT_EQ(policy(r), "drop; threshold 40");
  g_mock_millis += 5000;
  EXPECT_EQ(policy(r), "off; threshold 90");   // both halves, at the cap and not an hour
  r.mesh.clock.now = real;
}

// A repeat of the same setting while the clock is still unset starts the lease afresh, as a rule's
// refresh does, but from then it is again at most the cap: field 18's renewal doesn't apply.
TEST(NocSpamPolicy, ARepeatUnderTheFloorIsCappedFromItsOwnTime) {
  Busy r;
  r.run("filter spam feed on");
  const uint32_t real = r.mesh.clock.now;
  r.mesh.clock.now = 1715770351;
  const uint64_t cap = uint64_t(mesh::noc::ProvisionalLeaseSeconds) * 1000;
  ASSERT_EQ(noc(r, Drop40), "applied");
  g_mock_millis += cap / 2;
  ASSERT_EQ(noc(r, Drop40), "applied");
  g_mock_millis += cap - 5000;
  EXPECT_EQ(policy(r), "drop; threshold 40");
  g_mock_millis += 5000;
  EXPECT_EQ(policy(r), "off; threshold 90");
  r.mesh.clock.now = real;
}

TEST(NocSpamPolicy, APartWithTheClockSetStillGetsTheFullLease) {
  Busy r;
  r.run("filter spam feed on");
  ASSERT_EQ(r.caps("clock"), "ok");
  ASSERT_EQ(noc(r, Drop40), "applied");
  g_mock_millis += uint64_t(mesh::noc::ProvisionalLeaseSeconds) * 1000 + 5000;
  EXPECT_EQ(policy(r), "drop; threshold 40");   // past the cap, inside the hour
  g_mock_millis += mesh::noc::LeaseMillis;
  EXPECT_EQ(policy(r), "off; threshold 90");
}

TEST(NocSpamPolicy, BadRecordsRejectTheWholePart) {
  Busy r;
  for (bool feed : { true, false }) {
    r.run(feed ? "filter spam feed on" : "filter spam feed off");
    for (const Bytes& bad : { Bytes{0xE1, 2, 3, 40}, Bytes{0xE1, 2, 1, 101}, Bytes{0xE1, 1, 1}, Bytes{0xE1, 3, 1, 40, 0}, Bytes{0xE1, 2, 1},
                              Bytes{0xE1, 2, 1, 40, 0xE1, 2, 1, 50} }) EXPECT_EQ(noc(r, bad), "rejected");
  }
  r.run("filter spam feed on");
  Bytes schema01{0, 4, 0xE1, 2, 2, 40};
  r.relay(r.next(schema01));
  EXPECT_EQ(r.caps("last"), "rejected");   // schema 01 has no such record
  EXPECT_EQ(policy(r), "off; threshold 90");
}

// The other ways a NOC message could reach what the owner has set.
TEST(NocSpamPolicy, FeedRulesTouchNoneOfTheOwnersFiltering) {
  Busy r;
  r.run("filter spam off");
  r.run("filter add type=advert action=forward");
  r.run("filter chan add mine 00112233445566778899aabbccddeeff");
  const std::string rules = r.run("filter list"), chans = r.run("filter chan list"), flow = r.run("filter flow").substr(0, 10),
                    qos = r.run("qos"), req = r.run("req");
  Bytes many;
  for (uint8_t id = 1; id <= 6; ++id) many.insert(many.end(), {0xE0, 6, id, 1, 1, 1, 0x15, 0});   // new names on Public, counted only
  many.push_back(0x13);
  EXPECT_EQ(noc(r, many), "applied");
  auto advert = nocPacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
  EXPECT_TRUE(r.features.allowForward(&advert));   // the owner's rule comes first
  EXPECT_EQ(r.run("filter list"), rules);
  EXPECT_EQ(r.run("filter chan list"), chans);
  EXPECT_EQ(r.run("filter flow").substr(0, 10), flow);
  EXPECT_EQ(r.run("qos"), qos);
  EXPECT_EQ(r.run("req"), req);
  EXPECT_EQ(policy(r), "off; threshold 90");
  EXPECT_FALSE(r.filter.spamScorer().hasState());
}

// ------------------------------------------------- rule fields 12 and 13, 16 slots

TEST(NocSchema02, NameAndNodeRulesAreAppliedHere) {
  Busy r;
  EXPECT_EQ(noc(r, {0xE0, 9, 1, 1, 1, 1, 0x12, 3, 'B', 'o', 'b'}), "applied");
  EXPECT_EQ(r.caps("skipped"), "(none)");
  // requests from node a1b2..., by the one byte they carry
  EXPECT_EQ(noc(r, {0xE3, 10, 2, 8, 2, 1, 0, 0x13, 4, 1, 2, 0xA1, 0xB2}), "rejected");   // wrong length on purpose
  EXPECT_EQ(noc(r, {0xE3, 11, 2, 8, 2, 1, 0, 0x13, 4, 1, 2, 0xA1, 0xB2}), "applied");
  EXPECT_EQ(r.caps("skipped"), "(none)");
  auto req = nocPacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ);
  req.payload[1] = 0xA1;
  EXPECT_FALSE(r.features.allowForward(&req));
  req.payload[1] = 0xA2;
  EXPECT_TRUE(r.features.allowForward(&req));
}

TEST(NocSchema02, SixteenRulesFit) {
  Busy r;
  for (uint8_t id = 1; id <= 16; ++id) EXPECT_EQ(noc(r, {0xE0, 6, id, 6, 1, id, 5, 0}), "applied");   // empty hops: left out
  EXPECT_EQ(r.run("noc rules"), "NOC has no active rules");
  for (uint8_t id = 1; id <= 16; ++id) EXPECT_EQ(noc(r, {0xE0, 4, id, 6, 1, id}), "applied") << (int)id;
  EXPECT_NE(r.run("noc rules").find("1/16 "), std::string::npos) << r.run("noc rules");
  EXPECT_EQ(noc(r, {0xE0, 4, 17, 6, 1, 17}), "rejected");
}
TEST(NocSchema02, TheHostIsJh2) {
  Busy r;
  ASSERT_NE(nocHost(), nullptr);
  EXPECT_STREQ(nocHost()->hostName(), "jh2");
}
}  // namespace
#endif
