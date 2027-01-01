// Dale's filtering as a repeater runs it: who decides the spam scorer's mode,
// airtime control and request limits behind their hooks, what is protected from
// them, and settings files from other builds.

#include <gtest/gtest.h>
#include <algorithm>
#include <map>
#include <memory>
#include "FilterTestHelpers.h"
#include "FakeMyMesh.h"
#include "FilterFeature.h"
#include "LearnedFiles.h"
#include "QosShadow.h"
#include "../test_fork_config/schema02_settings_file.h"

RepeaterFeature& trafficFeature();

namespace {
typedef std::vector<uint8_t> Bytes;

// Stands in for the NOC: asks for a spam policy, as an E1 record would.
// It has no rules of its own, and is set as the rule source too, as the NOC is.
struct FakeOverlay : FilterRuleSource, FilterPolicySource {
  uint8_t mode = SPAM_MODE_OFF, threshold = 0;
  int cleared = 0;
  int count(uint64_t) override { return 0; }
  FilterRule* at(int) override { return nullptr; }
  bool alsoMatches(int, PacketHashCache&, const FilterMessage*, uint64_t) override { return false; }
  void applySpamPolicy(uint64_t, uint8_t& m, uint8_t& t) const override {
    if (mode) m = mode;
    if (threshold) t = threshold;
  }
  void clearSpamPolicy() override { cleared++; mode = threshold = 0; }
};

FakeOverlay nobody;
NativeFS scratch_fs;

struct Policy { int mode, threshold; };
Policy policy(FilterRules& f) {
  uint8_t m, t;
  f.effectiveSpamPolicy(f.uptimeMillis(millis()), m, t);
  f.loop(&scratch_fs);
  EXPECT_EQ(f.spamScorer().getMode(), m);            // what the scorer runs with is what is shown
  EXPECT_EQ(f.spamScorer().getThreshold(), t);
  return { m, t };
}
#define EXPECT_POLICY(f, m, t) do { Policy p_ = policy(f); EXPECT_EQ(p_.mode, m); EXPECT_EQ(p_.threshold, t); } while (0)

// A repeater with the filter and the traffic feature, restartable.
struct Node {
  NativeFS fs;
  MyMesh mesh;
  std::unique_ptr<ForkConfig> store;
  RepeaterFeature& filter_f = filterFeature();
  RepeaterFeature& traffic_f = trafficFeature();
  FilterRules& filter = filterRules();
  Node() { g_mock_millis = 1000; start(); }   // card 10a-6b: no forwarding pause in this build (BBN only)
  ~Node() { wipe(); }
  void wipe() {   // the features are single instances, so put back what a test changed
    for (const char* c : { "qos off", "req off", "req threshold 90", "req budget 30", "filter clear", "filter spam default",
                           "filter spam feed off", "filter spam reset", "filter flow flag", "filter ratelimit advert 0" }) cmd(c);
    fs.files.clear();
    start();
  }
  void start() {
    filter.setRuleSource(&nobody); filter.setPolicySource(&nobody);
    store.reset(new ForkConfig);
    filter_f.setup(mesh, *store);
    traffic_f.setup(mesh, *store);
    store->begin(&fs);
    filter_f.begin(&fs);
    traffic_f.begin(&fs);
  }
  void restart() { settle(); start(); }
  void settle() {
    for (int i = 0; i < 20; i++) { g_mock_millis += 1000; loop(); }
#if FORK_HAS_SAVE_REPORT   // card 10a-6b: savePending() comes with fix/settings-damage (BBN)
    EXPECT_FALSE(store->savePending());
#endif
  }
  void loop() { store->loop(&fs); filter_f.loop(&fs); traffic_f.loop(&fs); }
  std::string cmd(const char* c) {
    char buf[CLI_REPLY_MAX + 8] = {0}, in[200];
    snprintf(in, sizeof in, "%s", c);
    if (filter_f.handleCommand(0, in, buf, nullptr, nullptr)) return buf;
    return traffic_f.handleCommand(0, in, buf, nullptr, nullptr) ? std::string(buf) : std::string("<not handled>");
  }
  bool forwards(const mesh::Packet& p) {
    filter_f.beforeReceive(nullptr);
    const bool ok = filter_f.allowForward(&p) && traffic_f.allowForward(&p);
    filter_f.afterReceive(nullptr);
    return ok;
  }
  // Heard and sent traffic filling this share of the air, for that long.
  void busy(int percent, uint32_t seconds) {
    auto p = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG);
    for (uint32_t s = 0; s < seconds; s++) {
      g_mock_millis += 1000;
      mesh.airtime_ms = percent * 10;
      traffic_f.onSent(&p, 40);
      mesh.airtime_ms = 100;
      loop();
    }
  }
};

uint16_t rd16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
std::multimap<uint16_t, Bytes> fields(const Bytes& b, size_t p = 0, bool crc = false) {
  std::multimap<uint16_t, Bytes> out;
  while (p + 4 <= b.size()) {
    const uint16_t id = rd16(&b[p]), len = rd16(&b[p + 2]);
    out.insert({ id, Bytes(b.begin() + p + 4, b.begin() + p + 4 + len) });
    p += 4 + len + (crc ? 2 : 0);
  }
  EXPECT_EQ(p, b.size());
  return out;
}
Bytes group(NativeFS& fs, uint16_t id) { return fields(fs.files[FORK_CFG_FILE], 4, true).find(id)->second; }
}  // namespace

// ------------------------------------------------ the owner's choice always wins

TEST(SpamOwner, NothingChangesUntilTheOwnerLetsTheFeedIn) {
  FilterRules f; FakeOverlay noc;
  f.setRuleSource(&noc); f.setPolicySource(&noc);
  noc.mode = SPAM_MODE_DROP; noc.threshold = 60;
  EXPECT_FALSE(f.spamFeedEnabled());
  EXPECT_POLICY(f, SPAM_MODE_OFF, 90);
  EXPECT_EQ(cli(f, "spam feed"), "spam feed off; effective off; threshold 90");
  EXPECT_EQ(cli(f, "spam feed on"), "OK - spam feed on");
  EXPECT_POLICY(f, SPAM_MODE_DROP, 60);
  EXPECT_EQ(cli(f, "spam feed"), "spam feed on; effective drop; threshold 60");
  EXPECT_EQ(cli(f, "spam feed off"), "OK - spam feed off");
  EXPECT_EQ(noc.cleared, 1);
  EXPECT_POLICY(f, SPAM_MODE_OFF, 90);
  EXPECT_EQ(cli(f, "spam feed maybe"), "Err - usage");
  EXPECT_EQ(cli(f, "spam feed on now"), "Err - usage");
}

TEST(SpamOwner, EveryChoiceOfModeBeatsEveryNocPolicyInEitherOrder) {
  const char* const words[] = { "off", "shadow", "drop" };
  for (int own = 0; own < 3; own++) {
    for (int noc_mode = 0; noc_mode < 3; noc_mode++) {
      for (int noc_threshold : { 0, 1, 50, 90, 100 }) {
        for (bool noc_first : { false, true }) {
          SCOPED_TRACE(testing::Message() << words[own] << " noc " << noc_mode << "/" << noc_threshold << " first " << noc_first);
          FilterRules f; FakeOverlay noc;
          f.setRuleSource(&noc); f.setPolicySource(&noc);
          cli(f, "spam feed on");
          if (noc_first) { noc.mode = noc_mode; noc.threshold = noc_threshold; f.loop(&scratch_fs); }
          cli(f, (std::string("spam ") + words[own]).c_str());
          if (!noc_first) { noc.mode = noc_mode; noc.threshold = noc_threshold; }
          EXPECT_POLICY(f, own, 90);   // not the mode, and not the threshold it runs with
          cli(f, "spam threshold 77");
          EXPECT_POLICY(f, own, 77);
        }
      }
    }
  }
}

TEST(SpamOwner, AThresholdChosenAloneHoldsWhenTheNocTurnsTheScorerOn) {
  for (bool noc_first : { false, true }) {
    FilterRules f; FakeOverlay noc;
    f.setRuleSource(&noc); f.setPolicySource(&noc);
    cli(f, "spam feed on");
    if (noc_first) { noc.mode = SPAM_MODE_DROP; noc.threshold = 40; EXPECT_POLICY(f, SPAM_MODE_DROP, 40); }
    cli(f, "spam threshold 95");
    noc.mode = SPAM_MODE_DROP; noc.threshold = 40;
    EXPECT_POLICY(f, SPAM_MODE_DROP, 95);
    EXPECT_EQ(cli(f, "spam feed"), "spam feed on; effective drop; threshold 95; you set the threshold, so the feed can't");
  }
}

TEST(SpamOwner, WhenThePolicyEndsTheOwnersSettingsAreBack) {
  FilterRules f; FakeOverlay noc;
  f.setRuleSource(&noc); f.setPolicySource(&noc);
  cli(f, "spam feed on");
  noc.mode = SPAM_MODE_SHADOW; noc.threshold = 40;
  EXPECT_POLICY(f, SPAM_MODE_SHADOW, 40);
  EXPECT_EQ(cli(f, "spam").substr(0, 90), "spam off; threshold 90; scored 0; flagged 0; dropped 0; feed: shadow at 40; warming up 1h;");
  noc.mode = SPAM_MODE_OFF; noc.threshold = 0;   // the lease ended
  EXPECT_POLICY(f, SPAM_MODE_OFF, 90);
  EXPECT_FALSE(f.spamScorer().hasState());
}

TEST(SpamOwner, AnOverlayCannotAnswerNonsense) {
  FilterRules f; FakeOverlay noc;
  f.setRuleSource(&noc); f.setPolicySource(&noc);
  cli(f, "spam feed on");
  noc.mode = 7; noc.threshold = 101;
  EXPECT_POLICY(f, SPAM_MODE_OFF, 90);
}

TEST(SpamOwner, TheChoiceSurvivesARestartAndCanBeGivenUp) {
  Node n; FakeOverlay noc;
  noc.mode = SPAM_MODE_DROP; noc.threshold = 40;
  n.cmd("filter spam feed on");
  n.cmd("filter spam off");             // chosen, though it is also the default
  n.restart();
  n.filter.setRuleSource(&noc); n.filter.setPolicySource(&noc);
  EXPECT_TRUE(n.filter.spamFeedEnabled());
  EXPECT_POLICY(n.filter, SPAM_MODE_OFF, 90);
  EXPECT_EQ(n.cmd("filter spam feed"), "spam feed on; effective off; threshold 90; you set the mode, so the feed changes nothing");
  EXPECT_EQ(n.cmd("filter spam default"), "OK - spam off; threshold 90; not set by you");
  EXPECT_POLICY(n.filter, SPAM_MODE_DROP, 40);
  n.restart();
  n.filter.setRuleSource(&noc); n.filter.setPolicySource(&noc);
  EXPECT_POLICY(n.filter, SPAM_MODE_DROP, 40);   // still not chosen
  n.cmd("filter spam threshold 88");
  n.restart();
  n.filter.setRuleSource(&noc); n.filter.setPolicySource(&noc);
  EXPECT_POLICY(n.filter, SPAM_MODE_DROP, 88);
}

// Card 10a-E1: with the filter off a NOC's setting is ignored, the owner's own is used and never
// changed; the lease is kept and acts again on `filter on`.
TEST(SpamOwner, FilterOffIgnoresTheNocSettingAndOnRestoresIt) {
  FilterRules f; FakeOverlay noc;
  f.setRuleSource(&noc); f.setPolicySource(&noc);
  cli(f, "spam feed on");
  noc.mode = SPAM_MODE_DROP; noc.threshold = 60;
  EXPECT_POLICY(f, SPAM_MODE_DROP, 60);
  EXPECT_EQ(cli(f, "off"), "OK - filter off");
  EXPECT_POLICY(f, SPAM_MODE_OFF, 90);
  EXPECT_EQ(cli(f, "spam feed"), "spam feed on; effective off; threshold 90");
  EXPECT_EQ(cli(f, "on"), "OK - filter on");
  EXPECT_POLICY(f, SPAM_MODE_DROP, 60);
  cli(f, "off");
  noc.mode = noc.threshold = 0;                       // the lease ends while the filter is off
  cli(f, "on");
  EXPECT_POLICY(f, SPAM_MODE_OFF, 90);
}

// The settings file holds the owner's own mode and threshold, once each, never what a NOC
// asked for: after a restart the NOC's setting must still end when its lease does.
TEST(SpamOwner, ANocSettingIsNeverSavedAsTheOwnersOwn) {
  Node n; FakeOverlay noc;
  n.cmd("filter spam feed on");
  n.filter.setRuleSource(&noc); n.filter.setPolicySource(&noc);
  noc.mode = SPAM_MODE_DROP; noc.threshold = 40;
  EXPECT_POLICY(n.filter, SPAM_MODE_DROP, 40);
  n.cmd("filter add action=drop type=advert");   // any change, so the file is written with the NOC's setting live
  n.restart();
  auto filter = fields(group(n.fs, FORK_FIELD_FILTER));
  EXPECT_EQ(filter.count(6), 1u);
  EXPECT_EQ(filter.count(7), 1u);
  EXPECT_EQ(filter.find(6)->second, Bytes{ SPAM_MODE_OFF });
  EXPECT_EQ(filter.find(7)->second, Bytes{ 90 });
  noc.mode = SPAM_MODE_OFF; noc.threshold = 0;   // the lease ended
  n.filter.setRuleSource(&noc); n.filter.setPolicySource(&noc);
  EXPECT_POLICY(n.filter, SPAM_MODE_OFF, 90);
}

// ------------------------------------------------- airtime control and requests

TEST(Traffic, OffByDefaultAndCostsNothing) {
  Node n;
  EXPECT_EQ(n.cmd("qos"), "qos off");
  EXPECT_EQ(n.cmd("qos feat"), "qos off");
  EXPECT_EQ(n.cmd("req"), "req off; threshold 90; budget 30/h");
  EXPECT_EQ(n.cmd("req last"), "req off");
  EXPECT_EQ(n.cmd("monitor"), "spam off 0/0/0 | req off | qos off");
  EXPECT_EQ(n.cmd("filter flow").substr(0, 9), "flow flag");
  auto p = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 32, 1, 20);
  n.busy(90, 900);
  EXPECT_TRUE(n.traffic_f.allowForward(&p));
  EXPECT_EQ(n.traffic_f.relayDelayFactor(&p), 1);
  EXPECT_TRUE(n.traffic_f.beforeTransmit(&p));
}

TEST(Traffic, CommandsAndReplies) {
  Node n;
  EXPECT_EQ(n.cmd("qos shadow"), "OK - qos shadow");
  EXPECT_EQ(n.cmd("qos").substr(0, 11), "qos shadow;");
  EXPECT_EQ(n.cmd("qos active"), "OK - qos active");
  EXPECT_EQ(n.cmd("qos reset"), "OK - qos counters reset");
  EXPECT_EQ(n.cmd("qos feat"), "qos feat: no relays scored");
  EXPECT_EQ(n.cmd("qos loud"), "Err - usage: qos [shadow|active|off|feat|reset]");
  EXPECT_EQ(n.cmd("qos active now"), "Err - usage: qos [shadow|active|off|feat|reset]");
  EXPECT_EQ(n.cmd("req drop"), "OK - req drop");
  EXPECT_EQ(n.cmd("req threshold 80"), "OK - req threshold 80");
  EXPECT_EQ(n.cmd("req budget 5"), "OK - req budget 5");
  const std::string usage = "Err - usage: req [shadow|drop|off|last|reset|threshold N|budget N]";
  for (const char* bad : { "req threshold 101", "req threshold", "req threshold x", "req budget 1001", "req budget -1", "req what", "req drop it" }) {
    EXPECT_EQ(n.cmd(bad), usage) << bad;
  }
  EXPECT_EQ(n.cmd("req reset"), "OK - req history and counters reset");
  EXPECT_NE(n.cmd("monitor").find("| qos L0"), std::string::npos) << n.cmd("monitor");
  for (const char* other : { "request", "qosx", "monitors", "set req 1" }) EXPECT_EQ(n.cmd(other), "<not handled>") << other;
}

TEST(Traffic, SettingsSurviveARestart) {
  Node n;
  n.cmd("qos active"); n.cmd("req shadow"); n.cmd("req threshold 80"); n.cmd("req budget 5");
  n.cmd("filter flow hold");
  n.restart();
  EXPECT_EQ(n.cmd("qos").substr(0, 11), "qos active;");
  EXPECT_NE(n.cmd("req").find("req shadow"), std::string::npos) << n.cmd("req");
  EXPECT_NE(n.cmd("req").find("80"), std::string::npos) << n.cmd("req");
  EXPECT_EQ(n.cmd("filter flow").substr(0, 9), "flow hold");
  n.cmd("qos off"); n.cmd("req off");
  n.restart();
  EXPECT_EQ(n.cmd("qos"), "qos off");
  EXPECT_EQ(n.cmd("req"), "req off; threshold 80; budget 5/h");
}

TEST(Traffic, ABudgetIsEnforcedOnlyInDropModeAndNeverOnProtectedOrDirectPackets) {
  Node n;
  auto req = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ);
  req.payload[0] = 0x42; req.payload[1] = 0x77;
  auto direct = makePacket(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_REQ);
  direct.payload[0] = 0x42; direct.payload[1] = 0x77;
  n.cmd("req budget 2"); n.cmd("req threshold 100");
  auto refused = [&](mesh::Packet& p) { int k = 0; for (int i = 0; i < 12; i++) k += !n.traffic_f.allowForward(&p); return k; };
  n.cmd("req shadow");
  EXPECT_EQ(refused(req), 0);
  n.cmd("req reset"); n.cmd("req drop");
  EXPECT_GE(refused(req), 8);
  EXPECT_EQ(refused(direct), 0);
  n.mesh.protect = true;
  EXPECT_EQ(refused(req), 0);
}

// #71 "ii" (card 10a-6b): request limits and airtime control keep their own switches when
// the owner turns the filter off, and each switch still turns its own off.
TEST(Traffic, FilterOffLeavesRequestLimitsAndAirtimeControlOnTheirOwnSwitches) {
  Node n;
  EXPECT_EQ(n.cmd("filter off"), "OK - filter off");
  auto req = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ);
  req.payload[0] = 0x42; req.payload[1] = 0x77;
  auto refused = [&]() { int k = 0; for (int i = 0; i < 12; i++) k += !n.forwards(req); return k; };
  n.cmd("req budget 2"); n.cmd("req threshold 100"); n.cmd("req drop");
  EXPECT_GE(refused(), 8);
  n.cmd("req reset"); n.cmd("req off");
  EXPECT_EQ(refused(), 0);

  n.cmd("qos active");
  n.busy(60, 900);
  ASSERT_NE(n.cmd("qos").find("L2 busy"), std::string::npos) << n.cmd("qos");
  auto relay = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 32, 1, 21);
  relay.path[20] = n.mesh.self_id.pub_key[0];
  EXPECT_EQ(n.traffic_f.relayDelayFactor(&relay), QOS_DELAY_MULT);
  n.cmd("qos off");
  EXPECT_EQ(n.traffic_f.relayDelayFactor(&relay), 1);
  EXPECT_TRUE(n.traffic_f.beforeTransmit(&relay));
  n.cmd("filter on");
}

// How many of 30 requests from one sender pass, on a channel busy enough for level 2.
static int passedWhenBusy(const char* qos, int budget, int sender) {
  Node n;
  n.cmd(qos);
  n.cmd("req threshold 100"); n.cmd(("req budget " + std::to_string(budget)).c_str()); n.cmd("req drop");
  n.busy(60, 900);
  auto req = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ);
  req.payload[1] = sender;
  int passed = 0;
  for (int i = 0; i < 30; i++) { req.payload[0] = i; passed += n.traffic_f.allowForward(&req); }
  return passed;
}

TEST(Traffic, AirtimeControlInShadowChangesNoRequestLimit) {
  EXPECT_EQ(passedWhenBusy("qos off", 10, 1), 10);
  EXPECT_EQ(passedWhenBusy("qos shadow", 10, 2), 10);
  EXPECT_EQ(passedWhenBusy("qos active", 10, 3), 2);   // a quarter at level 2
}

TEST(Traffic, ABudgetHoldsWhenMillisStartsAgain) {
  Node n;
  n.cmd("req budget 5"); n.cmd("req shadow");
  auto ask = [&](int sender, int times) {
    auto req = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ);
    req.payload[1] = sender;
    for (int i = 0; i < times; i++) n.traffic_f.allowForward(&req);
  };
  g_mock_millis = 0xFFFFFFFFu - 20000;   // 49.7 days, less 20 s
  n.loop();
  for (int sender = 1; sender < 100; sender++) ask(sender, 1);   // every place in the table is taken
  g_mock_millis += 30000;
  n.loop();
  ask(100, 10);
  EXPECT_NE(n.cmd("req").find("over budget 5;"), std::string::npos) << n.cmd("req");
  g_mock_millis += 1000;
  ask(101, 1);                           // takes the oldest place, which isn't sender 100's
  g_mock_millis += 1000;
  ask(100, 10);
  EXPECT_NE(n.cmd("req").find("over budget 15;"), std::string::npos) << n.cmd("req");
  EXPECT_EQ(n.cmd("req last").substr(0, 3), "0m ") << n.cmd("req last");
}

TEST(Traffic, WhenBusyRelaysWaitOrStopAndProtectedOnesDoNot) {
  Node n;
  n.cmd("qos active");
  n.busy(60, 900);
  ASSERT_NE(n.cmd("qos").find("L2 busy"), std::string::npos) << n.cmd("qos");
  // a far advert: heard 20 hops out, then with our own hash last once it is ours to relay
  auto heard = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 32, 1, 20);
  auto relay = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 32, 1, 21);
  relay.path[20] = n.mesh.self_id.pub_key[0];
  for (int i = 0; i < 8; i++) { heard.path[19] = 0x20 + i % 3; heard._snr = 40; n.traffic_f.onHeard(&heard, 60); }
  g_mock_millis += 2000;
  EXPECT_FALSE(n.traffic_f.allowForward(&heard));
  EXPECT_EQ(n.traffic_f.relayDelayFactor(&relay), QOS_DELAY_MULT);
  EXPECT_FALSE(n.traffic_f.beforeTransmit(&relay));
  auto own = relay;
  own.path[20] ^= 0xFF;   // not our relay: a packet of our own, or a direct one
  EXPECT_TRUE(n.traffic_f.beforeTransmit(&own));
  EXPECT_EQ(n.traffic_f.relayDelayFactor(&own), 1);
  n.mesh.protect = true;
  EXPECT_TRUE(n.traffic_f.allowForward(&heard));
  EXPECT_EQ(n.traffic_f.relayDelayFactor(&relay), 1);
  EXPECT_TRUE(n.traffic_f.beforeTransmit(&relay));
}

TEST(Traffic, TheOwnersOwnRulesStillApplyToAProtectedPacket) {
  Node n;
  n.mesh.protect = true;
  auto p = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_DATA);
  EXPECT_TRUE(n.forwards(p));
  n.cmd("filter add type=data");
  EXPECT_FALSE(n.forwards(p));
}

// The mark both tiers obey is set by FilterFeature, from what the relay protection says.
TEST(Traffic, AProtectedGroupPacketIsNeitherScoredNorLearnedFrom) {
  Node n;
  n.cmd("filter spam shadow");
  const uint32_t before = n.filter.getSpamScored();
  mesh::GroupChannel chan;
  memset(&chan, 0, sizeof(chan));
  auto hear = [&](uint32_t salt) {
    auto p = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 60, 1, 3);
    memcpy(&p.payload[3], &salt, 4);
    auto t = makeGroupText("Operator", "status please");
    n.filter_f.beforeReceive(&p);
    n.filter_f.onGroupData(&p, PAYLOAD_TYPE_GRP_TXT, chan, t.data, t.len);
    n.filter_f.afterReceive(&p);
  };
  n.mesh.protect = true;
  hear(1);
  EXPECT_EQ(n.filter.getSpamScored(), before);
  n.mesh.protect = false;
  hear(2);
  EXPECT_EQ(n.filter.getSpamScored(), before + 1);
}

TEST(Traffic, TheFlowGuardDoesNotHoldAProtectedPacket) {
  Node n;
  n.cmd("filter flow hold");
  mesh::GroupChannel chan;
  memset(&chan, 0, sizeof(chan));
  uint32_t salt = 0;
  // Protected only when asked about forwarding, so that this is the call being tested.
  auto passes = [&](uint8_t hub, uint8_t hash, uint8_t hops, bool protect) {
    auto p = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 67, 1, hops);
    p.payload[0] = hash;
    salt++;
    memcpy(&p.payload[3], &salt, 4);
    p.path[0] = hub;
    n.filter_f.beforeReceive(&p);
    n.filter_f.onGroupData(&p, PAYLOAD_TYPE_GRP_TXT, chan, p.payload, p.payload_len);
    n.mesh.protect = protect;
    const bool ok = n.filter_f.allowForward(&p);
    n.mesh.protect = false;
    n.filter_f.afterReceive(&p);
    return ok;
  };
  // A day of ordinary traffic from 20 places, then a flood through one.
  int held = 0;
  for (int i = 0; i < 27 * 300; i++) {
    g_mock_millis += 12000;
    passes(0x10 + i % 20, 0x11, 5, false);
    if (i >= 25 * 300) held += !passes(0xF1, 0x22, 6, false);
  }
  ASSERT_GT(held, 100);
  EXPECT_TRUE(passes(0xF1, 0x22, 6, true));
  EXPECT_FALSE(passes(0xF1, 0x22, 6, false));
  n.cmd("filter flow reset");
}

// ----------------------------------------------------------- settings files

static Bytes schema02() { return Bytes(kSchema02SettingsFile, kSchema02SettingsFile + sizeof kSchema02SettingsFile); }

TEST(SettingsFiles, OneFromTodaysSchema02LoadsWithoutLoss) {
  Node n;
  n.fs.files[FORK_CFG_FILE] = schema02();
  n.start();
  FilterRules& f = n.filter;
  EXPECT_EQ(n.cmd("filter").substr(0, 42), "on; rules 6/32; chans 2/32; ratelimit adve");
  EXPECT_EQ(f.getAdvertRatelimit(), 36);
  EXPECT_NE(f.findChannel("#ops"), nullptr);
  // card 10a-6b: the file's forwarding key is the pause's (BBN only); this build skips it
  EXPECT_EQ(f.getSpamMode(), SPAM_MODE_SHADOW);
  EXPECT_EQ(f.getSpamThreshold(), 70);
  EXPECT_TRUE(f.spamFeedEnabled());
  EXPECT_TRUE(f.spamModeChosen() && f.spamThresholdChosen());
  EXPECT_EQ(n.cmd("filter get 0"), "drop type=req,response,msg,path src=A7,11 hits=0 air=0s");
  EXPECT_EQ(n.cmd("filter get 1"), "drop type=req src=22 hits=0 air=0s");
  EXPECT_NE(n.cmd("filter get 2").find("unsupported"), std::string::npos);   // rssi=, as on new schema-01
  EXPECT_EQ(n.cmd("filter get 3"), "drop type=txt chan=#ops sender=^Bot text=hello.* prob=50 throttle=60 hits=0 pass=0 air=0s");
  EXPECT_EQ(n.cmd("filter get 4"), "forward type=advert hops=[2,5] hits=0 air=0s");
  // src= matches what it matched there: not anonymous requests, not adverts
  auto req = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ);      req.payload[1] = 0xA7;
  auto anon = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ANON_REQ); anon.payload[1] = 0xA7;
  auto advert = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 40); advert.payload[0] = 0x22;
  EXPECT_FALSE(n.forwards(req));
  EXPECT_TRUE(n.forwards(anon));
  EXPECT_TRUE(n.forwards(advert));

  // written back: every group of every other feature is the same, byte for byte
  auto before = fields(schema02(), 4, true);
  n.cmd("filter ratelimit advert 24");
  n.settle();
  auto after = fields(n.fs.files[FORK_CFG_FILE], 4, true);
  for (auto& g : before) {
    if (g.first == 1) continue;
    auto it = after.find(g.first);
    ASSERT_NE(it, after.end()) << "group " << g.first;
    EXPECT_EQ(it->second, g.second) << "group " << g.first;
  }
  auto fa = fields(before.find(1)->second), fb = fields(after.find(1)->second);
  // card 10a-6b: 0x8000 (the pause's forwarding key) is BBN's; this build doesn't keep it
  EXPECT_EQ(fb.count(0x8000), 0u);
  for (uint16_t id : { 1, 3, 5, 6, 7, 0x8001 }) {
    ASSERT_EQ(fa.count(id), fb.count(id)) << id;
    for (auto a = fa.lower_bound(id), b = fb.lower_bound(id); a != fa.upper_bound(id); ++a, ++b) EXPECT_EQ(a->second, b->second) << id;
  }
  EXPECT_EQ(fb.count(4), 6u);
}

TEST(SettingsFiles, NewConditionsComeBackAndOlderBuildsNeverRunTheRuleWider) {
  Node n;
  const char* const rules[] = { "add src=a1b2,c3", "add dst=11", "add peer=22,33445566 type=req", "add srcname=Bob action=forward",
                                "add src=a7 type=req", "add srcname=\"Two Words\" chan=Public throttle=3" };
  std::vector<std::string> typed;
  for (auto r : rules) ASSERT_EQ(n.cmd((std::string("filter ") + r).c_str()).substr(0, 2), "OK") << r;
  for (int i = 0; i < 6; i++) typed.push_back(n.cmd(("filter get " + std::to_string(i)).c_str()));
  n.settle();
  auto f = fields(group(n.fs, 1));
  int i = 0;
  for (auto r = f.lower_bound(4); r != f.upper_bound(4); ++r, ++i) {
    auto rf = fields(r->second);
    const bool old_form = i == 4;   // the one an older build can check
    EXPECT_EQ(rf.count(0x8000), old_form ? 0u : 1u) << i;
    EXPECT_EQ(rf.find(28)->second, Bytes{ (uint8_t)(old_form ? 1 : 0) }) << i;
    // for the others: rssi exactly -32768 dBm, which older builds never match
    EXPECT_EQ(rf.find(30)->second, old_form ? (Bytes{ 0, 0 }) : (Bytes{ 0x00, 0x80 })) << i;
    EXPECT_EQ(rf.find(32)->second[0] != 0, !old_form) << i;
  }
  EXPECT_EQ(i, 6);
  n.start();
  for (int k = 0; k < 6; k++) EXPECT_EQ(n.cmd(("filter get " + std::to_string(k)).c_str()), typed[k]);
}

TEST(SettingsFiles, ADamagedNodeListDropsTheRuleNotItsCondition) {
  Node n;
  ASSERT_EQ(n.cmd("filter add src=a1b2,c3 type=req").substr(0, 2), "OK");
  n.settle();
  Bytes f = n.fs.files[FORK_CFG_FILE];
  // find field 0x8001 (len 10) and give its first entry a length no ID has
  const uint8_t head[] = { 0x01, 0x80, 10, 0, 2, 0xA1, 0xB2 };
  auto at = std::search(f.begin(), f.end(), head, head + sizeof head);
  ASSERT_NE(at, f.end());
  at[4] = 9;
  const size_t len = rd16(&f[6]);
  const uint16_t crc = crc16_ccitt(&f[8], len);
  ASSERT_EQ(rd16(&f[4]), 1);
  f[8 + len] = crc & 0xFF; f[9 + len] = crc >> 8;
  n.fs.files.clear();
  n.fs.files[FORK_CFG_FILE] = f;
  n.start();
  auto other = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ);
  EXPECT_TRUE(n.forwards(other));
  EXPECT_EQ(n.cmd("filter list"), "no rules");
}

// ------------------------------------------------- learned files give way

TEST(LearnedFiles, RoomIsKeptForTheSettings) {
  // 28 KB of 128-byte blocks. 8,208 bytes of names take 70; a 1,584-byte settings
  // file needs 3 x 23 at the peak of a save, with room to grow.
  EXPECT_EQ(learnedBlocksFor(8208), 70u);
  const uint32_t need = 70 + 3 * learnedBlocksFor(1584 + LEARNED_SETTINGS_GROWTH) + LEARNED_MARGIN_BLOCKS;
  EXPECT_TRUE(learnedFits(need, 0, 8208, 0, 1584));
  EXPECT_FALSE(learnedFits(need - 1, 0, 8208, 0, 1584));
  EXPECT_TRUE(learnedFits(need - 70, 70, 8208, 0, 1584));        // over its own old copy
  EXPECT_TRUE(learnedFits(need - 28, 0, 8208, 28, 1584));        // the settings' own blocks are reused by a save
}

// card 10a-6b: only a build whose settings store reports failed saves (fix/settings-damage,
// BBN) makes room this way (design 10a §5.4).
#if FORK_HAS_SAVE_REPORT
TEST(LearnedFiles, NamesAreRemovedWhenTheSettingsCannotBeSaved) {
  Node n;
  n.cmd("filter spam shadow");
  ASSERT_TRUE(n.filter.saveSpamNames(&n.fs));
  n.settle();
  ASSERT_TRUE(n.fs.exists(SPAM_NAMES_FILE));
  n.cmd("filter add type=advert");
  n.fs.fail_write = true;
  for (int i = 0; i < 10; i++) { g_mock_millis += 1000; n.loop(); }
  EXPECT_FALSE(n.fs.exists(SPAM_NAMES_FILE));
  n.fs.fail_write = false;
  for (int i = 0; i < 200; i++) { g_mock_millis += 1000; n.loop(); }
  EXPECT_FALSE(n.store->savePending());
  EXPECT_GE(n.filter.spamNamesNextSaveS(), 3600u);   // and it stays away for a good while
}
#else
// Review F13: on a build without a save report these two checks cannot run. Say so in
// the suite's own count (as skipped) instead of leaving them silently out.
TEST(LearnedFiles, NamesAreRemovedWhenTheSettingsCannotBeSaved) {
  GTEST_SKIP() << "FORK_HAS_SAVE_REPORT is 0: this build's settings store reports no failed saves";
}
TEST(LearnedFiles, EverySettleChecksNoSaveIsPending) {
  GTEST_SKIP() << "FORK_HAS_SAVE_REPORT is 0: savePending() does not exist, so settle() cannot check it";
}
#endif

// Counts the times the name memory's file is written, by watching what is in it.
struct NameWrites {
  Node& n;
  Bytes last;
  int count = 0;
  void look() {
    auto it = n.fs.files.find(SPAM_NAMES_FILE);
    if (it != n.fs.files.end() && it->second != last) { last = it->second; count++; }
  }
};

TEST(LearnedFiles, ASpamLeaseThatKeepsLapsingDoesNotKeepWritingTheNames) {
  Node n; FakeOverlay noc;
  n.filter.setRuleSource(&noc); n.filter.setPolicySource(&noc);
  n.cmd("filter spam feed on");
  NameWrites w{ n, {} };
  mesh::GroupChannel chan;
  memset(&chan, 0, sizeof(chan));
  uint32_t salt = 0;
  bool learned_kept = false;
  // Ten days: the scorer is on for an hour in every hour and a half.
  for (uint32_t minute = 0; minute < 10 * 24 * 60; minute++) {
    noc.mode = minute % 90 < 61 ? SPAM_MODE_SHADOW : SPAM_MODE_OFF;
    g_mock_millis += 60000;
    n.loop();
    auto p = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 60, 1, 3);
    salt++;
    memcpy(&p.payload[3], &salt, 4);
    auto t = makeGroupText(("Name" + std::to_string(salt)).c_str(), "hello there");
    n.filter_f.beforeReceive(&p);
    n.filter_f.onGroupData(&p, PAYLOAD_TYPE_GRP_TXT, chan, t.data, t.len);
    n.filter_f.afterReceive(&p);
    w.look();
    if (n.filter.spamScorer().hasState() && n.filter.spamNamesLoaded()) learned_kept = true;
  }
  EXPECT_LE(w.count, 6);
  EXPECT_GE(w.count, 4);      // but what it learns is still saved, about every two days
  EXPECT_TRUE(learned_kept);
}

// Switched on again when a save is long due: not before there's something new to save.
TEST(LearnedFiles, SwitchingTheScorerOnAgainDoesNotSaveAtOnce) {
  Node n;
  n.cmd("filter spam shadow");
  n.loop();
  NameWrites w{ n, {} };
  n.cmd("filter spam off");
  g_mock_millis += 100u * 3600 * 1000;
  n.loop();
  n.cmd("filter spam shadow");
  mesh::GroupChannel chan;
  memset(&chan, 0, sizeof(chan));
  auto p = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 60, 1, 3);
  auto t = makeGroupText("Alice", "hello there");
  n.loop();
  n.filter_f.onGroupData(&p, PAYLOAD_TYPE_GRP_TXT, chan, t.data, t.len);
  g_mock_millis += 60000;
  n.loop(); w.look();
  EXPECT_EQ(w.count, 0);
  g_mock_millis += SPAM_NAMES_AGAIN_S * 1000u;
  n.loop(); w.look();
  EXPECT_EQ(w.count, 1);
}
