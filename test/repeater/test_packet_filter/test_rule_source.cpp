// test_rule_source.cpp: native tests for FilterRuleSource, the extra rules
// other code supplies at run time. Built with the packet filter suite
// ([env:native_packet_filter]); main() lives in test_packet_filter.cpp.

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "FilterTestHelpers.h"

namespace {

// A source that records every call. `also[i]` is rule i's own answer.
class RecordingSource : public FilterRuleSource {
public:
  std::vector<FilterRule> rules;
  std::vector<bool> also;
  int counts = 0;
  std::vector<int> asked;
  std::vector<const FilterMessage*> msgs;
  std::vector<std::string> senders, texts;
  std::vector<int> applied_idx;
  std::vector<uint8_t> applied_action;
  std::vector<const mesh::Packet*> applied_pkt;

  int count(uint64_t) override { counts++; return (int)rules.size(); }
  FilterRule* at(int index) override { return &rules[index]; }
  bool alsoMatches(int index, PacketHashCache&, const FilterMessage* msg, uint64_t) override {
    asked.push_back(index);
    msgs.push_back(msg);
    senders.push_back(msg && msg->sender ? msg->sender : "<null>");
    texts.push_back(msg && msg->text ? msg->text : "<null>");
    return also[index];
  }
  void applied(int index, const mesh::Packet* packet, uint8_t action, uint64_t) override {
    applied_idx.push_back(index);
    applied_action.push_back(action);
    applied_pkt.push_back(packet);
  }
};

class RuleSourceTest : public FilterTest {
protected:
  RecordingSource src;

  void SetUp() override {
    FilterTest::SetUp();
    filter.setRuleSource(&src);
  }
  void TearDown() override { filter.setRuleSource(nullptr); }

  // Parse a rule with the real `filter add` syntax, then hand it to the source,
  // so source rules are exactly what the owner could have typed.
  void addSourceRule(const char* spec, bool also = true) {
    std::string cmd = std::string("add ") + spec;
    ASSERT_EQ(cli(filter, cmd.c_str()).substr(0, 3), "OK ") << spec;
    src.rules.push_back(*filter.getRule(filter.getNumRules() - 1));
    src.also.push_back(also);
    filter.delRule(filter.getNumRules() - 1);
  }

  uint8_t content(mesh::Packet& pkt, const GroupTextPayload& p) {
    auto chan = channelFromStore(filter, 0);
    return filter.checkContent(&pkt, PAYLOAD_TYPE_GRP_TXT, chan, p.data, p.len, nullptr);
  }
};

}  // namespace

// Card check 1: a manual rule that decides means the source is never asked.
TEST_F(RuleSourceTest, ManualDecisionMeansSourceIsNeverAsked) {
  addSourceRule("type=advert action=forward");
  expectOk(filter, "add type=advert");
  auto adv = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
  EXPECT_EQ(filter.checkPacket(&adv, 0, nullptr), FILTER_ACT_DROP);
  ASSERT_EQ(cli(filter, "replace 0 type=advert action=forward"), "OK - rule 0 replaced");
  EXPECT_EQ(filter.checkPacket(&adv, 0, nullptr), FILTER_ACT_FORWARD);

  filter.clearRules();
  expectOk(filter, "add text=hello");
  auto p = makeGroupText("Alice", "hello");
  auto grp = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, p.len);
  EXPECT_EQ(content(grp, p), FILTER_ACT_DROP);
  EXPECT_EQ(src.counts, 0);
  EXPECT_EQ(src.rules[0].hits, 0u);
}

TEST_F(RuleSourceTest, FilterOffMeansSourceRulesDoNotRun) {
  addSourceRule("");   // matches everything
  ASSERT_EQ(cli(filter, "off"), "OK - filter off");
  auto adv = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
  EXPECT_EQ(filter.checkPacket(&adv, 0, nullptr), FILTER_ACT_ALLOW);
  auto p = makeGroupText("Alice", "hello");
  auto grp = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, p.len);
  EXPECT_EQ(content(grp, p), FILTER_ACT_ALLOW);
  EXPECT_EQ(src.counts, 0);

  ASSERT_EQ(cli(filter, "on"), "OK - filter on");
  EXPECT_EQ(filter.checkPacket(&adv, 0, nullptr), FILTER_ACT_DROP);
}

TEST_F(RuleSourceTest, SourceRuleDecidesAfterTheManualList) {
  expectOk(filter, "add type=txt");   // does not match an advert
  addSourceRule("type=advert");
  auto adv = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
  EXPECT_EQ(filter.checkPacket(&adv, 0, nullptr), FILTER_ACT_DROP);
  EXPECT_EQ(filter.getRule(0)->hits, 0u);
  EXPECT_EQ(src.rules[0].hits, 1u);   // hit counted on the source's own rule
  ASSERT_EQ(src.applied_idx.size(), 1u);
  EXPECT_EQ(src.applied_idx[0], 0);
  EXPECT_EQ(src.applied_action[0], FILTER_ACT_DROP);
  EXPECT_EQ(src.applied_pkt[0], &adv);
  // never shown or saved as the owner's
  EXPECT_EQ(filter.getNumRules(), 1);
  EXPECT_EQ(cli(filter, "list"), "0: drop type=txt");
}

TEST_F(RuleSourceTest, SourceRulesRunWithAnEmptyManualList) {
  addSourceRule("text=spam");
  auto p = makeGroupText("Alice", "buy spam now");
  auto grp = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, p.len);
  EXPECT_EQ(content(grp, p), FILTER_ACT_DROP);
  EXPECT_EQ(src.counts, 1);
}

// Card check 2: the same matcher. The source is asked only once every
// condition the filter knows has matched.
TEST_F(RuleSourceTest, SourceRulesUseTheSameMatcher) {
  addSourceRule("type=advert hops=[2,3]");
  addSourceRule("chan=Public text=^hi");
  auto one_hop = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 10, 1, 1);
  EXPECT_EQ(filter.checkPacket(&one_hop, 0, nullptr), FILTER_ACT_ALLOW);
  EXPECT_TRUE(src.asked.empty());   // rule 0 failed hops; rule 1 is content-only
  auto two_hop = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 10, 1, 2);
  EXPECT_EQ(filter.checkPacket(&two_hop, 0, nullptr), FILTER_ACT_DROP);
  EXPECT_EQ(src.asked, std::vector<int>({0}));

  src.asked.clear();
  auto no = makeGroupText("Alice", "oh hi");
  auto yes = makeGroupText("Alice", "hi all");
  auto grp = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, no.len);
  EXPECT_EQ(content(grp, no), FILTER_ACT_ALLOW);
  EXPECT_TRUE(src.asked.empty());
  EXPECT_EQ(content(grp, yes), FILTER_ACT_DROP);
  EXPECT_EQ(src.asked, std::vector<int>({1}));
  // another channel than the one the rule names
  ASSERT_NE(filter.addChannel("#other", nullptr), nullptr);
  auto other = channelFromStore(filter, 1);
  EXPECT_EQ(filter.checkContent(&grp, PAYLOAD_TYPE_GRP_TXT, other, yes.data, yes.len, nullptr),
            FILTER_ACT_ALLOW);
}

TEST_F(RuleSourceTest, AlsoMatchesFalseFallsThroughAndFirstMatchWins) {
  addSourceRule("type=advert", false);
  addSourceRule("type=advert action=forward");
  addSourceRule("type=advert");
  auto adv = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
  EXPECT_EQ(filter.checkPacket(&adv, 0, nullptr), FILTER_ACT_FORWARD);
  EXPECT_EQ(src.asked, std::vector<int>({0, 1}));   // rule 2 never asked
  EXPECT_EQ(src.rules[0].hits, 0u);
  EXPECT_EQ(src.rules[1].hits, 1u);
  EXPECT_EQ(src.applied_idx, std::vector<int>({1}));
}

// alsoMatches() can read the packet it is asked about, in both passes, through the hash cache.
TEST_F(RuleSourceTest, AlsoMatchesSeesThePacketBeingChecked) {
  struct PacketSource : RecordingSource {
    std::vector<const mesh::Packet*> seen;
    bool alsoMatches(int index, PacketHashCache& h, const FilterMessage* m, uint64_t now) override {
      seen.push_back(&h.packet());
      return RecordingSource::alsoMatches(index, h, m, now);
    }
  } ps;
  filter.setRuleSource(&ps);
  ASSERT_EQ(cli(filter, "add type=txt").substr(0, 3), "OK ");
  ps.rules.push_back(*filter.getRule(0));
  filter.delRule(0);
  ps.also.push_back(false);
  auto pkt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  filter.checkPacket(&pkt, 0, nullptr);
  auto p = makeGroupText("Alice", "hello");
  auto grp = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, p.len);
  content(grp, p);
  EXPECT_EQ(ps.seen, std::vector<const mesh::Packet*>({&pkt, &grp}));
  filter.setRuleSource(&src);
}

TEST_F(RuleSourceTest, AlsoMatchesIsAskedBeforeTheThrottle) {
  addSourceRule("type=advert throttle=60", false);
  auto adv = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
  EXPECT_EQ(filter.checkPacket(&adv, 0, nullptr), FILTER_ACT_ALLOW);
  EXPECT_FALSE(src.rules[0].throttle_seen);   // a "no" leaves the rate state alone
  EXPECT_EQ(src.rules[0].throttle_pass, 0u);

  src.also[0] = true;
  EXPECT_EQ(filter.checkPacket(&adv, 1000, nullptr), FILTER_ACT_ALLOW);   // first match: free pass
  EXPECT_EQ(src.rules[0].throttle_pass, 1u);
  EXPECT_EQ(filter.checkPacket(&adv, 2000, nullptr), FILTER_ACT_DROP);
  EXPECT_EQ(src.applied_idx.size(), 1u);   // a pass is not applied
}

TEST_F(RuleSourceTest, AlsoMatchesIsAskedBeforeTheProbRoll) {
  addSourceRule("type=advert prob=1");
  int dropped = 0;
  for (int i = 0; i < 20; i++) {
    auto adv = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
    adv.payload[0] = (uint8_t)i;   // a different packet hash, so a different roll
    if (filter.checkPacket(&adv, 0, nullptr) == FILTER_ACT_DROP) dropped++;
  }
  EXPECT_EQ(src.asked.size(), 20u);   // asked even when the roll then fails
  EXPECT_LT(dropped, 20);
  EXPECT_EQ(src.rules[0].hits, (uint32_t)dropped);
}

TEST_F(RuleSourceTest, MessageIsNullInThePacketPassAndFilledInTheContentPass) {
  addSourceRule("type=txt,data", false);
  auto p = makeGroupText("Alice", "hello");
  auto grp = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, p.len);
  filter.checkPacket(&grp, 0, nullptr);
  ASSERT_EQ(src.msgs.size(), 1u);
  EXPECT_EQ(src.msgs[0], nullptr);

  auto chan = channelFromStore(filter, 0);
  filter.checkContent(&grp, PAYLOAD_TYPE_GRP_TXT, chan, p.data, p.len, nullptr);
  ASSERT_EQ(src.msgs.size(), 2u);
  ASSERT_NE(src.msgs[1], nullptr);
  EXPECT_EQ(src.senders[1], "Alice");
  EXPECT_EQ(src.texts[1], "hello");

  // group data has no sender or text to give
  uint8_t data[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
  auto dat = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_DATA, sizeof(data));
  filter.checkContent(&dat, PAYLOAD_TYPE_GRP_DATA, chan, data, sizeof(data), nullptr);
  ASSERT_EQ(src.msgs.size(), 3u);
  ASSERT_NE(src.msgs[2], nullptr);
  EXPECT_EQ(src.senders[2], "<null>");
  EXPECT_EQ(src.texts[2], "<null>");
}

// count() opens each evaluation pass exactly once, so a source can reset
// per-pass state there. The stash means the packet hook does not open a second
// pass for a packet the content pass already decided.
TEST_F(RuleSourceTest, CountOpensEachPassOnce) {
  addSourceRule("type=txt action=forward");
  auto p = makeGroupText("Alice", "hello");
  auto grp = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, p.len);
  EXPECT_EQ(content(grp, p), FILTER_ACT_FORWARD);
  EXPECT_EQ(filter.checkPacket(&grp, 0, nullptr), FILTER_ACT_FORWARD);
  EXPECT_EQ(src.counts, 1);
  // the next packet in the same buffer is a new pass
  EXPECT_EQ(filter.checkPacket(&grp, 0, nullptr), FILTER_ACT_FORWARD);
  EXPECT_EQ(src.counts, 2);
}

// A source that keeps per-pass state: rule 0 exempts group A's later rules for
// this pass only. State reset in count() never leaks to the next packet, even
// one at the same address. On the second packet rule 0 doesn't match, so
// nothing but count() can clear the exemption: if the filter didn't open the
// pass with count(), or the source didn't reset there, A's block would stay
// exempt and B's would apply again.
TEST_F(RuleSourceTest, PerPassStateResetInCountDoesNotLeak) {
  struct GroupSource : RecordingSource {
    bool exempt_a = false;
    int count(uint64_t now) override { exempt_a = false; return RecordingSource::count(now); }
    bool alsoMatches(int index, PacketHashCache& h, const FilterMessage* m, uint64_t now) override {
      RecordingSource::alsoMatches(index, h, m, now);
      if (index == 0) { exempt_a = true; return false; }   // exempts, never decides
      if (index == 1) return !exempt_a;                     // group A block
      return true;                                          // group B block
    }
  } gs;
  filter.setRuleSource(&gs);
  expectOk(filter, "add type=advert route=flood");   // rule 0: flood adverts only
  gs.rules.push_back(*filter.getRule(0));
  ASSERT_EQ(cli(filter, "replace 0 type=advert"), "OK - rule 0 replaced");
  for (int i = 0; i < 2; i++) gs.rules.push_back(*filter.getRule(0));   // 1 is A's block, 2 is B's
  gs.also.assign(3, true);
  ASSERT_EQ(cli(filter, "replace 0 type=txt"), "OK - rule 0 replaced");   // an owner rule that doesn't decide
  auto adv = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
  EXPECT_EQ(filter.checkPacket(&adv, 0, nullptr), FILTER_ACT_DROP);   // only B's block applies
  EXPECT_EQ(gs.applied_idx, std::vector<int>({2}));
  EXPECT_EQ(gs.counts, 1);
  // The next packet, in the same buffer, is direct: rule 0 isn't asked, and A applies again.
  adv = makePacket(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_ADVERT);
  EXPECT_EQ(filter.checkPacket(&adv, 0, nullptr), FILTER_ACT_DROP);
  EXPECT_EQ(gs.asked, std::vector<int>({0, 1, 2, 1}));
  EXPECT_EQ(gs.applied_idx, std::vector<int>({2, 1}));
  EXPECT_EQ(gs.counts, 2);
}

TEST_F(RuleSourceTest, RemovingTheSourceStopsItsRules) {
  addSourceRule("type=advert");
  filter.setRuleSource(nullptr);
  auto adv = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
  EXPECT_EQ(filter.checkPacket(&adv, 0, nullptr), FILTER_ACT_ALLOW);
  EXPECT_EQ(src.counts, 0);
}

// mayMatch() is asked before anything the filter checks: a rule it rules out runs none of its
// patterns, isn't asked alsoMatches() and doesn't match. It sees the message alsoMatches() would.
namespace {
struct PreCheckSource : RecordingSource {
  std::vector<bool> may;
  std::vector<int> mayAsked;
  std::vector<const FilterMessage*> mayMsgs;   // only null or not: the message is gone after the pass
  std::vector<std::string> maySenders;
  bool mayMatch(int index, const FilterMessage* msg) override {
    mayAsked.push_back(index);
    mayMsgs.push_back(msg);
    maySenders.push_back(msg && msg->sender ? msg->sender : "<null>");
    return may[index];
  }
};
}  // namespace

TEST_F(RuleSourceTest, MayMatchFalseRulesOutBeforeAnyPatternRuns) {
  PreCheckSource ps;
  filter.setRuleSource(&ps);
  // A pattern that backtracks hard on a long name: the regex budget shows whether it ran.
  ASSERT_EQ(cli(filter, "add type=txt sender=a*a*a*a*a*a*a*a*c").substr(0, 3), "OK ");
  ps.rules.push_back(*filter.getRule(filter.getNumRules() - 1));
  filter.delRule(filter.getNumRules() - 1);
  ps.also.push_back(true);
  ps.may.push_back(false);
  const std::string name(40, 'a');
  auto p = makeGroupText(name.c_str(), "hello");
  auto grp = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, p.len);
  const uint32_t aborts = filter.getBudgetAborts();
  EXPECT_EQ(content(grp, p), FILTER_ACT_ALLOW);
  EXPECT_EQ(ps.mayAsked, std::vector<int>({0}));
  ASSERT_NE(ps.mayMsgs[0], nullptr);
  EXPECT_EQ(ps.maySenders[0], name);
  EXPECT_TRUE(ps.asked.empty());
  EXPECT_EQ(filter.getBudgetAborts(), aborts);
  EXPECT_EQ(ps.rules[0].hits, 0u);
  // Allowed, the same rule runs its pattern as before: it runs out of budget, which fails open
  // (no match), so alsoMatches() still isn't asked.
  ps.may[0] = true;
  auto grp2 = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, p.len);
  EXPECT_EQ(content(grp2, p), FILTER_ACT_ALLOW);
  EXPECT_EQ(ps.mayAsked, std::vector<int>({0, 0}));
  EXPECT_TRUE(ps.asked.empty());
  EXPECT_GT(filter.getBudgetAborts(), aborts);
  filter.setRuleSource(&src);
}

TEST_F(RuleSourceTest, MayMatchIsAskedInThePacketPassWithNoMessage) {
  PreCheckSource ps;
  filter.setRuleSource(&ps);
  expectOk(filter, "add type=advert");
  ps.rules.push_back(*filter.getRule(0));
  filter.delRule(0);
  ps.rules.push_back(ps.rules[0]);
  ps.also = {true, true};
  ps.may = {false, true};
  auto adv = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
  EXPECT_EQ(filter.checkPacket(&adv, 0, nullptr), FILTER_ACT_DROP);
  EXPECT_EQ(ps.mayAsked, std::vector<int>({0, 1}));
  EXPECT_EQ(ps.mayMsgs, std::vector<const FilterMessage*>({nullptr, nullptr}));
  EXPECT_EQ(ps.asked, std::vector<int>({1}));   // rule 0 never reached alsoMatches()
  EXPECT_EQ(ps.applied_idx, std::vector<int>({1}));
  filter.setRuleSource(&src);
}

// A source without mayMatch() is asked exactly as before.
TEST_F(RuleSourceTest, ASourceWithoutMayMatchIsUnchanged) {
  addSourceRule("type=advert");
  auto adv = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
  EXPECT_EQ(filter.checkPacket(&adv, 0, nullptr), FILTER_ACT_DROP);
  EXPECT_EQ(src.asked, std::vector<int>({0}));
}
