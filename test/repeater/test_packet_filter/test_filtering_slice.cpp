// What the filtering slice promises on top of the filter's own tests:
//  - the settings and replies of INVENTORY tables 2b and 2b-R,
//  - a rule saved with an rssi condition (fields 30-32, from a build that could
//    check it) is kept, shown as unsupported, never applied and written back,
//  - the dead-pair switch (field 5) is carried through load and save,
//  - a node with no saved filter settings starts with the Public channel,
//  - the hooks the NOC attaches to are still there.

#include <gtest/gtest.h>
#include <Arduino.h>
#include <map>
#include <string>
#include <vector>
#include "KeyedChannel.h"
#include "FilterTestHelpers.h"
#include "ForkConfig.h"
#include "../test_fork_config/v1_settings_file.h"

typedef std::vector<uint8_t> Bytes;
static const char* const CFG = FORK_CFG_FILE;

// ------------------------------------------------------------------ helpers

static uint16_t rd16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static void put16(Bytes& b, uint16_t v) { b.push_back(v & 0xFF); b.push_back(v >> 8); }

struct Field { uint16_t id; Bytes value; };
static std::vector<Field> fieldsOf(const Bytes& msg) {
  std::vector<Field> out;
  size_t p = 0;
  while (p + 4 <= msg.size()) {
    uint16_t id = rd16(&msg[p]), len = rd16(&msg[p + 2]);
    if (p + 4 + len > msg.size()) break;
    out.push_back({ id, Bytes(msg.begin() + p + 4, msg.begin() + p + 4 + len) });
    p += 4 + len;
  }
  EXPECT_EQ(p, msg.size());
  return out;
}

// The groups of a settings file, each message checked against its CRC.
static std::map<uint16_t, Bytes> groupsOf(const Bytes& f) {
  std::map<uint16_t, Bytes> out;
  size_t p = 4;
  while (p + 6 <= f.size()) {
    uint16_t id = rd16(&f[p]), len = rd16(&f[p + 2]);
    if (p + 6 + len > f.size()) break;
    Bytes msg(f.begin() + p + 4, f.begin() + p + 4 + len);
    EXPECT_EQ(rd16(&f[p + 4 + len]), crc16_ccitt(msg.data(), msg.size()));
    out[id] = msg;
    p += 6 + len;
  }
  EXPECT_EQ(p, f.size());
  return out;
}

static Bytes buildFile(const std::map<uint16_t, Bytes>& groups) {
  Bytes f = { 'F', 'R', 'K', '1' };
  for (auto& g : groups) {
    put16(f, g.first);
    put16(f, (uint16_t)g.second.size());
    f.insert(f.end(), g.second.begin(), g.second.end());
    put16(f, crc16_ccitt(g.second.data(), g.second.size()));
  }
  return f;
}

static Bytes buildMessage(const std::vector<Field>& fields) {
  Bytes m;
  for (auto& f : fields) { put16(m, f.id); put16(m, (uint16_t)f.value.size()); m.insert(m.end(), f.value.begin(), f.value.end()); }
  return m;
}

// A node: the filter registered in the settings store, as the repeater does.
struct Node {
  NativeFS& fs;
  FilterRules filter;
  ForkConfig store;
  explicit Node(NativeFS& f) : fs(f) {
    g_mock_millis = 0;
    store.addFeature(FORK_FIELD_FILTER, filter);
    store.begin(&fs);
  }
  void save() {   // the lazy save
    store.loop(&fs);
    g_mock_millis += LAZY_SAVE_DELAY_MS + 1;
    store.loop(&fs);
  }
};

static std::string run(FilterRules& f, const char* c) { return cli(f, c); }

enum { RSSI_LO_ANY_HI_70 = 1 };

// Rules as an older build saved them: the rssi condition "weaker than -70 dBm".
// The rules are made by this build's CLI, and the condition is set the way the
// older build's `rssi=[*,-70]` set it (flags LO_INC | LO_ANY | HI_INC, hi = -70).
static void setRssiWeakerThan70(FilterRule* r) {
  r->rssi.lo = 0;
  r->rssi.hi = (uint16_t)(int16_t)-70;
  r->rssi.flags = FILTER_IV_LO_INC | FILTER_IV_LO_ANY | FILTER_IV_HI_INC;
}

static Bytes fileWithRssiRules(NativeFS& fs, const std::vector<std::string>& rules) {
  Node a(fs);
  for (auto& r : rules) {
    EXPECT_EQ(run(a.filter, ("add " + r).c_str()).substr(0, 2), "OK") << r;
  }
  for (int i = 0; i < a.filter.getNumRules(); i++) setRssiWeakerThan70(a.filter.getRule(i));
  a.filter.markDirty();
  a.save();
  return fs.files[CFG];
}

static std::vector<Field> ruleFields(const Bytes& file) {
  std::vector<Field> out;
  for (auto& f : fieldsOf(groupsOf(file)[FORK_FIELD_FILTER])) if (f.id == 4) out.push_back(f);
  return out;
}

// ------------------------------------------------------------ 2b and 2b-R

TEST(FilteringSlice, FreshNodeRepliesMatchInventory2bR) {
  NativeFS fs;
  Node n(fs);
  FilterRules& f = n.filter;
  EXPECT_EQ(run(f, ""), "on; rules 0/32; chans 1/32; ratelimit advert 0h; cache 0; limiter 0; aborted 0");
  EXPECT_EQ(run(f, "chan list").substr(0, 9), "0:Public:");
  EXPECT_EQ(run(f, "list"), "no rules");
  EXPECT_EQ(run(f, "pause"), "pause off; 0s left; keys 0/5");
  EXPECT_EQ(run(f, "pause get 0"), "Err - not found");
  EXPECT_EQ(run(f, "spam"), "spam off; threshold 90; scored 0; flagged 0; dropped 0");
  EXPECT_EQ(run(f, "ratelimit"), "ratelimit advert 0h; cache 0");
  EXPECT_EQ(run(f, "get 0"), "Err - not found");
}

TEST(FilteringSlice, DefaultsAndRangesMatchInventory2b) {
  NativeFS fs;
  Node n(fs);
  FilterRules& f = n.filter;
  // P1 filter on by default, switchable
  EXPECT_TRUE(f.isEnabled());
  EXPECT_EQ(run(f, "off"), "OK - filter off");
  EXPECT_EQ(run(f, "on"), "OK - filter on");
  // P2 advert rate limit 0..720
  EXPECT_EQ(run(f, "ratelimit advert 720"), "OK - advert ratelimit 720h");
  EXPECT_EQ(run(f, "ratelimit advert 721"), "Err - range");
  EXPECT_EQ(run(f, "ratelimit advert 0"), "OK - advert ratelimit 0h");
  // P3 pause: refused while the filter is off, an hour long, never saved
  EXPECT_EQ(run(f, "pause on"), "OK - forwarding pause on");
  EXPECT_EQ(run(f, "pause"), "pause on; 3600s left; keys 0/5");
  EXPECT_EQ(run(f, "pause off"), "OK - forwarding pause off");
  run(f, "off");
  EXPECT_EQ(run(f, "pause on"), "Err - enable filter first");
  run(f, "on");
  // P6 channels: names up to 15 characters
  EXPECT_EQ(run(f, "chan add #a1234567890123").substr(0, 2), "OK");
  EXPECT_EQ(run(f, "chan add #a12345678901234"), "Err - name");
  // P7 32 rules
  for (int i = 0; i < 32; i++) ASSERT_EQ(run(f, "add type=txt").substr(0, 2), "OK") << i;
  EXPECT_EQ(run(f, "add type=txt"), "Err - full");
  run(f, "clear");
  // P10-P25 value ranges
  EXPECT_EQ(run(f, "add hops=32767").substr(0, 2), "OK");
  EXPECT_EQ(run(f, "add hops=32768"), "Err - value");
  EXPECT_EQ(run(f, "add len=32768"), "Err - value");
  EXPECT_EQ(run(f, "add snr=8191.75").substr(0, 2), "OK");
  EXPECT_EQ(run(f, "add snr=8192"), "Err - value");
  EXPECT_EQ(run(f, "add hsize=4").substr(0, 2), "OK");
  EXPECT_EQ(run(f, "add hsize=5"), "Err - range");
  EXPECT_EQ(run(f, "add src=01,02,03,04,05,06,07,08").substr(0, 2), "OK");
  EXPECT_EQ(run(f, "add src=01,02,03,04,05,06,07,08,09"), "Err - range");
  // (the inventory says 31 and 63 characters; both builds, before and after, take 29 of plain
  // characters, because the pattern is compiled into a small buffer)
  EXPECT_EQ(run(f, "add sender=11111111111111111111111111111").substr(0, 2), "OK");
  EXPECT_EQ(run(f, "add sender=111111111111111111111111111111"), "Err - value");
  EXPECT_EQ(run(f, "add text=11111111111111111111111111111").substr(0, 2), "OK");
  EXPECT_EQ(run(f, "add text=111111111111111111111111111111"), "Err - value");
  EXPECT_EQ(run(f, "add prob=100").substr(0, 2), "OK");
  EXPECT_EQ(run(f, "add prob=101"), "Err - range");
  EXPECT_EQ(run(f, "add throttle=65535").substr(0, 2), "OK");
  EXPECT_EQ(run(f, "add throttle=65536"), "Err - range");
  // S1 / S2 spam scorer: off, threshold 90, 1..100
  EXPECT_EQ(run(f, "spam threshold 1"), "OK - spam threshold 1");
  EXPECT_EQ(run(f, "spam threshold 100"), "OK - spam threshold 100");
  EXPECT_EQ(run(f, "spam threshold 0"), "Err - range");
  EXPECT_EQ(run(f, "spam threshold 101"), "Err - range");
}

// -------------------------------------------------------- start with Public

TEST(FilteringSlice, NewNodeGetsPublicChannelFromBegin) {
  NativeFS fs;
  Node n(fs);
  EXPECT_EQ(n.filter.getNumChannels(), 1);
  EXPECT_STREQ(n.filter.getChannel(0)->name, "Public");
}

TEST(FilteringSlice, NodeWithAFileThatHasNoFilterGroupStillGetsPublic) {
  // a file from a build that saved other features only
  NativeFS fs;
  fs.files[CFG] = buildFile({ { 5, buildMessage({ { 1, { 1 } } }) } });
  Node n(fs);
  EXPECT_EQ(n.filter.getNumChannels(), 1);
  EXPECT_STREQ(n.filter.getChannel(0)->name, "Public");
  EXPECT_EQ(n.filter.getNumRules(), 0);
}

// ---------------------------------------------------------------- rssi rules

struct RssiCase { const char* name; const char* rule; };
static const RssiCase kRssiCases[] = {
  { "drop",     "action=drop type=txt" },
  { "forward",  "action=forward type=txt" },
  { "throttle", "action=drop type=txt throttle=2" },
};

TEST(FilteringSlice, RssiRuleIsKeptShownAndNeverApplied) {
  for (auto& c : kRssiCases) {
    SCOPED_TRACE(c.name);
    NativeFS fs0;
    Bytes file = fileWithRssiRules(fs0, { c.rule });
    NativeFS fs;
    fs.files[CFG] = file;
    Node n(fs);
    FilterRules& f = n.filter;
    ASSERT_EQ(f.getNumRules(), 1);
    EXPECT_EQ(f.getRule(0)->rssi.flags, FILTER_IV_LO_INC | FILTER_IV_LO_ANY | FILTER_IV_HI_INC);
    EXPECT_EQ((int16_t)f.getRule(0)->rssi.hi, -70);
    std::string shown = run(f, "get 0");
    EXPECT_NE(shown.find(" rssi=[*,-70]"), std::string::npos) << shown;
    EXPECT_EQ(shown.find(" unsupported"), shown.find(" ") ) << shown;   // straight after drop / forward
    EXPECT_NE(run(f, "list").find("unsupported"), std::string::npos);
    // never applied: the packet is not dropped, not throttled, not let through early
    auto pkt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);   // "txt" names group text
    for (int i = 0; i < 6; i++) EXPECT_EQ(f.checkPacket(&pkt, 1000 + i, nullptr), FILTER_ACT_ALLOW);
    EXPECT_EQ(f.getRule(0)->hits, 0u);
    // a forward rule with an rssi condition never shields from a later drop
    ASSERT_EQ(run(f, "add type=txt").substr(0, 2), "OK");
    EXPECT_EQ(f.checkPacket(&pkt, 2000, nullptr), FILTER_ACT_DROP);
  }
}

TEST(FilteringSlice, RssiContentRuleIsNeverApplied) {
  NativeFS fs0;
  Bytes file = fileWithRssiRules(fs0, { "action=drop text=hello" });
  NativeFS fs;
  fs.files[CFG] = file;
  Node n(fs);
  auto payload = makeGroupText("Alice", "hello");
  auto grp = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, payload.len);
  auto chan = channelFromStore(n.filter, 0);
  EXPECT_EQ(n.filter.checkContent(&grp, PAYLOAD_TYPE_GRP_TXT, chan, payload.data, payload.len, nullptr),
            FILTER_ACT_ALLOW);
  EXPECT_EQ(n.filter.getRule(0)->hits, 0u);
  // the same rule without the condition does drop, so the test can tell
  run(n.filter, "add action=drop text=hello");
  EXPECT_EQ(n.filter.checkContent(&grp, PAYLOAD_TYPE_GRP_TXT, chan, payload.data, payload.len, nullptr),
            FILTER_ACT_DROP);
}

TEST(FilteringSlice, RssiRuleIsWrittenBackUnchanged) {
  NativeFS fs0;
  Bytes file = fileWithRssiRules(fs0, { "action=drop type=txt", "action=forward type=req", "action=drop type=ack throttle=2", "type=advert" });
  auto before = ruleFields(file);
  ASSERT_EQ(before.size(), 4u);
  NativeFS fs;
  fs.files[CFG] = file;
  Node n(fs);
  ASSERT_EQ(n.filter.getNumRules(), 4);
  // change something else, and save
  EXPECT_EQ(run(n.filter, "ratelimit advert 5"), "OK - advert ratelimit 5h");
  n.save();
  Bytes after = fs.files[CFG];
  ASSERT_NE(after, file);
  auto now = ruleFields(after);
  ASSERT_EQ(now.size(), before.size());
  for (size_t i = 0; i < now.size(); i++) EXPECT_EQ(now[i].value, before[i].value) << "rule " << i;
  // and the rssi fields are in the rule bytes: 30, 31, 32
  bool saw30 = false, saw31 = false, saw32 = false;
  for (auto& f : fieldsOf(now[0].value)) { saw30 |= f.id == 30; saw31 |= f.id == 31; saw32 |= f.id == 32; }
  EXPECT_TRUE(saw30 && saw31 && saw32);
  // a second node loading the saved file sees the same rules
  NativeFS fs3;
  fs3.files[CFG] = after;
  Node again(fs3);
  ASSERT_EQ(again.filter.getNumRules(), 4);
  EXPECT_EQ(again.filter.getRule(2)->rssi.flags, FILTER_IV_LO_INC | FILTER_IV_LO_ANY | FILTER_IV_HI_INC);
}

TEST(FilteringSlice, RssiRuleSurvivesEnableDisableMoveAndOtherEdits) {
  NativeFS fs0;
  Bytes file = fileWithRssiRules(fs0, { "action=drop type=txt" });
  NativeFS fs;
  fs.files[CFG] = file;
  Node n(fs);
  FilterRules& f = n.filter;
  EXPECT_EQ(run(f, "add type=req").substr(0, 2), "OK");
  run(f, "move 0 1");
  EXPECT_EQ(f.getRule(1)->rssi.flags, FILTER_IV_LO_INC | FILTER_IV_LO_ANY | FILTER_IV_HI_INC);
  run(f, "disable 1");
  run(f, "enable 1");
  EXPECT_TRUE(f.getRule(1)->enabled);
  EXPECT_EQ(f.getRule(1)->rssi.flags, FILTER_IV_LO_INC | FILTER_IV_LO_ANY | FILTER_IV_HI_INC);
  run(f, "insert 0 type=ack");
  EXPECT_EQ(f.getRule(2)->rssi.flags, FILTER_IV_LO_INC | FILTER_IV_LO_ANY | FILTER_IV_HI_INC);
  run(f, "del 0");
  EXPECT_EQ(f.getRule(1)->rssi.flags, FILTER_IV_LO_INC | FILTER_IV_LO_ANY | FILTER_IV_HI_INC);
}

TEST(FilteringSlice, NewRssiRulesAreRefused) {
  NativeFS fs;
  Node n(fs);
  FilterRules& f = n.filter;
  const char* const msg = "Err - rssi is not supported in this build";
  EXPECT_EQ(run(f, "add rssi=-50"), msg);
  EXPECT_EQ(run(f, "add type=txt rssi=[*,-70]"), msg);
  EXPECT_EQ(run(f, "add rssi=(-80,0)"), msg);
  EXPECT_EQ(run(f, "add rssi=junk"), msg);
  EXPECT_EQ(f.getNumRules(), 0);
  ASSERT_EQ(run(f, "add type=txt").substr(0, 2), "OK");
  EXPECT_EQ(run(f, "insert 0 rssi=-50"), msg);
  EXPECT_EQ(run(f, "replace 0 rssi=-50"), msg);
  EXPECT_EQ(f.getNumRules(), 1);
  EXPECT_EQ(f.getRule(0)->rssi.flags, 0);
}

TEST(FilteringSlice, RuleWithBadRssiIntervalIsRejectedLikeBefore) {
  // an inverted interval was never writable; the file is damaged, as it was
  NativeFS fs0;
  Bytes file = fileWithRssiRules(fs0, { "action=drop type=txt" });
  auto g = groupsOf(file);
  auto top = fieldsOf(g[FORK_FIELD_FILTER]);
  for (auto& t : top) {
    if (t.id != 4) continue;
    auto inner = fieldsOf(t.value);
    for (auto& i : inner) {
      if (i.id == 30) i.value = { 0x10, 0x00 };   // lo = 16
      if (i.id == 31) i.value = { 0x05, 0x00 };   // hi = 5
      if (i.id == 32) i.value = { FILTER_IV_SET };   // both ends exclusive, lo > hi
    }
    t.value = buildMessage(inner);
  }
  g[FORK_FIELD_FILTER] = buildMessage(top);
  NativeFS fs;
  fs.files[CFG] = buildFile(g);
  Node n(fs);
  EXPECT_EQ(n.filter.getNumRules(), 0);   // dropping rules is not what this build does with a rule it cannot read
}

// ----------------------------------------------------------- field 5 (dead pair)

static Bytes fileWithDeadPair(NativeFS& fs, uint8_t value) {
  Node a(fs);
  run(a.filter, "add type=txt");
  a.save();
  auto g = groupsOf(fs.files[CFG]);
  auto top = fieldsOf(g[FORK_FIELD_FILTER]);
  bool had5 = false;
  for (auto& t : top) if (t.id == 5) { t.value = { value }; had5 = true; }
  EXPECT_TRUE(had5) << "field 5 is always written";
  g[FORK_FIELD_FILTER] = buildMessage(top);
  return buildFile(g);
}

static int field5Of(const Bytes& file, bool* present = nullptr) {
  auto g = groupsOf(file);
  for (auto& t : fieldsOf(g[FORK_FIELD_FILTER])) if (t.id == 5) { if (present) *present = true; return t.value.at(0); }
  if (present) *present = false;
  return -1;
}

TEST(FilteringSlice, DeadPairSwitchHasNoEffectButIsCarriedThroughSave) {
  for (uint8_t v : { 0, 1 }) {
    SCOPED_TRACE((int)v);
    NativeFS fs0;
    Bytes file = fileWithDeadPair(fs0, v);
    NativeFS fs;
    fs.files[CFG] = file;
    Node n(fs);
    EXPECT_EQ(n.filter.getNumRules(), 1);
    // no effect: the replies are those of a node without it, and the command is gone
    EXPECT_EQ(run(n.filter, "deadpair"), "Err - usage");
    EXPECT_EQ(run(n.filter, "").substr(0, 3), "on;");
    // a save for another reason writes the switch back as it was
    EXPECT_EQ(run(n.filter, "ratelimit advert 3"), "OK - advert ratelimit 3h");
    n.save();
    EXPECT_EQ(field5Of(fs.files[CFG]), (int)v);
    // and again after a second load and save
    NativeFS fs2;
    fs2.files[CFG] = fs.files[CFG];
    Node m(fs2);
    run(m.filter, "ratelimit advert 4");
    m.save();
    EXPECT_EQ(field5Of(fs2.files[CFG]), (int)v);
  }
}

TEST(FilteringSlice, DeadPairSwitchWithBadValueRejectsTheGroupAsBefore) {
  NativeFS fs0;
  Bytes file = fileWithDeadPair(fs0, 2);
  NativeFS fs;
  fs.files[CFG] = file;
  Node n(fs);
  EXPECT_EQ(n.filter.getNumRules(), 0);   // group reset to defaults, as in schema-01
}

TEST(FilteringSlice, FreshNodeWritesDeadPairSwitchOff) {
  NativeFS fs;
  Node n(fs);
  run(n.filter, "add type=txt");
  n.save();
  EXPECT_EQ(field5Of(fs.files[CFG]), 0);
}

// ------------------------------------------------------ files from v1.0.0

TEST(FilteringSlice, FilterGroupSavedByV1LoadsAndIsWrittenBackIntact) {
  Bytes v1(kV1SettingsFile, kV1SettingsFile + sizeof(kV1SettingsFile));
  NativeFS fs;
  fs.files[CFG] = v1;
  Node n(fs);
  EXPECT_EQ(n.filter.getNumRules(), 1);
  EXPECT_STREQ(n.filter.getRule(0)->sender, "alice");
  EXPECT_STREQ(n.filter.getRule(0)->text, "hello.*");
  auto before = groupsOf(v1)[FORK_FIELD_FILTER];
  n.save();
  EXPECT_EQ(fs.files[CFG], v1);          // loading alone never rewrites the file
  // a real change keeps every other field of the filter group, and the groups of the other features
  EXPECT_EQ(run(n.filter, "disable 0"), "OK - rule 0 disabled");
  n.save();
  auto after = groupsOf(fs.files[CFG]);
  auto old = groupsOf(v1);
  for (auto& g : old) if (g.first != FORK_FIELD_FILTER) EXPECT_EQ(after[g.first], g.second) << "group " << g.first;
  auto fa = fieldsOf(after[FORK_FIELD_FILTER]);
  auto fb = fieldsOf(before);
  ASSERT_EQ(fa.size(), fb.size());
  int differing = 0;
  for (size_t i = 0; i < fa.size(); i++) {
    if (fa[i].id != fb[i].id) { ADD_FAILURE() << "field order " << i; continue; }
    if (fa[i].value != fb[i].value) differing++;
  }
  EXPECT_EQ(differing, 1);   // the one rule, now disabled
}

// -------------------------------------------------- pause exceptions persist

TEST(FilteringSlice, PauseKeysAreSavedAndPauseItselfIsNot) {
  NativeFS fs;
  {
    Node n(fs);
    EXPECT_EQ(run(n.filter, ("pause add " + std::string(64, '1')).c_str()), "OK");
    EXPECT_EQ(run(n.filter, ("pause add " + std::string(64, '2')).c_str()), "OK");
    EXPECT_EQ(run(n.filter, "pause on"), "OK - forwarding pause on");
    n.save();
  }
  auto fields = fieldsOf(groupsOf(fs.files[CFG])[FORK_FIELD_FILTER]);
  int keys = 0;
  for (auto& f : fields) if (f.id == 0x8000) { keys++; EXPECT_EQ(f.value.size(), 32u); }
  EXPECT_EQ(keys, 2);
  Node again(fs);
  EXPECT_EQ(run(again.filter, "pause"), "pause off; 0s left; keys 2/5");
  EXPECT_EQ(run(again.filter, "pause get 1"), std::string(64, '2'));
}

// ------------------------------------------- the unsupported mark and count

TEST(FilteringSlice, UnsupportedMarkSurvivesALongRuleBeingCutShort) {
  NativeFS fs;
  Node n(fs);
  FilterRules& f = n.filter;
  ASSERT_EQ(run(f, "add action=forward type=txt,req,ack,advert route=flood hops=[1,9] len=[10,200] "
                   "snr=[-10,5.5] sender=aaaaaaaaaaaaaaaaaaaaaaa text=bbbbbbbbbbbbbbbbbbbbbbbbbbbbb prob=50 throttle=3")
                .substr(0, 2), "OK");
  strcpy(f.getRule(0)->regions, "TestNorth,TestSouth");   // too long to type in one command
  f.getRule(0)->ext = FILTER_EXT_SRC;
  f.getRule(0)->peer_n = 4;
  for (int i = 0; i < 4; i++) f.getRule(0)->peer[i][0] = 1;
  setRssiWeakerThan70(f.getRule(0));
  std::string get = run(f, "get 0"), list = run(f, "list");
  EXPECT_NE(get.find(".."), std::string::npos) << "the rule was meant to be too long: " << get;
  EXPECT_EQ(get.substr(0, 20), "forward unsupported ") << get;
  EXPECT_EQ(list.substr(0, 23), "0: forward unsupported ") << list;
  // a disabled rule: the mark still follows the action
  run(f, "disable 0");
  EXPECT_EQ(run(f, "get 0").substr(0, 29), "disabled forward unsupported ");
  // a rule with nothing to cut and no rssi condition has no mark
  run(f, "clear");
  run(f, "add type=txt");
  EXPECT_EQ(run(f, "get 0").find("unsupported"), std::string::npos);
}

TEST(FilteringSlice, StatusCountsUnsupportedRulesOnlyWhenThereAreSome) {
  NativeFS fs;
  Node n(fs);
  FilterRules& f = n.filter;
  const std::string fresh = "on; rules 0/32; chans 1/32; ratelimit advert 0h; cache 0; limiter 0; aborted 0";
  EXPECT_EQ(run(f, ""), fresh);
  run(f, "add type=txt");
  EXPECT_EQ(run(f, "").find("unsupported"), std::string::npos);
  setRssiWeakerThan70(f.getRule(0));
  EXPECT_EQ(run(f, ""), "on; rules 1/32; chans 1/32; ratelimit advert 0h; cache 0; limiter 0; aborted 0; 1 unsupported");
  // the longest it gets: everything full, off, 720 h, and every rule unsupported
  run(f, "clear");
  for (int i = 0; i < 31; i++) run(f, ("chan add #c" + std::to_string(i)).c_str());
  for (int i = 0; i < 32; i++) { ASSERT_EQ(run(f, "add type=txt").substr(0, 2), "OK"); setRssiWeakerThan70(f.getRule(i)); }
  run(f, "ratelimit advert 720");
  run(f, "off");
  std::string longest = run(f, "");   // cli() fails the test if the reply overran CLI_REPLY_MAX
  EXPECT_EQ(longest.substr(0, 34), "off; rules 32/32; chans 32/32; rat");
  EXPECT_EQ(longest.substr(longest.size() - 16), "; 32 unsupported");
  EXPECT_LT(longest.size(), (size_t)CLI_REPLY_MAX - 20);   // room left for the counters at their largest
}

// -------------------------------------------------------- hooks for the NOC

namespace {
// One rule from a source. Its own conditions always fit unless a test says otherwise.
struct TestSource : FilterRuleSource {
  FilterRule rule;
  int drops = 0;
  int counted = 0;     // passes started
  int asked = 0;       // alsoMatches() calls
  int rules = 1;
  const mesh::Packet* packet = nullptr;
  const FilterMessage* message = nullptr;
  TestSource() { memset(&rule, 0, sizeof(rule)); rule.enabled = true; rule.action = FILTER_ACT_DROP; }
  int count(uint64_t) override { counted++; return rules; }
  FilterRule* at(int) override { return &rule; }
  virtual bool own(const FilterMessage*) { return true; }
  bool alsoMatches(int, PacketHashCache& hash, const FilterMessage* msg, uint64_t) override {
    asked++;
    packet = &hash.packet();
    message = msg;
    return own(msg);
  }
  void applied(int, const mesh::Packet*, uint8_t action, uint64_t) override { if (action == FILTER_ACT_DROP) drops++; }
};
}

TEST(FilteringSlice, HooksTheNocAttachesToAreAvailable) {
  NativeFS fs;
  Node n(fs);
  FilterRules& f = n.filter;
  auto pkt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_DATA);
  f.allowAuthenticatedManagementForward(&pkt);
  f.clearAuthenticatedForwardingSource();
  (void)f.isUnfamiliarName("Nobody", 0);   // callable
  TestSource source;
  f.setRuleSource(&source);
  auto txt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG);
  EXPECT_EQ(f.checkPacket(&txt, 1000, nullptr), FILTER_ACT_DROP);   // a source rule decides
  EXPECT_EQ(source.drops, 1);                                       // and is told
}

// ------------------------------------------------ the rule source (2.3)

TEST(FilteringSlice, AManualRuleThatDecidesMeansNoSourceRuleIsAsked) {
  NativeFS fs;
  Node n(fs);
  FilterRules& f = n.filter;
  while (f.getNumChannels()) f.delChannel(0);
  ASSERT_EQ(run(f, "chan add #near").substr(0, 2), "OK");
  mesh::GroupChannel near{};
  deriveChannelKey("#near", near.secret, near.hash);
  TestSource source;
  f.setRuleSource(&source);
  const auto body = makeGroupText("Alice", "hello");
  for (const char* action : {"drop", "forward"}) {
    run(f, "clear");
    ASSERT_EQ(run(f, (std::string("add action=") + action + " type=msg,txt").c_str()).substr(0, 2), "OK");
    const uint8_t expected = action[0] == 'd' ? FILTER_ACT_DROP : FILTER_ACT_FORWARD;
    source.counted = source.asked = 0;
    auto txt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG);
    EXPECT_EQ(f.checkPacket(&txt, 1000, nullptr), expected) << action;
    auto grp = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
    EXPECT_EQ(f.checkContent(&grp, PAYLOAD_TYPE_GRP_TXT, near, body.data, body.len, nullptr), expected) << action;
    f.clearContentVerdict();
    EXPECT_EQ(source.counted, 0) << action;
    EXPECT_EQ(source.asked, 0) << action;
  }
  // A manual rule that doesn't fit leaves the packet to the source, which is asked once a pass.
  run(f, "clear");
  ASSERT_EQ(run(f, "add action=drop type=req").substr(0, 2), "OK");
  auto txt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG);
  EXPECT_EQ(f.checkPacket(&txt, 1000, nullptr), FILTER_ACT_DROP);
  EXPECT_EQ(source.counted, 1);
  EXPECT_EQ(source.asked, 1);
  EXPECT_EQ(source.message, nullptr);   // the packet pass has no message
  auto grp = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  source.rule.type_mask = FILTER_TYPE_GRP_TXT;
  EXPECT_EQ(f.checkContent(&grp, PAYLOAD_TYPE_GRP_TXT, near, body.data, body.len, nullptr), FILTER_ACT_DROP);
  EXPECT_EQ(source.counted, 2);
  EXPECT_EQ(source.asked, 2);
  EXPECT_NE(source.message, nullptr);
  EXPECT_FALSE(f.droppedForOverlayOnly());   // a stored channel
}

TEST(FilteringSlice, WithTheFilterOffSourceRulesDoNotRun) {
  NativeFS fs;
  Node n(fs);
  FilterRules& f = n.filter;
  TestSource source;
  f.setRuleSource(&source);
  run(f, "off");
  auto txt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG);
  EXPECT_EQ(f.checkPacket(&txt, 1000, nullptr), FILTER_ACT_ALLOW);
  mesh::GroupChannel channel{};
  const auto body = makeGroupText("Alice", "hello");
  auto grp = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  EXPECT_EQ(f.checkContent(&grp, PAYLOAD_TYPE_GRP_TXT, channel, body.data, body.len, nullptr), FILTER_ACT_ALLOW);
  EXPECT_EQ(source.counted, 0);
  EXPECT_EQ(source.asked, 0);
  run(f, "on");
  EXPECT_EQ(f.checkPacket(&txt, 1000, nullptr), FILTER_ACT_DROP);
}

TEST(FilteringSlice, TheSourceIsAskedBeforeTheThrottleAndFirstMatchWins) {
  NativeFS fs;
  Node n(fs);
  FilterRules& f = n.filter;
  struct Two : TestSource {
    FilterRule second;
    int secondAsked = 0;
    bool firstFits = true;
    Two() { second = rule; rules = 2; }
    FilterRule* at(int i) override { return i ? &second : &rule; }
    bool alsoMatches(int i, PacketHashCache& hash, const FilterMessage* msg, uint64_t now) override {
      if (i) { secondAsked++; return true; }
      return TestSource::alsoMatches(i, hash, msg, now) && firstFits;
    }
  } source;
  source.rule.throttle = 60;   // the first match is a free pass, then one a minute
  f.setRuleSource(&source);
  auto txt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG);
  EXPECT_EQ(f.checkPacket(&txt, 1000, nullptr), FILTER_ACT_DROP);   // the free pass, after the source
  EXPECT_EQ(source.asked, 1);                                       // said yes, leaves it to the second
  EXPECT_EQ(source.rule.throttle_pass, 1u);
  EXPECT_EQ(source.secondAsked, 1);
  source.firstFits = false;                                         // the source says no:
  EXPECT_EQ(f.checkPacket(&txt, 2000, nullptr), FILTER_ACT_DROP);   // the throttle never hears of it
  EXPECT_EQ(source.rule.throttle_pass, 1u);
  EXPECT_EQ(source.secondAsked, 2);
  source.firstFits = true;                                          // within its minute: it decides,
  EXPECT_EQ(f.checkPacket(&txt, 3000, nullptr), FILTER_ACT_DROP);   // and first match wins
  EXPECT_EQ(source.rule.hits, 1u);
  EXPECT_EQ(source.second.hits, 2u);
  EXPECT_EQ(source.secondAsked, 2);
  EXPECT_EQ(source.drops, 3);
}

// ---------------------- a source rule on a channel the owner hasn't stored

namespace {
// One rule on #far, whose key only the source has. It says which channel itself.
struct FarSource : TestSource {
  mesh::GroupChannel far{};
  bool offered = true;
  bool storedOnly = false;
  const FilterRules* filter = nullptr;
  FarSource() {
    deriveChannelKey("#far", far.secret, far.hash);
    rule.type_mask = FILTER_TYPE_GRP_TXT;
  }
  bool own(const FilterMessage* msg) override {
    if (!msg || memcmp(msg->channel->secret, far.secret, sizeof(far.secret)) != 0) return false;
    return !storedOnly || filter->storesChannel(*msg->channel);
  }
  bool extraKey(int, uint8_t tag, mesh::GroupChannel& channel) const override {
    if (!offered || tag != far.hash[0]) return false;
    channel = far;
    return true;
  }
};

mesh::Packet onAir(const mesh::GroupChannel& channel, const char* sender, const char* text) {
  auto packet = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 0, 1, 2);
  const auto body = makeGroupText(sender, text);
  packet.payload[0] = channel.hash[0];
  packet.payload_len = 1 + mesh::Utils::encryptThenMAC(channel.secret, &packet.payload[1], body.data, body.len);
  return packet;
}
}

TEST(FilteringSlice, ASourceRuleReadsAChannelTheOwnerHasNotStored) {
  NativeFS fs;
  Node n(fs);
  FilterRules& f = n.filter;
  FarSource overlay;
  overlay.filter = &f;
  strcpy(overlay.rule.sender, "^Spam");
  f.setRuleSource(&overlay);
  auto spam = onAir(overlay.far, "Spammer", "hello");
  auto other = onAir(overlay.far, "Alice", "hello");
  EXPECT_EQ(f.checkPacket(&spam, 1000, nullptr), FILTER_ACT_DROP);
  EXPECT_EQ(f.checkPacket(&other, 1000, nullptr), FILTER_ACT_ALLOW);
  EXPECT_EQ(overlay.drops, 1);

  // Core is never offered the key: nothing else gets to see the message.
  mesh::GroupChannel found[4];
  EXPECT_EQ(f.searchChannelsByHash(overlay.far.hash, found, 4), 0);

  auto forged = spam;                      // the tag is right, the key isn't
  forged.payload[1] ^= 1;
  EXPECT_EQ(f.checkPacket(&forged, 1000, nullptr), FILTER_ACT_ALLOW);
  auto direct = spam;                      // core reads floods only, so this does too
  direct.header = (direct.header & ~PH_ROUTE_MASK) | ROUTE_TYPE_DIRECT;
  EXPECT_EQ(f.checkPacket(&direct, 1000, nullptr), FILTER_ACT_ALLOW);
  for (uint16_t len = 0; len < 20; len++) {   // cut short: nothing to read
    auto cut = spam;
    cut.payload_len = len;
    EXPECT_EQ(f.checkPacket(&cut, 1000, nullptr), FILTER_ACT_ALLOW) << len;
  }
  overlay.offered = false;
  EXPECT_EQ(f.checkPacket(&spam, 1000, nullptr), FILTER_ACT_ALLOW);
  overlay.offered = true;
  f.setEnabled(false);
  EXPECT_EQ(f.checkPacket(&spam, 1000, nullptr), FILTER_ACT_ALLOW);
}

TEST(FilteringSlice, TheOwnersRulesAndScorerDoNotSeeAChannelReadForTheSource) {
  // The same traffic with and without the source's key gives the owner the same results.
  std::string stats[2], rules[2];
  for (int with = 0; with < 2; with++) {
    NativeFS fs;
    Node n(fs);
    FilterRules& f = n.filter;
    f.setSpamMode(2);
    ASSERT_EQ(run(f, "add action=drop text=hello").substr(0, 2), "OK");
    ASSERT_EQ(run(f, "add action=drop sender=^Bob").substr(0, 2), "OK");
    ASSERT_EQ(run(f, "add action=drop type=txt hops=5").substr(0, 2), "OK");
    FarSource overlay;
    overlay.filter = &f;
    overlay.offered = with != 0;
    strcpy(overlay.rule.sender, "^Nobody");
    f.setRuleSource(&overlay);
    for (int i = 0; i < 40; i++) {
      g_mock_millis += 1000;
      auto packet = onAir(overlay.far, i % 2 ? "Bob" : "Alice", "hello hello hello");
      EXPECT_EQ(f.checkPacket(&packet, millis(), nullptr, 100), FILTER_ACT_ALLOW);
    }
    EXPECT_EQ(f.getSpamScored(), 0u);
    stats[with] = run(f, "stats") + run(f, "spam") + run(f, "");
    for (int i = 0; i < 3; i++) rules[with] += run(f, ("get " + std::to_string(i)).c_str());
    EXPECT_EQ(f.getAirSavedMs(), 0u);
    EXPECT_EQ(f.getAirEvaluatedMs(), 4000u);
  }
  EXPECT_EQ(stats[0], stats[1]);
  EXPECT_EQ(rules[0], rules[1]);
}

TEST(FilteringSlice, AnOwnersPacketRuleComesBeforeASourceRuleOnAnUnstoredChannel) {
  NativeFS fs;
  Node n(fs);
  FilterRules& f = n.filter;
  FarSource overlay;
  overlay.filter = &f;
  f.setRuleSource(&overlay);
  auto packet = onAir(overlay.far, "Alice", "hello");
  ASSERT_EQ(run(f, "add action=forward type=txt").substr(0, 2), "OK");
  EXPECT_EQ(f.checkPacket(&packet, 1000, nullptr), FILTER_ACT_FORWARD);
  EXPECT_EQ(overlay.drops, 0);
  run(f, "clear");
  EXPECT_EQ(f.checkPacket(&packet, 1000, nullptr), FILTER_ACT_DROP);
}

// -------------------------------------------- conditions only a source knows

TEST(FilteringSlice, ASourceCanLeaveAPacketAloneAfterEverythingElseFits) {
  NativeFS fs;
  Node n(fs);
  FilterRules& f = n.filter;
  struct Picky : TestSource {
    bool leave = true;
    bool own(const FilterMessage*) override { return !leave; }
  } overlay;
  overlay.rule.type_mask = FILTER_TYPE_REQ;
  f.setRuleSource(&overlay);
  auto request = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ), text = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG);
  EXPECT_EQ(f.checkPacket(&text, 1000, nullptr, 50), FILTER_ACT_ALLOW);
  EXPECT_EQ(overlay.asked, 0);                      // another condition had already failed
  EXPECT_EQ(f.checkPacket(&request, 1000, nullptr, 50), FILTER_ACT_ALLOW);
  EXPECT_EQ(overlay.asked, 1);
  EXPECT_EQ(overlay.packet, &request);
  EXPECT_EQ(overlay.rule.hits, 0u);                 // nothing counted or billed
  EXPECT_EQ(overlay.drops, 0);
  EXPECT_EQ(f.getAirSavedMs(), 0u);
  overlay.leave = false;
  EXPECT_EQ(f.checkPacket(&request, 1000, nullptr, 50), FILTER_ACT_DROP);
  EXPECT_EQ(overlay.rule.hits, 1u);
  // The owner's own rules are never put to the source.
  ASSERT_EQ(run(f, "add action=drop type=req").substr(0, 2), "OK");
  overlay.leave = true;
  overlay.asked = 0;
  EXPECT_EQ(f.checkPacket(&request, 1000, nullptr), FILTER_ACT_DROP);
  EXPECT_EQ(overlay.asked, 0);
}

TEST(FilteringSlice, SaysWhichStoredChannelsCoreWasNotOffered) {
  NativeFS fs;
  Node n(fs);
  FilterRules& f = n.filter;
  while (f.getNumChannels()) f.delChannel(0);
  mesh::GroupChannel first{}, found[4];
  deriveChannelKey("#y", first.secret, first.hash);
  f.addChannel("#y", nullptr);
  for (int i = 0; f.getNumChannels() < 6; i++) {      // six channels with one tag
    mesh::GroupChannel other{};
    const std::string name = "#y" + std::to_string(i);
    deriveChannelKey(name.c_str(), other.secret, other.hash);
    if (other.hash[0] == first.hash[0]) ASSERT_NE(f.addChannel(name.c_str(), nullptr), nullptr);
  }
  EXPECT_EQ(f.firstUntriedChannel(), 0);
  EXPECT_EQ(f.searchChannelsByHash(first.hash, found, 4), 4);
  EXPECT_EQ(f.firstUntriedChannel(), 4);
  EXPECT_EQ(f.searchChannelsByHash(first.hash, found, 3), 3);   // another feature took a place
  EXPECT_EQ(f.firstUntriedChannel(), 3);
  EXPECT_EQ(f.searchChannelsByHash(first.hash, found, 0), 0);
  EXPECT_EQ(f.firstUntriedChannel(), 0);
  const uint8_t other = first.hash[0] + 1;
  EXPECT_EQ(f.searchChannelsByHash(&other, found, 4), 0);
  EXPECT_EQ(f.firstUntriedChannel(), 6);                         // all of them were looked at
  f.clearUntriedChannel();                                       // the next packet
  EXPECT_EQ(f.firstUntriedChannel(), 0);
}

// Another feature, such as the bot, can have core read a channel the owner hasn't stored.
TEST(FilteringSlice, OnlyASourceDropOnAnUnstoredChannelIsLeftForOtherFeatures) {
  NativeFS fs;
  Node n(fs);
  FilterRules& f = n.filter;
  FarSource overlay;
  overlay.filter = &f;
  f.setRuleSource(&overlay);
  auto packet = onAir(overlay.far, "Alice", "hello");
  const auto body = makeGroupText("Alice", "hello");
  const auto check = [&] { return f.checkContent(&packet, PAYLOAD_TYPE_GRP_TXT, overlay.far, body.data, body.len, nullptr); };

  EXPECT_FALSE(f.storesChannel(overlay.far));
  EXPECT_EQ(check(), FILTER_ACT_DROP);
  EXPECT_TRUE(f.droppedForOverlayOnly());

  overlay.storedOnly = true;   // a rule that only makes sense where the owner stores the channel
  EXPECT_EQ(check(), FILTER_ACT_ALLOW);
  EXPECT_FALSE(f.droppedForOverlayOnly());
  EXPECT_EQ(f.checkPacket(&packet, 1000, nullptr), FILTER_ACT_ALLOW);
  f.clearContentVerdict();
  EXPECT_EQ(f.checkPacket(&packet, 1000, nullptr), FILTER_ACT_ALLOW);   // nor when read for the source

  ASSERT_EQ(run(f, "chan add #far").substr(0, 2), "OK");
  EXPECT_TRUE(f.storesChannel(overlay.far));
  EXPECT_EQ(check(), FILTER_ACT_DROP);
  EXPECT_FALSE(f.droppedForOverlayOnly());

  ASSERT_EQ(run(f, "chan del #far").substr(0, 2), "OK");
  overlay.storedOnly = false;
  ASSERT_EQ(run(f, "add action=drop text=hello").substr(0, 2), "OK");
  EXPECT_EQ(check(), FILTER_ACT_DROP);   // the owner's rule
  EXPECT_FALSE(f.droppedForOverlayOnly());
}

// ------------------------------- what dead-pair backoff and rssi= attach to

static bool g_rssi_known;
static int16_t g_rssi;
static bool fakeRssi(const mesh::Packet*, int16_t& dbm) { dbm = g_rssi; return g_rssi_known; }

// mayMatch() is asked before any of the filter's own conditions, in all three passes: the packet
// pass (no message), the content pass and a channel only the source can read. False there means
// no pattern runs and nothing else is asked of the rule.
TEST(FilteringSlice, ASourceCanRuleOutARuleBeforeAnyPatternRuns) {
  NativeFS fs;
  Node n(fs);
  FilterRules& f = n.filter;
  struct Cheap : FarSource {
    bool may = false;
    int mayAsked = 0;
    std::vector<bool> withMessage;
    bool mayMatch(int, const FilterMessage* msg) override {
      mayAsked++;
      withMessage.push_back(msg != nullptr);
      return may;
    }
  } overlay;
  overlay.filter = &f;
  strcpy(overlay.rule.sender, "a*a*a*a*a*a*a*a*c");   // runs out of steps on a long name
  f.setRuleSource(&overlay);
  const std::string longName(40, 'a');
  auto unstored = onAir(overlay.far, longName.c_str(), "hello");
  const auto body = makeGroupText(longName.c_str(), "hello");
  for (bool may : {false, true}) {
    overlay.may = may;
    overlay.mayAsked = 0;
    overlay.asked = 0;
    overlay.withMessage.clear();
    const uint32_t aborts = f.getBudgetAborts();
    f.checkPacket(&unstored, 1000, nullptr);   // read with the source's key
    auto stored = onAir(overlay.far, longName.c_str(), "hello");
    f.checkContent(&stored, PAYLOAD_TYPE_GRP_TXT, overlay.far, body.data, body.len, nullptr);
    ASSERT_EQ(overlay.mayAsked, 2) << may;
    EXPECT_EQ(overlay.withMessage, (std::vector<bool>{true, true})) << may;
    if (!may) {
      EXPECT_EQ(overlay.asked, 0);                  // alsoMatches() isn't asked
      EXPECT_EQ(f.getBudgetAborts(), aborts);       // and the pattern never ran
      EXPECT_EQ(overlay.rule.hits, 0u);
    } else {
      EXPECT_GT(f.getBudgetAborts(), aborts);       // with true, everything runs as before
    }
  }
  // The packet pass: no message.
  struct CheapPacket : TestSource {
    bool may = false;
    int mayAsked = 0;
    bool mayMatch(int, const FilterMessage* msg) override {
      mayAsked++;
      EXPECT_EQ(msg, nullptr);
      return may;
    }
  } source;
  f.setRuleSource(&source);
  auto txt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG);
  EXPECT_EQ(f.checkPacket(&txt, 1000, nullptr), FILTER_ACT_ALLOW);
  EXPECT_EQ(source.mayAsked, 1);
  EXPECT_EQ(source.asked, 0);
  source.may = true;
  EXPECT_EQ(f.checkPacket(&txt, 1000, nullptr), FILTER_ACT_DROP);
  EXPECT_EQ(source.mayAsked, 2);
  EXPECT_EQ(source.asked, 1);
}

// The default answer changes nothing: a source that doesn't override mayMatch() is asked as before.
TEST(FilteringSlice, ASourceThatDoesNotPreCheckIsAskedAsBefore) {
  NativeFS fs;
  Node n(fs);
  FilterRules& f = n.filter;
  TestSource source;
  f.setRuleSource(&source);
  EXPECT_TRUE(static_cast<FilterRuleSource&>(source).mayMatch(0, nullptr));
  auto txt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG);
  EXPECT_EQ(f.checkPacket(&txt, 1000, nullptr), FILTER_ACT_DROP);
  EXPECT_EQ(source.asked, 1);
}

// ------------------------------- what dead-pair backoff and rssi= attach to (BBN Brew)
// patch/filter-dead-pair: d457bef5's hooks, re-done on Jason's 72694598 filter. g_rssi,
// g_rssi_known and fakeRssi() are the ones declared above for this purpose.

TEST(FilteringSlice, RssiRulesWorkOnceASourceIsAttached) {
  NativeFS fs;
  fs.files[CFG] = [] { NativeFS fs0; return fileWithRssiRules(fs0, { "action=drop type=txt" }); }();
  Node n(fs);
  FilterRules& f = n.filter;
  EXPECT_FALSE(f.canMatchRssi());
  EXPECT_EQ(f.unsupportedRuleCount(), 1);
  f.setRssiSource(fakeRssi);
  EXPECT_TRUE(f.canMatchRssi());
  EXPECT_EQ(f.unsupportedRuleCount(), 0);
  EXPECT_EQ(run(f, "get 0").find("unsupported"), std::string::npos);
  EXPECT_NE(run(f, "get 0").find(" rssi=[*,-70]"), std::string::npos);
  EXPECT_EQ(run(f, "").find("unsupported"), std::string::npos);
  EXPECT_TRUE(f.needsRssi());

  auto pkt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  g_rssi_known = true;  g_rssi = -71;
  EXPECT_EQ(f.checkPacket(&pkt, 1000, nullptr), FILTER_ACT_DROP);
  g_rssi = -69;
  EXPECT_EQ(f.checkPacket(&pkt, 1001, nullptr), FILTER_ACT_ALLOW);
  g_rssi_known = false; g_rssi = -71;   // not known: no match
  EXPECT_EQ(f.checkPacket(&pkt, 1002, nullptr), FILTER_ACT_ALLOW);
  // an explicit value (the tests' path) still wins over the source
  g_rssi_known = true; g_rssi = -69;
  EXPECT_EQ(f.checkPacket(&pkt, 1003, nullptr, 0, -71), FILTER_ACT_DROP);

  EXPECT_EQ(run(f, "add rssi=(-80,0)").substr(0, 2), "OK");
  EXPECT_EQ(run(f, "add rssi=junk"), "Err - value");
  EXPECT_EQ(run(f, "add rssi=50000"), "Err - value");
  run(f, "off");
  EXPECT_FALSE(f.needsRssi());
}

TEST(FilteringSlice, DeadPairSwitchCanBeSetAndIsSaved) {
  NativeFS fs;
  Node n(fs);
  EXPECT_FALSE(n.filter.deadPairEnabled());
  n.filter.setDeadPairEnabled(true);
  EXPECT_TRUE(n.filter.forkDirty());
  n.save();
  EXPECT_EQ(field5Of(fs.files[CFG]), 1);
  Node m(fs);
  EXPECT_TRUE(m.filter.deadPairEnabled());
  EXPECT_FALSE(m.filter.forkDirty());
  m.filter.setDeadPairEnabled(true);   // no change, no save
  EXPECT_FALSE(m.filter.forkDirty());
  m.filter.setDeadPairEnabled(false);
  m.save();
  EXPECT_EQ(field5Of(fs.files[CFG]), 0);
}

// Review 10a-7f N4: dead-pair backoff stops with `filter off`, so its switch alone
// doesn't make the filter ask for an airtime estimate.
TEST(FilteringSlice, DeadPairAloneNeedsNoAirtimeWithTheFilterOff) {
  FilterRules f;
  run(f, "off");
  run(f, "flow off");
  run(f, "spam off");
  run(f, "ratelimit advert 0");
  EXPECT_FALSE(f.needsAirtime());
  f.setDeadPairEnabled(true);
  EXPECT_FALSE(f.needsAirtime());
  run(f, "on");
  EXPECT_TRUE(f.needsAirtime());
}

TEST(FilteringSlice, AirtimeAnotherFeatureStopsCountsAsSaved) {
  NativeFS fs;
  Node n(fs);
  const uint64_t before = n.filter.getAirSavedMs();
  n.filter.addAirSaved(120);
  n.filter.addAirSaved(30);
  EXPECT_EQ(n.filter.getAirSavedMs(), before + 150);
  EXPECT_FALSE(n.filter.forkDirty());   // telemetry only, nothing to save
}
