// Two promises of the feed's rules: a rule this build doesn't accept costs the repeater
// only that rule, and a rule can name a # channel the owner never added.
#include "NocTestHelpers.h"

#if NOC_HAS_FILTER
#include <functional>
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
    {"0C a new action", packets(field(0x0C, {2}))},
    {"0C empty", packets(field(0x0C, {}))},
    {"0C longer", packets(field(0x0C, {0, 0}))},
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
    {"16 a new mode", text(field(0x16, {3, 'a'}))},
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
    {"19, a new field", packets(field(0x19, {}))},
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
    {"let through and slow down", packets(field(0x0C, {1}) + field(4, {60, 0}))},
    {"let through and count", text(field(0x0C, {1}) + field(0x15, {}))},
    {"let through and renew", packets(field(0x0C, {1}) + field(0x18, {1, 1}))},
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
  Bytes part;
  const Bytes bad = field(0x14, {0});
  int fit = 0;
  for (uint8_t id = 1; id <= NocFilterSchema::MaxRules; id++) {
    part = part + record(0xE3, id, Requests);
    fit++;
  }
  // Every place is taken. More rules that are left out change nothing.
  ASSERT_EQ(r.send(part), mesh::noc::Result::Applied);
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
}  // namespace
#endif
