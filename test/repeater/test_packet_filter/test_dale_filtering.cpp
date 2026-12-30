// Dale Ruane's own tests of what his filtering adds to the packet filter: node
// and name conditions (src=, dst=, peer=, srcname=), the spam scorer inside the
// filter, and the flow guard. Moved here from his test_packet_filter.cpp; where
// a reply or a file differs from his, the test says what ours does.

#include <gtest/gtest.h>
#include <algorithm>
#include <cstring>
#include <string>
#include <vector>
#include "FilterTestHelpers.h"

static constexpr uint8_t CFG_VERSION = 7;
static constexpr unsigned long CFG_SAVE_DELAY_MS = 3000;
static const char* CFG_FILE = "/filter_cfg";

// What a restart does: the settings (here by command, they have a file of their
// own), then what the scorer and the guard had learned.
static void restart(FilterRules& r, NativeFS& fs, const char* settings) {
  r.begin(&fs);
  cli(r, settings);
  r.loadLearned(&fs);
}

namespace {
struct FakeStorage {
  uint32_t limit = UINT32_MAX;   // largest config that "fits"
  uint32_t last_bytes = 0;
  std::string last_file;
  static bool fits(void* ctx, const char* file, uint32_t bytes) {
    auto* s = (FakeStorage*)ctx;
    s->last_bytes = bytes;
    s->last_file = file;
    return bytes <= s->limit;
  }
};
}  // namespace

namespace {
const uint8_t KEY_A[4] = { 0xA1, 0xB2, 0xC3, 0xD4 };   // the allowlisted client
const uint8_t KEY_S[4] = { 0x5E, 0x01, 0x02, 0x03 };   // a stranger
const uint8_t HASH_B = 0xB7;                           // some other node

// req / response / msg / path: dest hash, src hash, then ciphertext
mesh::Packet makeDatagram(uint8_t route, uint8_t type, uint8_t dst, uint8_t src, uint16_t len = 24) {
  auto p = makePacket(route, type, len, 1, route == ROUTE_TYPE_FLOOD ? 2 : 1);
  memset(p.payload, 0xEE, len);
  p.payload[0] = dst;
  p.payload[1] = src;
  return p;
}

// anonymous request (a login): dest hash, the sender's whole public key, ciphertext
mesh::Packet makeAnonReq(uint8_t dst, const uint8_t key[4]) {
  auto p = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ANON_REQ, 60, 1, 1);
  memset(p.payload, 0xEE, 60);
  p.payload[0] = dst;
  memcpy(&p.payload[1], key, 4);
  return p;
}

// advert: the sender's public key first
mesh::Packet makeKeyAdvert(const uint8_t key[4]) {
  auto p = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 110, 1, 1);
  memset(p.payload, 0xEE, 110);
  memcpy(p.payload, key, 4);
  return p;
}

uint8_t check(FilterRules& filter, const mesh::Packet& p) { return filter.checkPacket(&p, 0, nullptr); }

const uint8_t DATAGRAM_TYPES[] = { PAYLOAD_TYPE_REQ, PAYLOAD_TYPE_RESPONSE, PAYLOAD_TYPE_TXT_MSG, PAYLOAD_TYPE_PATH };

// one appended config field: id, length, bytes, CRC-16 high byte first
std::vector<uint8_t> cfgField(uint8_t id, std::vector<uint8_t> body) {
  std::vector<uint8_t> f = { id, (uint8_t)body.size() };
  f.insert(f.end(), body.begin(), body.end());
  const uint16_t crc = crc16_ccitt(f.data(), f.size());
  f.push_back((uint8_t)(crc >> 8));
  f.push_back((uint8_t)crc);
  return f;
}
}  // namespace

// ---------------------------------------------------------------- src=

// Emulate MyMesh::allowPacketForward(): the filter check, and — only when the
// packet survives it — the commit at the successful end of the forwarding hook.
// Checking alone no longer starts an advert's rate-limit window, so a limiter
// test that only calls checkPacket() is not exercising the real path.
static uint8_t forwardPacket(FilterRules& filter, const mesh::Packet& pkt, uint32_t now_millis,
                             const RegionEntry* region = nullptr, uint32_t est_air_ms = 0) {
  g_mock_millis = now_millis;
  uint8_t action = filter.checkPacket(&pkt, now_millis, region, est_air_ms);
  if (action != FILTER_ACT_DROP) filter.onForwardAllowed(&pkt, now_millis);
  return action;
}

// One rule record of `bytes` length, carrying: enabled, drop, type=advert,
// hops=[2,4], sender="Bot", text="hi", region=TestNorth, prob=50,
// throttle=1000 s. Fields past `bytes` do not exist in that version, which is
// the point.
static std::vector<uint8_t> oldRuleRecord(size_t bytes) {
  std::vector<uint8_t> rec(bytes, 0);
  rec[0] = 1;                     // enabled
  rec[1] = FILTER_ACT_DROP;       // action
  rec[2] = FILTER_TYPE_ADVERT;    // type_mask
  rec[4] = 2;                     // hops.lo
  rec[6] = 4;                     // hops.hi
  rec[8] = FILTER_IV_LO_INC | FILTER_IV_HI_INC;
  memcpy(&rec[50], "Bot", 3);     // sender
  memcpy(&rec[74], "hi", 2);      // text
  if (bytes >= FILTER_RULE_V4_BYTES) {
    memcpy(&rec[122], "TestNorth", 9);   // regions: absent in v3
    rec[154] = 50;                       // prob
  }
  if (bytes >= FILTER_RULE_V6_BYTES) {
    rec[156] = 0xE8;                     // throttle = 1000 s, little-endian
    rec[157] = 0x03;
  }
  return rec;
}

// patch one byte of rule 0's v7 record and re-attach a valid CRC-16 over the
// payload, so the byte's own check is exercised without the CRC masking it
static void patchRule0Byte(std::vector<uint8_t>& f, size_t off, uint8_t v) {
  f[7 + off] = v;
  uint16_t crc = crc16_ccitt(&f[7], FILTER_RULE_V7_PAYLOAD);
  f[7 + 188] = (uint8_t)(crc & 0xFF);
  f[7 + 189] = (uint8_t)(crc >> 8);
}

// Byte 187 was padding, format-guaranteed zero, and now holds the FILTER_EXT_*
// bits. With a VALID CRC (recomputed here, to isolate the check from the CRC
// check) a bit this firmware does not know must still be refused: the rule
// would otherwise load without a condition a later firmware gave it.
TEST_F(FilterTest, V7RejectsUnknownExtBits) {
  expectOk(filter, "add type=advert");
  filter.save(&fs);
  std::vector<uint8_t> f = fs.files[CFG_FILE];
  patchRule0Byte(f, 187, 0x08);
  NativeFS bad;
  bad.files[CFG_FILE] = f;
  FilterRules restored;
  restored.begin(&bad);
  EXPECT_EQ(restored.getNumRules(), 0);
}

// index of a named channel in the store (-1 if absent)
static int storeIdx(FilterRules& filter, const char* name) {
  for (int i = 0; i < filter.getNumChannels(); i++) {
    if (strcmp(filter.getChannel(i)->name, name) == 0) return i;
  }
  return -1;
}

// run checkContent() on a decrypted "<sender>: <text>" group-text packet
// delivered on channel `chan_name` (packet written into `pkt` so its address
// stays stable for the verdict-stash tests)
static uint8_t contentCheck(FilterRules& filter, mesh::Packet& pkt, const char* chan_name,
                            const char* sender, const char* text) {
  auto payload = makeGroupText(sender, text);
  pkt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, payload.len);
  int ci = storeIdx(filter, chan_name);
  EXPECT_GE(ci, 0) << chan_name;
  auto chan = channelFromStore(filter, ci);
  return filter.checkContent(&pkt, PAYLOAD_TYPE_GRP_TXT, chan, payload.data, payload.len, nullptr);
}

// The 8 KB name memory is not written when the filesystem has no room for it:
// a write that runs out part way wears flash for nothing.
TEST(FilterStorageProbe, NameMemoryIsNotWrittenWhenItCannotFit) {
  NativeFS fs;
  FilterRules filter;
  FakeStorage store;
  filter.setStorageProbe(FakeStorage::fits, &store);
  filter.setSpamMode(SPAM_MODE_SHADOW);
  store.limit = 4000;
  EXPECT_FALSE(filter.saveSpamNames(&fs));
  EXPECT_EQ(store.last_file, std::string(SPAM_NAMES_FILE));
  EXPECT_EQ(store.last_bytes, (uint32_t)(SPAM_NAMES_HDR + SPAM_NAMES_BYTES + 2));
  EXPECT_FALSE(fs.exists(SPAM_NAMES_FILE));
  EXPECT_TRUE(filter.saveSpamLines(&fs));   // the small file is still saved
  store.limit = UINT32_MAX;
  EXPECT_TRUE(filter.saveSpamNames(&fs));
}

// One Public group text through checkContent(), relayed via first hop 0x0f
// four hops out (the shape of a flood entering through one repeater).
static uint8_t spamMsg(FilterRules& filter, const char* sender, const char* text, uint32_t now_ms,
                       uint32_t ts, uint8_t first_hop = 0x0f, int8_t snr = 0) {
  // On-air shape: channel hash, 2-byte MAC, AES blocks of the plaintext. The
  // scorer reads payload[0] and payload_len, so both must be realistic; ts in
  // the ciphertext area keeps each packet's hash distinct.
  auto payload = makeGroupText(sender, text);
  int ci = storeIdx(filter, "Public");
  EXPECT_GE(ci, 0);
  mesh::Packet pkt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT,
                                (uint16_t)(3 + (payload.len + 15) / 16 * 16), 1, 4);
  pkt.payload[0] = filter.getChannel(ci)->hash;
  memcpy(&pkt.payload[3], &ts, 4);
  pkt.path[0] = first_hop;
  pkt._snr = snr;   // x4, as the radio reports it
  g_mock_millis = now_ms;
  return filter.checkContent(&pkt, PAYLOAD_TYPE_GRP_TXT, channelFromStore(filter, ci),
                             payload.data, payload.len, nullptr, 100);
}

// A node that rebooted with a saved name memory: no warm-up, drops allowed.
static void warmSpam(FilterRules& filter, NativeFS& fs) {
  FilterRules donor;
  donor.setSpamMode(SPAM_MODE_SHADOW);   // a scorer that is off holds no memory to save
  // It scored long enough ago: a memory saved inside its warm-up restores still warming.
  const uint32_t saved_ms = g_mock_millis;
  donor.spamScorer().score(donor.uptimeSeconds(), 0x21, 0x11, 3, 51, "Donor", 5, "hello", 5);
  g_mock_millis += SPAM_WARMUP_S * 1000;
  ASSERT_TRUE(donor.saveSpamNames(&fs));
  g_mock_millis = saved_ms;
  if (filter.getSpamMode() == SPAM_MODE_OFF) filter.setSpamMode(SPAM_MODE_SHADOW);   // the test sets its own mode next
  filter.loadSpamState(&fs);
  ASSERT_TRUE(filter.spamNamesLoaded());
}

// A rotating-identity burst: 20 random-looking names, one line, 20 s apart.
// A different salt gives a different set of names.
static int spamBurst(FilterRules& filter, uint8_t expect_last, uint32_t base_ms = 1000000, int salt = 0) {
  int drops = 0;
  uint8_t v = FILTER_ACT_ALLOW;
  for (int i = 0; i < 20; i++) {
    char name[9];
    for (int c = 0; c < 8; c++) name[c] = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789%*<>(+=$"[(i * 7 + c * 13 + salt) % 42];
    name[8] = 0;
    v = spamMsg(filter, name, "Join the new mesh at example dot invalid now.", base_ms + i * 20000, i);
    if (v == FILTER_ACT_DROP) drops++;
  }
  EXPECT_EQ(v, expect_last);
  return drops;
}

TEST_F(FilterTest, SpamOffScoresNothingWithNoRules) {
  spamBurst(filter, FILTER_ACT_ALLOW);
  EXPECT_EQ(filter.getSpamScored(), 0u);
}

TEST_F(FilterTest, SpamLastListsNewestFlagsWithoutText) {
  cli(filter, "spam shadow");
  EXPECT_EQ(cli(filter, "spam last"), "spam last: none flagged");
  spamBurst(filter, FILTER_ACT_ALLOW);
  std::string last = cli(filter, "spam last");
  EXPECT_LE(last.size(), (size_t)CLI_REPLY_MAX - 1);
  EXPECT_NE(last.find("Public"), std::string::npos) << last;
  EXPECT_NE(last.find(" s"), std::string::npos) << last;
  EXPECT_EQ(last.find("invalid"), std::string::npos) << last;   // never the message text
  size_t entries = 1;
  for (char c : last) entries += (c == ';');
  EXPECT_LE(entries, (size_t)SPAM_LAST_N);
  EXPECT_EQ(cli(filter, "spam last extra"), "Err - range");
  cli(filter, "spam reset");
  EXPECT_EQ(cli(filter, "spam last"), "spam last: none flagged");
}

TEST_F(FilterTest, SpamLastTrimsSenderOnUtf8Boundary) {
  cli(filter, "spam shadow");
  cli(filter, "spam threshold 1");   // flag everything
  for (int i = 0; i < 10; i++) {
    spamMsg(filter, "\xF0\x9F\xA6\x8A|\xF0\x9F\xA6\x8A|\xF0\x9F\xA6\x8A", "IMPORTANT, please read", 1000000 + i * 20000, i);
  }
  ASSERT_GT(filter.getSpamFlagged(), 0u);
  std::string last = cli(filter, "spam last");
  // 3 x 4-byte emoji + 2 bars = 14 bytes; 12 fit, so the third emoji is dropped whole
  EXPECT_NE(last.find(" \xF0\x9F\xA6\x8A|\xF0\x9F\xA6\x8A| h"), std::string::npos) << last;
}

TEST_F(FilterTest, SpamDropModeDropsRotatingBurst) {
  warmSpam(filter, fs);
  cli(filter, "spam drop");
  int drops = spamBurst(filter, FILTER_ACT_DROP);
  EXPECT_GT(drops, 0);
  EXPECT_EQ(filter.getSpamDrops(), (uint32_t)drops);
  EXPECT_EQ(cli(filter, "spam reset"), "OK - spam counters reset");
  EXPECT_EQ(filter.getSpamDrops(), 0u);
}

// Fleet-channel traffic (operator commands, node replies) is short, repeated
// and bursty: the scorer's rate and repeat rules held it on a live mesh. A
// receive the mesh marks as fleet traffic is not scored, not learned from and
// not held by the flow guard; the mark ends with the receive.
TEST_F(FilterTest, AdminPacketIsNeverScoredOrHeld) {
  warmSpam(filter, fs);
  cli(filter, "spam drop");
  filter.setAdminPacket(true);
  EXPECT_EQ(spamBurst(filter, FILTER_ACT_ALLOW), 0);
  for (int i = 0; i < 20; i++)   // one name, one line, 20 times in under two minutes: the rate and repeat rules
    EXPECT_EQ(spamMsg(filter, "Operator", "!id job1 !ack filter add type=txt chanhash=71 action=drop", 1500000 + i * 5000, 100 + i), FILTER_ACT_ALLOW);
  EXPECT_EQ(filter.getSpamScored(), 0u);
  EXPECT_EQ(filter.getSpamDrops(), 0u);
  filter.endReceive();   // the mark does not outlive its receive
  EXPECT_GT(spamBurst(filter, FILTER_ACT_DROP, 2000000), 0);
  EXPECT_GT(filter.getSpamScored(), 0u);
}

// The burst's last sender, as spamBurst() names it.
static std::string burstName(int i, int salt = 0) {
  std::string n;
  for (int c = 0; c < 8; c++) n += "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789%*<>(+=$"[(i * 7 + c * 13 + salt) % 42];
  return n;
}

TEST_F(FilterTest, SpamHoldsBotRepliesToAFlaggedSender) {
  warmSpam(filter, fs);
  const uint32_t B = 1000000 + 7200000;   // the burst, two hours after the bot was first heard
  cli(filter, "spam drop");
  spamMsg(filter, "Rx Bot", "Rx bot online", 1000000, 29, 0x42);   // a long-standing bot: a familiar name
  ASSERT_GT(spamBurst(filter, FILTER_ACT_DROP, B), 0);   // the last sender was flagged and dropped
  const std::string reply = "Rx in Leeds | 4 hops @[" + burstName(19) + "]";
  // one answer could be a person's; a name answering the flood message by message is its echo
  EXPECT_EQ(spamMsg(filter, "Rx Bot", ("Rx in York | 4 hops @[" + burstName(17) + "]").c_str(), B + 20 * 20000 + 1000, 33, 0x42), FILTER_ACT_ALLOW);
  EXPECT_EQ(spamMsg(filter, "Rx Bot", ("Rx in Hull | 4 hops @[" + burstName(18) + "]").c_str(), B + 20 * 20000 + 2000, 34, 0x42), FILTER_ACT_ALLOW);
  EXPECT_EQ(spamMsg(filter, "Rx Bot", reply.c_str(), B + 21 * 20000, 30, 0x42), FILTER_ACT_DROP);
  EXPECT_EQ(filter.getSpamRepliesHeld(), 1u);
  const std::string last = cli(filter, "spam last");
  EXPECT_EQ(last.rfind("0m Public Rx Bot h4 ", 0), 0u) << last;   // the held reply heads the log
  EXPECT_NE(last.find(" held; "), std::string::npos) << last;
  // The bot itself is not marked: an ordinary message from it still passes.
  EXPECT_EQ(spamMsg(filter, "Rx Bot", "Rx in Leeds | 2 hops @[Alice]", B + 22 * 20000, 31, 0x42), FILTER_ACT_ALLOW);
  // Half an hour later the sender's replies are no longer held.
  EXPECT_EQ(spamMsg(filter, "Rx Bot", reply.c_str(), B + 19 * 20000 + (SPAM_FLAGGED_S + 60) * 1000, 32, 0x42), FILTER_ACT_ALLOW);
  EXPECT_NE(cli(filter, "spam").find("replies held 1;"), std::string::npos) << cli(filter, "spam");
}

TEST_F(FilterTest, SpamShadowCountsBotRepliesWithoutDropping) {
  warmSpam(filter, fs);
  const uint32_t B = 1000000 + 7200000;   // the burst, two hours after the bot was first heard
  cli(filter, "spam shadow");
  spamMsg(filter, "Rx Bot", "Rx bot online", 1000000, 29, 0x42);
  spamBurst(filter, FILTER_ACT_ALLOW, B);
  const std::string reply = "@[" + burstName(19) + "] pong";
  spamMsg(filter, "Rx Bot", ("@[" + burstName(17) + "] pong").c_str(), B + 20 * 20000 + 1000, 33, 0x42);
  spamMsg(filter, "Rx Bot", ("@[" + burstName(18) + "] pong").c_str(), B + 20 * 20000 + 2000, 34, 0x42);
  EXPECT_EQ(filter.getSpamRepliesHeld(), 0u);   // not yet a burst of answers
  EXPECT_EQ(spamMsg(filter, "Rx Bot", reply.c_str(), B + 21 * 20000, 30, 0x42), FILTER_ACT_ALLOW);
  EXPECT_EQ(filter.getSpamRepliesHeld(), 1u);
}

TEST_F(FilterTest, SpamLastLogsSignalOutcomeAndPages) {
  warmSpam(filter, fs);
  cli(filter, "spam drop");
  for (int i = 0; i < 20; i++) {
    spamMsg(filter, burstName(i).c_str(), "Join the new mesh at example dot invalid now.", 1000000 + i * 20000, i, 0x82, -30);
  }
  const std::string last = cli(filter, "spam last");
  EXPECT_LE(last.size(), (size_t)CLI_REPLY_MAX - 1);
  EXPECT_EQ(last.rfind("0m Public " + burstName(19) + " h4 ", 0), 0u) << last;   // newest first
  // a convicted line: a rule, not the model, set the score; -7.5 dB rounds to -8
  EXPECT_NE(last.find(" s100* -8dB @82 drop"), std::string::npos) << last;
  const size_t at = last.find("; more: last ");
  ASSERT_NE(at, std::string::npos) << last;
  const std::string next = "spam last " + std::to_string(atoi(last.c_str() + at + 13));
  const std::string page = cli(filter, next.c_str());
  EXPECT_LE(page.size(), (size_t)CLI_REPLY_MAX - 1);
  EXPECT_NE(page.find(" @82 "), std::string::npos) << page;
  EXPECT_EQ(page.find(burstName(19)), std::string::npos) << page;   // the next page starts further back
  EXPECT_EQ(cli(filter, "spam last 63"), "spam last: only " + std::to_string(filter.getSpamFlagged()));
  EXPECT_EQ(cli(filter, "spam last 64"), "Err - range");
}

TEST_F(FilterTest, SpamLastModelShowsOnlyTheModelsOwnCalls) {
  warmSpam(filter, fs);
  cli(filter, "spam drop");
  EXPECT_EQ(cli(filter, "spam last model"), "spam last model: none flagged");
  // a convicted line, and random-looking names in a burst: those drops are set by a rule (*)
  for (int i = 0; i < 20; i++) {
    spamMsg(filter, burstName(i).c_str(), "Join the new mesh at example dot invalid now.", 1000000 + i * 20000, i, 0x82);
  }
  const std::string all = cli(filter, "spam last");
  EXPECT_EQ(all.rfind("0m Public " + burstName(19) + " h4 s100* ", 0), 0u) << all;
  // a short call sent fourteen times in seven minutes: no rule decides that, the model holds the last
  for (int i = 0; i < 14; i++) spamMsg(filter, "Loud Name", "cq cq", 1000000 + 20 * 20000 + i * 30000, 40 + i, 0x83);
  const std::string model = cli(filter, "spam last model");
  EXPECT_NE(model.find(" drop"), std::string::npos) << model;
  size_t n = 0;
  for (std::string page = model;;) {
    EXPECT_EQ(page.find("* 0dB"), std::string::npos) << page;   // no rule-set entries (a name may end in '*')
    const size_t more = page.find("; more: last model ");
    const std::string body = more == std::string::npos ? page : page.substr(0, more);
    n += std::count(body.begin(), body.end(), ';') + 1;
    if (more == std::string::npos) break;
    page = cli(filter, ("spam last model " + std::to_string(atoi(page.c_str() + more + 19))).c_str());
  }
  EXPECT_LT(n, (size_t)filter.getSpamFlagged());   // fewer than everything flagged: the rule-set ones are left out
  EXPECT_EQ(cli(filter, "spam last model 60"), "spam last model: only " + std::to_string(n));
}

TEST_F(FilterTest, SpamColdStartFlagsButDoesNotDrop) {
  cli(filter, "spam drop");   // no saved name memory: a first boot
  EXPECT_EQ(spamBurst(filter, FILTER_ACT_ALLOW), 0);
  EXPECT_GT(filter.getSpamFlagged(), 0u);
  EXPECT_NE(cli(filter, "spam").find("warming up 1h"), std::string::npos) << cli(filter, "spam");
  // an hour after the first message, drops begin (a new campaign, new names)
  EXPECT_GT(spamBurst(filter, FILTER_ACT_DROP, 1000000 + SPAM_WARMUP_S * 1000 + 60000, 1), 0);
  EXPECT_NE(cli(filter, "spam").find("names learned"), std::string::npos) << cli(filter, "spam");
}

TEST_F(FilterTest, SpamNamesPersistAcrossReboot) {
  cli(filter, "spam shadow");
  spamMsg(filter, "Alice", "morning all", 1000000, 1);
  ASSERT_TRUE(filter.saveSpamNames(&fs));
  ASSERT_TRUE(fs.exists(SPAM_NAMES_FILE));
  EXPECT_EQ(fs.files[SPAM_NAMES_FILE].size(), (size_t)(SPAM_NAMES_HDR + SPAM_NAMES_BYTES + 2));
  FilterRules rebooted;
  restart(rebooted, fs, "spam shadow");
  EXPECT_TRUE(rebooted.spamNamesLoaded());
  // saved moments after its first message: the memory is restored, and still owes its warm-up
  EXPECT_NE(cli(rebooted, "spam").find("warming up 1h"), std::string::npos) << cli(rebooted, "spam");
  g_mock_millis += SPAM_WARMUP_S * 1000;   // the scorer has now had its hour
  ASSERT_TRUE(filter.saveSpamNames(&fs));
  FilterRules later;
  restart(later, fs, "spam shadow");
  EXPECT_TRUE(later.spamNamesLoaded());
  EXPECT_NE(cli(later, "spam").find("names restored"), std::string::npos) << cli(later, "spam");
}

TEST_F(FilterTest, SpamCorruptNamesHeaderIsIgnored) {
  // A header byte that still passes its range checks: only the CRC catches it.
  cli(filter, "spam shadow");
  ASSERT_TRUE(filter.saveSpamNames(&fs));
  fs.files[SPAM_NAMES_FILE][2] ^= 0x01;   // seconds until the weekly rotation, low byte
  fs.files.erase(std::string(SPAM_NAMES_FILE) + ".bak");
  FilterRules rebooted;
  restart(rebooted, fs, "spam shadow");
  ASSERT_EQ(rebooted.getSpamMode(), SPAM_MODE_SHADOW);
  EXPECT_FALSE(rebooted.spamNamesLoaded());
}

TEST_F(FilterTest, SpamCorruptNamesFileIsIgnored) {
  cli(filter, "spam shadow");
  ASSERT_TRUE(filter.saveSpamNames(&fs));
  fs.files[SPAM_NAMES_FILE][SPAM_NAMES_HDR + 100] ^= 0x40;   // bit rot: CRC no longer matches
  fs.files.erase(std::string(SPAM_NAMES_FILE) + ".bak");
  FilterRules rebooted;
  restart(rebooted, fs, "spam shadow");
  EXPECT_FALSE(rebooted.spamNamesLoaded());
  EXPECT_NE(cli(rebooted, "spam").find("warming up"), std::string::npos);
}

TEST_F(FilterTest, SpamConvictedLinesSurviveARestart) {
  cli(filter, "spam shadow");
  spamMsg(filter, "Second Account", "Join the new mesh at example dot invalid now", 940000, 99);   // a flood convicts once a second name posted the line
  for (int i = 0; i < 11; i++) spamMsg(filter, "Repost Account", "Join the new mesh at example dot invalid now", 1000000 + i * 60000, i);
  EXPECT_EQ(filter.getSpamLines(), 1u);
  ASSERT_TRUE(filter.saveSpamLines(&fs));
  FilterRules rebooted;
  restart(rebooted, fs, "spam shadow");
  EXPECT_EQ(rebooted.getSpamLines(), 1u);
  EXPECT_NE(cli(rebooted, "spam").find("lines 1;"), std::string::npos) << cli(rebooted, "spam");
}

TEST_F(FilterTest, SpamMemoryIsSavedRarelyAsOneCopyAndBacksOff) {
  cli(filter, "spam shadow");
  g_mock_millis = 1000;
  filter.loop(&fs);
  // copies an older firmware left behind are cleared by the first save
  fs.files[std::string(SPAM_NAMES_FILE) + ".bak"] = std::vector<uint8_t>(8200, 0);
  fs.files[std::string(SPAM_NAMES_FILE) + ".tmp"] = std::vector<uint8_t>(100, 0);
  spamMsg(filter, "Alice", "morning all", 60000, 1);
  g_mock_millis = (uint64_t)(SPAM_NAMES_FIRST_S - 10) * 1000;
  filter.loop(&fs);
  EXPECT_FALSE(fs.exists(SPAM_NAMES_FILE));            // not before the first hour is up
  g_mock_millis = (uint64_t)(SPAM_NAMES_FIRST_S + 10) * 1000;
  filter.loop(&fs);
  ASSERT_TRUE(fs.exists(SPAM_NAMES_FILE));
  EXPECT_TRUE(fs.exists(SPAM_LINES_FILE));
  for (const char* suffix : { ".bak", ".tmp" }) {
    EXPECT_FALSE(fs.exists((std::string(SPAM_NAMES_FILE) + suffix).c_str())) << suffix;
    EXPECT_FALSE(fs.exists((std::string(SPAM_LINES_FILE) + suffix).c_str())) << suffix;
  }
  EXPECT_EQ(filter.spamNamesNextSaveS(), (uint32_t)SPAM_NAMES_SAVE_S);
  // twelve hours on with nothing scored: nothing is written
  fs.files.erase(SPAM_NAMES_FILE);
  g_mock_millis += (uint64_t)(SPAM_NAMES_SAVE_S + 10) * 1000;
  filter.loop(&fs);
  EXPECT_FALSE(fs.exists(SPAM_NAMES_FILE));
  // something scored, and a disk that refuses: 1 h, 2 h, 4 h ... capped at a day
  spamMsg(filter, "Alice", "evening all", g_mock_millis + 1000, 2);
  NativeFS broken;
  broken.fail_open = true;
  uint32_t waits[7];
  for (int i = 0; i < 7; i++) {
    g_mock_millis += (uint64_t)(filter.spamNamesNextSaveS() + 10) * 1000;
    filter.loop(&broken);
    waits[i] = filter.spamNamesNextSaveS();
  }
  EXPECT_EQ(waits[0], 3600u);
  EXPECT_EQ(waits[1], 7200u);
  EXPECT_EQ(waits[2], 14400u);
  EXPECT_EQ(waits[5], (uint32_t)SPAM_NAMES_RETRY_MAX_S);
  EXPECT_EQ(waits[6], (uint32_t)SPAM_NAMES_RETRY_MAX_S);
  EXPECT_LE(broken.write_open_attempts, 14u);          // two files an attempt, seven attempts in days
  // meanwhile an operator's edit is still written at once
  cli(filter, "spam threshold 75");
  g_mock_millis += CFG_SAVE_DELAY_MS + 1;
  filter.loop(&fs);
  EXPECT_TRUE(fs.exists(CFG_FILE));
  // and when the disk is back the memory is saved at the next attempt
  g_mock_millis += (uint64_t)(filter.spamNamesNextSaveS() + 10) * 1000;
  filter.loop(&fs);
  EXPECT_TRUE(fs.exists(SPAM_NAMES_FILE));
  EXPECT_EQ(filter.spamNamesNextSaveS(), (uint32_t)SPAM_NAMES_SAVE_S);
}

TEST_F(FilterTest, SpamLastShowsNoControlBytesFromASenderName) {
  cli(filter, "spam shadow");
  filter.setSpamThreshold(1);
  spamMsg(filter, "Bad\x1b[2JNa\rme\x7f", "anyone hear me from Leeds today", 1000000, 1);
  const std::string last = cli(filter, "spam last");
  ASSERT_NE(last.find("Bad?[2JNa?me"), std::string::npos) << last;   // the log keeps 12 bytes of a name
  for (char c : last) EXPECT_FALSE((unsigned char)c < 0x20 || c == 0x7F);
}

TEST_F(FilterTest, SpamMemoryIsLoadedWhenTheScorerIsSwitchedOn) {
  // Saved by a node that had the scorer on; this one boots with it off, so it
  // holds no scorer memory at all until the operator switches it on.
  FilterRules& donor = filter;
  donor.setSpamMode(SPAM_MODE_SHADOW);
  spamMsg(donor, "Second Account", "Join the new mesh at example dot invalid now", 940000, 99);
  for (int i = 0; i < 11; i++) spamMsg(donor, "Repost Account", "Join the new mesh at example dot invalid now", 1000000 + i * 60000, i);
  ASSERT_TRUE(donor.saveSpamNames(&fs));
  ASSERT_TRUE(donor.saveSpamLines(&fs));
  FilterRules node;
  restart(node, fs, "spam");
  ASSERT_EQ(node.getSpamMode(), SPAM_MODE_OFF);
  EXPECT_FALSE(node.spamScorer().hasState());
  EXPECT_FALSE(node.spamNamesLoaded());
  EXPECT_FALSE(node.saveSpamNames(&fs));     // nothing to save, and the saved copy is left alone
  EXPECT_FALSE(node.saveSpamLines(&fs));
  cli(node, "spam drop");                    // the command itself reads no files
  EXPECT_FALSE(node.spamNamesLoaded());
  node.loop(&fs);                            // the next loop does
  EXPECT_TRUE(node.spamNamesLoaded());
  EXPECT_EQ(node.getSpamLines(), 1u);
  cli(node, "spam off");
  EXPECT_FALSE(node.spamScorer().hasState());
  EXPECT_EQ(node.getSpamLines(), 0u);
  cli(node, "spam shadow");
  node.loop(&fs);
  EXPECT_EQ(node.getSpamLines(), 1u);        // back from flash once more
}

TEST_F(FilterTest, SpamCorruptLinesFileIsIgnored) {
  cli(filter, "spam shadow");
  for (int i = 0; i < 11; i++) spamMsg(filter, "Repost Account", "Join the new mesh at example dot invalid now", 1000000 + i * 60000, i);
  ASSERT_TRUE(filter.saveSpamLines(&fs));
  fs.files[SPAM_LINES_FILE][2 + 3] ^= 0x10;   // bit rot in the first record: CRC no longer matches
  fs.files.erase(std::string(SPAM_LINES_FILE) + ".bak");
  FilterRules rebooted;
  restart(rebooted, fs, "spam shadow");
  EXPECT_EQ(rebooted.getSpamLines(), 0u);
  fs.files[SPAM_LINES_FILE].resize(10);   // truncated
  FilterRules again;
  restart(again, fs, "spam shadow");
  EXPECT_EQ(again.getSpamLines(), 0u);
}

TEST_F(FilterTest, SpamExplicitForwardRuleWins) {
  expectOk(filter, "add chan=Public action=forward");
  cli(filter, "spam drop");
  spamBurst(filter, FILTER_ACT_FORWARD);
  EXPECT_EQ(filter.getSpamDrops(), 0u);
  EXPECT_EQ(filter.getSpamScored(), 20u);   // still observed, so history stays complete
}

// Jason's #71, Sam's "ii" (card 10a-6b): `filter off` stops the owner's rules and a source's
// (the NOC's) only. The scorer follows its own switch. Was SpamFilterOffSkipsScoring.
TEST_F(FilterTest, SpamFilterOffStillScoresAndDrops) {
  warmSpam(filter, fs);
  cli(filter, "spam drop");
  filter.setEnabled(false);
  EXPECT_GT(spamBurst(filter, FILTER_ACT_DROP), 0);
  EXPECT_EQ(filter.getSpamScored(), 20u);
  EXPECT_GT(filter.getSpamDrops(), 0u);
}

// ...and its own switch is what stops it, filter on or off.
TEST_F(FilterTest, SpamOffStopsTheScorerWithTheFilterOff) {
  warmSpam(filter, fs);
  cli(filter, "spam off");
  filter.setEnabled(false);
  EXPECT_EQ(spamBurst(filter, FILTER_ACT_ALLOW), 0);
  EXPECT_EQ(filter.getSpamScored(), 0u);
}

// One group packet through checkPacket(): `hops` out via `hub`. `readable` is
// a packet this node decrypted (checkContent() saw it first), otherwise the
// filter cannot read its channel.
static uint8_t flowPkt(FilterRules& filter, uint32_t now_ms, uint8_t hub, uint8_t chash, uint8_t hops, uint32_t salt,
                       bool readable = false, uint8_t type = PAYLOAD_TYPE_GRP_TXT) {
  mesh::Packet pkt = makePacket(ROUTE_TYPE_FLOOD, type, 67, 1, hops);
  pkt.payload[0] = chash;
  memcpy(&pkt.payload[3], &salt, 4);
  if (hops > 0) pkt.path[0] = hub;
  g_mock_millis = now_ms;
  if (readable) {
    mesh::GroupChannel chan;
    memset(&chan, 0, sizeof(chan));
    chan.hash[0] = chash;
    filter.checkContent(&pkt, type, chan, pkt.payload, pkt.payload_len, nullptr);
  }
  return filter.checkPacket(&pkt, now_ms, nullptr, 100);
}

// 25 hours of ordinary traffic (20 first hops on one channel), then a flood via
// hub f1 on channel 22 until `until_ms`. Returns how many flood packets were dropped.
// The flood is readable unless `readable` is false, and group text unless `type` says otherwise.
static int flowFlood(FilterRules& filter, uint32_t until_ms, uint8_t hops = 6, bool readable = true,
                     uint8_t type = PAYLOAD_TYPE_GRP_TXT, uint32_t every_ms = 20000) {
  const uint32_t start = 25u * 3600u * 1000u;
  int dropped = 0;
  for (uint32_t ms = g_mock_millis / 12000 * 12000 + 12000; ms < until_ms; ms += 4000) {
    if (ms % 12000 == 0) EXPECT_EQ(flowPkt(filter, ms, (uint8_t)(0x10 + (ms / 12000) % 20), 0x11, 5, ms), FILTER_ACT_ALLOW);
    if (ms >= start && ms % every_ms == 0 && flowPkt(filter, ms, 0xF1, 0x22, hops, ms, readable, type) == FILTER_ACT_DROP) dropped++;
  }
  return dropped;
}

TEST_F(FilterTest, FlowStatusOverTheFilterCli) {
  EXPECT_EQ(cli(filter, "flow"), "flow flag; flags 0 (0 pkts); holds 0 (0 pkts); heard 0KB/h; flows 0/16; allow 0; warming up 24h (no holds)");
  EXPECT_EQ(cli(filter, "flow thr"), "flag 25% 5x 30/h; hold 25% 10x 60/h; busy 16KB/h");
  EXPECT_EQ(cli(filter, "flow top"), "flow top: none");
}

TEST_F(FilterTest, FlowDefaultModeNeverDrops) {
  EXPECT_EQ(flowFlood(filter, 27u * 3600u * 1000u), 0);
  EXPECT_NE(cli(filter, "flow").find("flow flag; flags 2 ("), std::string::npos);   // seen and reported
  EXPECT_NE(cli(filter, "flow").find("holds 2 (0 pkts)"), std::string::npos);   // the hub flow and its channel
}

TEST_F(FilterTest, FlowHoldModeDropsTheFarFloodAndBillsTheAirtime) {
  cli(filter, "flow hold");
  const int dropped = flowFlood(filter, 27u * 3600u * 1000u);
  EXPECT_GT(dropped, 200);
  EXPECT_EQ(filter.flowGuard().heldPackets(), (uint32_t)dropped);
  EXPECT_EQ(filter.getAirSavedMs(), (uint64_t)dropped * 100);
  // local traffic on the flooded channel still passes
  EXPECT_EQ(flowPkt(filter, g_mock_millis + 1000, 0, 0x22, 0, 1), FILTER_ACT_ALLOW);
  EXPECT_EQ(flowPkt(filter, g_mock_millis + 1000, 0xF1, 0x22, 1, 2), FILTER_ACT_ALLOW);
  EXPECT_EQ(flowPkt(filter, g_mock_millis + 1000, 0xF1, 0x22, 6, 3, true), FILTER_ACT_DROP);
  // the decrypted mark belongs to one packet: the next one that was not decrypted is opaque again
  EXPECT_EQ(flowPkt(filter, g_mock_millis + 1000, 0xF1, 0x22, 6, 4), FILTER_ACT_ALLOW);
}

TEST_F(FilterTest, FlowNeverHoldsAnAdminPacket) {
  cli(filter, "flow hold");
  ASSERT_GT(flowFlood(filter, 27u * 3600u * 1000u), 200);
  const uint32_t held = filter.flowGuard().heldPackets();
  filter.setAdminPacket(true);
  EXPECT_EQ(flowPkt(filter, g_mock_millis + 1000, 0xF1, 0x22, 6, 3, true), FILTER_ACT_ALLOW);
  EXPECT_EQ(filter.flowGuard().heldPackets(), held);
  filter.endReceive();
  EXPECT_EQ(flowPkt(filter, g_mock_millis + 1000, 0xF1, 0x22, 6, 4, true), FILTER_ACT_DROP);
}

// R2-C06: a decrypted packet that never reaches checkPacket() (path full, a
// direct route, a policy drop) must not leave its mark for the next packet
// that is handed the same pool slot.
TEST_F(FilterTest, FlowReadMarkDoesNotOutliveItsReceive) {
  cli(filter, "flow hold");
  ASSERT_GT(flowFlood(filter, 27u * 3600u * 1000u), 200);
  mesh::Packet pkt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 67, 1, 6);
  pkt.payload[0] = 0x22;
  pkt.path[0] = 0xF1;
  mesh::GroupChannel chan;
  memset(&chan, 0, sizeof(chan));
  chan.hash[0] = 0x22;
  g_mock_millis += 1000;
  memcpy(&pkt.payload[3], "\x01\x02\x03\x04", 4);
  filter.checkContent(&pkt, PAYLOAD_TYPE_GRP_TXT, chan, pkt.payload, pkt.payload_len, nullptr);   // decrypted...
  filter.endReceive();                                                                           // ...and never forwarded
  memcpy(&pkt.payload[3], "\x05\x06\x07\x08", 4);   // the slot again: a packet nobody decrypted
  EXPECT_EQ(filter.checkPacket(&pkt, g_mock_millis, nullptr, 100), FILTER_ACT_ALLOW);   // opaque: not held at 180 an hour
  // control: decrypted and checked in one receive, it is held
  memcpy(&pkt.payload[3], "\x09\x0a\x0b\x0c", 4);
  filter.checkContent(&pkt, PAYLOAD_TYPE_GRP_TXT, chan, pkt.payload, pkt.payload_len, nullptr);
  EXPECT_EQ(filter.checkPacket(&pkt, g_mock_millis, nullptr, 100), FILTER_ACT_DROP);
}

// A channel this node cannot read may be telemetry it knows nothing about:
// flagged at the usual thresholds, held only when extreme. Group data never.
TEST_F(FilterTest, FlowHoldsAnUnreadableChannelOnlyWhenExtremeAndNeverGroupData) {
  cli(filter, "flow hold");
  EXPECT_EQ(flowFlood(filter, 27u * 3600u * 1000u, 6, false), 0);           // 180 an hour, 37% of the airtime
  EXPECT_NE(cli(filter, "flow").find("holds 2 (0 pkts)"), std::string::npos);
  EXPECT_GT(flowFlood(filter, 29u * 3600u * 1000u, 6, false, PAYLOAD_TYPE_GRP_TXT, 4000), 1000);   // 900 an hour
  const uint32_t held = filter.flowGuard().heldPackets();
  EXPECT_EQ(flowFlood(filter, 30u * 3600u * 1000u, 6, false, PAYLOAD_TYPE_GRP_DATA, 4000), 0);
  EXPECT_EQ(flowFlood(filter, 31u * 3600u * 1000u, 6, true, PAYLOAD_TYPE_GRP_DATA, 4000), 0);
  EXPECT_EQ(filter.flowGuard().heldPackets(), held);
}

// A decoded group text as the mesh hands it over: content first, then the packet.
static uint8_t flowText(FilterRules& filter, const char* sender, const char* text, uint32_t now_ms, uint8_t hub, uint8_t chash) {
  auto payload = makeGroupText(sender, text);
  mesh::Packet pkt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, (uint16_t)(3 + (payload.len + 15) / 16 * 16), 1, 6);
  pkt.payload[0] = chash;
  memcpy(&pkt.payload[3], &now_ms, 4);
  pkt.path[0] = hub;
  g_mock_millis = now_ms;
  mesh::GroupChannel chan;
  memset(&chan, 0, sizeof(chan));
  chan.hash[0] = chash;
  filter.checkContent(&pkt, PAYLOAD_TYPE_GRP_TXT, chan, payload.data, payload.len, nullptr, 100);
  return filter.checkPacket(&pkt, now_ms, nullptr, 100);
}

// An event: people the repeater knows, talking through a hub it never heard,
// at a volume the flow guard takes for a flood. The scorer read every line
// and flagged none, so none is held. What it cannot read through the same
// hub is still held, and so is text it flags.
TEST_F(FilterTest, FlowDoesNotHoldReadableTextTheScorerScoredLow) {
  warmSpam(filter, fs);
  cli(filter, "spam drop");
  cli(filter, "flow hold");
  const char* who[] = { "Alice", "Bob M0ABC", "Carol T114", "Dave", "Eve 2E0XYZ", "Frank P4", "Grace V3", "Heidi" };
  const char* a[] = { "walking up to", "just leaving", "good signal at", "anyone near", "lunch stop at", "heading down from", "all well at" };
  const char* b[] = { "the ridge", "the summit cairn", "the car park", "the north col", "the old quarry", "the ford", "the lower gate",
                      "the tarn", "the bothy", "checkpoint two", "the stile" };
  const char* c[] = { "now", "in ten minutes", "with the others", "as planned", "over", "and all fine", "see you there", "bit windy",
                      "making good time", "raining again", "nice and clear", "back soon", "after a brew" };
  for (int i = 0; i < 8; i++) flowText(filter, who[i], "morning all", 1000000 + i * 600000, (uint8_t)(0x10 + i), 0x11);
  flowFlood(filter, 25u * 3600u * 1000u);            // a day of ordinary traffic, no flood yet
  const uint32_t t0 = 25u * 3600u * 1000u, t1 = 27u * 3600u * 1000u;
  int sent = 0, held = 0;
  for (uint32_t ms = t0; ms < t1; ms += 4000) {
    if (ms % 12000 == 0) flowPkt(filter, ms, (uint8_t)(0x10 + (ms / 12000) % 20), 0x11, 5, ms);
    if (ms % 20000 != 0) continue;
    char text[96];
    snprintf(text, sizeof(text), "%s %s %s", a[sent % 7], b[sent % 11], c[sent % 13]);
    if (flowText(filter, who[sent % 8], text, ms, 0xF1, 0x22) == FILTER_ACT_DROP) held++;
    sent++;
  }
  EXPECT_EQ(sent, 360);
  EXPECT_EQ(filter.getSpamFlagged(), 0u);
  EXPECT_EQ(held, 0);
  EXPECT_NE(cli(filter, "flow").find("holds 2 (0 pkts)"), std::string::npos) << cli(filter, "flow");   // seen as a flood all the same
  // the same hub, packets nobody here can read: held
  int unread = 0;
  for (uint32_t ms = t1; ms < t1 + 600000; ms += 20000) unread += flowPkt(filter, ms, 0xF1, 0x22, 6, ms) == FILTER_ACT_DROP;
  EXPECT_GT(unread, 0);
  // and so is text a filter with no scorer running could not vouch for
  cli(filter, "spam off");
  EXPECT_EQ(flowText(filter, "Alice", "all well at the ford now", t1 + 620000, 0xF1, 0x22), FILTER_ACT_DROP);
}

// Baselines are saved by the loop (every FLOW_SAVE_WARM_S during the first
// day, then daily at most and only when they changed) into one small file with
// no .tmp and no .bak (the nRF52 filesystem is 28 KB), and a restart reads them.
TEST_F(FilterTest, FlowBaselinesAreSavedByTheLoopAndSurviveARestart) {
  cli(filter, "flow hold");
  flowFlood(filter, 5u * 3600u * 1000u);
  filter.loop(&fs);
  EXPECT_FALSE(fs.exists(FLOW_STATE_FILE));         // no baselines before six hours
  flowFlood(filter, 6u * 3600u * 1000u + 60000);
  const size_t writes = fs.write_open_attempts;
  filter.loop(&fs);
  ASSERT_TRUE(fs.exists(FLOW_STATE_FILE));
  EXPECT_EQ(fs.write_open_attempts, writes + 1);    // one file, written in place
  EXPECT_FALSE(fs.exists(FLOW_STATE_FILE ".tmp"));
  EXPECT_FALSE(fs.exists(FLOW_STATE_FILE ".bak"));
  EXPECT_LE(fs.files[FLOW_STATE_FILE].size(), (size_t)FLOW_STATE_MAX + 2);
  filter.loop(&fs);
  EXPECT_EQ(fs.write_open_attempts, writes + 1);    // and not again until the next one is due

  // a failed save is not retried at loop speed: 12 hours, not 6
  flowFlood(filter, 12u * 3600u * 1000u + 120000);
  fs.fail_open = true;
  filter.loop(&fs);
  filter.loop(&fs);
  EXPECT_EQ(fs.write_open_attempts, writes + 2);
  flowFlood(filter, 18u * 3600u * 1000u + 180000);
  filter.loop(&fs);
  EXPECT_EQ(fs.write_open_attempts, writes + 2);
  fs.fail_open = false;
  flowFlood(filter, 26u * 3600u * 1000u);
  filter.loop(&fs);
  EXPECT_EQ(fs.write_open_attempts, writes + 3);

  const std::string live = cli(filter, "flow top");
  FilterRules rebooted;
  restart(rebooted, fs, "flow hold");
  EXPECT_NE(cli(rebooted, "flow").find("flows 16/16; allow 0; warming up 1h (no holds)"), std::string::npos) << cli(rebooted, "flow");
  // an hour for the sliding window, then a flood is held: 24 hours were learned before the restart
  const uint32_t boot = g_mock_millis;
  int dropped = 0;
  for (uint32_t ms = boot / 12000 * 12000 + 12000; ms < boot + 3u * 3600u * 1000u; ms += 4000) {
    if (ms % 12000 == 0) flowPkt(rebooted, ms, (uint8_t)(0x10 + (ms / 12000) % 20), 0x11, 5, ms);
    if (ms >= boot + 3600u * 1000u && ms % 20000 == 0 && flowPkt(rebooted, ms, 0xE2, 0x33, 6, ms, true) == FILTER_ACT_DROP) dropped++;
  }
  EXPECT_GT(dropped, 200) << live;

  fs.files[FLOW_STATE_FILE][6] ^= 0x01;             // bit rot or a torn write: the CRC no longer matches
  FilterRules damaged;
  restart(damaged, fs, "flow hold");
  EXPECT_NE(cli(damaged, "flow").find("flows 0/16; allow 0; warming up 24h (no holds)"), std::string::npos);
  EXPECT_EQ(cli(damaged, "flow").substr(0, 10), "flow hold;");   // the configuration is another file
}

TEST_F(FilterTest, FlowExplicitForwardRuleAndAllowlistWin) {
  cli(filter, "flow hold");
  expectOk(filter, "add chanhash=22 action=forward");
  EXPECT_EQ(flowFlood(filter, 26u * 3600u * 1000u), 0);
  expectOk(filter, "del 0");
  EXPECT_GT(flowFlood(filter, 26u * 3600u * 1000u + 600000), 0);
  EXPECT_EQ(cli(filter, "flow allow add hop=f1"), "OK - flow allow 0 added");
  EXPECT_EQ(flowFlood(filter, 26u * 3600u * 1000u + 1200000), 0);
}

// #71 "ii" (card 10a-6b): the flow guard keeps its own switch when the filter is off.
// Was FlowFilterOffObservesNothing.
TEST_F(FilterTest, FlowFilterOffStillHolds) {
  cli(filter, "flow hold");
  filter.setEnabled(false);
  EXPECT_GT(flowFlood(filter, 27u * 3600u * 1000u), 200);
  EXPECT_GT(filter.flowGuard().flowCount(), 0);
}

TEST_F(FilterTest, FlowOffStopsTheGuardWithTheFilterOff) {
  cli(filter, "flow off");
  filter.setEnabled(false);
  EXPECT_EQ(flowFlood(filter, 27u * 3600u * 1000u), 0);
  EXPECT_EQ(filter.flowGuard().flowCount(), 0);
}

// The store still offers its keys while the guard or the scorer runs, so a group
// packet is read as it is with the filter on, not judged as unreadable.
TEST_F(FilterTest, FilterOffStillOffersKeysToTheScorerAndTheGuard) {
  const uint8_t hash = filter.getChannel(storeIdx(filter, "Public"))->hash;
  mesh::GroupChannel found[4];
  filter.setEnabled(false);
  cli(filter, "spam off");
  cli(filter, "flow off");
  EXPECT_EQ(filter.searchChannelsByHash(&hash, found, 4), 0);   // all off: as stock
  cli(filter, "flow flag");
  EXPECT_EQ(filter.searchChannelsByHash(&hash, found, 4), 1);
  cli(filter, "flow off");
  cli(filter, "spam shadow");
  EXPECT_EQ(filter.searchChannelsByHash(&hash, found, 4), 1);
}

namespace {
// A source (the NOC's place) with one rule that drops everything.
struct DropEverything : FilterRuleSource {
  FilterRule rule;
  int passes = 0;
  DropEverything() { memset(&rule, 0, sizeof(rule)); rule.enabled = true; rule.action = FILTER_ACT_DROP; }
  int count(uint64_t) override { passes++; return 1; }
  FilterRule* at(int) override { return &rule; }
  bool alsoMatches(int, PacketHashCache&, const FilterMessage*, uint64_t) override { return true; }
};
}  // namespace

// #71 "ii": what `filter off` does stop. The owner's rules and a source's, in both passes,
// while the scorer and the guard run on.
TEST_F(FilterTest, FilterOffStopsTheOwnersAndASourcesRulesOnly) {
  cli(filter, "flow hold");
  cli(filter, "spam shadow");
  expectOk(filter, "add type=advert");
  expectOk(filter, "add chan=Public text=hello");
  DropEverything noc;
  filter.setRuleSource(&noc);
  auto advert = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 40);
  auto req = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ);
  EXPECT_EQ(filter.checkPacket(&advert, 0, nullptr), FILTER_ACT_DROP);   // the owner's rule
  EXPECT_EQ(filter.checkPacket(&req, 0, nullptr), FILTER_ACT_DROP);      // the source's
  EXPECT_EQ(spamMsg(filter, "Alice", "hello all", 1000000, 1), FILTER_ACT_DROP);
  filter.setEnabled(false);
  noc.passes = 0;
  const uint32_t scored = filter.getSpamScored();
  EXPECT_EQ(filter.checkPacket(&advert, 0, nullptr), FILTER_ACT_ALLOW);
  EXPECT_EQ(filter.checkPacket(&req, 0, nullptr), FILTER_ACT_ALLOW);
  EXPECT_EQ(spamMsg(filter, "Alice", "hello all", 1020000, 2), FILTER_ACT_ALLOW);
  EXPECT_EQ(noc.passes, 0);                               // the source is not even asked
  EXPECT_EQ(filter.getSpamScored(), scored + 1);          // the scorer still read it
  filter.setRuleSource(nullptr);
}

TEST_F(FilterTest, SrcMatchesTheSourceHashOfDatagrams) {
  expectOk(filter, "add src=a1");
  for (uint8_t type : DATAGRAM_TYPES) {
    for (uint8_t route : { (uint8_t)ROUTE_TYPE_FLOOD, (uint8_t)ROUTE_TYPE_DIRECT }) {
      EXPECT_EQ(check(filter, makeDatagram(route, type, HASH_B, 0xA1)), FILTER_ACT_DROP) << (int)type;
      EXPECT_EQ(check(filter, makeDatagram(route, type, HASH_B, 0xA2)), FILTER_ACT_ALLOW) << (int)type;
      // the destination byte is not the source
      EXPECT_EQ(check(filter, makeDatagram(route, type, 0xA1, HASH_B)), FILTER_ACT_ALLOW) << (int)type;
    }
  }
}

// A datagram carries one byte of the source hash: a longer ID is compared by
// its first byte there, like a path= entry longer than the packet's hash size.
TEST_F(FilterTest, SrcLongerIdComparesOneByteOnDatagrams) {
  expectOk(filter, "add src=a1b2c3d4");
  EXPECT_EQ(check(filter, makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, HASH_B, 0xA1)), FILTER_ACT_DROP);
  EXPECT_EQ(check(filter, makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, HASH_B, 0xB2)), FILTER_ACT_ALLOW);
}

TEST_F(FilterTest, SrcMatchesTheKeyPrefixOfAnonRequests) {
  expectOk(filter, "add src=a1b2c3d4");
  EXPECT_EQ(check(filter, makeAnonReq(HASH_B, KEY_A)), FILTER_ACT_DROP);
  const uint8_t near[4] = { 0xA1, 0xB2, 0xC3, 0xD5 };   // differs in the fourth byte only
  EXPECT_EQ(check(filter, makeAnonReq(HASH_B, near)), FILTER_ACT_ALLOW);
  EXPECT_EQ(check(filter, makeAnonReq(0xA1, KEY_S)), FILTER_ACT_ALLOW);   // addressed to a1, not from it

  expectOk(filter, "replace 0 src=a1b2");   // a shorter ID is a shorter prefix
  EXPECT_EQ(check(filter, makeAnonReq(HASH_B, near)), FILTER_ACT_DROP);
  const uint8_t far[4] = { 0xA1, 0xB3, 0xC3, 0xD4 };
  EXPECT_EQ(check(filter, makeAnonReq(HASH_B, far)), FILTER_ACT_ALLOW);
}

TEST_F(FilterTest, SrcMatchesTheKeyPrefixOfAdverts) {
  expectOk(filter, "add src=a1b2c3d4");
  EXPECT_EQ(check(filter, makeKeyAdvert(KEY_A)), FILTER_ACT_DROP);
  const uint8_t near[4] = { 0xA1, 0xB2, 0xC3, 0x00 };
  EXPECT_EQ(check(filter, makeKeyAdvert(near)), FILTER_ACT_ALLOW);
  auto shifted = makeKeyAdvert(KEY_S);   // the bytes at offset 1 are not an advert's key
  memcpy(&shifted.payload[1], KEY_A, 4);
  EXPECT_EQ(check(filter, shifted), FILTER_ACT_ALLOW);
}

// No source in the clear: an ACK is a checksum, a group packet starts with its
// channel hash, and trace, multipart, control and raw carry no node hash.
TEST_F(FilterTest, SrcNeverMatchesTypesWithoutASource) {
  expectOk(filter, "add peer=ee");   // every payload byte below is 0xEE
  for (uint8_t type : { PAYLOAD_TYPE_ACK, PAYLOAD_TYPE_GRP_TXT, PAYLOAD_TYPE_GRP_DATA, PAYLOAD_TYPE_TRACE,
                        PAYLOAD_TYPE_MULTIPART, PAYLOAD_TYPE_CONTROL, PAYLOAD_TYPE_RAW_CUSTOM }) {
    EXPECT_EQ(check(filter, makeDatagram(ROUTE_TYPE_FLOOD, type, 0xEE, 0xEE)), FILTER_ACT_ALLOW) << (int)type;
    EXPECT_EQ(check(filter, makeDatagram(ROUTE_TYPE_DIRECT, type, 0xEE, 0xEE)), FILTER_ACT_ALLOW) << (int)type;
  }
  EXPECT_EQ(filter.getRule(0)->hits, 0u);
  // and a packet too short to hold its addresses matches nothing
  EXPECT_EQ(check(filter, makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, 0xEE, 0xEE, 4)), FILTER_ACT_ALLOW);
  EXPECT_EQ(check(filter, makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, 0xEE, 0xEE, 5)), FILTER_ACT_DROP);
}

TEST_F(FilterTest, SrcListMatchesAnyOfItsIds) {
  expectOk(filter, "add src=a1,b7c0,5e010203 type=msg,advert");
  EXPECT_EQ(check(filter, makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, 0x01, 0xA1)), FILTER_ACT_DROP);
  EXPECT_EQ(check(filter, makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, 0x01, 0xB7)), FILTER_ACT_DROP);
  EXPECT_EQ(check(filter, makeKeyAdvert(KEY_S)), FILTER_ACT_DROP);
  EXPECT_EQ(check(filter, makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, 0x01, 0xC0)), FILTER_ACT_ALLOW);
  // type= still narrows it
  EXPECT_EQ(check(filter, makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, 0x01, 0xA1)), FILTER_ACT_ALLOW);
}

TEST_F(FilterTest, DstMatchesTheDestinationHash) {
  expectOk(filter, "add dst=a1b2c3d4");
  for (uint8_t type : DATAGRAM_TYPES) {
    EXPECT_EQ(check(filter, makeDatagram(ROUTE_TYPE_DIRECT, type, 0xA1, HASH_B)), FILTER_ACT_DROP) << (int)type;
    EXPECT_EQ(check(filter, makeDatagram(ROUTE_TYPE_DIRECT, type, HASH_B, 0xA1)), FILTER_ACT_ALLOW) << (int)type;
  }
  EXPECT_EQ(check(filter, makeAnonReq(0xA1, KEY_S)), FILTER_ACT_DROP);
  EXPECT_EQ(check(filter, makeAnonReq(HASH_B, KEY_A)), FILTER_ACT_ALLOW);   // from the node, not to it
  EXPECT_EQ(check(filter, makeKeyAdvert(KEY_A)), FILTER_ACT_ALLOW);         // an advert has no destination
}

TEST_F(FilterTest, PeerMatchesSourceOrDestination) {
  expectOk(filter, "add peer=a1b2c3d4");
  EXPECT_EQ(check(filter, makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, 0xA1, HASH_B)), FILTER_ACT_DROP);
  EXPECT_EQ(check(filter, makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, HASH_B, 0xA1)), FILTER_ACT_DROP);
  EXPECT_EQ(check(filter, makeAnonReq(HASH_B, KEY_A)), FILTER_ACT_DROP);
  EXPECT_EQ(check(filter, makeAnonReq(0xA1, KEY_S)), FILTER_ACT_DROP);
  EXPECT_EQ(check(filter, makeKeyAdvert(KEY_A)), FILTER_ACT_DROP);
  EXPECT_EQ(check(filter, makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, HASH_B, 0x5E)), FILTER_ACT_ALLOW);
  EXPECT_EQ(check(filter, makeKeyAdvert(KEY_S)), FILTER_ACT_ALLOW);
}

TEST_F(FilterTest, NodeListIsShownTheWayItWasTyped) {
  expectOk(filter, "add src=a1,B7c0 action=forward");
  expectOk(filter, "add dst=5e010203 route=direct");
  expectOk(filter, "add peer=0a type=msg");
  EXPECT_EQ(cli(filter, "list"), "0: forward src=A1,B7C0\n1: drop route=direct dst=5E010203\n2: drop type=msg peer=0A");
  EXPECT_EQ(cli(filter, "get 0"), "forward src=A1,B7C0 hits=0 air=0s");
  expectOk(filter, "replace 0 src=01,02,03,04,05,06,07,08");   // a full list
  EXPECT_EQ(cli(filter, "get 0"), "drop src=01,02,03,04,05,06,07,08 hits=0 air=0s");
  expectOk(filter, "replace 0 src=11 src=22");                 // the same key again replaces its list
  EXPECT_EQ(cli(filter, "get 0"), "drop src=22 hits=0 air=0s");
}

TEST_F(FilterTest, NodeListRejectsWhatItCannotMatch) {
  const char* const bad = "Err - value";
  EXPECT_EQ(cli(filter, "add src="), bad);
  EXPECT_EQ(cli(filter, "add src=a"), bad);            // half a byte
  EXPECT_EQ(cli(filter, "add src=a1b"), bad);
  EXPECT_EQ(cli(filter, "add src=a1b2c3d4e5"), bad);   // five bytes
  EXPECT_EQ(cli(filter, "add src=zz"), bad);
  EXPECT_EQ(cli(filter, "add src=a1,"), bad);
  EXPECT_EQ(cli(filter, "add src=a1,,b2"), bad);
  EXPECT_EQ(cli(filter, "add src=01,02,03,04,05,06,07,08,09"), "Err - range");   // nine IDs
  EXPECT_EQ(cli(filter, "add dst=Alice"), "Err - value");
  EXPECT_EQ(cli(filter, "add peer=xy"), "Err - value");
  // one list per rule: "from a1 to b2" is not silently read as one of the two
  EXPECT_EQ(cli(filter, "add src=a1 dst=b2"), "Err - value");
  EXPECT_EQ(cli(filter, "add peer=a1 src=a1"), "Err - value");
  // conditions that can never hold together
  const char* const never = "Err - value";
  EXPECT_EQ(cli(filter, "add src=a1 type=txt"), never);
  EXPECT_EQ(cli(filter, "add dst=a1 type=ack,trace"), never);
  EXPECT_EQ(cli(filter, "add src=a1 chanhash=11"), never);
  EXPECT_EQ(cli(filter, "add src=a1 chan=Public"), never);
  EXPECT_EQ(cli(filter, "add src=a1 sender=Bob"), never);
  EXPECT_EQ(cli(filter, "add src=a1 srcname=Bob"), never);
  EXPECT_EQ(cli(filter, "add src=a1 chan=#fresh"), never);
  EXPECT_EQ(filter.findChannel("#fresh"), nullptr);    // and the refusal took its channel back out
  EXPECT_EQ(filter.getNumRules(), 0);
  EXPECT_EQ(cli(filter, "add src=a1 type=txt,msg"), "OK - rule 0 added");   // one usable type is enough
}

TEST_F(FilterTest, SrcNameIsExactAndCaseSensitive) {
  expectOk(filter, "add chan=Public srcname=Spam");
  mesh::Packet pkt;
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "Spam", "buy"), FILTER_ACT_DROP);
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "spam", "buy"), FILTER_ACT_ALLOW);
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "Spammer", "buy"), FILTER_ACT_ALLOW);   // not a pattern:
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "NoSpam", "buy"), FILTER_ACT_ALLOW);    // no part matches
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "Sp.m", "buy"), FILTER_ACT_ALLOW);
  EXPECT_EQ(filter.getRule(0)->hits, 1u);
  // a name of pattern characters is a name
  expectOk(filter, "replace 0 srcname=^S.*$");
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "^S.*$", "x"), FILTER_ACT_DROP);
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "Spam", "x"), FILTER_ACT_ALLOW);
}

// case=any: srcname= ignores capitals as sender= and text= patterns do (card 10a-6c), after the
// look-alike folding, against a name written in lowercase. It is the rule's sender condition.
TEST_F(FilterTest, SrcNameWithCaseAnyIgnoresCapitals) {
  expectOk(filter, "add chan=Public srcname=spam case=any");
  EXPECT_EQ(cli(filter, "list"), "0: drop chan=Public srcname=spam case=any");
  mesh::Packet pkt;
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "spam", "buy"), FILTER_ACT_DROP);
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "SPAM", "buy"), FILTER_ACT_DROP);
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "Sp\xD0\x90M", "buy"), FILTER_ACT_DROP);   // Cyrillic A, then a capital
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "\xEF\xBC\xB3pam", "buy"), FILTER_ACT_DROP);   // fullwidth S
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "Spammer", "buy"), FILTER_ACT_ALLOW);   // still the whole name
  EXPECT_EQ(filter.getRule(0)->hits, 4u);
  // As with patterns: the name is written in lowercase, and srcname= alone is enough.
  EXPECT_EQ(cli(filter, "add srcname=Spam case=any"), "Err - value: case=any patterns must be lowercase");
  EXPECT_EQ(cli(filter, "add srcname=Sp\xD0\x90m case=any"), "Err - value: case=any patterns must be lowercase");
  expectOk(filter, "add srcname=bot case=any text=^ad");
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "BOT", "ad 1"), FILTER_ACT_DROP);
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "BOT", "AD 1"), FILTER_ACT_DROP);
  // Without case=any it stays exact.
  expectOk(filter, "replace 0 chan=Public srcname=spam");
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "SPAM", "buy"), FILTER_ACT_ALLOW);
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "spam", "buy"), FILTER_ACT_DROP);
}

// The spam scorer's look-alike folding, applied to the name on both sides.
TEST_F(FilterTest, SrcNameFoldsLookAlikes) {
  expectOk(filter, "add srcname=Spam");
  mesh::Packet pkt;
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "Sp\xD0\xB0m", "x"), FILTER_ACT_DROP);        // Cyrillic a
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "Sp\xE2\x80\x8B" "am", "x"), FILTER_ACT_DROP);   // zero-width space
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "\xEF\xBC\xB3pam", "x"), FILTER_ACT_DROP);    // fullwidth S
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "Sp\xC3\xA4m", "x"), FILTER_ACT_ALLOW);       // a-umlaut is another letter
  // and the rule may be typed in the dressed-up spelling
  expectOk(filter, "replace 0 srcname=Sp\xD0\xB0m");
  EXPECT_EQ(cli(filter, "list"), "0: drop srcname=Spam");
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "Spam", "x"), FILTER_ACT_DROP);
}

TEST_F(FilterTest, SrcNameCombinesWithChanAndText) {
  expectOk(filter, "chan add #foo");
  expectOk(filter, "add chan=#foo srcname=\"Bad Bot\" text=^ad");
  EXPECT_EQ(cli(filter, "list"), "0: drop chan=#foo srcname=\"Bad Bot\" text=^ad");
  mesh::Packet pkt;
  EXPECT_EQ(contentCheck(filter, pkt, "#foo", "Bad Bot", "ad 1"), FILTER_ACT_DROP);
  EXPECT_EQ(contentCheck(filter, pkt, "#foo", "Bad Bot", "hello"), FILTER_ACT_ALLOW);
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "Bad Bot", "ad 1"), FILTER_ACT_ALLOW);
  EXPECT_EQ(contentCheck(filter, pkt, "#foo", "Bad", "ad 1"), FILTER_ACT_ALLOW);
}

// A name is content: nothing but decrypted group text has one.
TEST_F(FilterTest, SrcNameOnlyMatchesDecryptedGroupText) {
  expectOk(filter, "add srcname=Spam");
  EXPECT_EQ(check(filter, makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT)), FILTER_ACT_ALLOW);   // not decrypted here
  EXPECT_EQ(check(filter, makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, 1, 2)), FILTER_ACT_ALLOW);
  auto payload = makeGroupText("Spam", "x");
  auto data = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_DATA, payload.len);
  auto chan = channelFromStore(filter, 0);
  EXPECT_EQ(filter.checkContent(&data, PAYLOAD_TYPE_GRP_DATA, chan, payload.data, payload.len, nullptr),
            FILTER_ACT_ALLOW);
  EXPECT_EQ(cli(filter, "add srcname=Spam type=advert"), "Err - value");
}

TEST_F(FilterTest, SrcNameRejectsBadValues) {
  EXPECT_EQ(cli(filter, "add srcname="), "Err - value");
  EXPECT_EQ(cli(filter, std::string("add srcname=" + std::string(32, 'n')).c_str()),
            "Err - value");
  EXPECT_EQ(cli(filter, std::string("add srcname=" + std::string(120, 'n')).c_str()),
            "Err - value");
  EXPECT_EQ(cli(filter, "add srcname=\xE2\x80\x8B"), "Err - value");   // folds to nothing
  EXPECT_EQ(cli(filter, std::string("add srcname=" + std::string(31, 'n')).c_str()), "OK - rule 0 added");
  // sender= and srcname= are two readings of one stored name
  EXPECT_EQ(cli(filter, "add sender=^Bob srcname=Bob"), "Err - value");
  EXPECT_EQ(cli(filter, "add srcname=Bob sender=^Bob"), "Err - value");
  EXPECT_EQ(cli(filter, "add srcname=Bob srcname=Rob"), "OK - rule 1 added");
  EXPECT_EQ(cli(filter, "get 1"), "drop srcname=Rob hits=0 air=0s");
  // a sender= pattern is still a pattern
  expectOk(filter, "add sender=^Bo");
  mesh::Packet pkt;
  EXPECT_EQ(contentCheck(filter, pkt, "Public", "Bobby", "x"), FILTER_ACT_DROP);
  EXPECT_EQ(filter.getRule(2)->hits, 1u);
}

TEST_F(FilterTest, NodeListAndSrcNamePersist) {
  expectOk(filter, "add type=advert");
  expectOk(filter, "add peer=a1b2c3d4,b7 action=forward");
  expectOk(filter, "add chan=Public srcname=Alice action=forward");
  expectOk(filter, "add dst=5e01");
  filter.save(&fs);
  EXPECT_EQ(fs.files[CFG_FILE][0], CFG_VERSION);   // no version bump: the rule records are v7
  // header, four records, one channel, then one field per list: id, length,
  // rule index, 5 bytes per ID, CRC
  EXPECT_EQ(fs.files[CFG_FILE].size(), 7u + 4 * 190 + 50 + (5 + 2 * 5) + (5 + 1 * 5));

  FilterRules restored;
  restored.begin(&fs);
  EXPECT_EQ(cli(restored, "list"),
            "0: drop type=advert\n1: forward peer=A1B2C3D4,B7\n2: forward chan=Public srcname=Alice\n3: drop dst=5E01");
  EXPECT_EQ(check(restored, makeAnonReq(HASH_B, KEY_A)), FILTER_ACT_FORWARD);
  EXPECT_EQ(check(restored, makeDatagram(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_TXT_MSG, 0x5E, 0x09)), FILTER_ACT_DROP);
  mesh::Packet pkt;
  EXPECT_EQ(contentCheck(restored, pkt, "Public", "Alice", "hi"), FILTER_ACT_FORWARD);
  EXPECT_EQ(contentCheck(restored, pkt, "Public", "Alice2", "hi"), FILTER_ACT_ALLOW);

  // deleting the rules that had lists takes their fields out of the file again
  expectOk(restored, "del 3");
  expectOk(restored, "del 1");
  restored.save(&fs);
  EXPECT_EQ(fs.files[CFG_FILE].size(), 7u + 2 * 190 + 50);
}

// A config that uses none of the new conditions is the file it always was.
TEST_F(FilterTest, ConfigWithoutNodeListsHasNoAppendedFields) {
  expectOk(filter, "add type=advert");
  expectOk(filter, "add chan=Public sender=^Bob");
  filter.save(&fs);
  EXPECT_EQ(fs.files[CFG_FILE].size(), 7u + 2 * 190 + 50);
  EXPECT_EQ(fs.files[CFG_FILE][7 + 187], 0);
  EXPECT_EQ(fs.files[CFG_FILE][7 + 190 + 187], 0);
}

// The list lives in an appended field. When the field is missing or damaged
// the rule keeps an empty list and matches nothing: it never becomes a rule
// for every sender (which for `src=<spammer>` would be "drop everything").
TEST_F(FilterTest, RuleWhoseNodeListIsLostMatchesNothing) {
  expectOk(filter, "add src=a1");
  expectOk(filter, "add type=advert");
  filter.save(&fs);
  const std::vector<uint8_t> good = fs.files[CFG_FILE];
  const size_t fields_at = 7 + 2 * 190 + 50;
  ASSERT_EQ(good.size(), fields_at + 10);
  const auto src_a1 = makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, HASH_B, 0xA1);

  for (int damage = 0; damage < 4; damage++) {
    std::vector<uint8_t> f = good;
    if (damage == 0) f.resize(fields_at);            // field never written
    if (damage == 1) f.resize(good.size() - 1);      // cut short
    if (damage == 2) f[fields_at + 4] ^= 0x01;       // bit rot in an ID: the CRC fails
    if (damage == 3) f[fields_at + 1] = 200;         // a length no field of this firmware has
    NativeFS bad;
    bad.files[CFG_FILE] = f;
    FilterRules restored;
    restored.begin(&bad);
    ASSERT_EQ(restored.getNumRules(), 2) << damage;   // later rules keep their indices
    EXPECT_EQ(cli(restored, "list"), "0: drop src=\n1: drop type=advert") << damage;
    EXPECT_EQ(check(restored, src_a1), FILTER_ACT_ALLOW) << damage;
    EXPECT_EQ(check(restored, makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, 0, 0)), FILTER_ACT_ALLOW) << damage;
    EXPECT_EQ(check(restored, makeKeyAdvert(KEY_S)), FILTER_ACT_DROP) << damage;
  }
}

TEST_F(FilterTest, AppendedFieldsAreValidatedAndUnknownOnesSkipped) {
  expectOk(filter, "add src=a1");
  expectOk(filter, "add type=advert");
  filter.save(&fs);
  std::vector<uint8_t> base = fs.files[CFG_FILE];
  base.resize(7 + 2 * 190 + 50);   // records only
  const auto src_a1 = makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, HASH_B, 0xA1);
  const auto src_c9 = makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, HASH_B, 0xC9);
  auto load = [&](std::vector<std::vector<uint8_t>> fields, FilterRules& into) {
    NativeFS f;
    f.files[CFG_FILE] = base;
    for (auto& fld : fields) f.files[CFG_FILE].insert(f.files[CFG_FILE].end(), fld.begin(), fld.end());
    into.begin(&f);
  };
  {   // a field from a later firmware comes first: skipped, the list after it still loads
    FilterRules r;
    load({ cfgField(77, { 1, 2, 3 }), cfgField(1, { 0, 1, 0xC9, 0, 0, 0 }) }, r);
    EXPECT_EQ(cli(r, "list"), "0: drop src=C9\n1: drop type=advert");
    EXPECT_EQ(check(r, src_c9), FILTER_ACT_DROP);
    EXPECT_EQ(check(r, src_a1), FILTER_ACT_ALLOW);
  }
  const std::vector<std::vector<uint8_t>> refused = {
    { 0, 0, 0xC9, 0, 0, 0 },            // an ID of no bytes would match every sender
    { 0, 5, 0xC9, 0, 0, 0 },            // an ID longer than its storage
    { 0, 1, 0xC9, 0, 0 },               // not whole entries
    { 0 },                              // no entry at all
    { 1, 1, 0xC9, 0, 0, 0 },            // rule 1 has no src=/dst=/peer=
    { 2, 1, 0xC9, 0, 0, 0 },            // no such rule
  };
  for (size_t i = 0; i < refused.size(); i++) {
    FilterRules r;
    load({ cfgField(1, refused[i]) }, r);
    EXPECT_EQ(cli(r, "list"), "0: drop src=\n1: drop type=advert") << i;
    EXPECT_EQ(check(r, src_c9), FILTER_ACT_ALLOW) << i;
  }
}

// Byte 187 says a node list belongs to the rule. Set by hand with no field in
// the file, the rule loads with its empty list, like any rule whose list is lost.
TEST_F(FilterTest, ExtBitWithoutItsFieldLoadsAnEmptyList) {
  expectOk(filter, "add type=msg");
  filter.save(&fs);
  std::vector<uint8_t> f = fs.files[CFG_FILE];
  patchRule0Byte(f, 187, FILTER_EXT_SRC);
  NativeFS hand;
  hand.files[CFG_FILE] = f;
  FilterRules restored;
  restored.begin(&hand);
  ASSERT_EQ(restored.getNumRules(), 1);
  EXPECT_EQ(cli(restored, "list"), "0: drop type=msg src=");
  EXPECT_EQ(check(restored, makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, 1, 2)), FILTER_ACT_ALLOW);
  // an exact-name bit with no name stored is refused: it would read as "any sender"
  patchRule0Byte(f, 187, FILTER_EXT_SRCNAME);
  hand.files[CFG_FILE] = f;
  FilterRules refused;
  refused.begin(&hand);
  EXPECT_EQ(refused.getNumRules(), 0);
}

TEST_F(FilterTest, InsertPutsTheRuleAtItsIndex) {
  expectOk(filter, "add hops=11");
  expectOk(filter, "add hops=22");
  filter.getRule(0)->hits = 5;
  filter.getRule(1)->hits = 7;
  EXPECT_EQ(cli(filter, "insert 0 srcname=Spam"), "OK - rule 0 inserted");
  EXPECT_EQ(cli(filter, "list"), "0: drop srcname=Spam\n1: drop hops=[11,11]\n2: drop hops=[22,22]");
  EXPECT_EQ(filter.getRule(0)->hits, 0u);
  EXPECT_EQ(filter.getRule(1)->hits, 5u);   // counters travel with the rules that moved up
  EXPECT_EQ(filter.getRule(2)->hits, 7u);
  EXPECT_EQ(cli(filter, "insert 2 src=a1 action=forward"), "OK - rule 2 inserted");
  EXPECT_EQ(cli(filter, "insert 4 type=ack"), "OK - rule 4 inserted");   // one past the end is `add`
  EXPECT_EQ(cli(filter, "list"),
            "0: drop srcname=Spam\n1: drop hops=[11,11]\n2: forward src=A1\n3: drop hops=[22,22]\n4: drop type=ack");
}

TEST_F(FilterTest, InsertRefusedChangesNothing) {
  expectOk(filter, "add hops=11");
  EXPECT_EQ(cli(filter, "insert"), "Err - value");
  EXPECT_EQ(cli(filter, "insert src=a1"), "Err - value");
  EXPECT_EQ(cli(filter, "insert 2 src=a1"), "Err - range");
  EXPECT_EQ(cli(filter, "insert 0x0 src=a1"), "Err - value");
  EXPECT_EQ(cli(filter, "insert 0 src=zz"), "Err - value");
  EXPECT_EQ(cli(filter, "insert 0 chan=#fresh bogus=1"), "Err - not found");
  EXPECT_EQ(filter.findChannel("#fresh"), nullptr);
  EXPECT_EQ(cli(filter, "list"), "0: drop hops=[11,11]");
  filter.clearRules();
  for (int i = 0; i < FILTER_MAX_RULES; i++) expectOk(filter, "add type=advert");
  EXPECT_EQ(cli(filter, "insert 0 src=a1"), "Err - full");
  EXPECT_EQ(filter.getNumRules(), FILTER_MAX_RULES);
}

TEST_F(FilterTest, ReplaceSwapsARuleInPlace) {
  expectOk(filter, "add hops=11");
  expectOk(filter, "add hops=22 throttle=60");
  expectOk(filter, "add hops=33");
  expectOk(filter, "disable 1");
  filter.getRule(1)->hits = 9;
  EXPECT_EQ(cli(filter, "replace 1 src=a1 action=forward"), "OK - rule 1 replaced");
  EXPECT_EQ(cli(filter, "list"), "0: drop hops=[11,11]\n1: forward src=A1\n2: drop hops=[33,33]");
  EXPECT_EQ(cli(filter, "get 1"), "forward src=A1 hits=0 air=0s");   // a fresh rule: enabled, counters at zero
  // nothing of the old rule is left behind, a node list included
  EXPECT_EQ(cli(filter, "replace 1 type=advert"), "OK - rule 1 replaced");
  EXPECT_EQ(cli(filter, "get 1"), "drop type=advert hits=0 air=0s");
  EXPECT_EQ(check(filter, makeKeyAdvert(KEY_S)), FILTER_ACT_DROP);
  EXPECT_EQ(filter.getNumRules(), 3);
}

TEST_F(FilterTest, ReplaceRefusedLeavesTheOldRule) {
  expectOk(filter, "add src=a1 action=forward");
  filter.getRule(0)->hits = 4;
  EXPECT_EQ(cli(filter, "replace"), "Err - value");
  EXPECT_EQ(cli(filter, "replace 1 type=advert"), "Err - not found");
  EXPECT_EQ(cli(filter, "replace 0 src=a1 dst=b2"), "Err - value");
  EXPECT_EQ(cli(filter, "replace 0 chan=#fresh src=a1"),
            "Err - value");
  EXPECT_EQ(filter.findChannel("#fresh"), nullptr);
  EXPECT_EQ(cli(filter, "get 0"), "forward src=A1 hits=4 air=0s");
  EXPECT_EQ(check(filter, makeDatagram(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, HASH_B, 0xA1)), FILTER_ACT_FORWARD);
}

TEST_F(FilterTest, ReplaceWorksWithAFullList) {
  for (int i = 0; i < FILTER_MAX_RULES; i++) expectOk(filter, "add type=advert");
  EXPECT_EQ(cli(filter, "replace 31 peer=a1 action=forward"), "OK - rule 31 replaced");
  EXPECT_EQ(cli(filter, "get 31"), "forward peer=A1 hits=0 air=0s");
  EXPECT_EQ(filter.getNumRules(), FILTER_MAX_RULES);
}

// A verdict stashed for a group packet under the old rules must not survive an
// insert or a replace (markDirty() forgets it).
TEST_F(FilterTest, InsertAndReplaceForgetAStashedVerdict) {
  expectOk(filter, "add srcname=Spam");
  mesh::Packet pkt;
  ASSERT_EQ(contentCheck(filter, pkt, "Public", "Spam", "x"), FILTER_ACT_DROP);
  expectOk(filter, "replace 0 srcname=Other");
  EXPECT_EQ(filter.checkPacket(&pkt, 0, nullptr), FILTER_ACT_ALLOW);
  ASSERT_EQ(contentCheck(filter, pkt, "Public", "Other", "x"), FILTER_ACT_DROP);
  expectOk(filter, "insert 0 type=ack");
  expectOk(filter, "del 1");
  EXPECT_EQ(filter.checkPacket(&pkt, 0, nullptr), FILTER_ACT_ALLOW);
}

// Remote admin: the handlers change RAM only, the loop writes the file later.
TEST_F(FilterTest, InsertAndReplaceSaveLazilyAndPersist) {
  g_mock_millis += LAZY_SAVE_DELAY_MS;
  filter.loop(&fs);   // SetUp's edits are on disk
  const size_t writes = fs.write_open_attempts;
  expectOk(filter, "add type=advert");
  expectOk(filter, "insert 0 src=a1b2c3d4");
  expectOk(filter, "replace 1 srcname=Spam");
  filter.loop(&fs);
  EXPECT_EQ(fs.write_open_attempts, writes);   // neither the handlers nor the loop, yet
  g_mock_millis += LAZY_SAVE_DELAY_MS;
  filter.loop(&fs);
  EXPECT_GT(fs.write_open_attempts, writes);

  FilterRules rebooted;
  rebooted.begin(&fs);
  EXPECT_EQ(cli(rebooted, "list"), "0: drop src=A1B2C3D4\n1: drop srcname=Spam");
}

//
// A repeater locked to one client: everything is dropped unless it is from or
// to the client, or an ACK (which names nobody). What is checked here is every
// relay decision the repeater is asked for along the way. Packets addressed to
// the repeater itself (the client logging in to it, its replies) never reach
// the filter: Mesh::onRecvPacket() answers them before any forwarding hook.
TEST_F(FilterTest, AllowlistRecipeEndToEnd) {
  expectOk(filter, "add peer=a1b2c3d4 action=forward");
  expectOk(filter, "add type=ack,multipart len=[4,7] action=forward");
  expectOk(filter, "add chan=Public srcname=Alice action=forward");
  expectOk(filter, "add");   // everything else
  ASSERT_EQ(cli(filter, "list"),
            "0: forward peer=A1B2C3D4\n1: forward type=ack,multipart len=[4,7]\n"
            "2: forward chan=Public srcname=Alice\n3: drop");
  const uint8_t A = 0xA1, S = 0x5E, B = HASH_B;
  const uint8_t FLOOD = ROUTE_TYPE_FLOOD, DIRECT = ROUTE_TYPE_DIRECT;

  // the client announces itself; a stranger's advert goes nowhere
  EXPECT_EQ(check(filter, makeKeyAdvert(KEY_A)), FILTER_ACT_FORWARD);
  EXPECT_EQ(check(filter, makeKeyAdvert(KEY_S)), FILTER_ACT_DROP);

  // the client logs in to a room server or repeater behind this one, and is answered
  EXPECT_EQ(check(filter, makeAnonReq(B, KEY_A)), FILTER_ACT_FORWARD);
  EXPECT_EQ(check(filter, makeDatagram(FLOOD, PAYLOAD_TYPE_RESPONSE, A, B)), FILTER_ACT_FORWARD);
  // the path comes back, then requests and replies run direct through this repeater
  EXPECT_EQ(check(filter, makeDatagram(FLOOD, PAYLOAD_TYPE_PATH, A, B)), FILTER_ACT_FORWARD);
  EXPECT_EQ(check(filter, makeDatagram(DIRECT, PAYLOAD_TYPE_PATH, B, A)), FILTER_ACT_FORWARD);
  EXPECT_EQ(check(filter, makeDatagram(DIRECT, PAYLOAD_TYPE_REQ, B, A)), FILTER_ACT_FORWARD);
  EXPECT_EQ(check(filter, makeDatagram(DIRECT, PAYLOAD_TYPE_RESPONSE, A, B)), FILTER_ACT_FORWARD);

  // a message out by flood, the path return that carries its ACK, then direct
  // messages with ACKs of either length, single and multipart
  EXPECT_EQ(check(filter, makeDatagram(FLOOD, PAYLOAD_TYPE_TXT_MSG, B, A)), FILTER_ACT_FORWARD);
  EXPECT_EQ(check(filter, makeDatagram(FLOOD, PAYLOAD_TYPE_PATH, A, B, 40)), FILTER_ACT_FORWARD);
  EXPECT_EQ(check(filter, makeDatagram(DIRECT, PAYLOAD_TYPE_TXT_MSG, B, A)), FILTER_ACT_FORWARD);
  EXPECT_EQ(check(filter, makeDatagram(DIRECT, PAYLOAD_TYPE_TXT_MSG, A, B)), FILTER_ACT_FORWARD);
  for (uint16_t len : { 4, 6 }) {
    EXPECT_EQ(check(filter, makePacket(DIRECT, PAYLOAD_TYPE_ACK, len, 1, 1)), FILTER_ACT_FORWARD) << len;
    EXPECT_EQ(check(filter, makePacket(FLOOD, PAYLOAD_TYPE_ACK, len, 1, 1)), FILTER_ACT_FORWARD) << len;
    EXPECT_EQ(check(filter, makePacket(DIRECT, PAYLOAD_TYPE_MULTIPART, len + 1, 1, 1)), FILTER_ACT_FORWARD) << len;
  }

  // the client's channel messages, by name (which anyone can claim)
  mesh::Packet grp;
  EXPECT_EQ(contentCheck(filter, grp, "Public", "Alice", "hello"), FILTER_ACT_FORWARD);
  EXPECT_EQ(filter.checkPacket(&grp, 0, nullptr), FILTER_ACT_FORWARD);

  // everyone else: logins, messages both ways, requests, paths, chatter, traces
  EXPECT_EQ(check(filter, makeAnonReq(B, KEY_S)), FILTER_ACT_DROP);
  const uint8_t almost[4] = { 0xA1, 0xB2, 0xC3, 0x00 };   // shares three key bytes with the client
  EXPECT_EQ(check(filter, makeAnonReq(B, almost)), FILTER_ACT_DROP);
  EXPECT_EQ(check(filter, makeKeyAdvert(almost)), FILTER_ACT_DROP);
  for (uint8_t type : DATAGRAM_TYPES) {
    EXPECT_EQ(check(filter, makeDatagram(FLOOD, type, B, S)), FILTER_ACT_DROP) << (int)type;
    EXPECT_EQ(check(filter, makeDatagram(DIRECT, type, S, B)), FILTER_ACT_DROP) << (int)type;
  }
  EXPECT_EQ(contentCheck(filter, grp, "Public", "Mallory", "hello"), FILTER_ACT_DROP);
  EXPECT_EQ(check(filter, makePacket(FLOOD, PAYLOAD_TYPE_GRP_TXT, 40, 1, 1)), FILTER_ACT_DROP);   // a channel it has no key for
  EXPECT_EQ(check(filter, makePacket(DIRECT, PAYLOAD_TYPE_TRACE, 20, 1, 1)), FILTER_ACT_DROP);
  EXPECT_EQ(check(filter, makePacket(DIRECT, PAYLOAD_TYPE_MULTIPART, 40, 1, 1)), FILTER_ACT_DROP);   // not an ACK's size
  EXPECT_EQ(check(filter, makePacket(FLOOD, PAYLOAD_TYPE_ACK, 20, 1, 1)), FILTER_ACT_DROP);

  // what one hash byte cannot tell apart: a stranger whose key starts with the
  // client's first byte passes on datagrams (documented in FILTER.md)
  EXPECT_EQ(check(filter, makeDatagram(FLOOD, PAYLOAD_TYPE_TXT_MSG, B, 0xA1)), FILTER_ACT_FORWARD);

  // a second client is one more ID in the same rule, and survives a reboot
  expectOk(filter, "replace 0 peer=a1b2c3d4,5e010203 action=forward");
  EXPECT_EQ(check(filter, makeAnonReq(B, KEY_S)), FILTER_ACT_FORWARD);
  filter.save(&fs);
  FilterRules rebooted;
  rebooted.begin(&fs);
  EXPECT_EQ(check(rebooted, makeAnonReq(B, KEY_S)), FILTER_ACT_FORWARD);
  EXPECT_EQ(check(rebooted, makeDatagram(FLOOD, PAYLOAD_TYPE_TXT_MSG, B, 0x77)), FILTER_ACT_DROP);
  EXPECT_EQ(check(rebooted, makePacket(DIRECT, PAYLOAD_TYPE_ACK, 6, 1, 1)), FILTER_ACT_FORWARD);
}

// Review F12 (10a-5/6 review): a protected packet (setAdminPacket: a verified NOC or fleet
// message) is neither scored nor held with `filter off`, while the scorer drops and the guard holds.
TEST_F(FilterTest, ProtectedPacketIsNeitherScoredNorHeldWithTheFilterOff) {
  warmSpam(filter, fs);
  cli(filter, "spam drop");
  cli(filter, "flow hold");
  filter.setEnabled(false);
  ASSERT_GT(flowFlood(filter, 27u * 3600u * 1000u), 200);      // the guard holds with the filter off
  const uint32_t held = filter.flowGuard().heldPackets();
  filter.setAdminPacket(true);
  EXPECT_EQ(flowPkt(filter, g_mock_millis + 1000, 0xF1, 0x22, 6, 3, true), FILTER_ACT_ALLOW);
  filter.setAdminPacket(true);
  EXPECT_EQ(flowPkt(filter, g_mock_millis + 1000, 0xF1, 0x22, 6, 5, false), FILTER_ACT_ALLOW);   // unread too
  EXPECT_EQ(filter.flowGuard().heldPackets(), held);
  filter.endReceive();
  EXPECT_EQ(flowPkt(filter, g_mock_millis + 1000, 0xF1, 0x22, 6, 4, true), FILTER_ACT_DROP);       // unprotected: held
  filter.endReceive();
  cli(filter, "flow off");
  const uint32_t scored = filter.getSpamScored();
  filter.setAdminPacket(true);
  EXPECT_EQ(spamBurst(filter, FILTER_ACT_ALLOW, g_mock_millis + 100000), 0);
  EXPECT_EQ(filter.getSpamScored(), scored);
  filter.endReceive();
  EXPECT_GT(spamBurst(filter, FILTER_ACT_DROP, g_mock_millis + 1000000, 3), 0);                     // unprotected: scored
}
