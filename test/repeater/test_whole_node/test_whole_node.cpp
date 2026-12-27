#include <gtest/gtest.h>
#include <memory>
#include <string>
#include <vector>
#include "MyMesh.h"
#include "KeyedChannel.h"
#include "PacketFilter.h"
#include "old_files.h"

Board board;
Driver radio_driver;
VolatileRTCClock rtc_clock;
SensorManager sensors;
HostSerial Serial;
fs::FS LittleFS;
static struct HostRNG : mesh::RNG {
  void random(uint8_t* d, size_t n) override { while (n--) *d++ = (uint8_t)rand(); }
} rng;
static ArduinoMillis host_ms;
mesh::LocalIdentity radio_new_identity() { return mesh::LocalIdentity(&rng); }
unsigned long POWERSAVING_FIRSTSLEEP_SECS = 120;   // main.cpp

typedef std::vector<uint8_t> Bytes;
static const uint32_t NOW = 1900000000;   // later than this firmware's build

static Bytes wire(uint8_t type, const uint8_t* payload, int len) {
  mesh::Packet p;
  p.header = ROUTE_TYPE_FLOOD | (type << PH_TYPE_SHIFT);
  p.setPathHashSizeAndCount(1, 0);
  memcpy(p.payload, payload, len);
  p.payload_len = len;
  uint8_t out[255];
  return Bytes(out, out + p.writeTo(out));
}

// The node. The features are single objects that live as long as the program, so
// one test's settings are the next one's unless it says otherwise: see SetUp().
struct Node {
  mesh::LocalIdentity id;
  std::unique_ptr<SimpleMeshTables> tables;
  std::unique_ptr<MyMesh> mesh;
  void run(int ms) {
    for (int i = 0; i < ms; i += 100) { g_ms += 100; rtc_clock.tick(); mesh->loop(); }
  }
  void boot() {
    mesh.reset();
    board.rebooted = false;
    radio_driver.in.clear();
    radio_driver.tx = LORA_TX_POWER;
    tables.reset(new SimpleMeshTables());
    mesh.reset(new MyMesh(board, radio_driver, host_ms, rng, rtc_clock, *tables));
    mesh->self_id = id;
    mesh->begin(&LittleFS);
    run(1000);
    radio_driver.out.clear();
    radio_driver.out_dbm.clear();
  }
  std::string cmd(const std::string& command) {
    char in[200], reply[400] = "";
    strcpy(in, command.c_str());
    mesh->handleCommand(0, in, reply);
    return reply;
  }
};

struct WholeNode : public ::testing::Test {
  static mesh::LocalIdentity keys() { static mesh::LocalIdentity k(&rng); return k; }
  Node node;
  void SetUp() override {
    LittleFS.files.clear();
    LittleFS.full = false;
    rtc_clock.setCurrentTime(NOW);
    node.id = keys();
    node.boot();
    for (const char* c : {"ham off", "fleet off", "fleet forget all", "fleet tag clear", "bot off", "battery off", "qos off",
                          "req off", "req threshold 90", "req budget 60", "filter clear", "filter off",
                          "filter spam default", "clock mesh off"}) node.cmd(c);
    LittleFS.files.clear();
    node.mesh.reset();
  }
  void start() { node.boot(); }
  std::string cmd(const std::string& c) { return node.cmd(c); }
  static bool starts(const std::string& s, const char* with) { return s.compare(0, strlen(with), with) == 0; }
  void loadOldFiles() { for (const OldFile& f : kOldFiles) LittleFS.files[f.name] = f.bytes; }

  // A fleet message on the air, with the key 00 01 .. 0f.
  Bytes fleetPacket(const std::string& text, uint32_t ts) {
    uint8_t secret[32] = {}, data[200] = {}, p[255];
    for (int i = 0; i < 16; i++) secret[i] = i;
    uint8_t h[32];
    mesh::Utils::sha256(h, 32, secret, 16);
    const std::string body = "sam: " + text;
    memcpy(data, &ts, 4);
    memcpy(data + 5, body.data(), body.size());
    p[0] = h[0];
    return wire(PAYLOAD_TYPE_GRP_TXT, p, 1 + mesh::Utils::encryptThenMAC(secret, p + 1, data, 5 + body.size()));
  }
  void fleetOn() {
    ASSERT_TRUE(starts(cmd("fleet chan set 000102030405060708090a0b0c0d0e0f"), "OK"));
    ASSERT_EQ(cmd("fleet on"), "OK - fleet on");
  }
};
#define EXPECT_STARTS(reply, with) do { const std::string r_ = (reply); EXPECT_EQ(r_.substr(0, strlen(with)), with) << r_; } while (0)

// ---------------------------------------------------------------- settings of 0.3.2 and 0.3.3

TEST_F(WholeNode, EverySettingOfBbn032And033ComesAcross) {
  loadOldFiles();
  for (int start_no = 1; start_no <= 2; start_no++) {
    SCOPED_TRACE(start_no);
    start();
    // /filter_cfg
    EXPECT_STARTS(cmd("filter"), "on; rules 3/32; chans 3/32; ratelimit advert 24h;");
    EXPECT_EQ(cmd("filter list"), "0: drop chan=#test sender=^Bot$\n1: drop type=advert hops=[4,63] prob=50\n"
                                  "2: disabled forward chan=#wardriving throttle=60");
    EXPECT_EQ(cmd("filter chan list"), "0:Public:11 1:#test:D9 2:#wardriving:81");
    // /spam_cfg, /qos_cfg
    EXPECT_STARTS(cmd("filter spam"), "spam drop; threshold 80;");
    EXPECT_STARTS(cmd("qos"), "qos active;");
    EXPECT_STARTS(cmd("req"), "req drop; threshold 85; budget 120/h;");
    // /meshclock, /batt_cfg, /ham_cfg, /fleet_cfg, /bot_cfg
    EXPECT_NE(cmd("clock mesh").find("slots=4/6 tol=200/90"), std::string::npos) << cmd("clock mesh");
    EXPECT_STARTS(cmd("clock mesh"), "on ");
    EXPECT_NE(cmd("battery").find("3300"), std::string::npos) << cmd("battery");
    EXPECT_NE(cmd("ham").find("N0CALL"), std::string::npos) << cmd("ham");
    EXPECT_STARTS(cmd("ham"), "waiting - node name must include N0CALL");   // on, and as 0.3.3 said
    EXPECT_STARTS(cmd("fleet"), "on, chan h=BE, tags 1/8;");
    EXPECT_EQ(cmd("fleet tag list"), "tags: roof");
    EXPECT_NE(cmd("bot").find("Rover"), std::string::npos) << cmd("bot");
    EXPECT_NE(cmd("bot").find("8D"), std::string::npos) << cmd("bot");
    // /bbn-ooh.json, /regions2, /bbn-any-region.json, /prefs.json
    EXPECT_EQ(cmd("get out_of_hours.begin"), "> 1 (UTC)");
    EXPECT_EQ(cmd("get out_of_hours.end"), "> 5 (UTC)");
    const std::string regions = cmd("region");
    EXPECT_NE(regions.find("* F"), std::string::npos) << regions;
    EXPECT_NE(regions.find(" uk^ F"), std::string::npos) << regions;
    EXPECT_NE(regions.find("any F"), std::string::npos) << regions;
    EXPECT_EQ(cmd("get name"), "> Hill 1");
    EXPECT_EQ(cmd("get repeat"), "> off");
    EXPECT_STREQ(node.mesh->getNodePrefs()->password, "s3cret");
    // The old limit was the chip's, 22. A board's own limit applies from the first start.
    EXPECT_EQ(cmd("get tx"), "> " + std::to_string(TX_POWER_MAX_DBM < 20 ? TX_POWER_MAX_DBM : 20));
    node.run(20000);
  }
  // Moved to the shared file, so 0.3 finds none of these and starts with the defaults.
  for (const char* gone : {"/filter_cfg", "/spam_cfg", "/qos_cfg", "/meshclock", "/batt_cfg", "/ham_cfg", "/fleet_cfg", "/bot_cfg"})
    EXPECT_FALSE(LittleFS.exists(gone)) << gone;
  EXPECT_TRUE(LittleFS.exists("/model_cfg"));   // not used, not touched
}

TEST_F(WholeNode, OldSpamAndTrafficSettingsAreKeptUntilTheNewFileIsWritten) {
  loadOldFiles();
  LittleFS.full = true;
  start();
  EXPECT_STARTS(cmd("filter spam"), "spam drop; threshold 80;");
  EXPECT_TRUE(LittleFS.exists("/spam_cfg"));
  EXPECT_TRUE(LittleFS.exists("/qos_cfg"));
}

TEST_F(WholeNode, SettingsMadeInBetweenWinOverAForgottenOldFile) {
  start();   // a build that didn't know the old files, in between: take its marker out by hand
  cmd("filter spam shadow");
  cmd("qos shadow");
  node.run(5000);
  Bytes& f = LittleFS.files["/fork_cfg"];
  bool cut = false;
  for (size_t i = 4; i + 6 <= f.size();) {
    const size_t len = 6 + (f[i + 2] | f[i + 3] << 8);
    if ((f[i] | f[i + 1] << 8) == 0x8011) { f.erase(f.begin() + i, f.begin() + i + len); cut = true; break; }
    i += len;
  }
  ASSERT_TRUE(cut);
  LittleFS.files["/spam_cfg"] = {1, 2, 80};
  LittleFS.files["/qos_cfg"] = {1, 2, 2, 85, 120, 0};
  start();
  EXPECT_STARTS(cmd("filter spam"), "spam shadow; threshold 90;");
  EXPECT_STARTS(cmd("qos"), "qos shadow;");
  EXPECT_STARTS(cmd("req"), "req off;");
}

TEST_F(WholeNode, DamagedOldSpamAndTrafficFilesChangeNothing) {
  LittleFS.files["/spam_cfg"] = {1, 3, 80};
  LittleFS.files["/qos_cfg"] = {1, 2, 2, 85};
  start();
  EXPECT_STARTS(cmd("filter spam"), "spam off; threshold 90;");
  EXPECT_STARTS(cmd("qos"), "qos off");
}

// ---------------------------------------------------------------- transmit power

TEST_F(WholeNode, ASavedPowerAboveTheBoardsLimitStartsAtTheLimit) {
  start();
  node.mesh->getNodePrefs()->tx_power_dbm = 22;   // as stock allows on a Station G2
  node.mesh->savePrefs();
  start();
  const int want = TX_POWER_MAX_DBM < 22 ? TX_POWER_MAX_DBM : 22;
  EXPECT_EQ(radio_driver.tx, want);
  EXPECT_EQ(cmd("get tx"), "> " + std::to_string(want));
}

TEST_F(WholeNode, HamModeKeepsToTheBoardsLimit) {
  loadOldFiles();   // a saved ham power of 27 dBm
  start();
  EXPECT_EQ(cmd("set name N0CALL Hill"), "OK");   // ham mode does nothing until the name has the callsign
  const int limit = TX_POWER_MAX_DBM < 22 ? TX_POWER_MAX_DBM : 22;
  for (int dbm = limit + 1; dbm <= 30; dbm++) {
    EXPECT_STARTS(cmd("ham tx " + std::to_string(dbm)), "Err");
    EXPECT_LE(radio_driver.tx, limit);
  }
  node.mesh->sendSelfAdvertisement(100, true);
  node.run(20000);
  ASSERT_FALSE(radio_driver.out_dbm.empty());
  for (int8_t dbm : radio_driver.out_dbm) EXPECT_LE(dbm, limit);
  EXPECT_STARTS(cmd("ham tx 12"), "OK");
  radio_driver.out_dbm.clear();
  node.mesh->sendSelfAdvertisement(100, true);
  node.run(20000);
  ASSERT_FALSE(radio_driver.out_dbm.empty());
  EXPECT_EQ(radio_driver.out_dbm.back(), 12);
}

// ---------------------------------------------------------------- fleet, scripts and USB against the admin commands

struct Admin {   // a remote admin with the password
  mesh::LocalIdentity id{&rng};
  uint8_t secret[32];
  explicit Admin(const mesh::LocalIdentity& node) { id.calcSharedSecret(secret, node.pub_key); }
  Bytes login(const mesh::LocalIdentity& node, uint32_t ts, const char* password) {
    uint8_t d[64] = {}, p[255];
    memcpy(d, &ts, 4);
    strcpy((char*)d + 4, password);
    p[0] = node.pub_key[0];
    memcpy(p + 1, id.pub_key, 32);
    return wire(PAYLOAD_TYPE_ANON_REQ, p, 33 + mesh::Utils::encryptThenMAC(secret, p + 33, d, 5 + strlen(password)));
  }
  Bytes text(const mesh::LocalIdentity& node, uint32_t ts, const std::string& s) {
    uint8_t d[200] = {}, p[255];
    memcpy(d, &ts, 4);
    d[4] = TXT_TYPE_CLI_DATA << 2;
    memcpy(d + 5, s.data(), s.size());
    p[0] = node.pub_key[0];
    p[1] = id.pub_key[0];
    return wire(PAYLOAD_TYPE_TXT_MSG, p, 2 + mesh::Utils::encryptThenMAC(secret, p + 2, d, 5 + s.size()));
  }
  std::string reply() {
    std::string last;
    for (const Bytes& w : radio_driver.out) {
      mesh::Packet k;
      if (!k.readFrom(w.data(), w.size()) || k.getPayloadType() != PAYLOAD_TYPE_TXT_MSG || k.payload[0] != id.pub_key[0]) continue;
      uint8_t d[256];
      const int n = mesh::Utils::MACThenDecrypt(secret, d, k.payload + 2, k.payload_len - 2);
      if (n > 5) { d[n] = 0; last = (char*)d + 5; }
    }
    return last;
  }
};

TEST_F(WholeNode, AFleetJobAScriptOrUsbCannotReachAdminRecovery) {
  start();
  strcpy(node.mesh->getNodePrefs()->password, "adminpw");
  fleetOn();
  cmd("set tx 10");
  Admin admin(node.id);
  auto give = [&](const Bytes& w) {
    radio_driver.out.clear();
    radio_driver.in.push_back(w);
    node.run(12000);
    return admin.reply();
  };
  give(admin.login(node.id, NOW, "adminpw"));
  const std::string prepared = give(admin.text(node.id, NOW + 1, "admin prepare"));
  ASSERT_EQ(prepared.compare(0, 24, "Now send: admin confirm "), 0) << prepared;   // it works for a remote admin
  const std::string confirm = prepared.substr(10, 46) + " set tx 13";

  // The same code from anywhere else does nothing.
  EXPECT_STARTS(cmd(confirm), "Unknown");
  EXPECT_STARTS(cmd("admin prepare"), "Unknown");
  uint32_t ts = rtc_clock.getCurrentTime();
  give(fleetPacket("!id r1\n" + confirm, ts));
  give(fleetPacket("!id r2\nadmin prepare", ts + 1));
  EXPECT_EQ(cmd("get tx"), "> 10");
  EXPECT_NE(cmd("fleet").find("scripts ran:2"), std::string::npos) << cmd("fleet");
  for (const std::string& w : {confirm, std::string("Now send")}) EXPECT_EQ(Serial.out.find("-> " + w), std::string::npos);

  // Lines a job may never run, and one it may.
  const std::string before = Serial.out;
  give(fleetPacket("!id r3\nidentity sign 00112233", ts + 20));
  give(fleetPacket("!id r4\nget prv.key", ts + 21));
  give(fleetPacket("!id r5\npassword other", ts + 22));
  EXPECT_EQ(Serial.out.substr(before.size()).find("cli[r"), std::string::npos) << Serial.out.substr(before.size());
  EXPECT_STREQ(node.mesh->getNodePrefs()->password, "adminpw");
  give(fleetPacket("!id r6\nset tx 11", ts + 23));
  EXPECT_EQ(cmd("get tx"), "> 11");

  // The remote admin's own code still works afterwards.
  give(admin.text(node.id, NOW + 3, confirm));
  EXPECT_EQ(cmd("get tx"), "> 13");
}

TEST_F(WholeNode, TheAdminPasswordCannotBeMadeBlank) {
  start();
  NodePrefs* prefs = node.mesh->getNodePrefs();
  strcpy(prefs->password, "adminpw");
  strcpy(prefs->guest_password, "guestpw");   // without one, `password ` was already refused
  for (const char* blank : {"password ", "password  ", "password                     "}) {
    EXPECT_EQ(cmd(blank), "Error, admin password can't be blank");
    EXPECT_STREQ(prefs->password, "adminpw");
  }
  EXPECT_EQ(cmd("password newpw"), "password now: newpw");
  EXPECT_STREQ(prefs->password, "newpw");
}

// Over the mesh, `identity sign` is for an admin whose password isn't the default or empty.
TEST_F(WholeNode, IdentitySignOverTheMeshNeedsARealAdminPassword) {
  start();
  char* password = node.mesh->getNodePrefs()->password;
  strcpy(password, "adminpw");
  Admin admin(node.id);
  uint32_t ts = NOW;
  auto give = [&](const Bytes& w) {
    radio_driver.out.clear();
    radio_driver.in.push_back(w);
    node.run(6000);
    return admin.reply();
  };
  auto direct = [&](const std::string& text) { return give(admin.text(node.id, ++ts, text)); };
  auto confirmed = [&](const std::string& text) {
    const std::string prepared = direct("admin prepare");
    return prepared.size() < 56 ? prepared : direct(prepared.substr(10, 46) + " " + text);
  };
  const std::string sign = "identity sign " + std::string(64, '5');
  give(admin.login(node.id, ts, "adminpw"));
  EXPECT_EQ(direct(sign).size(), 147u);
  EXPECT_EQ(confirmed(sign).size(), 147u);
  for (const char* weak : {"", "password"}) {   // an older version could save an empty one
    strcpy(password, weak);
    EXPECT_STARTS(direct(sign), "Error: the admin password is still the default or empty");
    EXPECT_STARTS(confirmed(sign), "Error: the admin password is still the default or empty");
    char in[200], usb[200] = "";   // USB isn't affected
    strcpy(in, sign.c_str());
    node.mesh->handleCommand(0, in, usb, nullptr, &Serial);
    EXPECT_EQ(strlen(usb), 130u) << usb;
  }
}

// ---------------------------------------------------------------- saving

TEST_F(WholeNode, AFailedSaveSaysSo) {
  start();
  cmd("set out_of_hours.begin 2");
  node.mesh->savePrefs();
  LittleFS.full = true;
  for (const char* c : {"set out_of_hours.begin 3", "set name Other", "set tx 9"}) EXPECT_STARTS(cmd(c), "Err - NOT SAVED");
  LittleFS.full = false;
  EXPECT_EQ(cmd("set out_of_hours.begin 3"), "OK");
  start();
  EXPECT_EQ(cmd("get out_of_hours.begin"), "> 3 (UTC)");
}

// ---------------------------------------------------------------- `any` region and the filter

TEST_F(WholeNode, FilterRulesCanNameTheAnyRegion) {
  start();
  EXPECT_STARTS(cmd("region allowf any"), "OK");
  EXPECT_STARTS(cmd("filter add region=any action=drop"), "OK");
  EXPECT_STARTS(cmd("filter on"), "OK");
  uint8_t junk[40];
  auto relayed = [&](uint8_t route) {
    rng.random(junk, sizeof(junk));
    junk[0] = node.id.pub_key[0] ^ 1;
    Bytes w = wire(PAYLOAD_TYPE_TXT_MSG, junk, 34);
    if (route == ROUTE_TYPE_TRANSPORT_FLOOD) {   // a scope that this node has no key for
      w[0] = (w[0] & ~PH_ROUTE_MASK) | route;
      const uint8_t codes[4] = {0x34, 0x12, 0, 0};
      w.insert(w.begin() + 1, codes, codes + 4);
    }
    radio_driver.out.clear();
    radio_driver.in.push_back(w);
    node.run(8000);
    return radio_driver.out.size();
  };
  EXPECT_EQ(relayed(ROUTE_TYPE_TRANSPORT_FLOOD), 0u);
  EXPECT_EQ(relayed(ROUTE_TYPE_FLOOD), 1u);   // unscoped is not `any`
  cmd("filter clear");
  EXPECT_EQ(relayed(ROUTE_TYPE_TRANSPORT_FLOOD), 1u);
  EXPECT_STARTS(cmd("region denyf any"), "OK");
  EXPECT_EQ(relayed(ROUTE_TYPE_TRANSPORT_FLOOD), 0u);
}

// ---------------------------------------------------------------- relays that must get through

TEST_F(WholeNode, EveryWaitingFleetMessageIsProtectedNotOnlyTheNewest) {
  start();
  fleetOn();
  uint32_t ts = rtc_clock.getCurrentTime();
  auto counts = [&] {
    const std::string r = cmd("relay protection");
    const size_t at = r.find("fleet protected "), over = r.find("over limit ", at);
    if (at == std::string::npos || over == std::string::npos) { ADD_FAILURE() << r; return std::make_pair(0L, 0L); }
    return std::make_pair(atol(r.c_str() + at + 16), atol(r.c_str() + over + 11));
  };
  const auto before = counts();
  for (int i = 0; i < 3; i++) radio_driver.in.push_back(fleetPacket("!id p" + std::to_string(i) + "\nver", ts + i));
  node.run(500);
  EXPECT_EQ(counts().first, before.first + 3);
  // A recording from yesterday doesn't use up the allowance.
  radio_driver.in.push_back(fleetPacket("!id p9\nver", ts - 86400));
  node.run(500);
  EXPECT_EQ(counts(), std::make_pair(before.first + 3, before.second));
}

// ---------------------------------------------------------------- a feed rule on a # channel nobody here added

static void hashtagKey(const char* name, uint8_t (&secret)[32], uint8_t& tag) {
  memset(secret, 0, sizeof(secret));
  mesh::Utils::sha256(secret, 16, (const uint8_t*)name, strlen(name));
  mesh::Utils::sha256(&tag, 1, secret, 16);
}
static Bytes channelText(const char* name, const std::string& body, uint32_t ts) {
  uint8_t secret[32], data[200] = {}, p[255];
  hashtagKey(name, secret, p[0]);
  memcpy(data, &ts, 4);
  memcpy(data + 5, body.data(), body.size());
  return wire(PAYLOAD_TYPE_GRP_TXT, p, 1 + mesh::Utils::encryptThenMAC(secret, p + 1, data, 5 + body.size()));
}
// One signed feed part for everyone.
static Bytes feedPart(const mesh::LocalIdentity& noc, uint32_t revision, const Bytes& records) {
  Bytes m{0xB7, 0xFF, uint8_t(revision), uint8_t(revision >> 8), uint8_t(revision >> 16), uint8_t(revision >> 24), 0, 1, 1,
          0, uint8_t(records.size())};
  m.insert(m.end(), records.begin(), records.end());
  uint8_t signature[64], secret[32], p[255];
  noc.sign(signature, m.data(), m.size());
  Bytes plain{0xB7, 0xFF, uint8_t(m.size() - 2 + 64)};
  plain.insert(plain.end(), m.begin() + 2, m.end());
  plain.insert(plain.end(), signature, signature + 64);
  hashtagKey("#noc", secret, p[0]);
  return wire(PAYLOAD_TYPE_GRP_DATA, p, 1 + mesh::Utils::encryptThenMAC(secret, p + 1, plain.data(), plain.size()));
}

// One of the feed's rules, and what it does to the last message on #far.
struct FarRule { const char* what; Bytes rule[2]; const char* count; bool drops; };   // [0] has nothing to do with #far
static Bytes named(const char* name) { Bytes b{uint8_t(strlen(name))}; b.insert(b.end(), name, name + strlen(name)); return b; }
static Bytes feedRule(uint8_t kind, std::initializer_list<Bytes> fields) {
  Bytes b{kind, 1, 0x31};
  for (const Bytes& f : fields) b.insert(b.end(), f.begin(), f.end());
  b[1] = b.size() - 2;
  return b;
}
static std::vector<FarRule> farRules() {
  uint8_t secret[32], far;
  hashtagKey("#far", secret, far);
  const uint8_t other = far ^ 1;
  Bytes nobody = named("#nobody"), sparing{0x1A, 9, 1};
  sparing.insert(sparing.end(), nobody.begin(), nobody.end());
  const Bytes kinds{8, 2, 0x20, 0}, fromHere{5, 2, 0, 0}, fromAfar{0x0B, 1, 0x99}, slow{4, 2, 60, 0}, count{0x1D, 0};
  return {
    {"by name", {{0xE0, 14, 0x31, 7, 4, '#', 'f', 'a', 'x', 2, 5, '^', 'S', 'p', 'a', 'm'},
                 {0xE0, 14, 0x31, 7, 4, '#', 'f', 'a', 'r', 2, 5, '^', 'S', 'p', 'a', 'm'}}, " drops=1 ", true},
    {"1A, counted only", {feedRule(0xE0, {{6, 1, other}, {0x1A, 1, 1}, count}), feedRule(0xE0, {{6, 1, far}, {0x1A, 1, 1}, count})}, " shadow=6 ", false},
    // Nobody stores #near either, so its messages are counted too.
    {"1A in a packet rule, counted only", {feedRule(0xE3, {kinds, fromAfar, sparing, count}), feedRule(0xE3, {kinds, fromHere, sparing, count})}, " shadow=12 ", false},
    {"1B, counted only", {feedRule(0xE0, {{6, 1, other}, slow, {0x1B, 3, 0, 1, 1}, count}), feedRule(0xE0, {{6, 1, far}, slow, {0x1B, 3, 0, 1, 1}, count})}, " shadow=", false},
  };
}

TEST_F(WholeNode, AFeedRuleOnAChannelNobodyAddedIsSeenByNothingElse) {
  for (const auto& rule : farRules()) {
  SCOPED_TRACE(rule.what);
  mesh::LocalIdentity noc(&rng);
  char hex[65];
  mesh::Utils::toHex(hex, noc.pub_key, 32);
  std::string seen[2], relays[2];
  for (int with : {0, 1}) {   // the same traffic, with a rule on another channel and with one on #far
    SetUp();
    start();
    auto usb = [&](const std::string& command) {   // for the noc commands
      char in[200], reply[400] = "";
      strcpy(in, command.c_str());
      node.mesh->handleCommand(0, in, reply, nullptr, &Serial);
      return std::string(reply);
    };
    cmd("filter flow reset");
    EXPECT_STARTS(cmd("filter on"), "OK");
    EXPECT_STARTS(cmd("filter spam drop"), "OK");
    EXPECT_STARTS(cmd("filter add action=drop text=secret"), "OK");
    EXPECT_STARTS(usb(std::string("noc trust ") + hex), "OK");
    fleetOn();
    cmd("bot on");
    const std::string channels = cmd("filter chan list");
    node.run(5000);
    const auto files = LittleFS.files;
    radio_driver.in.push_back(feedPart(noc, rtc_clock.getCurrentTime(), rule.rule[with]));
    node.run(6000);
    EXPECT_NE(usb("noc rules").find("1/1 schema=01 id=31 "), std::string::npos) << usb("noc rules") << usb("noc caps");
    cmd("filter stats reset");
    auto relayed = [&](const char* channel, const char* body) {
      radio_driver.out.clear();
      radio_driver.in.push_back(channelText(channel, body, rtc_clock.getCurrentTime()));
      node.run(9000);
      return radio_driver.out.size();
    };
    for (const char* body : {"Alice: hello", "Bob: a secret", "Bob: !ping", "Alice: ping", "Rover: test"}) {
      relays[with] += std::to_string(relayed("#far", body)) + std::to_string(relayed("#near", body));
    }
    for (const char* c : {"filter", "filter stats", "filter list", "filter get 0", "filter spam", "filter spam last",
                          "filter flow", "filter chan list", "fleet", "bot"}) seen[with] += cmd(c) + "\n";
    EXPECT_EQ(relayed("#far", "Spammer: buy"), with && rule.drops ? 0u : 1u);
    EXPECT_EQ(relayed("#near", "Spammer: buy"), 1u);
    if (with) EXPECT_NE(usb("noc rules").find(rule.count), std::string::npos) << usb("noc rules");
    else EXPECT_NE(usb("noc rules").find("=0 left="), std::string::npos) << usb("noc rules");
    EXPECT_EQ(cmd("filter chan list"), channels);
    node.run(10000);
    EXPECT_TRUE(LittleFS.files == files);
    usb("noc reset");
  }
  EXPECT_EQ(relays[0], relays[1]);
  EXPECT_EQ(seen[0], seen[1]);
  }
}

// A feed rule stops a message being relayed. It never keeps it from the owner's bot or fleet.
TEST_F(WholeNode, AFeedRuleSilencesNeitherTheBotNorTheFleet) {
  mesh::LocalIdentity noc(&rng);
  char hex[65];
  mesh::Utils::toHex(hex, noc.pub_key, 32);
  start();
  const auto usb = [&](const std::string& command) {
    char in[200], reply[400] = "";
    strcpy(in, command.c_str());
    node.mesh->handleCommand(0, in, reply, nullptr, &Serial);
    return std::string(reply);
  };
  EXPECT_STARTS(cmd("filter on"), "OK");
  EXPECT_STARTS(cmd("bot chan #far"), "OK");
  EXPECT_STARTS(cmd("bot on"), "OK");
  EXPECT_STARTS(usb(std::string("noc trust ") + hex), "OK");
  uint32_t revision = rtc_clock.getCurrentTime();
  const auto rules = [&](const Bytes& records) {
    radio_driver.in.push_back(feedPart(noc, revision++, records));
    node.run(6000);
    EXPECT_NE(usb("noc rules").find("1/1 schema=01 id=31 drops=0"), std::string::npos) << usb("noc rules") << usb("noc caps");
  };
  const auto sent = [&](const char* body) {   // texts out: the message relayed, and the bot's answer
    node.run(60000);
    radio_driver.out.clear();
    radio_driver.in.push_back(channelText("#far", body, rtc_clock.getCurrentTime()));
    node.run(20000);
    int texts = 0;   // not the node's own adverts
    for (const auto& packet : radio_driver.out) texts += ((packet[0] >> PH_TYPE_SHIFT) & PH_TYPE_MASK) == PAYLOAD_TYPE_GRP_TXT;
    return texts;
  };
  EXPECT_EQ(sent("Alice: ping"), 2);
  rules({0xE0, 13, 0x31, 7, 4, '#', 'f', 'a', 'r', 3, 4, 'p', 'i', 'n', 'g'});
  EXPECT_EQ(sent("Bob: ping"), 1);
  EXPECT_NE(usb("noc rules").find(" drops=1 "), std::string::npos) << usb("noc rules");

  // Every group text, whatever its channel.
  rules({0xE3, 5, 0x31, 8, 2, 0x20, 0});
  EXPECT_EQ(sent("Carol: ping"), 1);
  fleetOn();
  const auto ran = [&] { const std::string r = cmd("fleet"); return atoi(r.c_str() + r.find("scripts ran:") + 12); };
  const int before = ran();
  radio_driver.in.push_back(fleetPacket("!id feed1\nver", rtc_clock.getCurrentTime()));
  node.run(6000);
  EXPECT_EQ(ran(), before + 1) << cmd("fleet");

  // The owner's own rule hides the message from the bot, as it always did.
  EXPECT_STARTS(cmd("filter add action=drop text=ping"), "OK");
  EXPECT_EQ(sent("Dave: ping"), 0);
  usb("noc reset");
  cmd("bot off");
}

// A rule for messages nobody here can read counts the owner's fleet and bot channels as read,
// with those features on and turned off.
TEST_F(WholeNode, AnUnreadableRuleSparesTheFleetAndBotChannelsOnOrOff) {
  mesh::LocalIdentity noc(&rng);
  char hex[65];
  mesh::Utils::toHex(hex, noc.pub_key, 32);
  start();
  const auto usb = [&](const std::string& command) {
    char in[200], reply[400] = "";
    strcpy(in, command.c_str());
    node.mesh->handleCommand(0, in, reply, nullptr, &Serial);
    return std::string(reply);
  };
  const auto relayed = [&](const Bytes& packet) {
    node.run(60000);
    radio_driver.out.clear();
    radio_driver.in.push_back(packet);
    node.run(9000);
    int same = 0;   // the packet itself, not the bot's answer or an advert
    for (const auto& out : radio_driver.out)   // relayed with a longer path: the same payload at the end
      same += out.size() > packet.size() && memcmp(out.data() + out.size() - 20, packet.data() + packet.size() - 20, 20) == 0;
    return same > 0;
  };
  EXPECT_STARTS(cmd("filter on"), "OK");
  fleetOn();
  EXPECT_STARTS(cmd("bot chan #botty"), "OK");
  EXPECT_STARTS(usb(std::string("noc trust ") + hex), "OK");
  radio_driver.in.push_back(feedPart(noc, rtc_clock.getCurrentTime(), feedRule(0xE3, {{8, 2, 0x60, 0}, {5, 2, 0, 0}, {0x1A, 1, 1}})));
  node.run(6000);
  ASSERT_NE(usb("noc rules").find("1/1 schema=01 id=31"), std::string::npos) << usb("noc rules");
  EXPECT_STARTS(cmd("filter chan add #mine"), "OK");
  EXPECT_TRUE(relayed(channelText("#mine", "Ann: a stored channel", rtc_clock.getCurrentTime())));   // the check works
  EXPECT_FALSE(relayed(channelText("#stranger", "x: y", rtc_clock.getCurrentTime())));
  int job = 0;
  for (const char* state : {"on", "off"}) {
    EXPECT_STARTS(cmd(std::string("fleet ") + state), "OK");
    EXPECT_STARTS(cmd(std::string("bot ") + state), "OK");
    EXPECT_TRUE(relayed(fleetPacket("!id saved" + std::to_string(++job) + "\nver", rtc_clock.getCurrentTime()))) << "fleet " << state;
    EXPECT_TRUE(relayed(channelText("#botty", "Ann: hello all", rtc_clock.getCurrentTime()))) << "bot " << state;
  }
  usb("noc reset");
}

// Public is spared as ham mode's key only once ham mode is on or set up. With Public deleted from
// the filter and ham mode never used, nothing here reads it.
TEST_F(WholeNode, PublicDeletedAndHamModeNeverSetUpIsUnreadable) {
  mesh::LocalIdentity noc(&rng);
  char hex[65];
  mesh::Utils::toHex(hex, noc.pub_key, 32);
  // Ham mode in this rig outlives a test, and an earlier one set a callsign. An unreadable old
  // ham file makes the next start load nothing, as on a node that never had ham mode set up.
  LittleFS.files["/ham_cfg"] = {};
  start();
  const auto usb = [&](const std::string& command) {
    char in[200], reply[400] = "";
    strcpy(in, command.c_str());
    node.mesh->handleCommand(0, in, reply, nullptr, &Serial);
    return std::string(reply);
  };
  const auto publicText = [&](const std::string& body) {
    uint8_t secret[32] = {}, data[200] = {}, p[255];
    mesh::Utils::fromHex(secret, 16, MESHCORE_PUBLIC_PSK_HEX);
    mesh::Utils::sha256(p, 1, secret, 16);
    const uint32_t ts = rtc_clock.getCurrentTime();
    memcpy(data, &ts, 4);
    memcpy(data + 5, body.data(), body.size());
    return wire(PAYLOAD_TYPE_GRP_TXT, p, 1 + mesh::Utils::encryptThenMAC(secret, p + 1, data, 5 + body.size()));
  };
  const auto relayed = [&](const Bytes& packet) {
    node.run(60000);
    radio_driver.out.clear();
    radio_driver.in.push_back(packet);
    node.run(20000);   // the relay waits a random while
    int same = 0;
    for (const auto& out : radio_driver.out)
      same += out.size() > packet.size() && memcmp(out.data() + out.size() - 20, packet.data() + packet.size() - 20, 20) == 0;
    return same > 0;
  };
  EXPECT_STARTS(cmd("filter on"), "OK");
  EXPECT_STARTS(cmd("filter chan del Public"), "OK");
  ASSERT_EQ(cmd("ham callsign"), "no callsign set");
  EXPECT_STARTS(usb(std::string("noc trust ") + hex), "OK");
  radio_driver.in.push_back(feedPart(noc, rtc_clock.getCurrentTime(), feedRule(0xE3, {{8, 2, 0x60, 0}, {5, 2, 0, 0}, {0x1A, 1, 1}})));
  node.run(6000);
  ASSERT_NE(usb("noc rules").find("1/1 schema=01 id=31"), std::string::npos) << usb("noc rules");
  EXPECT_STARTS(cmd("filter chan add #mine"), "OK");
  EXPECT_TRUE(relayed(channelText("#mine", "Ann: a stored channel", rtc_clock.getCurrentTime())));   // the check works
  relayed(publicText("Ann: hello"));
  EXPECT_NE(usb("noc rules").find(" drops=1 "), std::string::npos) << usb("noc rules");   // the rule stopped it
  EXPECT_STARTS(cmd("filter chan add Public " MESHCORE_PUBLIC_PSK_HEX), "OK");
  relayed(publicText("Ann: hello again"));
  EXPECT_NE(usb("noc rules").find(" drops=1 "), std::string::npos) << usb("noc rules");   // stored again: readable
  usb("noc reset");
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
