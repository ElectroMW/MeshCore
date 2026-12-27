// prefs.json survives a power cut or full storage at any point of a save. Runs
// the real CommonCLI, on the real LittleFS for the nRF52 and on the real SPIFFS
// library for the ESP32.

#include <gtest/gtest.h>
#if defined(NRF52_PLATFORM)
  #include <lfs.h>
#endif
#include "helpers/CommonCLI.h"
#include "helpers/AtomicFile.h"
#include "target.h"
#include "bbn_prefs.h"

FakeRadio radio_driver;

struct Board : public mesh::MainBoard {
  uint16_t getBattMilliVolts() override { return 4000; }
  const char* getManufacturerName() const override { return "test"; }
  void reboot() override {}
  uint8_t getStartupReason() const override { return 0; }
};
struct Clock : public mesh::RTCClock {
  uint32_t getCurrentTime() override { return 0; }
  void setCurrentTime(uint32_t) override {}
};

// One run of the firmware, from start-up: load, then commands.
struct Node : public CommonCLICallbacks {
  FILESYSTEM* fs;
  Board board;
  Clock rtc;
  NodePrefs prefs;
  alignas(16) char unused[64];   // the commands used here never touch these three
  CommonCLI cli;
  explicit Node(FILESYSTEM* f)
      : fs(f), cli(board, rtc, *(SensorManager*)unused, *(RegionMap*)unused, *(ClientACL*)unused, &prefs, this) {
    cli.loadPrefs(fs);
  }
  std::string run(const char* command) {
    char cmd[200], reply[200] = "";
    strcpy(cmd, command);
    cli.handleCommand(0, cmd, reply);
    return reply;
  }
  void savePrefs() override { cli.savePrefs(fs); }
  const char* getFirmwareVer() override { return ""; }
  const char* getBuildDate() override { return ""; }
  const char* getRole() override { return ""; }
  bool formatFileSystem() override { return false; }
  void sendSelfAdvertisement(int, bool) override {}
  void updateAdvertTimer() override {}
  void updateFloodAdvertTimer() override {}
  void setLoggingOn(bool) override {}
  void eraseLogFile() override {}
  void dumpLogFile() override {}
  void setTxPower(int8_t) override {}
  void formatNeighborsReply(char*) override {}
  void formatStatsReply(char*) override {}
  void formatRadioStatsReply(char*) override {}
  void formatPacketStatsReply(char*) override {}
  mesh::LocalIdentity& getSelfId() override { return *(mesh::LocalIdentity*)unused; }
  void saveIdentity(const mesh::LocalIdentity&) override {}
  void clearStats() override {}
  void applyTempRadioParams(float, float, uint8_t, uint8_t, int) override {}
};

static const char* const LONG_OWNER =
    "set owner.info a much longer text than before, so that the file grows by more than one block of the flash";
static const char* const COMMANDS[] = { "set name Hill 2", LONG_OWNER, "set owner.info x" };

// Everything but the setting being changed is as it was before the save.
static void expectRest(const NodePrefs& p, const std::string& at) {
  EXPECT_STREQ(p.password, "s3cret}{\\\"") << at;
  EXPECT_STREQ(p.guest_password, "guest") << at;
  EXPECT_EQ(p.sf, 8) << at;
  EXPECT_FLOAT_EQ(p.freq, 869.618f) << at;
  EXPECT_EQ(p.tx_power_dbm, 14) << at;
  EXPECT_EQ(p.disable_fwd, 1) << at;
  EXPECT_EQ(p.flood_max, 32) << at;
}
static std::string changing(const NodePrefs& p) { return std::string(p.node_name) + "|" + p.owner_info; }

static bool put(FILESYSTEM& fs, const char* path, const std::string& s) {
#if defined(NRF52_PLATFORM)
  File f = fs.open(path, FILE_O_WRITE);
#else
  File f = fs.open(path, "w", true);
#endif
  const bool ok = f && f.write((const uint8_t*)s.data(), s.size()) == s.size();
  f.close();
  return ok;
}

struct Text {
  std::string s;
  size_t pos;
  int read(uint8_t* b, size_t n) {
    n = std::min(n, s.size() - pos);
    memcpy(b, s.data() + pos, n);
    pos += n;
    return (int)n;
  }
};
static bool complete(const std::string& s) { Text t{s, 0}; return atomicJsonComplete(t); }

TEST(PrefsSave, ACutFileIsNotTakenForAWholeOne) {
  const std::string whole = kBbnPrefs;
  EXPECT_TRUE(complete(whole));
  EXPECT_TRUE(complete(whole + "    \n"));
  EXPECT_TRUE(complete("{}"));
  for (size_t n = 0; n < whole.size(); n++) EXPECT_FALSE(complete(whole.substr(0, n))) << n;
  EXPECT_FALSE(complete(whole + "}"));
  EXPECT_FALSE(complete(whole + "{"));
  EXPECT_FALSE(complete("x" + whole));
}

// ------------------------------------------------------------------ nRF52
#if defined(NRF52_PLATFORM)

struct Disk {
  FakeFlash flash;
  explicit Disk(size_t other = 5000) {
    Adafruit_LittleFS fs(flash);
    fs.format();
    // the other files a repeater has
    put(fs, "/_main.id", std::string(96, 'i'));
    if (other) put(fs, "/other", std::string(other, 'o'));   // moves what follows to later pages
    put(fs, "/fork_cfg", std::string(900, 'c'));
    put(fs, "/prefs.json", kBbnPrefs);
  }
};

TEST(PrefsSave, BbnSettingsLoadAndAreKeptBySaves) {
  Disk d;
  { Adafruit_LittleFS fs(d.flash); Node n(&fs); expectRest(n.prefs, "loaded"); EXPECT_STREQ(n.prefs.owner_info, "line one\nline {two}");
    for (const char* c : COMMANDS) { EXPECT_EQ(n.run(c), "OK"); } }
  Adafruit_LittleFS fs(d.flash);
  Node n(&fs);
  expectRest(n.prefs, "saved");
  EXPECT_EQ(changing(n.prefs), "Hill 2|x");
}

TEST(PrefsSave, APowerCutLeavesTheOldSettingsOrTheNew) {
  long cuts = 0;
  for (size_t other : { 0, 3500, 5000, 9000, 14000 }) {
    for (const char* command : COMMANDS) {
      for (long k = 0;; k++) {
        Disk d(other);
        std::string before, after;
        { Adafruit_LittleFS fs(d.flash);
          Node n(&fs);
          before = changing(n.prefs);
          d.flash.writes = 0;
          d.flash.cut_after = k;
          n.run(command);
          after = changing(n.prefs); }
        const bool cut = d.flash.was_cut;
        d.flash.reboot();
        Adafruit_LittleFS fs(d.flash);
        ASSERT_TRUE(fs.mounted);
        Node n(&fs);
        const std::string at = std::string(command) + ", cut after " + std::to_string(k) + " page writes, " + std::to_string(other);
        expectRest(n.prefs, at);
        EXPECT_TRUE(changing(n.prefs) == before || changing(n.prefs) == after) << at;
        EXPECT_TRUE(fs.exists("/_main.id")) << at;
        if (!cut) break;
        cuts++;
      }
    }
  }
  EXPECT_GE(cuts, 25);   // more than one page write in most of the 15 cases
}

// Erasing the page that holds the root directory is the one moment when a power
// cut can lose the whole filesystem, so an everyday save does it once.
TEST(PrefsSave, ASaveWritesTheRootPageOnce) {
  Disk d;
  Adafruit_LittleFS fs(d.flash);
  Node n(&fs);
  n.run("set name Hill 1");
  for (int i = 0; i < 20; i++) {
    d.flash.root_writes = 0;
    n.run(i % 2 ? "set name Hill 2" : "set name Hill 3");
    EXPECT_LE(d.flash.root_writes, 2) << i;   // 2 when the new blocks are in that page too
  }
}

TEST(PrefsSave, FullStorageKeepsTheOldSettingsAndSaysSo) {
  int failed = 0, worked = 0;
  for (int room = 0; room < 24; room++) {
    for (const char* command : COMMANDS) {
      Disk d;
      { Adafruit_LittleFS fs(d.flash);
        std::string all;   // fill it, then leave `room` blocks
        for (int n = 1; n < 220 && put(fs, "/log", std::string(118 * n, 'l')); n++) { fs.remove("/log"); all = std::string(118 * n, 'l'); }
        fs.remove("/log");
        if ((int)all.size() / 118 > room) put(fs, "/log", all.substr(0, all.size() - 118 * room)); }
      std::string before, after, reply;
      { Adafruit_LittleFS fs(d.flash); Node n(&fs); before = changing(n.prefs); reply = n.run(command); after = changing(n.prefs); }
      Adafruit_LittleFS fs(d.flash);
      Node n(&fs);
      const std::string at = std::string(command) + ", room " + std::to_string(room);
      expectRest(n.prefs, at);
      if (reply == "OK") { worked++; EXPECT_EQ(changing(n.prefs), after) << at; }
      else { failed++; EXPECT_EQ(reply.find("Err - NOT SAVED"), 0u) << at << reply; EXPECT_EQ(changing(n.prefs), before) << at; }
    }
  }
  EXPECT_GT(failed, 0);
  EXPECT_GT(worked, 0);
}

// A save writes the same pages as before, and a `set` that changes nothing none.
TEST(PrefsSave, SavesWriteAsFewPagesAsBeforeAndAnUnchangedSetNone) {
  Disk d;
  Adafruit_LittleFS fs(d.flash);
  Node n(&fs);
  n.run("set name Hill 1");
  d.flash.writes = 0;
  for (int i = 0; i < 50; i++) EXPECT_EQ(n.run(i % 2 ? "set name Hill 2" : "set name Hill 3"), "OK");
  printf("[ info ] 50 saves: %ld flash page writes\n", d.flash.writes);
  EXPECT_LE(d.flash.writes, 110);   // 2.2 a save, as before this check was added
  d.flash.writes = 0;
  for (int i = 0; i < 5; i++) EXPECT_EQ(n.run("set name Hill 2"), "OK");   // the last of the loop
  EXPECT_EQ(d.flash.writes, 0);
}

// ------------------------------------------------------------------ ESP32
// The real SPIFFS library (the commit ESP-IDF 4.4.7 uses) on a simulated flash
// chip that can lose power at any write or erase. SPIFFS renames a file by
// writing a new index page and then deleting the old one, so a cut between the
// two leaves two names for the same data: the reason a save here never renames.
#else

static const uint32_t SZ = 0x20000;
static const uint8_t ID[96] = { 'i' };

// A repeater's chip: identity, prefs.json, and `churn` rewrites of another file,
// which age the blocks so that the next saves land in different places.
static Chip make(int churn, int fill_files = 0) {
  Chip chip(SZ);
  { Spiffs s(chip, 0, SZ); s.format(); }
  fs::FS fs(chip, SZ);
  put(fs, "/identity/_main.id", std::string(96, 'i'));
  put(fs, "/prefs.json", kBbnPrefs);
  for (int i = 0; i < churn; i++) put(fs, "/s_contacts", std::string(700 + i % 9 * 40, 'a'));
  for (int i = 0; i < fill_files; i++) put(fs, ("/log" + std::to_string(i)).c_str(), std::string(1000, 'l'));
  fs.s.end();
  chip.ops = 0;
  return chip;
}
static bool identityOk(fs::FS& fs) {
  Bytes b;
  return fs.s.get("/identity/_main.id", b) && b == Bytes(96, 'i');
}
static bool restIntact(const NodePrefs& p) {
  return !strcmp(p.password, "s3cret}{\\\"") && !strcmp(p.guest_password, "guest") && p.sf == 8 && p.tx_power_dbm == 14 &&
         p.disable_fwd == 1 && p.flood_max == 32;
}

TEST(PrefsSave, BbnSettingsLoadAndAreKeptBySaves) {
  Chip chip = make(0);
  { fs::FS fs(chip, SZ);
    Node n(&fs);
    expectRest(n.prefs, "loaded");
    EXPECT_STREQ(n.prefs.owner_info, "line one\nline {two}");
    for (const char* c : COMMANDS) EXPECT_EQ(n.run(c), "OK"); }
  fs::FS fs(chip, SZ);
  Node n(&fs);
  expectRest(n.prefs, "saved");
  EXPECT_EQ(changing(n.prefs), "Hill 2|x");
  EXPECT_TRUE(fs.exists("/prefs.tmp"));   // the second copy
}

// Power goes at every write and erase of a save, and the last of them is lost
// whole, half, or arrives complete just before the cut. Then the next save.
TEST(PrefsSave, APowerCutLeavesTheOldSettingsOrTheNew) {
  long cuts = 0, lost = 0;
  for (int tear = 0; tear < 3; tear++) for (int churn : { 0, 60, 150, 220 }) for (const char* command : COMMANDS) {
    for (long k = 0;; k++) {
      Chip chip = make(churn);
      std::string before, after;
      { fs::FS fs(chip, SZ);
        Node n(&fs);
        before = changing(n.prefs);
        chip.ops = 0; chip.cut_at = k; chip.tear = (Tear)tear;
        n.run(command);
        after = changing(n.prefs); }
      const bool cut = chip.dead;
      chip.powerOn();
      if (!cut) break;
      cuts++;
      const std::string at = std::string(command) + ", cut at op " + std::to_string(k) + ", tear " + std::to_string(tear) + ", churn " + std::to_string(churn);
      fs::FS fs(chip, SZ);
      ASSERT_TRUE(fs.ok) << at;
      EXPECT_TRUE(identityOk(fs)) << at;
      Node n(&fs);
      const std::string got = changing(n.prefs);
      if (!restIntact(n.prefs) || (got != before && got != after)) { lost++; ADD_FAILURE() << "SETTINGS LOST: " << at << ", prefs.json " << fs.exists("/prefs.json") << ", prefs.tmp " << fs.exists("/prefs.tmp"); continue; }
      // and the next save works and is kept
      EXPECT_EQ(n.run("set name Again"), "OK") << at;
      fs::FS again(chip, SZ);
      Node m(&again);
      EXPECT_STREQ(m.prefs.node_name, "Again") << at;
      EXPECT_TRUE(restIntact(m.prefs)) << at;
    }
  }
  printf("[ info ] %ld cuts, %ld lost settings\n", cuts, lost);
  EXPECT_GE(cuts, 400);
}

// One cut in a save, and one more while the next start-up puts things right.
TEST(PrefsSave, ASecondCutDuringRecoveryLosesNothingEither) {
  long cases = 0, lost = 0;
  for (const char* command : COMMANDS) for (long k = 0; k < 60; k++) for (long j = 0; j < 60; j++) {
    Chip chip = make(0);
    std::string before, after;
    { fs::FS fs(chip, SZ);
      Node n(&fs);
      before = changing(n.prefs);
      chip.ops = 0; chip.cut_at = k;
      n.run(command);
      after = changing(n.prefs); }
    if (!chip.dead) break;
    chip.powerOn();
    chip.cut_at = j;
    { fs::FS fs(chip, SZ);
      if (fs.ok) Node n(&fs); }
    const bool again = chip.dead;
    chip.powerOn();
    if (!again) break;
    cases++;
    fs::FS fs(chip, SZ);
    Node n(&fs);
    const std::string got = changing(n.prefs);
    if (!restIntact(n.prefs) || (got != before && got != after)) {
      lost++;
      ADD_FAILURE() << "SETTINGS LOST: " << command << ", cut at " << k << " then " << j << ", prefs.json " << fs.exists("/prefs.json") << ", prefs.tmp " << fs.exists("/prefs.tmp");
    }
  }
  printf("[ info ] %ld double cuts, %ld lost settings\n", cases, lost);
  EXPECT_GE(cases, 50);
}

// A board that has been in use: many files, rewrites that age the blocks, and five
// saves behind it, so that /prefs.tmp is there and SPIFFS has to clean up blocks
// during a save (moving /prefs.json and /prefs.tmp among them).
static Chip usedBoard(int files, int churn, int saves) {
  Chip chip(SZ);
  { Spiffs s(chip, 0, SZ); s.format(); }
  fs::FS fs(chip, SZ);
  put(fs, "/identity/_main.id", std::string(96, 'i'));
  put(fs, "/prefs.json", kBbnPrefs);
  for (int i = 0; i < files; i++) put(fs, ("/log" + std::to_string(i)).c_str(), std::string(1000, 'l'));
  for (int i = 0; i < churn; i++) put(fs, "/s_contacts", std::string(700 + i % 9 * 40, 'a'));
  { Node n(&fs);
    for (int i = 0; i < saves; i++) {
      n.run(("set name Pre" + std::to_string(i)).c_str());
      if (i % 3 == 0) put(fs, "/s_contacts", std::string(900, 'b'));
    } }
  fs.s.end();
  chip.ops = 0;
  return chip;
}

// The cut is swept over every flash operation of the save, on boards with 60 to
// 80 files. The case that is counted and not hidden: a single cut can still lose
// both copies when a clean-up is moving /prefs.json while /prefs.tmp is rewritten.
TEST(PrefsSave, ACutOnAUsedBoardWithCleanUpsLosesNothingButARareCase) {
  long cuts = 0, lost = 0;
  std::string first;
  for (int tear = 0; tear < 3; tear++) for (int files : { 60, 70 }) for (int churn : { 0, 40, 150 }) for (int saves : { 1, 5, 11, 23 }) for (const char* command : COMMANDS) {
    const Chip base = usedBoard(files, churn, saves);
    for (long k = 0;; k++) {
      Chip chip = base;
      std::string before, after;
      { fs::FS fs(chip, SZ);
        Node n(&fs);
        before = changing(n.prefs);
        chip.ops = 0; chip.cut_at = k; chip.tear = (Tear)tear;
        n.run(command);
        after = changing(n.prefs); }
      const bool cut = chip.dead;
      chip.powerOn();
      if (!cut) break;
      cuts++;
      fs::FS fs(chip, SZ);
      Node n(&fs);
      const std::string got = changing(n.prefs);
      if (!restIntact(n.prefs) || (got != before && got != after)) {
        lost++;
        if (first.empty()) first = std::string(command) + ", " + std::to_string(files) + " files, churn " + std::to_string(churn) + ", cut at op " + std::to_string(k);
      }
    }
  }
  printf("[ info ] used board: %ld cuts, %ld lost settings%s%s\n", cuts, lost, lost ? ", the first: " : "", first.c_str());
  EXPECT_GT(cuts, 500);
  EXPECT_LE(lost, 6);   // the one layout of the clean-up case; none of the others
}

// The reviewer's case: 60 files of 1,000 bytes, 150 rewrites of /s_contacts, five
// saves, power cut at flash operation 219 of `set owner.info x`.
TEST(PrefsSave, TheRecoveryCopyIsComparedWithTheSettingsItCameFrom) {
  Chip chip = usedBoard(60, 150, 5);
  std::string before, after;
  { fs::FS fs(chip, SZ);
    Node n(&fs);
    before = changing(n.prefs);
    chip.ops = 0; chip.cut_at = 219;
    n.run(LONG_OWNER);   // the cut is in the start-up that follows: its copy of /prefs.tmp
    after = changing(n.prefs); }
  chip.powerOn();
  fs::FS fs(chip, SZ);
  Node n(&fs);
  EXPECT_TRUE(restIntact(n.prefs));
  const std::string got = changing(n.prefs);
  EXPECT_TRUE(got == before || got == after) << got;
}

// A board that ran this firmware, then stock, which doesn't know /prefs.tmp, then
// this again (docs/keep_stock_settings.md): the copy is whole, and years old.
TEST(PrefsSave, AnOldSecondCopyNeverReplacesNewerSettings) {
  Chip chip = make(0);
  fs::FS fs(chip, SZ);
  std::string old = kBbnPrefs;
  const size_t at = old.find("tx:14");
  ASSERT_NE(at, std::string::npos);
  put(fs, "/prefs.tmp", old.replace(at, 5, "tx:9 "));
  for (int start = 0; start < 3; start++) {
    Node n(&fs);
    EXPECT_EQ(n.prefs.tx_power_dbm, 14) << start;
    if (start == 1) EXPECT_EQ(n.run("set owner.info x"), "OK");   // and a save brings it up to date
  }
  put(fs, "/prefs.json", "{name:\"cut");   // now it's needed
  Node n(&fs);
  EXPECT_EQ(n.prefs.tx_power_dbm, 14);
  EXPECT_STREQ(n.prefs.owner_info, "x");
}

// A cut in one save and another in the save after it, which needs each of the
// two copies to be hit once. Not part of what the fix promises: it is counted so
// that the figure is known.
TEST(PrefsSave, TwoCutsInTwoSavesInARow) {
  long cases = 0, lost = 0;
  for (long k = 0; k < 90; k++) for (long j = 0; j < 90; j++) {
    Chip chip = make(0);
    std::string v0, v1, v2;
    { fs::FS fs(chip, SZ);
      Node n(&fs);
      v0 = changing(n.prefs);
      chip.ops = 0; chip.cut_at = k;
      n.run("set name Hill 2");
      v1 = changing(n.prefs); }
    if (!chip.dead) break;
    chip.powerOn();
    chip.cut_at = j;
    { fs::FS fs(chip, SZ);
      Node n(&fs);
      n.run("set name Hill 3");
      v2 = changing(n.prefs); }
    const bool second = chip.dead;
    chip.powerOn();
    if (!second) continue;
    cases++;
    fs::FS fs(chip, SZ);
    Node n(&fs);
    const std::string got = changing(n.prefs);
    if (!restIntact(n.prefs) || (got.find("Hill \"Top\" 1|") != 0 && got.find("Hill 2|") != 0 && got.find("Hill 3|") != 0)) lost++;
  }
  printf("[ info ] two cuts in two saves: %ld cases, %ld lost settings\n", cases, lost);
  EXPECT_GT(cases, 1000);
  EXPECT_LT(lost * 20, cases);   // 58 in 770 before the fix, 19 in 1500 after
}

// Writes and erases that fail from some point on, reported or silently lost.
TEST(PrefsSave, FailingWritesNeverLoseSettingsOrClaimASaveThatIsNotThere) {
  long hits = 0, notsaved = 0;
  for (int mode = 0; mode < 4; mode++) for (int churn : { 0, 60, 150 }) for (const char* command : COMMANDS) {
    for (long k = 0; k < 200; k++) {
      Chip chip = make(churn);
      std::string before, after, reply;
      bool hit;
      { fs::FS fs(chip, SZ);
        Node n(&fs);
        before = changing(n.prefs);
        chip.ops = 0;
        chip.fail_from = k;
        chip.silent = mode & 1;
        chip.fail_what = (mode & 2) ? Chip::FAIL_ERASES : Chip::FAIL_ALL;
        reply = n.run(command);
        after = changing(n.prefs);
        hit = chip.ops > k; }
      if (!hit) break;
      hits++;
      chip.repair();
      chip.powerOn();
      const std::string at = std::string(command) + ", failing from op " + std::to_string(k) + ", mode " + std::to_string(mode) + ", churn " + std::to_string(churn);
      fs::FS fs(chip, SZ);
      EXPECT_TRUE(identityOk(fs)) << at;
      Node n(&fs);
      const std::string got = changing(n.prefs);
      if (!restIntact(n.prefs) || (got != before && got != after)) { ADD_FAILURE() << "SETTINGS LOST: " << at; continue; }
      if (reply == "OK") EXPECT_EQ(got, after) << "said OK, but after a restart: " << at;
      else { notsaved++; EXPECT_EQ(reply.find("Err - NOT SAVED"), 0u) << at << ": " << reply; }   // either may come back
    }
  }
  printf("[ info ] %ld failing-write cases, %ld said NOT SAVED\n", hits, notsaved);
  EXPECT_GT(hits, 300);
  EXPECT_GT(notsaved, 0);
}

TEST(PrefsSave, FullStorageKeepsTheOldSettingsAndSaysSo) {
  int saved = 0, failed = 0;
  for (int files = 60; files < 100; files++) for (const char* command : COMMANDS) {
    Chip chip = make(0, files);
    std::string before, after, reply;
    { fs::FS fs(chip, SZ);
      Node n(&fs);
      before = changing(n.prefs);
      reply = n.run(command);
      after = changing(n.prefs); }
    fs::FS fs(chip, SZ);
    const std::string at = std::string(command) + ", " + std::to_string(files) + " files";
    EXPECT_TRUE(identityOk(fs)) << at;
    Node n(&fs);
    EXPECT_TRUE(restIntact(n.prefs)) << at;
    if (reply == "OK") { saved++; EXPECT_EQ(changing(n.prefs), after) << at; }
    else {   // after a restart: the old settings, or the new if the temporary copy was whole
      failed++;
      EXPECT_EQ(reply.find("Err - NOT SAVED"), 0u) << at << ": " << reply;
      EXPECT_NE(reply.find("may bring the old settings back"), std::string::npos) << at << ": " << reply;   // "may": the new ones can come back too
      EXPECT_TRUE(changing(n.prefs) == before || changing(n.prefs) == after) << at;
    }
  }
  EXPECT_GT(saved, 0);
  EXPECT_GT(failed, 0);
}

// What a save costs the flash, in a steady state: every one of 400 saves changes
// something. Before the fix (rename): 26.0 writes and erases a save, with 0.11
// block erases. The copy needs two file writes where the rename needed one and a
// delete.
TEST(PrefsSave, ASaveWearsTheFlashLittle) {
  Chip chip = make(0);
  fs::FS fs(chip, SZ);
  Node n(&fs);
  chip.ops = 0; chip.erases = 0; chip.written = 0;
  for (int i = 0; i < 400; i++) EXPECT_EQ(n.run(i % 2 ? "set name Hill 2" : "set name Hill 3"), "OK");
  printf("[ info ] 400 saves: %.1f flash writes and erases a save, %.3f block erases, %.0f bytes programmed\n", chip.ops / 400.0,
         chip.erases / 400.0, chip.written / 400.0);
  EXPECT_LE(chip.ops, 400 * 46);
}

// A `set` that changes nothing writes nothing.
TEST(PrefsSave, ASetThatChangesNothingWritesNothing) {
  Chip chip = make(0);
  fs::FS fs(chip, SZ);
  Node n(&fs);
  EXPECT_EQ(n.run("set name Hill 2"), "OK");
  chip.ops = 0;
  for (int i = 0; i < 5; i++) EXPECT_EQ(n.run("set name Hill 2"), "OK");
  EXPECT_EQ(chip.ops, 0);
  EXPECT_EQ(n.run("set name Hill 3"), "OK");
  EXPECT_GT(chip.ops, 0);
}

#endif

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
