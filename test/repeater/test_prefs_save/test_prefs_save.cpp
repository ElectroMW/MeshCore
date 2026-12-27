// prefs.json survives a power cut or full storage at any point of a save. Runs
// the real CommonCLI, on the real LittleFS for the nRF52 and on a stand-in for
// the ESP32's SPIFFS.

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

// ------------------------------------------------------------------ ESP32
#else

static void fill(fs::FS& fs) {
  put(fs, "/identity/_main.id", std::string(96, 'i'));
  put(fs, "/prefs.json", kBbnPrefs);
  fs.ops = 0;
}

TEST(PrefsSave, BbnSettingsLoadAndAreKeptBySaves) {
  fs::FS fs;
  fill(fs);
  { Node n(&fs); expectRest(n.prefs, "loaded"); EXPECT_STREQ(n.prefs.owner_info, "line one\nline {two}");
    for (const char* c : COMMANDS) { EXPECT_EQ(n.run(c), "OK"); } }
  Node n(&fs);
  expectRest(n.prefs, "saved");
  EXPECT_EQ(changing(n.prefs), "Hill 2|x");
  EXPECT_EQ(fs.files.size(), 2u);   // no copy left behind
}

TEST(PrefsSave, APowerCutLeavesTheOldSettingsOrTheNew) {
  for (const char* command : COMMANDS) {
    for (long k = 0;; k++) {
      fs::FS fs;
      fill(fs);
      std::string before, after;
      bool cut = false;
      { Node n(&fs);
        before = changing(n.prefs);
        fs.cut_at = k;
        try { n.run(command); } catch (PowerCut&) { cut = true; }
        after = changing(n.prefs); }
      fs.cut_at = -1;
      Node n(&fs);
      const std::string at = std::string(command) + ", cut at step " + std::to_string(k);
      expectRest(n.prefs, at);
      EXPECT_TRUE(changing(n.prefs) == before || changing(n.prefs) == after) << at;
      if (!cut) { EXPECT_GT(k, 10); break; }
    }
  }
}

TEST(PrefsSave, FullStorageKeepsTheOldSettingsAndSaysSo) {
  const size_t used = 96 + strlen(kBbnPrefs);
  int failed = 0, worked = 0;
  for (size_t room = 0; room < 1100; room += 37) {
    fs::FS fs;
    fill(fs);
    fs.capacity = used + room;
    std::string reply, before, after;
    { Node n(&fs); before = changing(n.prefs); reply = n.run(LONG_OWNER); after = changing(n.prefs); }
    Node n(&fs);
    expectRest(n.prefs, std::to_string(room));
    if (reply == "OK") { worked++; EXPECT_EQ(changing(n.prefs), after) << room; }
    else { failed++; EXPECT_EQ(reply.find("Err - NOT SAVED"), 0u) << room << reply; EXPECT_EQ(changing(n.prefs), before) << room; }
  }
  EXPECT_GT(failed, 0);
  EXPECT_GT(worked, 0);
}

TEST(PrefsSave, ARenameThatFailsNeverCostsTheOnlyGoodCopy) {
  fs::FS fs;
  fill(fs);
  { Node n(&fs);
    fs.fail_rename = true;
    EXPECT_EQ(n.run("set name Hill 2").find("Err - NOT SAVED"), 0u);
    n.run("set name Hill 3");                   // must not write over the only copy
    fs.capacity = fs.used();
    n.run("set name Hill 4"); }
  { Node n(&fs); }                              // a start while it still fails
  fs.fail_rename = false;
  Node n(&fs);
  expectRest(n.prefs, "after the failed renames");
  EXPECT_STREQ(n.prefs.node_name, "Hill 2");
}

#endif

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
