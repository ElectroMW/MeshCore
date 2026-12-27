// Fault tests for the settings store, turned from the host tests written for
// the review of this code. The node starts from a noc-schema-01-v1.0.0 file,
// in a build that has the filter (1) and clock (5) but not the other groups.

#include <gtest/gtest.h>
#include <Arduino.h>
#include <map>
#include <vector>
#include "RepeaterFeatures.h"
#include "v1_settings_file.h"

typedef std::vector<uint8_t> Bytes;
typedef std::map<uint16_t, Bytes> Groups;

static const std::string CFG = FORK_CFG_FILE, BAK = CFG + ".bak", TMP = CFG + ".tmp";

struct Raw : public ForkNoLegacy {
  Bytes value;
  bool dirty = false;
  int imports = 0;
  bool forkWrite(ForkWriter& out) { return out.emitRaw(value.data(), value.size()); }
  bool forkRead(ForkReader& in, uint32_t end, bool apply) {
    Bytes v(end - in.position());
    if (!in.readInto(v.data(), v.size())) return false;
    if (apply) value = v;
    return true;
  }
  void forkReset() { value.clear(); }
  bool forkDirty() const { return dirty; }
  void forkClearDirty() { dirty = false; }
  void setForkManaged(bool) { }
  void forkImportLegacy(FILESYSTEM*) { imports++; }
};

// One start of the node.
struct Node {
  Raw filter, clock;
  ForkConfig store;
  NativeFS& fs;
  explicit Node(NativeFS& f) : fs(f) {
    store.addFeature(FORK_FIELD_FILTER, filter);
    store.addFeature(FORK_FIELD_CLOCK, clock);
    store.begin(&fs);
  }
  void run(uint32_t ms) {
    for (uint32_t t = 0; t < ms; t += 500) { store.loop(&fs); g_mock_millis += 500; }
    store.loop(&fs);
  }
  void edit(const Bytes& v) { clock.value = v; clock.dirty = true; }
};

static Bytes v1() { return Bytes(kV1SettingsFile, kV1SettingsFile + sizeof(kV1SettingsFile)); }

// The groups of a file that must be whole.
static Groups groups(const Bytes& f) {
  Groups out;
  size_t p = 4;
  EXPECT_TRUE(f.size() >= 4 && memcmp(f.data(), "FRK1", 4) == 0);
  while (p + 6 <= f.size()) {
    const uint16_t id = getU16le(&f[p]), len = getU16le(&f[p + 2]);
    if (p + 6 + len > f.size()) break;
    Bytes m(f.begin() + p + 4, f.begin() + p + 4 + len);
    EXPECT_EQ(getU16le(&f[p + 4 + len]), crc16_ccitt(m.data(), m.size()));
    out[id] = m;
    p += 6 + len;
  }
  EXPECT_EQ(p, f.size());
  return out;
}

static size_t groupAt(const Bytes& f, uint16_t id) {
  size_t p = 4;
  while (getU16le(&f[p]) != id) p += 6 + getU16le(&f[p + 2]);
  return p;
}

static Bytes flipped(Bytes f, size_t at) { f[at] ^= 0x01; return f; }

// What's on the node, in memory and in the kept groups, after the next save.
static Groups afterSave(NativeFS& fs) {
  Node n(fs);
  n.store.save(&fs);
  return groups(fs.files[CFG]);
}

// ------------------------------------------------ damage

TEST(Damage, BitFlipInEachGroupWithNoBackupCostsOnlyThatGroup) {
  const Groups all = groups(v1());
  for (uint16_t id = 1; id <= 8; id++) {
    NativeFS fs;
    fs.files[CFG] = flipped(v1(), groupAt(v1(), id) + 4);
    Node n(fs);
    EXPECT_EQ(n.store.loadState(), FORK_LOAD_PARTIAL);
    EXPECT_EQ(n.filter.imports, id == 1 ? 1 : 0);
    EXPECT_EQ(n.clock.imports, id == 5 ? 1 : 0);
    Groups want = all;
    if (id == 1 || id == 5) want[id].clear(); else want.erase(id);   // ours restart from defaults
    EXPECT_EQ(groups(fs.files[CFG]), want) << "group " << id;   // already on flash
  }
}

TEST(Damage, BitFlipInEachGroupWithABackupCostsNothing) {
  for (uint16_t id = 1; id <= 8; id++) {
    NativeFS fs;
    fs.files[BAK] = v1();
    fs.files[CFG] = flipped(v1(), groupAt(v1(), id) + 4);
    Node n(fs);
    EXPECT_EQ(n.store.loadState(), FORK_LOAD_BACKUP);
    n.run(LAZY_SAVE_DELAY_MS);
    EXPECT_EQ(groups(fs.files[CFG]), groups(v1())) << "group " << id;
  }
}

// Any one damaged byte after the header, including lengths and checksums.
// Damage to a group's own number can't be seen, so there the group may pass
// for another one. The rest must still be there.
TEST(Damage, AnyOneByteCostsAtMostItsOwnGroup) {
  const Bytes good = v1();
  const Groups all = groups(good);
  size_t at = 4;
  for (const auto& g : std::vector<uint16_t>{ 1, 2, 3, 4, 5, 6, 7, 8 }) {
    const size_t end = at + 6 + all.at(g).size();
    ASSERT_EQ(getU16le(&good[at]), g);
    for (size_t b = at; b < end; b++) {
      for (uint8_t mask : { 0x01, 0x80, 0xFF }) {
        Bytes bad = good;
        bad[b] ^= mask;
        const uint16_t reads_as = getU16le(&bad[at]);
        NativeFS fs;
        fs.files[CFG] = bad;
        Groups after = afterSave(fs);
        for (const auto& kv : all) {
          if (kv.first == g || kv.first == reads_as) continue;
          EXPECT_EQ(after[kv.first], kv.second) << "byte " << b << " mask " << (int)mask << " lost group " << kv.first;
        }
      }
    }
    at = end;
  }
}

TEST(Damage, ShortFileKeepsTheGroupsBeforeTheCut) {
  const Groups all = groups(v1());
  for (size_t size = 5; size < v1().size(); size++) {
    Bytes cut = v1();
    cut.resize(size);
    NativeFS fs;
    fs.files[CFG] = cut;
    Groups after = afterSave(fs);
    size_t end = 4;
    for (const auto& kv : all) {   // the v1 file is in order of number
      end += 6 + kv.second.size();
      if (end <= size) EXPECT_EQ(after[kv.first], kv.second) << size;
    }
  }
}

TEST(Damage, TwoDamagedCopiesFillInForEachOther) {
  NativeFS fs;
  fs.files[CFG] = flipped(v1(), groupAt(v1(), 3) + 4);
  fs.files[BAK] = flipped(v1(), groupAt(v1(), 7) + 4);
  EXPECT_EQ(afterSave(fs), groups(v1()));
}

TEST(Damage, WrongHeaderIsNeverAccepted) {
  for (size_t b = 0; b < 4; b++) {
    NativeFS fs;
    fs.files[CFG] = flipped(v1(), b);
    Node n(fs);
    EXPECT_EQ(n.store.loadState(), FORK_LOAD_UNREADABLE);
    EXPECT_TRUE(n.filter.value.empty());
    EXPECT_EQ(n.store.unknownsKept(), 0);
  }
  NativeFS fs;   // the backup starts correctly, so it still counts
  fs.files[CFG] = flipped(v1(), 0);
  fs.files[BAK] = flipped(v1(), groupAt(v1(), 3) + 4);
  Groups want = groups(v1());
  want.erase(3);
  EXPECT_EQ(afterSave(fs), want);
}

TEST(Damage, RepairHappensOnce) {
  NativeFS fs;
  fs.files[CFG] = flipped(v1(), groupAt(v1(), 3) + 4);
  { Node n(fs); }
  const long ops = fs.ops;
  Node again(fs);
  again.run(60000);
  EXPECT_EQ(fs.ops, ops);
  EXPECT_EQ(again.store.loadState(), FORK_LOAD_OK);
}

TEST(Damage, FailedRepairLeavesTheDamagedFile) {
  NativeFS fs;
  const Bytes bad = flipped(v1(), groupAt(v1(), 3) + 4);
  fs.files[CFG] = bad;
  fs.capacity = fs.used() + 100;
  for (int start = 0; start < 3; start++) {
    const size_t tries = fs.write_open_attempts;
    Node n(fs);
    EXPECT_EQ(fs.write_open_attempts, tries + 1);   // one try, then the usual back-off
    EXPECT_EQ(n.filter.value, groups(v1())[1]);
    EXPECT_EQ(fs.files[CFG], bad);
  }
  fs.capacity = SIZE_MAX;
  Groups want = groups(v1());
  want.erase(3);
  EXPECT_EQ(afterSave(fs), want);
}

// ------------------------------------------------ power cuts

// Power goes at every write, remove and rename of the repair in turn.
TEST(PowerCut, DuringARepairLosesNoGoodGroup) {
  Groups want = groups(v1());
  want.erase(3);
  for (int backup = 0; backup < 3; backup++) {   // none, damaged the same way, unreadable
    long cut = 0;
    for (bool finished = false; !finished; cut++) {
      NativeFS fs;
      fs.files[CFG] = flipped(v1(), groupAt(v1(), 3) + 4);
      if (backup == 1) fs.files[BAK] = fs.files[CFG];
      if (backup == 2) fs.files[BAK] = { 'x' };
      fs.cut_at = cut;
      try { Node n(fs); finished = true; } catch (PowerCut&) { }
      fs.cut_at = -1;
      EXPECT_EQ(afterSave(fs), want) << "backup " << backup << " cut " << cut;
    }
    EXPECT_GT(cut, 10);
  }
}

TEST(PowerCut, DuringASaveKeepsTheOldOrTheNewSettings) {
  const Groups old = groups(v1());
  for (int backup = 0; backup < 2; backup++) {
    long cut = 0;
    for (bool finished = false; !finished; cut++) {
      NativeFS fs;
      fs.files[CFG] = v1();
      if (backup) fs.files[BAK] = v1();
      try {
        Node n(fs);
        fs.ops = 0;
        fs.cut_at = cut;
        n.edit({ 9, 9, 9 });
        n.run(LAZY_SAVE_DELAY_MS);
        finished = true;
      } catch (PowerCut&) { }
      fs.cut_at = -1;
      Node n(fs);
      EXPECT_TRUE(n.clock.value == old.at(5) || n.clock.value == Bytes({ 9, 9, 9 })) << cut;
      EXPECT_EQ(n.filter.imports + n.clock.imports, 0) << cut;
      n.edit({ 7 });
      n.run(LAZY_SAVE_DELAY_MS);
      Groups want = old;
      want[5] = { 7 };
      EXPECT_EQ(groups(fs.files[CFG]), want) << "backup " << backup << " cut " << cut;
    }
    EXPECT_GT(cut, 10);
  }
}

// ------------------------------------------------ failing saves

TEST(FailingSave, BacksOffToTenMinutesAndKeepsTheOldFile) {
  NativeFS fs;
  fs.files[CFG] = v1();
  Node n(fs);
  fs.capacity = fs.used() + 100;   // full
  n.edit({ 1, 2, 3 });
  n.run(24 * 3600 * 1000UL);
  EXPECT_LT(fs.write_open_attempts, 160u);   // was about 28,800 a day
  EXPECT_GT(fs.write_open_attempts, 140u);   // but never gives up
  EXPECT_EQ(fs.files[CFG], v1());
  EXPECT_TRUE(n.store.savePending());

  fs.capacity = SIZE_MAX;
  n.run(LAZY_SAVE_RETRY_MAX_MS);
  EXPECT_EQ(groups(fs.files[CFG])[5], Bytes({ 1, 2, 3 }));
  EXPECT_FALSE(n.store.savePending());
  EXPECT_EQ(n.store.failedSaves(), 0);
}

TEST(FailingSave, ANewEditIsTriedPromptly) {
  NativeFS fs;
  fs.files[CFG] = v1();
  Node n(fs);
  fs.capacity = fs.used() + 100;
  n.edit({ 1 });
  n.run(3600 * 1000UL);
  const size_t tries = fs.write_open_attempts;
  n.edit({ 2 });
  n.run(LAZY_SAVE_DELAY_MS);
  EXPECT_EQ(fs.write_open_attempts, tries + 1);
  fs.capacity = SIZE_MAX;
  n.edit({ 3 });
  n.run(LAZY_SAVE_DELAY_MS);
  EXPECT_EQ(groups(fs.files[CFG])[5], Bytes({ 3 }));
}

// Edits in quick succession still cost one write, 3 s after the first.
TEST(FailingSave, ABurstOfEditsIsOneWrite) {
  NativeFS fs;
  fs.files[CFG] = v1();
  Node n(fs);
  for (uint8_t i = 0; i < 5; i++) { n.edit({ i }); n.run(500); }
  EXPECT_EQ(fs.write_open_attempts, 0u);
  n.run(500);
  n.run(10000);
  EXPECT_EQ(fs.write_open_attempts, 1u);
  EXPECT_EQ(groups(fs.files[CFG])[5], Bytes({ 4 }));
}

// A feature that saves a file of its own gets the same behaviour.
TEST(FailingSave, LazySaveBacksOffByItself) {
  LazySave s;
  s.markDirty();
  std::vector<uint32_t> waits;
  for (int i = 0; i < 300; i++) {
    const uint32_t from = g_mock_millis;
    g_mock_millis += s.msToNextTry() - 1;
    EXPECT_FALSE(s.due());
    g_mock_millis += 1;
    EXPECT_TRUE(s.due());
    if (i < 10) waits.push_back((g_mock_millis - from) / 1000);
    s.retryLater();
  }
  EXPECT_EQ(waits, (std::vector<uint32_t>{ 3, 6, 12, 24, 48, 96, 192, 384, 600, 600 }));
  s.markDirty();
  EXPECT_EQ(s.msToNextTry(), (uint32_t)LAZY_SAVE_DELAY_MS);
  s.clear();
  s.retryLater();
  EXPECT_FALSE(s.isDirty());
}

// ------------------------------------------------ the whole list

class MyMesh { };

static struct SettingsFeature : public RepeaterFeature {
  Raw* raw = NULL;
  int reboots = 0;
  void setup(MyMesh&, ForkConfig& store) override { store.addFeature(FORK_FIELD_CLOCK, *raw); }
  void beforeReboot(FILESYSTEM*) override { reboots++; }
} feature;
static RepeaterFeature extras[25];
static int num_extras = 0;

void addRepeaterFeatures(RepeaterFeatures& features) {
  features.add(feature);
  for (int i = 0; i < num_extras; i++) features.add(extras[i]);
}

struct WholeList : public ::testing::Test {
  NativeFS fs;
  MyMesh mesh;
  Raw clock;
  void SetUp() override { feature.raw = &clock; feature.reboots = 0; num_extras = 0; }
  std::string cli(RepeaterFeatures& f, const char* text, bool handled) {
    char cmd[32], reply[160] = "";
    strcpy(cmd, text);
    EXPECT_EQ(f.handleCommand(0, cmd, reply, NULL, NULL), handled) << text;
    return reply;
  }
};

TEST_F(WholeList, RebootCommandsGetOneLastTry) {
  for (const char* cmd : { "reboot", "clkreboot", "poweroff", "shutdown" }) {
    fs.files.clear();
    fs.files[CFG] = v1();
    feature.reboots = 0;
    RepeaterFeatures f;
    f.begin(mesh, &fs);
    fs.capacity = fs.used() + 100;
    clock.value = { 6 };
    clock.dirty = true;
    for (int i = 0; i < 1000; i++) { f.loop(&fs); g_mock_millis += 500; }   // now waiting minutes
    fs.capacity = SIZE_MAX;
    cli(f, cmd, false);   // stock still carries it out
    EXPECT_EQ(groups(fs.files[CFG])[5], Bytes({ 6 })) << cmd;
    EXPECT_EQ(feature.reboots, 1);
    const size_t writes = fs.write_open_attempts;
    cli(f, cmd, false);   // nothing waiting: no write
    EXPECT_EQ(fs.write_open_attempts, writes);
  }
}

TEST_F(WholeList, SettingsCommandSaysHowSavingIsGoing) {
  fs.files[CFG] = v1();
  RepeaterFeatures f;
  f.begin(mesh, &fs);
  EXPECT_EQ(cli(f, "settings", true), "> saved; 7 unused kept");
  clock.dirty = true;
  EXPECT_EQ(cli(f, "settings", true), "> saving soon; 7 unused kept");
  fs.capacity = fs.used();
  f.loop(&fs);
  g_mock_millis += LAZY_SAVE_DELAY_MS;
  f.loop(&fs);
  EXPECT_EQ(cli(f, "settings", true), "> NOT SAVED: 1 failed, next try in 6 s; 7 unused kept");
  cli(f, "settingsx", false);
  cli(f, "set name x", false);
}

TEST_F(WholeList, SettingsCommandShowsDamageAndLimits) {
  fs.files[CFG] = flipped(v1(), groupAt(v1(), 3) + 4);
  num_extras = 25;   // 26 with ours, 2 over
  RepeaterFeatures f;
  f.begin(mesh, &fs);
  EXPECT_EQ(cli(f, "settings", true),
            "> saved; file was damaged, some settings reset; 6 unused kept; 2 features NOT ADDED");
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
