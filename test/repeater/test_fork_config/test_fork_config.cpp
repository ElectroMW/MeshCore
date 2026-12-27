// Native tests for the settings store (examples/simple_repeater/ForkConfig.*).
// The store is tested with toy features. Each real feature's own suite covers
// its fields.

#include <gtest/gtest.h>
#include <Arduino.h>
#include <map>
#include <vector>
#include "ForkConfig.h"
#include "v1_settings_file.h"

typedef std::vector<uint8_t> Bytes;

static const char* const CFG = FORK_CFG_FILE;
static const std::string BAK = std::string(FORK_CFG_FILE) + ".bak";

// Holds its whole message as bytes, whatever the fields are.
struct RawFeature : public ForkNoLegacy {
  Bytes value;
  bool dirty = false;
  bool managed = false;
  int resets = 0;
  bool forkWrite(ForkWriter& out) { return out.emitRaw(value.data(), value.size()); }
  bool forkRead(ForkReader& in, uint32_t end, bool apply) {
    Bytes v(end - in.position());
    if (!in.readInto(v.data(), v.size())) return false;
    if (apply) value = v;
    return true;
  }
  void forkReset() { value.clear(); resets++; }
  bool forkDirty() const { return dirty; }
  void forkClearDirty() { dirty = false; }
  void setForkManaged(bool m) { managed = m; }
  void edit(const Bytes& v) { value = v; dirty = true; }
};

// Two fields, and an old settings file of its own.
struct NumberFeature {
  uint32_t value = 0;
  uint8_t mode = 5;   // default 5; above 9 is invalid
  bool dirty = false;
  bool forkWrite(ForkWriter& out) { return out.u32f(1, value) && out.u8f(2, mode); }
  bool forkRead(ForkReader& in, uint32_t end, bool apply) {
    uint32_t v = 0;
    uint8_t m = 5;
    uint16_t id, len;
    while (in.nextField(end, id, len)) {
      if (id == 1) { if (!in.u32Value(len, v)) return false; }
      else if (id == 2) { if (!in.u8Value(len, m)) return false; }
      else if (!in.skip(len)) return false;
    }
    if (in.failed() || m > 9) return false;
    if (apply) { value = v; mode = m; }
    return true;
  }
  void forkReset() { value = 0; mode = 5; }
  bool forkDirty() const { return dirty; }
  void forkClearDirty() { dirty = false; }
  void setForkManaged(bool) { }
  void forkImportLegacy(FILESYSTEM* fs) {
    if (!forkLegacyExists(fs, "/number_cfg")) { value = 1234; return; }   // first-start value
    File f = fsOpenRead(fs, "/number_cfg");
    uint8_t b = 0;
    f.read(&b, 1);
    value = b;
  }
  void forkRemoveLegacy(FILESYSTEM* fs) { forkLegacyRemove(fs, "/number_cfg"); }
};

static void put16(Bytes& b, uint16_t v) { b.push_back(v & 0xFF); b.push_back(v >> 8); }
static void addField(Bytes& msg, uint16_t id, const Bytes& v) {
  put16(msg, id); put16(msg, (uint16_t)v.size());
  msg.insert(msg.end(), v.begin(), v.end());
}
static void addGroup(Bytes& file, uint16_t id, const Bytes& msg) {
  addField(file, id, msg);
  put16(file, crc16_ccitt(msg.data(), msg.size()));
}
static Bytes newFile() { return { 'F', 'R', 'K', '1' }; }

// The groups of a file, each checked against its CRC.
static std::map<uint16_t, Bytes> groups(const Bytes& f) {
  std::map<uint16_t, Bytes> out;
  size_t p = 4;
  while (p + 6 <= f.size()) {
    uint16_t id = getU16le(&f[p]), len = getU16le(&f[p + 2]);
    if (p + 6 + len > f.size()) break;
    Bytes msg(f.begin() + p + 4, f.begin() + p + 4 + len);
    EXPECT_EQ(getU16le(&f[p + 4 + len]), crc16_ccitt(msg.data(), msg.size()));
    EXPECT_EQ(out.count(id), 0u) << "group twice: " << id;
    out[id] = msg;
    p += 6 + len;
  }
  EXPECT_EQ(p, f.size());
  return out;
}
static Bytes v1File() { return Bytes(kV1SettingsFile, kV1SettingsFile + sizeof(kV1SettingsFile)); }

static void runLazySave(ForkConfig& store, NativeFS& fs) {
  store.loop(&fs);
  g_mock_millis += LAZY_SAVE_DELAY_MS + 1;
  store.loop(&fs);
}

// ------------------------------------------------ files from noc-schema-01-v1.0.0

TEST(V1File, HasTheGroupsWeThinkItHas) {
  auto g = groups(v1File());
  ASSERT_EQ(g.size(), 8u);
  for (uint16_t id = 1; id <= 8; id++) EXPECT_FALSE(g[id].empty()) << id;
}

TEST(V1File, NoFeaturesLeavesTheFileAlone) {
  NativeFS fs;
  fs.files[CFG] = v1File();
  ForkConfig store;
  store.begin(&fs);
  runLazySave(store, fs);
  EXPECT_EQ(fs.write_open_attempts, 0u);
  EXPECT_EQ(fs.files.size(), 1u);
  EXPECT_EQ(fs.files[CFG], v1File());
}

TEST(V1File, NoFeaturesCreatesNoFileOnANewNode) {
  NativeFS fs;
  ForkConfig store;
  store.begin(&fs);
  runLazySave(store, fs);
  EXPECT_EQ(fs.write_open_attempts, 0u);
  EXPECT_TRUE(fs.files.empty());
}

// The normal upgrade: filter and clock are present, and the file also holds
// groups of features this build doesn't have. v1.0.0 kept at most four.
TEST(V1File, SavingKeepsEveryGroupOfAbsentFeatures) {
  const auto before = groups(v1File());
  NativeFS fs;
  fs.files[CFG] = v1File();
  {
    RawFeature filter, clock;
    ForkConfig store;
    store.addFeature(FORK_FIELD_FILTER, filter);
    store.addFeature(FORK_FIELD_CLOCK, clock);
    store.begin(&fs);
    EXPECT_EQ(fs.write_open_attempts, 0u);   // loading alone writes nothing
    EXPECT_EQ(filter.value, before.at(FORK_FIELD_FILTER));
    EXPECT_EQ(clock.value, before.at(FORK_FIELD_CLOCK));
    EXPECT_EQ(store.unknownsLost(), 0);
    clock.edit({ 1, 0, 1, 0, 0 });
    runLazySave(store, fs);
  }
  auto after = groups(fs.files[CFG]);
  EXPECT_EQ(after[FORK_FIELD_CLOCK], (Bytes{ 1, 0, 1, 0, 0 }));
  after[FORK_FIELD_CLOCK] = before.at(FORK_FIELD_CLOCK);
  EXPECT_EQ(after, before);

  // A build that has the other features gets their settings back.
  RawFeature battery, ham;
  ForkConfig store;
  store.addFeature(FORK_FIELD_BATTERY, battery);
  store.addFeature(FORK_FIELD_HAM, ham);
  store.begin(&fs);
  EXPECT_EQ(battery.value, before.at(FORK_FIELD_BATTERY));
  EXPECT_EQ(ham.value, before.at(FORK_FIELD_HAM));
}

TEST(ForkConfig, KeepsAFullFilterGroup) {
  Bytes big(13000);
  for (size_t i = 0; i < big.size(); i++) big[i] = (uint8_t)(i * 37 + 11);
  NativeFS fs;
  fs.files[CFG] = newFile();
  addGroup(fs.files[CFG], FORK_FIELD_FILTER, big);
  addGroup(fs.files[CFG], FORK_FIELD_CLOCK, { 1 });
  RawFeature clock;
  ForkConfig store;
  store.addFeature(FORK_FIELD_CLOCK, clock);
  store.begin(&fs);
  clock.edit({ 2 });
  runLazySave(store, fs);
  EXPECT_EQ(groups(fs.files[CFG])[FORK_FIELD_FILTER], big);
}

TEST(ForkConfig, CountsGroupsItCannotKeep) {
  NativeFS fs;
  fs.files[CFG] = newFile();
  for (uint16_t i = 0; i < 26; i++) addGroup(fs.files[CFG], 0x9000 + i, { 1 });
  RawFeature clock;
  ForkConfig store;
  store.addFeature(FORK_FIELD_CLOCK, clock);
  store.begin(&fs);
  EXPECT_EQ(store.unknownsKept(), 24);
  EXPECT_EQ(store.unknownsLost(), 2);
}

// ------------------------------------------------ two kinds of build, two files

TEST(ForkConfig, NeverTouchesAnotherBuildsFile) {
  NativeFS fs;
  const char* other = strcmp(CFG, "/fork_cfg") == 0 ? "/other_fork_cfg" : "/fork_cfg";
  fs.files[other] = v1File();
  RawFeature clock;
  ForkConfig store;
  store.addFeature(FORK_FIELD_CLOCK, clock);
  store.begin(&fs);
  EXPECT_TRUE(clock.value.empty());
  clock.edit({ 1 });
  runLazySave(store, fs);
  EXPECT_EQ(fs.files[other], v1File());
  EXPECT_EQ(groups(fs.files[CFG]).size(), 1u);
}

// A build whose older versions insist on a retired group can register a
// feature that writes nothing: the group is there, with length 0.
TEST(ForkConfig, EmptyFeatureWritesAnEmptyGroup) {
  NativeFS fs;
  RawFeature retired;
  ForkConfig store;
  store.addFeature(FORK_FIELD_RADIO2, retired);
  store.begin(&fs);
  EXPECT_EQ(fs.files[CFG], (Bytes{ 'F', 'R', 'K', '1', 6, 0, 0, 0, 0xFF, 0xFF }));
}

// ------------------------------------------------ first start and old files

TEST(ForkConfig, NewNodeTakesFirstStartValuesAndSavesOnce) {
  NativeFS fs;
  NumberFeature n;
  ForkConfig store;
  store.addFeature(0x8001, n);
  store.begin(&fs);
  EXPECT_TRUE(store.loaded());
  EXPECT_EQ(n.value, 1234u);
  EXPECT_TRUE(fs.exists(CFG));
  const size_t writes = fs.write_open_attempts;
  runLazySave(store, fs);
  EXPECT_EQ(fs.write_open_attempts, writes);
}

TEST(ForkConfig, FeatureMissingFromTheFileImportsItsOldFile) {
  NativeFS fs;
  fs.files[CFG] = newFile();
  addGroup(fs.files[CFG], FORK_FIELD_CLOCK, { 7 });
  fs.files["/number_cfg"] = { 42 };
  RawFeature clock;
  NumberFeature n;
  ForkConfig store;
  store.addFeature(FORK_FIELD_CLOCK, clock);
  store.addFeature(0x8001, n);
  store.begin(&fs);
  EXPECT_EQ(clock.value, Bytes{ 7 });
  EXPECT_EQ(n.value, 42u);
  EXPECT_FALSE(fs.exists("/number_cfg"));
  EXPECT_EQ(groups(fs.files[CFG]).size(), 2u);
}

TEST(ForkConfig, OldFileIsKeptUntilTheStoreIsWritten) {
  NativeFS fs;
  fs.files["/number_cfg"] = { 42 };
  fs.fail_open = true;
  NumberFeature n;
  ForkConfig store;
  store.addFeature(0x8001, n);
  store.begin(&fs);
  EXPECT_EQ(n.value, 42u);
  EXPECT_TRUE(fs.exists("/number_cfg"));
  fs.fail_open = false;
  runLazySave(store, fs);
  runLazySave(store, fs);
  EXPECT_TRUE(fs.exists(CFG));
  EXPECT_FALSE(fs.exists("/number_cfg"));
}

// An old file of a feature this build doesn't have stays for a build that does.
TEST(ForkConfig, OldFileOfAnAbsentFeatureStays) {
  NativeFS fs;
  fs.files["/batt_cfg"] = { 1, 2, 3 };
  NumberFeature n;
  ForkConfig store;
  store.addFeature(0x8001, n);
  store.begin(&fs);
  EXPECT_EQ(fs.files["/batt_cfg"], (Bytes{ 1, 2, 3 }));
}

// ------------------------------------------------ damage

static void saveTwice(NativeFS& fs) {
  NumberFeature n;
  ForkConfig store;
  store.addFeature(0x8001, n);
  store.begin(&fs);
  n.value = 100; store.save(&fs);
  n.value = 200; store.save(&fs);   // 100 is now the backup
}

TEST(ForkConfig, CorruptOrShortFileFallsBackToTheBackup) {
  for (int cut = 0; cut < 2; cut++) {
    NativeFS fs;
    saveTwice(fs);
    ASSERT_TRUE(fs.exists(BAK.c_str()));
    Bytes& f = fs.files[CFG];
    if (cut) f.resize(f.size() / 2); else f[f.size() - 4] ^= 0xFF;
    NumberFeature n;
    ForkConfig store;
    store.addFeature(0x8001, n);
    store.begin(&fs);
    EXPECT_EQ(n.value, 100u);
    runLazySave(store, fs);   // repairs the main copy
    EXPECT_EQ(groups(fs.files[CFG]), groups(fs.files[BAK]));
  }
}

// The checksum is right but the values aren't. For damage, see
// test_fork_config_faults.
TEST(ForkConfig, GroupWithBadValuesResetsOnlyThatFeature) {
  Bytes bad;
  addField(bad, 1, { 9, 0, 0, 0 });
  addField(bad, 2, { 77 });   // out of range
  Bytes torn = { 1, 0, 100, 0, 1, 2 };   // claims 100 bytes in a 6-byte message
  for (const Bytes& msg : { bad, torn }) {
    NativeFS fs;
    fs.files[CFG] = newFile();
    addGroup(fs.files[CFG], 0x8001, msg);
    addGroup(fs.files[CFG], FORK_FIELD_CLOCK, { 7 });
    NumberFeature n;
    RawFeature clock;
    ForkConfig store;
    store.addFeature(0x8001, n);
    store.addFeature(FORK_FIELD_CLOCK, clock);
    store.begin(&fs);
    EXPECT_EQ(n.value, 0u);
    EXPECT_EQ(n.mode, 5);
    EXPECT_EQ(clock.value, Bytes{ 7 });
  }
}

TEST(ForkConfig, FieldRules) {
  Bytes msg;
  addField(msg, 99, { 'a', 'b' });         // unknown: skipped
  addField(msg, 1, { 1, 2, 3, 4 });
  addField(msg, 1, { 200 });               // again and short: last wins, zero-filled
  NativeFS fs;                             // field 2 is absent: default
  fs.files[CFG] = newFile();
  addGroup(fs.files[CFG], 0x8001, msg);
  NumberFeature n;
  ForkConfig store;
  store.addFeature(0x8001, n);
  store.begin(&fs);
  EXPECT_EQ(n.value, 200u);
  EXPECT_EQ(n.mode, 5);
}

TEST(ForkConfig, RefusesBadRegistrations) {
  RawFeature f[26];
  ForkConfig store;
  store.addFeature(0, f[0]);
  EXPECT_FALSE(f[0].managed);
  store.addFeature(1, f[1]);
  store.addFeature(1, f[2]);
  EXPECT_TRUE(f[1].managed);
  EXPECT_FALSE(f[2].managed);
  EXPECT_EQ(store.featuresRefused(), 2);
  for (int i = 3; i < 26; i++) store.addFeature(i, f[i]);
  EXPECT_TRUE(f[25].managed);   // the twenty-fourth
  RawFeature extra;
  store.addFeature(0x8001, extra);
  EXPECT_FALSE(extra.managed);
  EXPECT_EQ(store.featuresRefused(), 3);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
