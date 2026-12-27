// Fault tests for the settings store, turned from the host tests written for
// the review of this code. The node starts from a noc-schema-01-v1.0.0 file,
// in a build that has the filter (1) and clock (5) but not the other groups.

#include <gtest/gtest.h>
#include <Arduino.h>
#include <map>
#include <random>
#include <vector>
#include "CliUtil.h"
#include "RepeaterFeatures.h"
#include "v1_settings_file.h"

typedef std::vector<uint8_t> Bytes;
typedef std::map<uint16_t, Bytes> Groups;

static const std::string CFG = FORK_CFG_FILE, BAK = CFG + ".bak", TMP = CFG + ".tmp";

// A feature that refuses a value starting with this byte, as one would a value
// out of range.
static bool g_refuse_ff = false;

struct Raw : public ForkNoLegacy {
  Bytes value;
  bool dirty = false;
  int imports = 0;
  bool forkWrite(ForkWriter& out) { return out.emitRaw(value.data(), value.size()); }
  bool forkRead(ForkReader& in, uint32_t end, bool apply) {
    Bytes v(end - in.position());
    if (!in.readInto(v.data(), v.size())) return false;
    if (g_refuse_ff && !v.empty() && v[0] == 0xFF) return false;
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
    EXPECT_EQ(out.count(id), 0u) << "group " << id << " is written twice";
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


// ------------------------------------------------ a number twice

static void put16(Bytes& b, uint16_t v) { b.push_back(v & 0xFF); b.push_back(v >> 8); }

static Bytes group(uint16_t id, const Bytes& m) {
  Bytes g;
  put16(g, id);
  put16(g, (uint16_t)m.size());
  g.insert(g.end(), m.begin(), m.end());
  put16(g, crc16_ccitt(m.data(), m.size()));
  return g;
}

static Bytes build(const std::vector<std::pair<uint16_t, Bytes>>& gs) {
  Bytes f = { 'F', 'R', 'K', '1' };
  for (const auto& g : gs) { Bytes e = group(g.first, g.second); f.insert(f.end(), e.begin(), e.end()); }
  return f;
}

// A file as an older save of it would be: every group has one more byte.
static Bytes older() {
  std::vector<std::pair<uint16_t, Bytes>> gs;
  for (const auto& g : groups(v1())) { Bytes b = g.second; b.push_back(0xEE); gs.push_back({ g.first, b }); }
  return build(gs);
}

// `f` with one more, whole group, whose number is already there.
static Bytes withRepeat(Bytes f, uint16_t id, uint8_t byte) {
  const Bytes g = group(id, { byte });
  f.insert(f.end(), g.begin(), g.end());
  return f;
}

// 1 and 5 are this build's features, 3 belongs to another build.
static const uint16_t kRepeated[] = { FORK_FIELD_FILTER, FORK_FIELD_CLOCK, 3 };

static Bytes& valueOf(Node& n, uint16_t id) { return id == FORK_FIELD_FILTER ? n.filter.value : n.clock.value; }

// v1.0.0 writes each number once: a feature's number can't be added twice, and
// what it keeps for other builds only ever comes from a file it loaded.
TEST(Repeat, TheV1FileAndItsSavesNeverRepeat) {
  NativeFS fs;
  fs.files[CFG] = v1();
  Node n(fs);
  EXPECT_EQ(n.store.loadState(), FORK_LOAD_OK);
  n.run(60000);
  EXPECT_EQ(fs.write_open_attempts, 0u);   // the file is whole as it is
  n.edit({ 4 });
  n.run(LAZY_SAVE_DELAY_MS);
  EXPECT_EQ(groups(fs.files[CFG]).size(), 8u);   // groups() fails on a repeat
  ForkConfig twice;
  Raw a, b;
  EXPECT_TRUE(twice.addCodec(1, &a, forkCallWrite<Raw>, forkCallRead<Raw>, forkCallReset<Raw>,
                             forkCallDirty<Raw>, forkCallClear<Raw>, forkCallImport<Raw>, forkCallRemove<Raw>));
  EXPECT_FALSE(twice.addCodec(1, &b, forkCallWrite<Raw>, forkCallRead<Raw>, forkCallReset<Raw>,
                              forkCallDirty<Raw>, forkCallClear<Raw>, forkCallImport<Raw>, forkCallRemove<Raw>));
}

TEST(Repeat, WithAGoodBackupTheBackupIsUsed) {
  for (uint16_t id : kRepeated) {
    NativeFS fs;
    fs.files[CFG] = withRepeat(v1(), id, 0xAA);
    fs.files[BAK] = older();
    Node n(fs);
    EXPECT_EQ(n.store.loadState(), FORK_LOAD_BACKUP) << id;
    n.run(LAZY_SAVE_DELAY_MS);
    EXPECT_EQ(groups(fs.files[CFG]), groups(older())) << id;
  }
}

TEST(Repeat, WithADamagedBackupTheOtherCopyDecides) {
  for (uint16_t id : kRepeated) {
    NativeFS fs;
    fs.files[CFG] = withRepeat(v1(), id, 0xAA);
    fs.files[BAK] = flipped(older(), groupAt(older(), 4) + 4);   // 4 is whole in the main file
    Node n(fs);
    EXPECT_EQ(n.store.loadState(), FORK_LOAD_PARTIAL) << id;
    EXPECT_EQ(n.store.featuresFromBackup(), id == 3 ? 0 : 1) << id;
    EXPECT_EQ(n.store.featuresLost(), 0) << id;
    EXPECT_EQ(n.filter.imports + n.clock.imports, 0) << id;
    Groups want = groups(v1());
    want[id] = groups(older())[id];   // the repeated one comes from the backup
    EXPECT_EQ(groups(fs.files[CFG]), want) << id;   // already written
  }
}

TEST(Repeat, WithNoBackupThatFeatureStartsAgainAndTheRestStays) {
  for (uint16_t id : kRepeated) {
    NativeFS fs;
    fs.files[CFG] = withRepeat(v1(), id, 0xAA);
    Node n(fs);
    EXPECT_EQ(n.store.loadState(), FORK_LOAD_PARTIAL) << id;
    EXPECT_EQ(n.store.featuresLost(), id == 3 ? 0 : 1) << id;
    EXPECT_EQ(n.filter.imports, id == 1 ? 1 : 0);
    EXPECT_EQ(n.clock.imports, id == 5 ? 1 : 0);
    // neither of the two copies is taken
    if (id != 3) EXPECT_TRUE(valueOf(n, id).empty()) << id;
    // and the other feature has its own bytes
    if (id == 1) EXPECT_EQ(n.clock.value, groups(v1())[5]);
    if (id == 5) EXPECT_EQ(n.filter.value, groups(v1())[1]);
    Groups want = groups(v1());
    if (id == 3) want.erase(3); else want[id].clear();
    EXPECT_EQ(groups(fs.files[CFG]), want) << id;
  }
}

TEST(Repeat, InBothCopiesNeitherIsUsed) {
  for (uint16_t id : kRepeated) {
    NativeFS fs;
    fs.files[CFG] = withRepeat(v1(), id, 0xAA);
    fs.files[BAK] = withRepeat(older(), id, 0xBB);
    Node n(fs);
    EXPECT_EQ(n.store.loadState(), FORK_LOAD_PARTIAL) << id;
    if (id != 3) EXPECT_TRUE(valueOf(n, id).empty()) << id;
    Groups want = groups(v1());   // everything else is the main copy's
    if (id == 3) want.erase(3); else want[id].clear();
    EXPECT_EQ(groups(fs.files[CFG]), want) << id;
  }
}

TEST(Repeat, InTheBackupOnlyChangesNothing) {
  NativeFS fs;
  fs.files[CFG] = v1();
  fs.files[BAK] = withRepeat(older(), FORK_FIELD_CLOCK, 0xBB);
  Node n(fs);
  n.run(60000);
  EXPECT_EQ(n.store.loadState(), FORK_LOAD_OK);
  EXPECT_EQ(fs.write_open_attempts, 0u);
  EXPECT_EQ(n.clock.value, groups(v1())[5]);
}

TEST(Repeat, TwoNumbersEachTwiceAreBothSettledTheSameWay) {
  NativeFS fs;
  fs.files[CFG] = withRepeat(withRepeat(v1(), 3, 0xAA), 4, 0xAA);
  fs.files[BAK] = flipped(older(), groupAt(older(), 1) + 4);   // 3 and 4 are whole there
  Node n(fs);
  Groups want = groups(v1());
  want[3] = groups(older())[3];
  want[4] = groups(older())[4];
  EXPECT_EQ(groups(fs.files[CFG]), want);
}

// The checksum doesn't cover a group's number. Where damage to it makes a
// number twice, no feature may load another's bytes.
TEST(Repeat, ANumberDamagedIntoAnotherOneNeverLoadsTheWrongBytes) {
  const Groups G = groups(v1());
  const std::vector<std::pair<uint16_t, uint16_t>> relabels = { { 5, 1 }, { 1, 5 }, { 2, 3 }, { 7, 1 }, { 1, 0x11 } };
  for (const auto& pr : relabels) {
    Bytes f = v1();
    const size_t p = groupAt(f, pr.first);
    f[p] = pr.second & 0xFF;
    f[p + 1] = pr.second >> 8;
    NativeFS fs;
    fs.files[CFG] = f;
    Node n(fs);
    EXPECT_TRUE(n.filter.value == G.at(1) || n.filter.value.empty()) << pr.first << "->" << pr.second;
    EXPECT_TRUE(n.clock.value == G.at(5) || n.clock.value.empty()) << pr.first << "->" << pr.second;
    if (pr.second == 1 || pr.second == 5) {   // a repeat: the group that was relabelled is gone too
      EXPECT_TRUE(valueOf(n, pr.second).empty()) << pr.first << "->" << pr.second;
    }
    groups(fs.files[CFG]);   // and no repeat is written
  }
}

// ------------------------------------------------ damage, at random

// The oldest copy of the same file, with each group a byte longer, is the
// backup; they are damaged at one byte each. Seeded, so a failure repeats.
// What's whole in the main file is never replaced by the older copy's; what
// isn't is taken from the older copy when that has it.
TEST(Random, TwoDamagedCopiesNeverLoseWhatIsWholeAndFillInTheRest) {
  const Bytes good = v1(), old = older();
  const Groups G = groups(good), O = groups(old);
  auto owner = [](const Bytes& f, size_t at, char& part) -> uint16_t {
    size_t p = 4;
    while (p + 6 <= f.size()) {
      const uint16_t id = getU16le(&f[p]), len = getU16le(&f[p + 2]);
      if (at < p + 6 + len) { part = at < p + 2 ? 'I' : at < p + 4 ? 'L' : at < p + 4 + len ? 'P' : 'C'; return id; }
      p += 6 + len;
    }
    part = '?';
    return 0;
  };
  std::mt19937 rnd(1);
  int cases = 0;
  for (int it = 0; it < 1500; it++) {
    const size_t a = 4 + rnd() % (good.size() - 4), b = 4 + rnd() % (old.size() - 4);
    Bytes fa = good, fb = old;
    fa[a] ^= 1 << (rnd() % 8);
    fb[b] ^= 1 << (rnd() % 8);
    char pa, pb;
    const uint16_t oa = owner(good, a, pa), ob = owner(old, b, pb);
    if (pa == 'I' || pb == 'I') continue;   // damage to a number: see ANumberDamagedInto...
    NativeFS fs;
    fs.files[CFG] = fa;
    fs.files[BAK] = fb;
    Node n(fs);
    n.run(2 * LAZY_SAVE_DELAY_MS);
    const Groups after = groups(fs.files[CFG]);
    cases++;
    for (const auto& g : G) {
      const bool have = after.count(g.first) > 0;
      if (g.first != oa) {
        EXPECT_TRUE(have && after.at(g.first) == g.second) << it << " group " << g.first;
      } else if (ob != oa) {
        EXPECT_TRUE(have && after.at(g.first) == O.at(g.first)) << it << " group " << g.first << " not filled in";
      }
    }
  }
  EXPECT_GT(cases, 1000);
}

// Many bytes wrong at once, and a file cut short, in a file whose first group
// is 13 KB of bytes that look like group headers.
TEST(Random, BadlyDamagedFilesGiveAValidFileAndNoWrongBytes) {
  std::mt19937 rnd(7);
  Bytes big(13000);
  for (size_t i = 0; i < big.size(); i++) big[i] = (i % 4 == 0) ? (uint8_t)(1 + rnd() % 9) : (i % 4 == 2 ? (uint8_t)(rnd() % 3) : 0);
  for (size_t i = 0; i < big.size(); i += 7) big[i] = (uint8_t)rnd();
  const Groups G = groups(v1());
  const Bytes file = build({ { 1, big }, { 2, G.at(2) }, { 0x8001, { 1, 2, 3 } }, { 5, G.at(5) }, { 3, G.at(3) }, { 0x9000, { 9 } }, { 7, G.at(7) } });
  const Groups FG = groups(file);
  for (int it = 0; it < 80; it++) {
    Bytes f = file;
    const size_t at = 4 + rnd() % (f.size() - 4);
    switch (it % 4) {
      case 0: f[6] ^= 1 << (rnd() % 8); break;   // the length of the big group
      case 1: f[7] ^= 1 << (rnd() % 6); break;
      case 2: for (int k = 0; k < 1 + (int)(rnd() % 20); k++) f[4 + rnd() % (f.size() - 4)] = (uint8_t)rnd(); break;
      default: f.resize(at);
    }
    NativeFS fs;
    fs.files[CFG] = f;
    Node n(fs);
    n.run(2 * LAZY_SAVE_DELAY_MS);
    for (const auto& g : groups(fs.files[CFG])) {   // fails when the file isn't valid
      if (FG.count(g.first)) EXPECT_TRUE(g.second == FG.at(g.first) || g.second.empty()) << it << " group " << g.first;
    }
    if (it % 4 < 2) EXPECT_TRUE(n.filter.value.empty()) << it << ": rubbish taken as the filter";
  }
}

// A value that was whole but refused leaves only its own feature reset.
TEST(Random, AValueOutOfRangeCostsOnlyItsFeature) {
  g_refuse_ff = true;
  Groups want = groups(v1());
  NativeFS fs;
  Bytes f = v1();
  fs.files[CFG] = build({ { 1, want[1] }, { 5, { 0xFF, 1 } }, { 2, want[2] } });
  Node n(fs);
  g_refuse_ff = false;
  EXPECT_EQ(n.filter.value, want[1]);
  EXPECT_TRUE(n.clock.value.empty());
  EXPECT_EQ(n.store.featuresBadValues(), 1);
  EXPECT_TRUE(n.store.badValuesInFile());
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
  EXPECT_EQ(waits, (std::vector<uint32_t>{ 3, 3, 6, 12, 24, 48, 96, 192, 384, 600 }));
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
  Raw* raw2 = NULL;   // the filter's number, when a test wants more features
  Raw* raw3 = NULL;   // the battery's
  int reboots = 0;
  void setup(MyMesh&, ForkConfig& store) override {
    store.addFeature(FORK_FIELD_CLOCK, *raw);
    if (raw2 != NULL) store.addFeature(FORK_FIELD_FILTER, *raw2);
    if (raw3 != NULL) store.addFeature(FORK_FIELD_BATTERY, *raw3);
  }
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
  Raw clock, filter, battery;
  void SetUp() override { feature.raw = &clock; feature.raw2 = NULL; feature.raw3 = NULL; feature.reboots = 0; num_extras = 0; g_refuse_ff = false; }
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
  EXPECT_EQ(cli(f, "settings", true), "> saved; 7 for other builds kept");
  clock.dirty = true;
  EXPECT_EQ(cli(f, "settings", true), "> saving soon; 7 for other builds kept");
  fs.capacity = fs.used();
  f.loop(&fs);
  g_mock_millis += LAZY_SAVE_DELAY_MS;
  f.loop(&fs);
  EXPECT_EQ(cli(f, "settings", true), "> NOT SAVED: 1 failed, next try in 3 s; 7 for other builds kept");
  cli(f, "settingsx", false);
  cli(f, "set name x", false);
}

TEST_F(WholeList, SettingsCommandShowsDamageAndLimits) {
  fs.files[CFG] = flipped(v1(), groupAt(v1(), 3) + 4);
  num_extras = 25;   // 26 with ours, 2 over
  RepeaterFeatures f;
  f.begin(mesh, &fs);
  EXPECT_EQ(cli(f, "settings", true),
            "> saved; file was damaged; 2 features NOT ADDED; 6 for other builds kept");
}

// A new edit gives the timer a fresh start, but the edit is no more on flash
// than the one before it.
TEST_F(WholeList, SettingsCommandKeepsSayingNotSavedAfterANewEdit) {
  fs.files[CFG] = v1();
  RepeaterFeatures f;
  f.begin(mesh, &fs);
  fs.capacity = fs.used();
  clock.value = { 1 };
  clock.dirty = true;
  for (int i = 0; i < 40; i++) { f.loop(&fs); g_mock_millis += 500; }
  EXPECT_NE(cli(f, "settings", true).find("> NOT SAVED: 3 failed, next try in "), std::string::npos);
  clock.value = { 2 };
  clock.dirty = true;
  f.loop(&fs);   // the store takes the edit over: the timer starts again
  const std::string again = cli(f, "settings", true);
  EXPECT_EQ(again.find("> NOT SAVED: 3 failed, next try in 3 s"), 0u) << again;
  fs.capacity = SIZE_MAX;
  for (int i = 0; i < 20; i++) { f.loop(&fs); g_mock_millis += 500; }
  EXPECT_EQ(cli(f, "settings", true), "> saved; 7 for other builds kept");
}

// A group the main file lost is filled from the backup: "older copy", not "reset".
TEST_F(WholeList, SettingsCommandSaysWhatCameFromTheOlderCopy) {
  feature.raw2 = &filter;
  fs.files[CFG] = flipped(v1(), groupAt(v1(), 1) + 4);
  fs.files[BAK] = flipped(older(), groupAt(older(), 5) + 4);
  RepeaterFeatures f;
  f.begin(mesh, &fs);
  EXPECT_EQ(filter.value, groups(older())[1]);
  EXPECT_EQ(clock.value, groups(v1())[5]);
  EXPECT_EQ(cli(f, "settings", true), "> saved; file was damaged; 1 restored from the older copy; 6 for other builds kept");
}

TEST_F(WholeList, SettingsCommandSaysWhatWasReset) {
  feature.raw2 = &filter;
  fs.files[CFG] = flipped(v1(), groupAt(v1(), 1) + 4);
  RepeaterFeatures f;
  f.begin(mesh, &fs);
  EXPECT_EQ(cli(f, "settings", true), "> saved; file was damaged; 1 reset; 6 for other builds kept");
  fs.files.clear();
  fs.files[CFG] = flipped(v1(), 1);   // the start of the file is wrong
  RepeaterFeatures g;
  g.begin(mesh, &fs);
  EXPECT_EQ(cli(g, "settings", true), "> saved; file was unreadable, all reset");
}

// Whole, with a good checksum, but the value is refused: that feature is reset,
// and the file still holds it until the next save. Not "saved".
TEST_F(WholeList, SettingsCommandSaysWhenAGoodGroupHadBadValues) {
  feature.raw2 = &filter;
  g_refuse_ff = true;
  fs.files[CFG] = build({ { 1, { 7 } }, { 5, { 0xFF, 1 } }, { 2, { 9 } } });
  RepeaterFeatures f;
  f.begin(mesh, &fs);
  EXPECT_EQ(filter.value, Bytes({ 7 }));
  EXPECT_TRUE(clock.value.empty());
  EXPECT_EQ(cli(f, "settings", true),
            "> nothing waiting to save; 1 had bad values, reset (file not rewritten); 1 for other builds kept");
  clock.value = { 3 };   // the next edit rewrites the file
  clock.dirty = true;
  for (int i = 0; i < 10; i++) { f.loop(&fs); g_mock_millis += 500; }
  EXPECT_EQ(cli(f, "settings", true), "> saved; 1 had bad values, reset; 1 for other builds kept");
}

// Everything that can be wrong at once: the reply is cut to the limit, ends in
// "...", and has the worst news first.
TEST_F(WholeList, SettingsCommandRepliesNeverPassTheLimit) {
  feature.raw2 = &filter;
  feature.raw3 = &battery;
  g_refuse_ff = true;
  num_extras = 25;
  // 1: whole but refused. 5: damaged here, whole in the backup. 2: damaged in both.
  fs.files[CFG] = flipped(flipped(build({ { 1, { 0xFF } }, { 5, { 1 } }, { 2, { 9 } }, { 3, { 9 } } }), groupAt(build({ { 1, { 0xFF } }, { 5, { 1 } } }), 5) + 4), 4 + 6 + 1 + 6 + 1 + 4);
  fs.files[BAK] = flipped(build({ { 1, { 1 } }, { 5, { 2 } }, { 2, { 9 } } }), 4 + 6 + 1 + 6 + 1 + 4);
  fs.capacity = fs.used();   // the repair can't be saved
  RepeaterFeatures f;
  f.begin(mesh, &fs);
  char cmd[32] = "settings", reply[160];
  memset(reply, 'x', sizeof(reply));   // the last 3 bytes are not the reply's
  EXPECT_TRUE(f.handleCommand(0, cmd, reply, NULL, NULL));
  const std::string text = reply;
  EXPECT_LE(text.size(), (size_t)CLI_REPLY_MAX);
  EXPECT_EQ(text.find("> NOT SAVED: 1 failed, next try in 3 s; file was damaged"), 0u) << text;
  EXPECT_EQ(text.find("saved;"), std::string::npos) << text;
  EXPECT_EQ(text.substr(text.size() - 3), "...") << text;
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
