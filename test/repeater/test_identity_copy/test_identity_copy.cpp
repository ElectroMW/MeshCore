// An ESP32 node keeps its identity through a power cut: see
// src/helpers/MainIdentityEsp32.cpp.
#include <gtest/gtest.h>

#include <random>

#include <SPIFFS.h>
#include <ed_25519.h>
#include <nvs.h>

#include "helpers/IdentityStore.h"

SPIFFSFS SPIFFS;
Nvs g_nvs;
uint32_t g_time;

static const char* const MAIN = "/identity/_main.id";
static const char* const COPY = "/identity/_main.bak";
static const uint32_t POWER_ON = 1715770351;   // what a board without a clock chip starts at

// For a longer run: LONG=10 in the environment for more of everything, and
// SEED=1000 for other boards. SECOND=29 for more second power cuts.
static int env(const char* name, int normally) { return getenv(name) ? atoi(getenv(name)) : normally; }
static const int LONG = env("LONG", 1), SEED = env("SEED", 0);
static const int SECOND = env("SECOND", 97);   // of the second cuts, one in this many

typedef std::mt19937 Rng;
typedef Bytes Key;   // as in the file: public, then private
struct File1 { std::string name; Bytes data; };

static Bytes noise(Rng& r, size_t n) {
  Bytes b(n);
  for (auto& c : b) c = r();
  return b;
}
static mesh::LocalIdentity toIdentity(const Key& k) {
  mesh::LocalIdentity id;
  Bytes b(k.begin() + 32, k.end());
  b.insert(b.end(), k.begin(), k.begin() + 32);
  id.readFrom(b.data(), b.size());
  return id;
}
static Key toKey(mesh::LocalIdentity id) {
  Bytes b(96);
  id.writeTo(b.data(), b.size());
  Key k(b.begin() + 64, b.end());
  k.insert(k.end(), b.begin(), b.begin() + 64);
  return k;
}
static Key newKey(Rng& r) {
  mesh::LocalIdentity id;
  id.readFrom(noise(r, 64).data(), 64);
  return toKey(id);
}

// The board: its chip, NVS, and the two kinds of firmware that start on it.
struct Node {
  Chip chip;
  Rng r;
  int made_new = 0;

  Node(uint32_t size, int seed) : chip(size), r(SEED + seed) {
    SPIFFS.end();
    SPIFFS.chip = &chip;
    SPIFFS.base = 0;
    SPIFFS.size = size;
    g_nvs = Nvs();
    g_time = POWER_ON;
  }
  ~Node() { SPIFFS.end(); }

  void off() { SPIFFS.end(); }
  void on() { off(); chip.powerOn(); g_time = POWER_ON + 3; }

  // What setup() does with either firmware. Returns what the node runs on.
  Key start(bool ours = true) {
    on();
    SPIFFS.begin(true);
    IdentityStore store(SPIFFS, "/identity");
    mesh::LocalIdentity id;
    if (ours ? store.load("_main", id) : stockLoad(id)) return toKey(id);
    made_new++;
    const Key k = newKey(r);
    if (ours) store.save("_main", toIdentity(k)); else stockSave(k);
    return k;
  }
  Key stock() { return start(false); }

  static bool stockLoad(mesh::LocalIdentity& id) {   // v1.19.0's IdentityStore::load() and save()
    if (!SPIFFS.exists(MAIN)) return false;
    File f = SPIFFS.open(MAIN);
    return f && id.readFrom(f);
  }
  static void stockSave(const Key& k) {
    File f = SPIFFS.open(MAIN, "w", true);
    if (f) toIdentity(k).writeTo(f);
  }
  static bool setKey(const Key& k) { return IdentityStore(SPIFFS, "/identity").save("_main", toIdentity(k)); }

  static void put(const File1& f) {
    File out = SPIFFS.open(f.name.c_str(), "w", true);
    if (out) out.write(f.data.data(), f.data.size());
  }
  File1 nextSave() {
    const int what = r() % 10;
    if (what < 6) return { "/prefs.json", noise(r, 1200 + r() % 900) };
    if (what < 9) return { "/s_contacts", noise(r, 136 * (1 + r() % 32)) };
    return { "/regions2", noise(r, 40 + r() % 1800) };
  }
  void live(int saves) {
    for (int i = 0; i < saves; i++) put(nextSave());
  }
  // A well used board, with `fill` files of 1000 bytes that never change.
  void use(int fill, int saves) {
    for (int i = 0; i < fill; i++) put({ "/fill" + std::to_string(i), noise(r, 1000) });
    live(saves);
  }

  // Going back, without a copy of the whole chip.
  struct Saved { Chip::Saved chip; Nvs nvs; Rng r; int made_new; };
  Saved save() { off(); return { chip.save(), g_nvs, r, made_new }; }
  void restore(const Saved& s) { off(); chip.restore(s.chip); g_nvs = s.nvs; r = s.r; made_new = s.made_new; }

  bool has(const Bytes& what) const { return std::search(chip.mem.begin(), chip.mem.end(), what.begin(), what.end()) != chip.mem.end(); }
};

// The settings areas.
static const uint32_t SMALL = 0x20000;    // min_spiffs.csv: 22 of our repeaters, and some stock boards
static const uint32_t STOCK = 0x160000;   // default.csv: many boards

// `use()` for these gives an area that's about half, three quarters and nearly full.
static const int FILLS[] = { 20, 45, 65 };

static Bytes read(const char* name) {
  Bytes b;
  if (SPIFFS.on) SPIFFS.on->get(name, b);
  return b;
}

// ------------------------------------------------ the fault: how often?

// Cuts every save at every operation in three ways, then starts the node, and
// then saves some more without a cut. For either firmware.
struct Count { int stride = 1; long saves = 0, cleanups = 0, cuts = 0, lost = 0, later = 0, checked = 0; double ms = 0, lost_ms = 0; };
static Count sweep(bool ours, int fill, int boards, int saves, int stride, int more, uint32_t size = SMALL) {
  Count n;
  n.stride = stride;
  for (int seed = 0; seed < boards; seed++) {
    Node b(size, seed);
    const Key k = b.start(ours);
    b.use(fill, size == SMALL ? 1000 : 2500);   // enough to go round the whole area
    EXPECT_TRUE(b.start(ours) == k);
    for (int i = 0; i < saves; i++) {
      const File1 f = b.nextSave();
      const Node::Saved before = b.save();
      b.on();
      SPIFFS.begin(true);
      const size_t first = b.chip.undo.size();
      b.chip.ops = 0;
      b.put(f);
      std::vector<double> ms;   // typical for these chips
      for (size_t u = first; u < b.chip.undo.size(); u++) {
        const size_t len = b.chip.undo[u].second.size();
        ms.push_back(len == 4096 ? 45 : 0.1 + 0.6 * len / 256);
        n.cleanups += len == 4096;
      }
      const long ops = b.chip.ops;
      n.saves++;
      b.restore(before);
      for (long at = seed % stride; at < ops; at += stride) {
        for (Tear tear : { TEAR_NOTHING, TEAR_HALF, TEAR_ALL }) {
          b.on();
          SPIFFS.begin(true);
          b.chip.ops = 0;
          b.chip.cut_at = at;
          b.chip.tear = tear;
          b.put(f);
          n.cuts++;
          n.ms += ms[at];
          const Node::Saved after = b.save();
          if (b.start(ours) != k) {
            n.lost++;
            n.lost_ms += ms[at];
            b.restore(after);   // would the library's own repair have helped?
            b.on();
            SPIFFS.begin(true);
            SPIFFS_check(SPIFFS.on->raw());
            if (b.stock() == k) n.checked++;
          } else if (more) {
            b.r.seed(at * 3 + tear);
            b.live(more);
            if (b.start(ours) != k) n.later++;
          }
          b.restore(before);
        }
      }
      b.on();
      SPIFFS.begin(true);
      b.put(f);
      b.off();
      b.chip.undo.clear();
      b.chip.keep_undo = false;
    }
  }
  return n;
}
static void print(const char* who, int fill, const Count& n) {
  printf("%-5s %2d fill files: %ld saves, %ld clean-ups, %ld cuts. Lost at the cut: %ld (%.3f%% of the time a save takes, "
         "%.2f losing operations per clean-up; SPIFFS_check would have repaired %ld). Lost by a later save: %ld\n",
         who, fill, n.saves, n.cleanups, n.cuts, n.lost, 100 * n.lost_ms / n.ms, n.cleanups ? (double)n.lost * n.stride / 3 / n.cleanups : 0, n.checked, n.later);
}

TEST(TheFault, StockLosesItsIdentityAtSomeCuts) {
  long lost = 0;
  for (int fill : FILLS) {
    const Count n = sweep(false, fill, 3 * LONG, 8, 1, 0);
    print("stock", fill, n);
    lost += n.lost;
  }
  EXPECT_GT(lost, 0);   // or these tests don't reach what they're about
}
TEST(TheFault, StockCanAlsoLoseItLongAfterTheCut) {
  long later = 0;
  for (int fill : FILLS) {
    const Count n = sweep(false, fill, 2 * LONG, 12, 7, 25);
    print("stock", fill, n);
    later += n.later;
  }
  EXPECT_GT(later, 0);
}
TEST(TheFix, NoCutDuringASaveLosesTheIdentity) {
  for (int fill : FILLS) {
    const Count n = sweep(true, fill, 3 * LONG, 8, 1, 0);
    print("ours", fill, n);
    EXPECT_EQ(n.lost, 0) << fill;
  }
}
TEST(TheFix, NorDoesALaterSave) {
  for (int fill : FILLS) {
    const Count n = sweep(true, fill, 2 * LONG, 12, 7, 25);
    print("ours", fill, n);
    EXPECT_EQ(n.lost + n.later, 0) << fill;
  }
}

// The same on the bigger area of default.csv.
TEST(TheFix, NoCutLosesTheIdentityInStocksBiggerAreaEither) {
  for (int fill : { 0, 600 }) {
    const Count n = sweep(true, fill, 2 * LONG, 6, 3, 10, STOCK);
    print("ours", fill, n);
    EXPECT_GT(n.cleanups, 0) << fill;   // or this doesn't reach what it's about
    EXPECT_EQ(n.lost + n.later, 0) << fill;
  }
}

// ------------------------------------------------ cuts while the files are written

// Cuts `act` at every operation, in three ways, then starts the node with a cut
// at some operations of that, and then starts it normally: always one of `ok`.
template <typename Act, typename Ok>
static long cutsIn(Node& b, Act act, Ok ok, int second_stride) {
  long cuts = 0;
  const Node::Saved before = b.save();
  for (Tear tear : { TEAR_NOTHING, TEAR_HALF, TEAR_ALL }) {
    for (long at = 0; ; at++) {
      b.on();
      SPIFFS.begin(true);
      b.chip.ops = 0;
      b.chip.cut_at = at;
      b.chip.tear = tear;
      act();
      const bool cut = b.chip.dead;
      const Node::Saved after = b.save();
      for (long again = (at + tear) % second_stride; ; again += second_stride) {
        b.on();
        b.chip.cut_at = again;
        b.chip.tear = (Tear)((tear + again) % 3);
        SPIFFS.begin(true);
        mesh::LocalIdentity id;
        IdentityStore(SPIFFS, "/identity").load("_main", id);
        const bool cut_again = b.chip.dead;
        const Key k = b.start();
        cuts++;
        if (!ok(k) || b.start() != k) {
          ADD_FAILURE() << "cut at " << at << " tear " << tear << ", and at " << again << " of the next start";
          b.restore(before);
          return cuts;
        }
        b.restore(after);
        if (!cut_again) break;
      }
      b.restore(before);
      if (!cut) break;
    }
  }
  return cuts;
}

// The first start of this firmware on a node that has only the main file.
TEST(PowerCut, WhileTheCopyIsMade) {
  long cuts = 0;
  for (int seed = 0; seed < 3 * LONG; seed++) {
    Node b(SMALL, seed);
    const Key k = b.stock();
    b.use(FILLS[seed % 3], 600 + seed * 7);
    cuts += cutsIn(b, [&] { mesh::LocalIdentity id; IdentityStore(SPIFFS, "/identity").load("_main", id); },
                   [&](const Key& got) { return got == k; }, SECOND);
  }
  printf("%ld pairs of power cuts\n", cuts);
}

// The main file is damaged, and the next start repairs it: cut there, and again
// in the start after that. Some of the damage that a cut in a save can do.
TEST(PowerCut, WhileTheMainFileIsRepaired) {
  long cuts = 0, damaged = 0;
  for (int seed = 0; seed < 60 * LONG && damaged < 3 * LONG; seed++) {
    Node b(SMALL, seed);
    const Key k = b.start();
    b.use(FILLS[seed % 3], 600);
    const File1 f = b.nextSave();
    const Node::Saved before = b.save();
    for (long at = 0; ; at++) {
      b.on();
      SPIFFS.begin(true);
      b.chip.ops = 0;
      b.chip.cut_at = at;
      b.put(f);
      const bool cut = b.chip.dead;
      b.on();
      SPIFFS.begin(true);
      mesh::LocalIdentity id;
      if (!Node::stockLoad(id) || toKey(id) != k) {
        damaged++;
        cuts += cutsIn(b, [&] { mesh::LocalIdentity id; IdentityStore(SPIFFS, "/identity").load("_main", id); },
                       [&](const Key& got) { return got == k; }, SECOND);
      }
      b.restore(before);
      if (!cut) break;
    }
  }
  printf("%ld damaged main files, %ld pairs of power cuts\n", damaged, cuts);
  EXPECT_GT(damaged, 0);
}

// `set prv.key` and a companion's import: the old key or the new one, never a third.
TEST(PowerCut, WhileANewKeyIsSet) {
  long cuts = 0;
  std::map<bool, long> which;
  for (int seed = 0; seed < 3 * LONG; seed++) {
    Node b(SMALL, seed);
    const Key old = b.start();
    b.use(FILLS[seed % 3], 600 + seed * 7);
    ASSERT_TRUE(b.start() == old);
    const Key k = newKey(b.r);
    g_time = POWER_ON + 500;
    cuts += cutsIn(b, [&] { g_time = POWER_ON + 500; Node::setKey(k); },
                   [&](const Key& got) { which[got == k]++; return got == old || got == k; }, SECOND);
  }
  printf("%ld pairs of power cuts: %ld on the new key, %ld on the old one\n", cuts, which[true], which[false]);
}

// ------------------------------------------------ rules

static void damage(const char* name) {   // as a cut does: the page that its index names is gone
  spiffs* fs = SPIFFS.on->raw();
  spiffs_stat s;
  ASSERT_EQ(SPIFFS_stat(fs, name, &s), SPIFFS_OK);
  spiffs_page_ix page;
  ASSERT_EQ(spiffs_obj_lu_find_id_and_span(fs, s.obj_id & ~SPIFFS_OBJ_ID_IX_FLAG, 0, 0, &page), SPIFFS_OK);
  spiffs_page_delete(fs, page);
}

static long opsInStart(Node& b, const Key& k) {
  EXPECT_TRUE(b.start() == k);
  return b.chip.ops;
}

TEST(Rules, ANormalStartWritesNothing) {
  for (uint32_t size : { SMALL, STOCK }) {
    Node b(size, 1);
    const Key k = b.stock();
    b.use(20, 300);
    EXPECT_GT(opsInStart(b, k), 0);   // makes the copy
    for (int i = 0; i < 5; i++) {
      EXPECT_EQ(opsInStart(b, k), 0);
      b.live(20);
    }
  }
}

// SPIFFS can't use all of its space. Then the key stays in NVS instead.
TEST(Rules, OnAFullFileSystemItIsKeptAndWrittenOnce) {
  Node b(SMALL, 1);
  const Key k = b.stock();
  for (int i = 0; i < 200; i++) b.put({ "/f" + std::to_string(i), noise(b.r, 900) });   // the last ones don't fit
  EXPECT_GT(opsInStart(b, k), 0);
  EXPECT_FALSE(g_nvs.key.empty());
  for (int i = 0; i < 3; i++) EXPECT_EQ(opsInStart(b, k), 0);
  const Node::Saved before = b.save();
  b.on();
  SPIFFS.begin(true);
  damage(MAIN);
  for (int i = 0; i < 3; i++) EXPECT_TRUE(b.start() == k);

  b.restore(before);   // stock changes the key, and its file is damaged
  b.stock();
  g_time = POWER_ON + 60;
  SPIFFS.remove("/f1");
  SPIFFS.remove("/f2");
  const Key k2 = newKey(b.r);
  b.stockSave(k2);
  ASSERT_TRUE(b.stock() == k2);
  damage(MAIN);
  EXPECT_TRUE(b.start() != k);

  b.restore(before);   // stock erases everything
  b.stock();
  SPIFFS.format();
  EXPECT_TRUE(b.start() != k);
}

TEST(Rules, StockReadsTheMainFileUnchanged) {
  Node b(SMALL, 1);
  const Key k = b.stock();
  EXPECT_TRUE(read(MAIN) == k);
  b.start();
  EXPECT_TRUE(read(MAIN) == k);
  EXPECT_EQ(read(MAIN).size(), 96u);
  EXPECT_TRUE(b.stock() == k);
  const Key k2 = newKey(b.r);
  EXPECT_TRUE(b.setKey(k2));
  EXPECT_TRUE(read(MAIN) == k2);
  EXPECT_TRUE(b.stock() == k2);
}

TEST(Rules, ANewKeyReplacesBothFilesAndLeavesNoStash) {
  Node b(SMALL, 1);
  const Key old = b.start(), k = newKey(b.r);
  ASSERT_TRUE(b.setKey(k));
  const Bytes private_part(k.begin() + 32, k.end());
  EXPECT_TRUE(std::equal(private_part.begin(), private_part.end(), read(COPY).begin()));
  EXPECT_TRUE(g_nvs.key.empty());
  EXPECT_EQ(opsInStart(b, k), 0);
  SPIFFS.remove(MAIN);   // the copy alone
  EXPECT_TRUE(b.start() == k);
}

TEST(Rules, EraseLeavesNothing) {
  Node b(SMALL, 1);
  const Key k = b.start();
  b.use(20, 100);
  g_nvs.key = Bytes(96, 1);
  IdentityStore::eraseStash();   // MyMesh::formatFileSystem()
  ASSERT_TRUE(SPIFFS.format());
  EXPECT_FALSE(b.has(Bytes(k.begin() + 32, k.end())));
  EXPECT_TRUE(g_nvs.key.empty());
  b.live(3);   // it saves settings before it's restarted
  EXPECT_TRUE(b.start() != k);
  EXPECT_EQ(b.made_new, 2);
}

// Back to stock, a new key there, and here again. By whatever way stock got it,
// and also if stock's own file is damaged by then.
TEST(Rules, AnOldCopyNeverBringsBackAPreviousIdentity) {
  for (int how = 0; how < 3; how++) {
    for (bool damaged : { false, true }) {
      Node b(SMALL, how);
      const Key old = b.start();
      b.live(50);
      EXPECT_TRUE(b.stock() == old);
      Key k;
      if (how == 0) {   // set prv.key
        k = newKey(b.r);
        g_time = POWER_ON + 60;
        Node::stockSave(k);
      } else if (how == 1) {   // erase, and a start of stock's
        SPIFFS.format();
        k = b.stock();
      } else {   // erase, and no start of stock's after it
        SPIFFS.format();
        b.live(3);
      }
      if (damaged && how < 2) damage(MAIN);
      const Key got = b.start();
      EXPECT_TRUE(got != old) << how << damaged;
      if (how < 2 && !damaged) EXPECT_TRUE(got == k) << how;
      for (int i = 0; i < 3; i++) EXPECT_TRUE(b.start() == got);
      damage(MAIN);   // and the copy is the new one's
      EXPECT_TRUE(b.start() == got) << how << damaged;
    }
  }
}

TEST(Rules, OneWrongReadingIsNotDamage) {
  Node b(SMALL, 1);
  const Key k = b.start();
  b.live(50);
  b.start();
  const long reads = b.chip.reads;
  for (bool fails : { false, true }) {
    for (long n = 1; n <= reads; n++) {
      const Node::Saved before = b.save();
      b.on();
      SPIFFS.begin(true);
      b.chip.reads = 0;
      b.chip.bad_read = n;
      b.chip.bad_fails = fails;
      mesh::LocalIdentity id;
      EXPECT_TRUE(IdentityStore(SPIFFS, "/identity").load("_main", id) && toKey(id) == k) << n;
      b.chip.bad_read = -1;
      EXPECT_TRUE(b.start() == k) << n;
      b.restore(before);
    }
  }
}

TEST(Rules, WithoutNvsItWorksAsBefore) {
  Node b(SMALL, 1);
  g_nvs.broken = true;
  const Key k = b.start(), k2 = newKey(b.r);
  EXPECT_TRUE(b.start() == k);
  EXPECT_TRUE(b.setKey(k2));
  EXPECT_TRUE(b.start() == k2);
  damage(MAIN);
  EXPECT_TRUE(b.start() == k2);
}

// Neither file, nor a stash: only then a new one. And that's kept.
TEST(Rules, ANewNodeMakesOneIdentity) {
  Node b(STOCK, 1);
  const Key k = b.start();
  for (int i = 0; i < 3; i++) EXPECT_TRUE(b.start() == k);
  EXPECT_EQ(b.made_new, 1);
}

// The merged image that owners flash by USB fills the gaps between its parts, and
// NVS is in one. The file system is further on, so it isn't touched.
TEST(Rules, AUsbFlashWithoutAnEraseKeepsIt) {
  for (uint32_t size : { SMALL, STOCK }) {
    for (bool full : { false, true }) {   // full: the key is in NVS instead of the copy
      Node b(size, 1);
      const auto usb = [&] { g_nvs = Nvs(); };
      const Key k = b.stock();
      if (full) for (int i = 0; i < (int)(size / 600); i++) b.put({ "/f" + std::to_string(i), noise(b.r, 900) });
      const Bytes main = read(MAIN);
      for (int i = 0; i < 3; i++) {
        usb();
        EXPECT_TRUE(b.start() == k) << size << full;
        EXPECT_NE(g_nvs.key.empty(), full);
        usb();
        EXPECT_TRUE(b.start() == k) << size << full;   // our build again
        usb();
        EXPECT_TRUE(b.stock() == k) << size << full;   // and back to stock
        EXPECT_TRUE(read(MAIN) == main);
      }
      EXPECT_EQ(b.made_new, 1);
    }
  }
}

// A 4 MB board that had our build, then stock with a key of its own, and then
// our build by USB: the move brings stock's key, and nothing of the old one.
TEST(Rules, TheMoveFromStockLeavesNoStaleCopy) {
  struct RealKeys : Board {
    using Board::Board;
    bool identityOk(const uint8_t id[96]) override {
      uint8_t pub[32];
      ed25519_derive_pub(pub, id + 32);
      return memcmp(pub, id, 32) == 0;
    }
  };
  const StockLayout layout = { 0x1F0000, 0x3D0000, 0x20000 };
  for (bool in_nvs : { false, true }) {
    Node b(0x400000, in_nvs);
    auto area = [&](uint32_t base, uint32_t size) { b.off(); SPIFFS.base = base; SPIFFS.size = size; };
    area(layout.new_addr, layout.new_size);
    const Key old = b.start();
    b.live(20);
    const Nvs kept = [&] {   // as on a full file system
      Bytes c = read(COPY);
      c[100] = 1;
      Nvs n;
      n.key = c;
      return n;
    }();
    if (in_nvs) g_nvs = kept;
    area(STOCK_FS_ADDR, STOCK_FS_SIZE);
    SPIFFS.begin(true);
    SPIFFS.format();
    const Key k = b.stock();
    b.live(200);
    b.off();
    b.on();
    { RealKeys board(b.chip, layout); ASSERT_EQ(moveStockSettings(board, layout), STOCK_MOVED); }
    { RealKeys board(b.chip, layout); ASSERT_EQ(moveStockSettings(board, layout), STOCK_FINISHED); }
    area(layout.new_addr, layout.new_size);
    EXPECT_TRUE(b.start() == k);
    EXPECT_TRUE(read(MAIN) == k);
    EXPECT_TRUE(std::equal(k.begin() + 32, k.end(), read(COPY).begin()));
    EXPECT_TRUE(g_nvs.key.empty());
    EXPECT_FALSE(b.has(Bytes(old.begin() + 32, old.end())));
    EXPECT_EQ(opsInStart(b, k), 0);
  }
}

// Other identities, and a repeater that runs from memory, use the plain code.
TEST(Rules, OnlyTheMainIdentityHasACopy) {
  Node b(SMALL, 1);
  b.start();
  const Bytes copy = read(COPY);
  EXPECT_TRUE(IdentityStore(SPIFFS, "/identity").save("other", toIdentity(newKey(b.r))));
  fs::FS memory;
  mesh::LocalIdentity id;
  EXPECT_FALSE(IdentityStore(memory, "/identity").load("_main", id));
  EXPECT_FALSE(IdentityStore(memory, "/identity").save("_main", id));
  EXPECT_TRUE(read(COPY) == copy);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
