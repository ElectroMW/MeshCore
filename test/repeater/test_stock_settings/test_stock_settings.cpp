// Moving a repeater from stock MeshCore by USB: see docs/keep_stock_settings.md.
#include <gtest/gtest.h>

#include <algorithm>
#include <random>

#include "FlashChip.h"

static const StockLayout FOUR_MB = { 0x1F0000, 0x3D0000, 0x20000 };
static const StockLayout SIXTEEN_MB = { 0x650000, 0xC90000, 0x360000 };
static const char* const ID = "/identity/_main.id";
static const char* const KEPT[] = { "/identity/_main.id", "/prefs.json", "/com_prefs", "/s_contacts", "/regions2", "/fork_cfg" };

typedef std::mt19937 Rng;

// More random boards, for a longer run: -DLONG=10.
#ifndef LONG
  #define LONG 1
#endif

static size_t chipSize(const StockLayout& l) { return l.overlaps() ? 0x400000 : 0x1000000; }

static Bytes noise(Rng& r, size_t n) {
  Bytes b(n);
  for (auto& c : b) c = r();
  return b;
}
static Bytes newIdentity(Rng& r) {
  Bytes b = noise(r, 96);
  for (int i = 0; i < 32; i++) b[i] = b[32 + i] ^ b[64 + i] ^ 0x5A;   // as Board::identityOk
  return b;
}

static Files filesIn(Spiffs& fs) {
  Files out;
  for (const char* n : KEPT) {
    Bytes b;
    if (fs.get(n, b) && !b.empty()) out[n] = b;
  }
  return out;
}

// One start of a repeater build. Every build does the same, apart from where
// its settings are and whether it has our code: mount, load or make an
// identity, carry on.
static StockResult start(Chip& chip, const StockLayout& l, Rng& r, Files& files, bool our_code = true) {
  StockResult res = STOCK_NONE;
  if (our_code) {
    Board b(chip, l);
    res = moveStockSettings(b, l);
  }
  Spiffs fs(chip, l.new_addr, l.new_size);
  fs.begin();
  Bytes id;
  if (!fs.get(ID, id) || id.size() < 96) fs.put(ID, newIdentity(r));
  files = filesIn(fs);
  return res;
}

static Files randomSettings(Rng& r) {
  Files f;
  f["/prefs.json"] = noise(r, 300 + r() % 1500);
  f["/com_prefs"] = noise(r, 295);
  f["/s_contacts"] = noise(r, 136 * (1 + r() % 32));
  f["/regions2"] = noise(r, 40 + r() % 1800);
  f[ID] = newIdentity(r);
  return f;
}

// A life in service: `saves` files rewritten, with a restart now and then.
// With `cuts`, some of the restarts are power cuts in the middle of a save.
// `ever`, if given, gets every version of every file.
typedef std::multimap<std::string, Bytes> History;
static void live(Chip& chip, uint32_t base, uint32_t size, Rng& r, Files& now, int saves, bool cuts = false, bool log = false, History* ever = nullptr) {
  std::unique_ptr<Spiffs> fs(new Spiffs(chip, base, size));
  ASSERT_TRUE(fs->begin());
  for (auto& kv : now) ASSERT_TRUE(fs->put(kv.first, kv.second));
  if (ever) ever->insert(now.begin(), now.end());
  Files next;
  for (int i = 0; i < saves; i++) {
    if (r() % 20 == 0) { fs.reset(new Spiffs(chip, base, size)); ASSERT_TRUE(fs->begin()); }
    if (log && r() % 3 == 0) fs->put("/packet_log", noise(r, r() % 60000));   // may not fit
    next = randomSettings(r);
    const char* name = KEPT[r() % 12 ? 1 + r() % 4 : 0];
    if (cuts && r() % 10 == 0) {
      chip.ops = 0;
      chip.cut_at = r() % 60;
      chip.tear = (Tear)(r() % 3);
    }
    if (ever) ever->insert({ name, next[name] });
    fs->put(name, next[name]);
    if (chip.dead) {
      chip.powerOn();
      fs.reset(new Spiffs(chip, base, size));
      ASSERT_TRUE(fs->begin());
    }
    chip.powerOn();
  }
  // As the next start would read them: after a power cut there can be two
  // versions of a file, and SPIFFS uses the first it comes to.
  fs.reset(new Spiffs(chip, base, size));
  ASSERT_TRUE(fs->begin());
  now = filesIn(*fs);
}

// What a merged image over USB does: everything up to the end of the firmware.
static void flashOurs(Chip& chip, Rng& r) {
  memset(&chip.mem[0], 0xFF, 0x10000);
  const Bytes app = noise(r, 0x170000);
  std::copy(app.begin(), app.end(), chip.mem.begin() + 0x10000);
}

static Bytes oursArea(const Chip& c, const StockLayout& l) {
  return Bytes(c.mem.begin() + l.new_addr, c.mem.begin() + l.new_addr + l.new_size);
}

static bool contains(const Chip& c, uint32_t from, uint32_t to, const Bytes& what) {
  return std::search(c.mem.begin() + from, c.mem.begin() + to, what.begin(), what.end()) != c.mem.begin() + to;
}

static std::string sizes(const Files& f) {
  std::string s;
  for (auto& kv : f) s += kv.first + "=" + std::to_string(kv.second.size()) + " ";
  return s;
}

// Equal, without printing kilobytes of random bytes if not.
#define SAME_FILES(a, b) ASSERT_TRUE((a) == (b)) << sizes(a) << " / " << sizes(b) << " "

class Move : public ::testing::TestWithParam<const StockLayout*> {
protected:
  const StockLayout& l = *GetParam();
  Rng r{ 12345 };
  Files stock, got;
  History ever;

  bool wasSaved(const std::string& name, const Bytes& b) const {
    auto range = ever.equal_range(name);
    return std::any_of(range.first, range.second, [&](const History::value_type& kv) { return kv.second == b; });
  }

  Chip stockBoard(int saves, bool cuts = false, bool log = false) {
    Chip c(chipSize(l));
    stock = randomSettings(r);
    ever.clear();
    live(c, STOCK_FS_ADDR, STOCK_FS_SIZE, r, stock, saves, cuts, log, &ever);
    flashOurs(c, r);
    c.powerOn();
    return c;
  }
};
INSTANTIATE_TEST_SUITE_P(Layouts, Move, ::testing::Values(&FOUR_MB, &SIXTEEN_MB),
  [](const ::testing::TestParamInfo<const StockLayout*>& i) { return i.param->overlaps() ? "4MB" : "16MB"; });

// ------------------------------------------------ the fault, and the fix

TEST_P(Move, WithoutOurCodeTheIdentityIsLost) {
  Chip c = stockBoard(5);
  start(c, l, r, got, false);
  EXPECT_NE(got[ID], stock[ID]);
}

TEST_P(Move, KeepsEveryFile) {
  for (int saves : { 0, 5, 100, 1000, 3000 }) {
    Chip c = stockBoard(saves);
    EXPECT_EQ(start(c, l, r, got), STOCK_MOVED) << saves;
    SAME_FILES(got, stock) << saves;
    // and it stays that way
    for (int i = 0; i < 3; i++) {
      EXPECT_NE(start(c, l, r, got), STOCK_MOVED);
      SAME_FILES(got, stock);
    }
  }
}

TEST_P(Move, KeepsEveryFileAfterManyDifferentLives) {
  for (int seed = 0; seed < 60 * LONG; seed++) {
    r.seed(seed);
    Chip c = stockBoard(r() % 600, false, seed % 3 == 0);
    ASSERT_EQ(start(c, l, r, got), STOCK_MOVED) << seed;
    SAME_FILES(got, stock) << seed;
  }
}

// Stock may have lost power while saving, often. What stock itself would still
// have read is what must arrive. A doubtful board starts as a new node, which
// is safe, but it should be rare.
TEST_P(Move, StockBoardThatLostPowerWhileSaving) {
  int moved = 0, doubtful = 0, runs = 150 * LONG;
  for (int seed = 0; seed < runs; seed++) {
    r.seed(seed);
    Chip c = stockBoard(100 + r() % 400, true);
    if (start(c, l, r, got) != STOCK_MOVED) {
      doubtful += wasSaved(ID, stock[ID]);   // stock could still read its identity
      continue;
    }
    moved++;
    for (const char* n : KEPT) {
      if (got[n] == stock[n]) continue;
      // A save that was cut short: either version is right if it's whole.
      // Missing is right only if stock couldn't read all of it either.
      EXPECT_TRUE(got[n].empty() ? !wasSaved(n, stock[n]) : wasSaved(n, got[n])) << seed << n;
    }
  }
  printf("moved %d of %d, and %d more had a good identity\n", moved, runs, doubtful);
  EXPECT_LE(doubtful, runs / 50);
  EXPECT_GE(moved, runs * 95 / 100);
}

TEST_P(Move, LeavesNoCopyOfTheKeyInTheSpareSlot) {
  Chip c = stockBoard(50);
  const Bytes key(stock[ID].begin() + 32, stock[ID].end());
  ASSERT_EQ(start(c, l, r, got), STOCK_MOVED);
  EXPECT_FALSE(contains(c, l.spare_addr, l.new_addr, key));
}

// ------------------------------------------------ power cuts

TEST_P(Move, PowerCutAtEveryOperation) {
  const Chip before = stockBoard(200);
  long cuts = 0;
  // Formatting 16 MB boards' area is 2,600 operations that are all alike.
  const int stride = l.overlaps() || LONG > 1 ? 1 : 11;
  for (Tear tear : { TEAR_NOTHING, TEAR_HALF, TEAR_ALL }) {
    for (long n = 0; ; n += n < 100 ? 1 : stride) {
      Chip c = before;
      c.cut_at = n;
      c.tear = tear;
      { Board b(c, l); moveStockSettings(b, l); }
      if (!c.dead) break;
      cuts++;
      c.powerOn();
      start(c, l, r, got);
      SAME_FILES(got, stock) << "cut at " << n << " tear " << tear;
      ASSERT_NE(start(c, l, r, got), STOCK_MOVED) << n;
      SAME_FILES(got, stock) << n;
    }
  }
  printf("%ld power cuts\n", cuts);
}

TEST_P(Move, SeveralPowerCutsInARow) {
  const Chip before = stockBoard(200);
  for (int seed = 0; seed < 150 * LONG; seed++) {
    r.seed(seed);
    Chip c = before;
    for (int i = 0; i < 6; i++) {
      c.powerOn();
      c.cut_at = r() % 600;
      c.tear = (Tear)(r() % 3);
      Board b(c, l);
      moveStockSettings(b, l);
    }
    c.powerOn();
    start(c, l, r, got);
    SAME_FILES(got, stock) << seed;
  }
}

TEST_P(Move, EndlessPowerCutsOrCrashesEndInACleanStart) {
  const Chip before = stockBoard(20);
  for (long n : { 3, 20, 60, 100, 200 }) {
    Chip c = before;
    int starts = 0;
    for (; starts < 50; starts++) {
      c.powerOn();
      c.cut_at = n;
      Board b(c, l);
      moveStockSettings(b, l);
      if (!c.dead) break;
    }
    EXPECT_LT(starts, 12) << n;
    c.powerOn();
    start(c, l, r, got);
    EXPECT_EQ(got[ID].size(), 96u);
    const Files first = got;
    start(c, l, r, got);
    SAME_FILES(got, first) << n;
  }
}

TEST_P(Move, FlashThatFailsDoesNotHang) {
  Chip c = stockBoard(20);
  c.worn = true;
  Board b(c, l);
  EXPECT_EQ(moveStockSettings(b, l), STOCK_GAVE_UP);
  EXPECT_LT(c.reads, 200000);
}

// ------------------------------------------------ damaged stock data

TEST_P(Move, DamagedFilesAreLeftBehindAndTheRestArrive) {
  int missing = 0;
  for (int seed = 0; seed < 150 * LONG; seed++) {
    r.seed(seed);
    Chip c = stockBoard(r() % 200);
    // Wipe or overwrite pages of data, but not the page lists.
    for (int i = 0; i < 40; i++) {
      const uint32_t page = STOCK_FS_ADDR + (r() % 24) * 4096 + (1 + r() % 15) * 256;
      const Bytes junk = r() % 2 ? noise(r, 256) : Bytes(256, 0xFF);
      std::copy(junk.begin(), junk.end(), c.mem.begin() + page);
    }
    const StockResult res = start(c, l, r, got);
    ASSERT_EQ(got[ID].size(), 96u);
    if (res != STOCK_MOVED) { EXPECT_NE(got[ID], stock[ID]); EXPECT_EQ(got.size(), 1u) << seed; continue; }
    ASSERT_EQ(got[ID], stock[ID]) << seed;
    for (auto& kv : got) ASSERT_TRUE(kv.second == stock[kv.first]) << seed << kv.first;
    missing += stock.size() - got.size();
  }
  EXPECT_GT(missing, 0);   // the damage did hit files
}

TEST_P(Move, HalfAnIdentityIsNeverCopied) {
  Chip c = stockBoard(0);
  // Damage one byte of the key where it lies. Its page still looks whole.
  auto at = std::search(c.mem.begin() + STOCK_FS_ADDR, c.mem.end(), stock[ID].begin(), stock[ID].end());
  ASSERT_NE(at, c.mem.end());
  at[80] ^= 0x10;
  EXPECT_EQ(start(c, l, r, got), STOCK_NO_IDENTITY);
  EXPECT_EQ(got.size(), 1u);
  EXPECT_NE(got[ID], stock[ID]);
  const Files first = got;
  start(c, l, r, got);
  SAME_FILES(got, first);
}

TEST_P(Move, OverwrittenStartOfStocksAreaIsIgnored) {
  Chip c = stockBoard(50);
  const Bytes app = noise(r, 0x20000);
  std::copy(app.begin(), app.end(), c.mem.begin() + STOCK_FS_ADDR);
  EXPECT_EQ(start(c, l, r, got), STOCK_NONE);
  EXPECT_NE(got[ID], stock[ID]);
}

// ------------------------------------------------ boards already on our layout

// Moved from stock without an erase by a build that didn't have this code, and
// in use since. Stock's leftovers are still there.
TEST_P(Move, ABoardAlreadyInUseIsNeverTouched) {
  int in_use = 0, runs = 120 * LONG;
  for (int seed = 0; seed < runs; seed++) {
    r.seed(seed);
    Chip c = stockBoard(r() % 600, seed % 2, seed % 3 == 0);
    Files mine;
    start(c, l, r, mine, false);
    if (seed % 4 && !mine.empty()) {
      const Files more = randomSettings(r);
      for (auto& kv : more) {
        if (kv.first != ID) mine[kv.first] = kv.second;
      }
      Spiffs fs(c, l.new_addr, l.new_size);
      ASSERT_TRUE(fs.begin());
      bool fits = true;
      for (auto& kv : mine) fits = fits && fs.put(kv.first, kv.second);
      fs.end();
      if (fits) live(c, l.new_addr, l.new_size, r, mine, r() % 300, seed % 5 == 0);
    }
    c.powerOn();
    { Spiffs fs(c, l.new_addr, l.new_size); ASSERT_TRUE(fs.begin()); mine = filesIn(fs); }
    const Bytes before = oursArea(c, l);
    StockResult res;
    { Board b(c, l); res = moveStockSettings(b, l); }
    if (mine.empty()) {
      // The other build tripped over stock's identity in the shared part and
      // saved nothing (see the next test). There's nothing to protect.
      ASSERT_TRUE(l.overlaps());
      continue;
    }
    in_use++;
    ASSERT_TRUE(res == STOCK_LEFT_ALONE) << seed << " " << (int)res;
    ASSERT_TRUE(oursArea(c, l) == before) << seed;
    start(c, l, r, got);
    // If it had settings but no identity, saving one now can change which of
    // two versions of a file SPIFFS comes to first.
    if (mine.count(ID)) { SAME_FILES(got, mine) << seed; }
  }
  printf("in use %d of %d\n", in_use, runs);
  EXPECT_GE(in_use, runs * 3 / 4);
}

// Stock's identity was in the part of its area that is now ours. It still has
// to be found there. The other build trips over it and can't save an identity,
// but it can save settings. Stock had none of the same name, so only the page
// numbers show whose they are.
TEST_P(Move, StocksIdentityWasInTheSharedPart) {
  if (!l.overlaps()) GTEST_SKIP();
  for (bool other_build_first : { false, true }) {
    Chip c(chipSize(l));
    {
      Spiffs fs(c, STOCK_FS_ADDR, STOCK_FS_SIZE);
      ASSERT_TRUE(fs.begin());
      do {
        stock[ID] = newIdentity(r);
        ASSERT_TRUE(fs.put(ID, stock[ID]));
      } while (!contains(c, l.new_addr + 0x4000, l.new_addr + l.new_size, stock[ID]));
    }
    flashOurs(c, r);
    if (!other_build_first) {
      EXPECT_EQ(start(c, l, r, got), STOCK_MOVED);
      SAME_FILES(got, stock);
      continue;
    }
    start(c, l, r, got, false);
    {
      // Nothing saved: as if it had never run. From here on the identity stays,
      // stock's if it can still be read.
      Chip d = c;
      const StockResult res = start(d, l, r, got);
      EXPECT_TRUE(res == STOCK_MOVED ? got[ID] == stock[ID] : res == STOCK_NO_IDENTITY);
      const Files first = got;
      start(d, l, r, got);
      SAME_FILES(got, first);
    }
    const Bytes prefs = noise(r, 700);
    {
      Spiffs fs(c, l.new_addr, l.new_size);
      ASSERT_TRUE(fs.begin() && fs.put("/prefs.json", prefs));
    }
    const Bytes before = oursArea(c, l);
    { Board b(c, l); EXPECT_EQ(moveStockSettings(b, l), STOCK_LEFT_ALONE); }
    EXPECT_TRUE(oursArea(c, l) == before);
    start(c, l, r, got);
    EXPECT_TRUE(got["/prefs.json"] == prefs);
  }
}

// The same board, with its own settings damaged: any one sector of our area
// wiped or overwritten, or any one page.
TEST_P(Move, DamagedSettingsOfOursAreNeverReplaced) {
  // Areas that are apart don't depend on what's in the pages, so fewer boards do.
  for (int seed = 0; seed < (l.overlaps() ? 6 * LONG : 1); seed++) {
    r.seed(seed);
    Chip whole = stockBoard(seed % 2 ? 0 : 300);
    Files mine;
    start(whole, l, r, mine, false);
    if (seed % 3) live(whole, l.new_addr, l.new_size, r, mine, seed * 5);
    whole.powerOn();
    for (uint32_t at = 0; at < 0x20000; at += 256) {
      for (int how = 0; how < 3; how++) {
        if (how == 2 && at % 4096) continue;
        Chip c = whole;
        const uint32_t len = how == 2 ? 4096 : 256;
        const Bytes junk = how == 0 ? noise(r, len) : Bytes(len, how == 1 ? 0x00 : 0xFF);
        std::copy(junk.begin(), junk.end(), c.mem.begin() + l.new_addr + at);
        const Bytes before = oursArea(c, l);
        Board b(c, l);
        ASSERT_NE(moveStockSettings(b, l), STOCK_MOVED) << seed << " at " << at << " how " << how;
        ASSERT_TRUE(oursArea(c, l) == before);
      }
    }
  }
}

TEST_P(Move, SettingsErasedOnPurposeStayErased) {
  // `erase`, straight after moving with this code or in a board that had
  // leftovers when it got this code.
  for (bool moved_by_us : { true, false }) {
    Chip c = stockBoard(300);
    if (!moved_by_us) start(c, l, r, got, false);
    start(c, l, r, got);
    { Spiffs fs(c, l.new_addr, l.new_size); ASSERT_TRUE(fs.format()); }
    EXPECT_NE(start(c, l, r, got), STOCK_MOVED);
    EXPECT_NE(got[ID], stock[ID]);
    EXPECT_EQ(got.size(), 1u);
  }
}

TEST_P(Move, PowerCutWhileRetiringLeftovers) {
  Chip whole = stockBoard(300);
  Files mine;
  start(whole, l, r, mine, false);
  for (Tear tear : { TEAR_NOTHING, TEAR_HALF, TEAR_ALL }) {
    for (long n = 0; ; n++) {
      Chip c = whole;
      c.powerOn();
      c.cut_at = n;
      c.tear = tear;
      { Board b(c, l); moveStockSettings(b, l); }
      if (!c.dead) break;
      c.powerOn();
      start(c, l, r, got);
      SAME_FILES(got, mine);
    }
  }
}

// The move was cut short, a build without this code was flashed over USB and
// used, and then this one again.
TEST_P(Move, AnUnfinishedCopyDoesNotReplaceNewerSettings) {
  const Chip before = stockBoard(100);
  int newer = 0;
  for (long n = 0; ; n += 3) {
    Chip c = before;
    c.cut_at = n;
    { Board b(c, l); moveStockSettings(b, l); }
    if (!c.dead) break;
    c.powerOn();
    Files mine;
    start(c, l, r, mine, false);
    if (mine[ID] == stock[ID]) continue;
    newer++;
    const StockResult res = start(c, l, r, got);
    ASSERT_NE(res, STOCK_MOVED) << n;
    ASSERT_EQ(got[ID], mine[ID]) << n;
  }
  EXPECT_GT(newer, 0);
}

// ------------------------------------------------ everything else starts as before

TEST_P(Move, BlankBoardIsLeftAlone) {
  Chip c(chipSize(l));
  flashOurs(c, r);
  const Bytes before = c.mem;
  Board b(c, l);
  EXPECT_EQ(moveStockSettings(b, l), STOCK_NONE);
  EXPECT_TRUE(c.mem == before);
  EXPECT_LE(c.reads, 2);
}

TEST_P(Move, BoardWithNoLeftoversIsLeftAlone) {
  Chip c(chipSize(l));
  flashOurs(c, r);
  Files mine = randomSettings(r);
  live(c, l.new_addr, l.new_size, r, mine, 200);
  c.powerOn();
  const Bytes before = c.mem;
  Board b(c, l);
  EXPECT_EQ(moveStockSettings(b, l), STOCK_NONE);
  EXPECT_TRUE(c.mem == before);
  EXPECT_LE(c.reads, 2);
}

TEST_P(Move, AfterTheMoveAStartCostsAFewReads) {
  Chip c = stockBoard(100);
  start(c, l, r, got);
  c.powerOn();
  Board b(c, l);
  moveStockSettings(b, l);
  EXPECT_EQ(c.ops, 0);
  EXPECT_LE(c.reads, 5);
}

// ------------------------------------------------ going back

TEST_P(Move, BackToStockAndForwardAgain) {
  Chip c = stockBoard(100);
  start(c, l, r, got);
  // Stock mounts its own area.
  Bytes id;
  {
    Spiffs fs(c, STOCK_FS_ADDR, STOCK_FS_SIZE);
    const bool mounted = fs.mount();
    EXPECT_EQ(mounted, !l.overlaps());                 // 4 MB: stock starts clean
    if (!mounted) { ASSERT_TRUE(fs.format()); }
    if (!fs.get(ID, id)) { id = newIdentity(r); ASSERT_TRUE(fs.put(ID, id)); }
  }
  EXPECT_EQ(id == stock[ID], !l.overlaps());           // 16 MB: as it was before the move
  const StockResult res = start(c, l, r, got);
  EXPECT_EQ(res == STOCK_MOVED, l.overlaps());
  EXPECT_EQ(got[ID], id);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
