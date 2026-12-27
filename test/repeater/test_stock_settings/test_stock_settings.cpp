// Moving a repeater from stock MeshCore by USB: see docs/keep_stock_settings.md.
#include <gtest/gtest.h>

#include <algorithm>
#include <random>

#include "FlashChip.h"

static const StockLayout FOUR_MB = { 0x1F0000, 0x3D0000, 0x20000 };
static const StockLayout SIXTEEN_MB = { 0x650000, 0xC90000, 0x360000 };
static const char* const ID = "/identity/_main.id";
static const char* const KEPT[] = { "/identity/_main.id", "/prefs.json", "/com_prefs", "/s_contacts", "/regions2", "/fork_cfg",
  "/prefs.tmp", "/filter_cfg", "/spam_cfg", "/qos_cfg", "/meshclock", "/batt_cfg", "/fleet_cfg", "/fleet_seen", "/bot_cfg", "/ham_cfg",
  "/mqtt_prefs", "/bbn-ooh.json", "/bbn-any-region.json" };

typedef std::mt19937 Rng;

// More random boards, for a longer run: -DLONG=10.
#ifndef LONG
  #define LONG 1
#endif
// Every reading of every start, not a part of them: -DEVERY_READING=1.
#ifndef EVERY_READING
  #define EVERY_READING 0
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
// identity, carry on. With our code it's startSettings() in
// StockSettingsEsp32.cpp, and IdentityStore::load().
static StockResult startOnce(Chip& chip, const StockLayout& l, Rng& r, Files& files, bool our_code = true,
                             StockMode mode = STOCK_TRY) {
  StockResult res = STOCK_NONE;
  Board b(chip, l);
  Spiffs& fs = b.ours;
  if (our_code) {
    res = moveStockSettings(b, l, mode);
    if (res == STOCK_POSTPONED || res == STOCK_MOVED) {   // it runs from memory, and our area isn't mounted
      EXPECT_FALSE(fs.mounted());
      files = b.run;
      return res;
    }
    EXPECT_EQ(fs.mounted(), res != STOCK_NONE);
    if (!fs.mounted() && !fs.mount() && !fs.mount()) fs.begin();
  } else {
    fs.begin();
  }
  Bytes id;
  bool have = false;
  for (int i = 0; !have && i < (our_code ? 4 : 1); i++) {
    if (i > 0) fs.mount();
    have = fs.get(ID, id) && id.size() >= 96 && (!our_code || i == 3 || b.identityOk(id.data()));
  }
  if (!have) fs.put(ID, newIdentity(r));
  files = filesIn(fs);
  if (have) files[ID] = id;   // what it runs on
  return res;
}

// The same, and the restart that the board does by itself after a move.
static StockResult start(Chip& chip, const StockLayout& l, Rng& r, Files& files, bool our_code = true) {
  const StockResult res = startOnce(chip, l, r, files, our_code);
  if (res == STOCK_MOVED) {
    EXPECT_EQ(startOnce(chip, l, r, files), STOCK_FINISHED);
  }
  return res;
}

static StockResult tryMove(Chip& c, const StockLayout& l, StockMode mode = STOCK_TRY, Files* run = nullptr) {
  Board b(c, l);
  const StockResult res = moveStockSettings(b, l, mode);
  if (run) *run = b.run;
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
static void live(Chip& chip, uint32_t base, uint32_t size, Rng& r, Files& now, int saves, bool cuts = false, bool log = false, History* ever = nullptr, int cut_one_in = 10) {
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
    if (cuts && r() % cut_one_in == 0) {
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

  Chip stockBoard(int saves, bool cuts = false, bool log = false, int cut_one_in = 10) {
    Chip c(chipSize(l));
    stock = randomSettings(r);
    ever.clear();
    live(c, STOCK_FS_ADDR, STOCK_FS_SIZE, r, stock, saves, cuts, log, &ever, cut_one_in);
    flashOurs(c, r);
    c.powerOn();
    return c;
  }
};
// 4 MB: a stock board whose identity is in the part of stock's area that's now
// ours, where formatting destroys it.
static Chip boardWithSharedIdentity(const StockLayout& l, Rng& r, Files& stock, bool only_identity) {
  Chip c(chipSize(l));
  stock.clear();
  {
    Spiffs fs(c, STOCK_FS_ADDR, STOCK_FS_SIZE);
    fs.begin();
    if (!only_identity) stock = randomSettings(r);
    for (auto& kv : stock) fs.put(kv.first, kv.second);
    do {
      stock[ID] = newIdentity(r);
      fs.put(ID, stock[ID]);
    } while (!contains(c, l.new_addr + 0x4000, l.new_addr + l.new_size, stock[ID]));
  }
  flashOurs(c, r);
  c.powerOn();
  return c;
}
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

// A board that ran this firmware or BBN Brew 0.3 over Wi-Fi, so on stock's layout,
// with every file as big as it gets, and then stock again: /prefs.tmp is old.
TEST_P(Move, KeepsTheFilesOfAnEarlierVersionOfOurs) {
  Chip c = stockBoard(50);
  const Bytes old_prefs = noise(r, 1900);
  {
    Spiffs fs(c, STOCK_FS_ADDR, STOCK_FS_SIZE);
    ASSERT_TRUE(fs.begin());
    ASSERT_TRUE(fs.put("/prefs.tmp", old_prefs) && fs.put("/fork_cfg", noise(r, 16000)) && fs.put("/filter_cfg", noise(r, 7800)));
    for (const char* n : { "/spam_cfg", "/qos_cfg", "/meshclock", "/batt_cfg", "/fleet_seen", "/bbn-ooh.json", "/bbn-any-region.json" })
      ASSERT_TRUE(fs.put(n, noise(r, 3 + r() % 40)));
    for (const char* n : { "/fleet_cfg", "/bot_cfg", "/ham_cfg" }) ASSERT_TRUE(fs.put(n, noise(r, 182)));
    ASSERT_TRUE(fs.put("/mqtt_prefs", noise(r, 1518)));
    ASSERT_TRUE(fs.put("/prefs.json", noise(r, 1900)));
    stock = filesIn(fs);
  }
  ASSERT_NE(stock["/prefs.json"], old_prefs);
  EXPECT_EQ(start(c, l, r, got), STOCK_MOVED);
  SAME_FILES(got, stock);   // each under its own name, so prefs.json is still the newer one
  EXPECT_TRUE(got["/prefs.tmp"] == old_prefs);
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
// have read is what must arrive. A doubtful board may wait for a later start,
// but it never starts as a new node.
TEST_P(Move, StockBoardThatLostPowerWhileSaving) {
  int moved = 0, doubtful = 0, runs = 150 * LONG;
  for (int seed = 0; seed < runs; seed++) {
    r.seed(seed);
    Chip c = stockBoard(100 + r() % 400, true);
    if (start(c, l, r, got) != STOCK_MOVED) {
      if (wasSaved(ID, stock[ID])) {   // stock could still read its identity
        doubtful++;
        EXPECT_TRUE(got[ID] == stock[ID]) << seed << ": a new node";
      }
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
  printf("moved %d of %d, and %d more had a good identity and kept it\n", moved, runs, doubtful);
  EXPECT_GE(moved, runs * 95 / 100);
}

// The same for boards that were used a lot: thousands of saves, and a few that
// were cut short a long time ago, which can leave a page that stock never
// cleaned up. Stock still reads its identity, so it must arrive, or wait for a
// later start. A new node is never right. (This was 2% of boards once.)
TEST_P(Move, WellUsedStockBoardThatLostPowerWhileSavingIsNeverANewNode) {
  struct Life { int saves; bool log; };
  const Life lives[] = { { 5000, false }, { 1000, true } };
  int boards = 0, moved = 0, waiting = 0, new_nodes = 0, still_waiting = 0;
  for (const Life& life : lives) {
    const int before_new = new_nodes;
    for (int seed = 0; seed < 30 * LONG; seed++) {
      r.seed(1000 + seed);
      const int cuts = 3 + r() % 8;   // 3 to 10
      Chip c = stockBoard(life.saves, true, life.log, life.saves / cuts);
      const bool readable = wasSaved(ID, stock[ID]);
      const std::string who = std::to_string(life.saves) + " saves, seed " + std::to_string(seed);
      boards++;
      const StockResult res = start(c, l, r, got);
      moved += res == STOCK_MOVED;
      waiting += res == STOCK_POSTPONED;
      if (!readable) continue;
      if (got[ID] != stock[ID]) { new_nodes++; ADD_FAILURE() << who << ": a new node, result " << (int)res; continue; }
      StockResult last = res;
      for (int i = 0; i < 3; i++) {
        last = start(c, l, r, got);
        if (got[ID] != stock[ID]) { new_nodes++; ADD_FAILURE() << who << ": a new node at later start " << i; break; }
      }
      still_waiting += last == STOCK_POSTPONED;   // such a board runs on stock's identity, from memory
    }
    printf("%d saves%s: %d new nodes\n", life.saves, life.log ? " with a log" : "", new_nodes - before_new);
  }
  printf("%d well used boards: %d moved at once, %d waited, %d still waiting after three more starts, %d new nodes\n", boards, moved, waiting, still_waiting, new_nodes);
  EXPECT_EQ(new_nodes, 0);
}

// What waiting must never touch: boards that never had stock's settings, or
// that have left them. None of these is kept waiting, and none is changed.
TEST_P(Move, BoardsWithNothingOfStocksAreNeverKeptWaiting) {
  for (int how = 0; how < 5; how++) {
    for (int seed = 0; seed < 5; seed++) {
      r.seed(seed);
      Chip c(chipSize(l));
      Files mine;
      if (how == 0) flashOurs(c, r);   // new
      if (how == 1) { flashOurs(c, r); c.powerOn(); }   // erased: all 0xFF past the firmware
      if (how == 2) { const Bytes junk = noise(r, c.mem.size()); std::copy(junk.begin(), junk.end(), c.mem.begin()); }   // junk
      if (how == 3) { flashOurs(c, r); start(c, l, r, mine, false); live(c, l.new_addr, l.new_size, r, mine, 40); }   // already on our layout
      if (how == 4) { c = stockBoard(60); ASSERT_EQ(start(c, l, r, got), STOCK_MOVED); }   // already moved
      const Bytes before = oursArea(c, l);
      for (int i = 0; i < 3; i++) {
        const StockResult res = startOnce(c, l, r, mine);
        ASSERT_TRUE(res == STOCK_NONE || res == STOCK_LEFT_ALONE || res == STOCK_FINISHED) << how << " " << seed << " " << i << " result " << (int)res;
      }
      if (how == 0 || how == 1) EXPECT_EQ(mine.count(ID), 1u);   // an ordinary new node
      if (how == 3 || how == 4) EXPECT_TRUE(oursArea(c, l) == before || mine.count(ID)) << how;
    }
  }
}

TEST_P(Move, LeavesNoCopyOfTheKeyInTheSpareSlot) {
  Chip c = stockBoard(50);
  const Bytes key(stock[ID].begin() + 32, stock[ID].end());
  ASSERT_EQ(start(c, l, r, got), STOCK_MOVED);
  EXPECT_FALSE(contains(c, l.spare_addr, l.new_addr, key));

  // Nor after a power cut anywhere, once the next start is through.
  const Chip before = stockBoard(50);
  const Bytes key2(stock[ID].begin() + 32, stock[ID].end());
  for (long n = 0; ; n += l.overlaps() ? 1 : 41) {
    Chip d = before;
    d.cut_at = n;
    d.tear = (Tear)(n % 3);
    if (tryMove(d, l) == STOCK_MOVED) tryMove(d, l);   // and the start after it
    if (!d.dead) break;
    d.powerOn();
    start(d, l, r, got);
    ASSERT_FALSE(contains(d, l.spare_addr, l.new_addr, key2)) << n;
  }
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

// ------------------------------------------------ nothing may lose the identity

// Where a whole copy of this identity can be read from. Our area and stock's
// are read by the real SPIFFS.
static bool fsHas(Chip& c, uint32_t base, uint32_t size, const Bytes& id) {
  const Chip::Saved before = c.save();
  c.dead = false;
  c.cut_at = c.fail_from = -1;
  bool ok = false;
  {
    Spiffs fs(c, base, size);
    Bytes got;
    ok = fs.mount() && fs.get(ID, got) && got == id;
  }
  c.restore(before);
  return ok;
}
static const char* whereIs(Chip& c, const StockLayout& l, const Bytes& id) {
  // A finished copy: tag, mark, and the checksum of what's in it.
  for (uint32_t at : { 0x93000u, 0x86000u }) {
    const uint8_t* p = &c.mem[l.spare_addr + at];
    uint32_t len, crc, x = ~0u;
    memcpy(&len, p + 64 + 12, 4);
    memcpy(&crc, p + 64 + 16, 4);
    if (memcmp(p, "MC stock move 2", 16) != 0 || memcmp(p + 64, "REDY", 4) != 0 || len > 0xC000) continue;
    if (!std::equal(id.begin(), id.end(), p + 4096 + 36)) continue;
    for (uint32_t i = 0; i < len; i++) {
      x ^= p[4096 + i];
      for (int b = 0; b < 8; b++) x = (x >> 1) ^ (0xEDB88320u & (0u - (x & 1)));
    }
    if (~x == crc) return "copy";
  }
  if (fsHas(c, l.new_addr, l.new_size, id)) return "ours";
  if (fsHas(c, STOCK_FS_ADDR, STOCK_FS_SIZE, id)) return "stock";
  return nullptr;
}

// A power cut at an operation of the first start. Then a start in which every
// write and erase from one operation on fails, in one of nine ways. In three of
// them the flash says that it worked. Then one
// that fails from its first operation, and one with another power cut. The
// identity must be on flash after each, and when the flash works again every
// file must arrive.
//
// This is every combination for 4 MB boards. CI does a part of it, spread evenly.
// 16 MB boards' area is 2,600 operations, most of them alike, so that's always a part.
TEST_P(Move, NoCutsAndFailuresTogetherLoseTheIdentity) {
  for (bool shared : { false, true }) {
  if (shared && !l.overlaps()) break;
  Chip c = shared ? boardWithSharedIdentity(l, r, stock, false) : stockBoard(200);
  const Bytes id = stock[ID];
  const bool all = LONG > 1 && l.overlaps();
  const long cut_step = all ? 1 : l.overlaps() ? 17 : LONG > 1 ? 97 : 397;
  const long fail_step = all ? 1 : l.overlaps() ? 19 : LONG > 1 ? 97 : 397;
  long runs = 0, states = 0, postponed = 0;
  std::map<std::string, long> found;
  auto lost = [&]() {
    const char* w = whereIs(c, l, id);
    states++;
    if (w) found[w]++;
    return w == nullptr;
  };
  for (int tear = 0; tear < 3; tear++) {
    bool cut_happened = true;
    for (long n = tear; cut_happened; n += cut_step) {
      const Chip::Saved start_of_all = c.save();
      c.cut_at = n;
      c.tear = (Tear)tear;
      tryMove(c, l);
      cut_happened = c.dead;
      c.powerOn();
      ASSERT_FALSE(lost()) << "cut at " << n << " tear " << tear;
      for (int how = 0; how < 9; how++) {
        bool reached = true;
        for (long m = all ? 0 : (n + how) % fail_step; reached; m += fail_step) {
          const Chip::Saved after_cut = c.save();
          auto where = [&]() { return "cut at " + std::to_string(n) + " tear " + std::to_string(tear) + ", then failing from " + std::to_string(m) + " in way " + std::to_string(how); };
          c.fail_from = m;
          c.fail_what = how == 1 ? Chip::FAIL_ERASES : how == 2 ? Chip::FAIL_WRITES : Chip::FAIL_ALL;
          if (how == 3) { c.fail_lo = l.spare_addr; c.fail_hi = l.overlaps() ? l.new_addr : 0xC90000; }
          if (how == 4) { c.fail_lo = l.new_addr; c.fail_hi = l.new_addr + l.new_size; }
          if (how == 5) { c.fail_lo = l.new_addr + 0x3000; c.fail_hi = l.new_addr + 0x5000; }   // two bad sectors
          if (how == 6) c.silent = true;
          if (how == 7) { c.silent = true; c.fail_lo = l.spare_addr; c.fail_hi = l.overlaps() ? l.new_addr : 0xC90000; }
          if (how == 8) { c.silent = true; c.fail_lo = l.new_addr; c.fail_hi = l.new_addr + l.new_size; }
          runs++;
          Files run;
          const StockResult res = tryMove(c, l, STOCK_TRY, &run);
          reached = c.ops > m;
          ASSERT_FALSE(lost()) << where();
          if (res == STOCK_POSTPONED) {
            postponed++;
            ASSERT_TRUE(run == stock) << where() << " ran on " << sizes(run);
          }
          c.powerOn();
          c.fail_from = 0;
          tryMove(c, l);
          ASSERT_FALSE(lost()) << where() << ", second start";
          c.repair();
          c.powerOn();
          c.cut_at = m;
          tryMove(c, l);
          c.powerOn();
          ASSERT_FALSE(lost()) << where() << ", third start";
          start(c, l, r, got);
          ASSERT_TRUE(got == stock) << where() << ", at the end " << sizes(got);
          c.restore(after_cut);
          c.powerOn();
        }
      }
      c.restore(start_of_all);
      c.powerOn();
    }
  }
  printf("%ld runs, %ld states checked, %ld postponed. The identity was in:", runs, states, postponed);
  for (auto& kv : found) printf(" %s %ld", kv.first.c_str(), kv.second);
  printf("\n");
  }
}

// Stock's identity is in the shared part, with settings of ours but no identity
// of ours. (An older build that tried to save one would have deleted stock's.)
// The repeater will now make one. Stock's must be in a copy before that.
TEST_P(Move, AStockIdentityBesideOurSettingsIsKept) {
  if (!l.overlaps()) GTEST_SKIP();
  Chip c(0);
  for (int i = 0; c.mem.empty() || !whereIs(c, l, stock[ID]); i++) {   // saving can hit it already
    ASSERT_LT(i, 100);
    c = boardWithSharedIdentity(l, r, stock, true);
    Spiffs fs(c, l.new_addr, l.new_size);
    if (fs.begin()) fs.put("/prefs.json", noise(r, 700));
    fs.end();
    c.powerOn();
  }
  for (int how = 0; how < 2; how++) {
    bool reached = true;
    for (long n = 0; reached; n++) {
      const Chip::Saved before = c.save();
      (how ? c.fail_from : c.cut_at) = n;
      const StockResult res = tryMove(c, l);
      reached = how ? c.ops > n : c.dead;
      c.fail_from = -1;
      c.powerOn();
      if (how && res != STOCK_POSTPONED) start(c, l, r, got, false);   // it mounts our area, as it would there
      ASSERT_NE(whereIs(c, l, stock[ID]), nullptr) << n << " " << how;
      for (int i = 0; i < 3; i++) {
        start(c, l, r, got);
        ASSERT_NE(whereIs(c, l, stock[ID]), nullptr) << n << " " << how << " " << i;
      }
      c.restore(before);
      c.powerOn();
    }
  }
}

// ------------------------------------------------ readings that fail or are wrong

// One reading in one start fails, or has one wrong bit or byte. After it,
// whatever that start decided, the identity is on flash, and it's in our own
// area if the start allows a Wi-Fi update. The next good starts end the move.
struct ReadFaults {
  const StockLayout& l;
  Rng& r;
  long runs = 0, postponed = 0, without = 0, fewer_files = 0, by_spiffs = 0;

  void everyReading(Chip& c, const Files& want, const std::string& state, long all_of_first) {
    Files got;
    long total;
    {
      const Chip::Saved before = c.save();
      c.powerOn();
      startOnce(c, l, r, got);
      total = c.reads;
      c.restore(before);
    }
    // Once a later start has checked the move and begun to erase the copy, this
    // is a board like any other. SPIFFS's mount erases a block if it reads that
    // block's mark wrong, on every board and at every start, and that can take
    // the identity. It's counted here, and allowed only then.
    const char* const at_first = whereIs(c, l, want.at(ID));
    const bool only_ours = std::string(at_first ? at_first : "") == "ours";
    const long step = std::max(1L, total / (80 * LONG));
    if (EVERY_READING) all_of_first = total + 1;
    for (bool fails : { true, false }) {
      for (long k = 1; k <= total; k += k < all_of_first ? 1 : 1 + r() % (2 * step)) {
        const Chip::Saved before = c.save();
        c.powerOn();
        c.bad_read = k;
        c.bad_fails = fails;
        c.bad_at = r();
        c.bad_mask = k % 2 ? 1 << r() % 8 : 1 + r() % 255;
        std::string where = state + ", reading " + std::to_string(k) + (fails ? " fails" : " is wrong");
        const StockResult res = startOnce(c, l, r, got);
        runs++;
        c.bad_read = -1;
        where += ", result " + std::to_string(res);
        const Bytes& id = want.at(ID);
        if (res == STOCK_MOVED || res == STOCK_POSTPONED) {
          postponed++;
          if (got.count(ID)) { ASSERT_TRUE(got[ID] == id) << where; }
          else { without++; ASSERT_TRUE(got.empty()) << where; }
          ASSERT_NE(whereIs(c, l, id), nullptr) << where;
        } else {
          if (only_ours && !fails && got[ID] != id) {
            by_spiffs++;
            c.restore(before);
            c.powerOn();
            continue;
          }
          ASSERT_TRUE(got[ID] == id) << where;
          ASSERT_TRUE(fsHas(c, l.new_addr, l.new_size, id)) << where;
        }
        StockResult last = res;
        for (int i = 0; i < 3; i++) {
          c.powerOn();
          last = startOnce(c, l, r, got);
          ASSERT_TRUE(got[ID] == id) << where << ", start " << i;
        }
        ASSERT_TRUE(last == STOCK_NONE || last == STOCK_LEFT_ALONE) << where;
        fewer_files += got != want;
        c.restore(before);
        c.powerOn();
      }
    }
  }
  void print(const char* what) {
    printf("%s: %ld wrong or failed readings. %ld starts ran from memory, %ld of them as a temporary node. "
           "%ld lost a settings file. %ld lost the identity to SPIFFS itself, after the move was over\n",
           what, runs, postponed, without, fewer_files, by_spiffs);
  }
};

TEST_P(Move, NoSingleReadingLosesTheIdentity) {
  for (bool shared : { false, true }) {
    if (shared && !l.overlaps()) break;
    Chip c = shared ? boardWithSharedIdentity(l, r, stock, false) : stockBoard(120);
    ReadFaults f{ l, r };
    // The move, from the start and carried on after a power cut.
    std::vector<long> cuts = { -1, 5, 12, 20, 60, 120, 200 };
    if (!l.overlaps()) { cuts.push_back(2590); cuts.push_back(2620); }
    for (long cut : cuts) {
      const Chip::Saved before = c.save();
      c.cut_at = cut;
      c.tear = (Tear)(cut % 3 == 0 ? 1 : 2);
      if (cut >= 0) tryMove(c, l);
      c.powerOn();
      f.everyReading(c, stock, "cut at " + std::to_string(cut), 40);
      if (HasFatalFailure()) return;
      c.restore(before);
      c.powerOn();
    }
    // The start after the move, which checks it and erases the old data. The
    // first readings are the ones that find the copy and mount our area.
    ASSERT_EQ(tryMove(c, l), STOCK_MOVED);
    f.everyReading(c, stock, "later start", l.overlaps() ? 100000 : 150);
    if (HasFatalFailure()) return;
    for (long cut = 0; cut < (l.overlaps() ? 36 : 30); cut += EVERY_READING ? 1 : 4) {
      const Chip::Saved before = c.save();
      c.powerOn();
      c.cut_at = cut;
      tryMove(c, l);
      c.powerOn();
      f.everyReading(c, stock, "later start cut at " + std::to_string(cut), 20);
      if (HasFatalFailure()) return;
      c.restore(before);
    }
    f.print(shared ? "shared" : "apart");
  }
}

// The start that checks a move can read our area wrong twice in a row, in the
// same way: nothing in the code can tell that from a good reading. It already
// knew the identity was there, so it must not format. After a power cut in an
// earlier checking start, and with every pair of readings in turn.
TEST_P(Move, TwoSameWrongReadingsInTheCheckingStartDoNotFormatOurArea) {
  Chip c = stockBoard(120);
  ASSERT_EQ(tryMove(c, l), STOCK_MOVED);
  const Bytes& id = stock[ID];
  long pairs = 0, by_spiffs = 0;
  std::vector<long> cuts = { -1, 16, 30, 44 };
  if (EVERY_READING) {
    cuts.clear();
    for (long cut = -1; cut < 61; cut++) cuts.push_back(cut);
  }
  for (long cut : cuts) {
    const Chip::Saved before = c.save();
    if (cut >= 0) {
      c.powerOn();
      c.cut_at = cut;
      tryMove(c, l);
    }
    c.powerOn();
    // Once only our area has the identity, a start is like any other board's:
    // SPIFFS's own mount can take it after two wrong readings, as it can everywhere.
    const char* const at = whereIs(c, l, id);
    const bool only_ours = std::string(at ? at : "") == "ours";
    long total;
    {
      const Chip::Saved now = c.save();
      tryMove(c, l);   // only the readings of the move: after it SPIFFS has its own
      total = c.reads;
      c.restore(now);
    }
    for (long k = 1; k < total; k += EVERY_READING || k < 330 ? 1 : 1 + r() % 12) {
      const Chip::Saved now = c.save();
      c.powerOn();
      c.bad_read = k;
      c.bad_len = 2;
      c.bad_at = r();
      c.bad_mask = 1 + r() % 255;
      const StockResult res = startOnce(c, l, r, got);
      c.bad_read = -1;
      pairs++;
      if (only_ours && got[ID] != id) {
        by_spiffs++;
        c.restore(now);
        continue;
      }
      const std::string where = "cut at " + std::to_string(cut) + ", readings " + std::to_string(k) + " and the next, result " + std::to_string((int)res);
      ASSERT_TRUE(got[ID] == id) << where;
      ASSERT_NE(whereIs(c, l, id), nullptr) << where;
      for (int i = 0; i < 3; i++) {
        c.powerOn();
        startOnce(c, l, r, got);
        ASSERT_TRUE(got[ID] == id) << where << ", start " << i;
      }
      c.restore(now);
    }
    c.restore(before);
    c.powerOn();
  }
  printf("%ld pairs of equal wrong readings, %ld of them took the identity in SPIFFS's own mount of a board with no old copy left\n", pairs, by_spiffs);
}

// The same for boards that are already on our layout, with and without stock's
// leftovers. Any wrong reading in SPIFFS's own mount can hurt these, as it can
// on every board. What's checked is that this code doesn't.
TEST_P(Move, NoSingleReadingHurtsABoardAlreadyInUse) {
  for (bool leftovers : { false, true }) {
    Chip c = leftovers ? stockBoard(120) : Chip(chipSize(l));
    if (!leftovers) flashOurs(c, r);
    Files mine;
    start(c, l, r, mine, false);
    live(c, l.new_addr, l.new_size, r, mine, 30);
    long total = 1;
    for (bool fails : { true, false }) {
      for (long k = 1; k <= total; k += 1 + (k > 50 ? r() % (1 + total / 200) : 0)) {
        const Chip::Saved before = c.save();
        c.powerOn();
        c.bad_read = k;
        c.bad_fails = fails;
        c.bad_at = r();
        c.bad_mask = k % 2 ? 1 << r() % 8 : 1 + r() % 255;
        const Bytes area = oursArea(c, l);
        const StockResult res = tryMove(c, l);
        total = c.reads;
        c.bad_read = -1;
        ASSERT_TRUE(res == STOCK_NONE || res == STOCK_LEFT_ALONE) << k << fails;
        // SPIFFS repairs a block by itself when its mark was read wrong.
        if (res == STOCK_NONE || fails) { ASSERT_TRUE(oursArea(c, l) == area) << k << fails; }
        c.restore(before);
      }
    }
  }
}

// One bit of the copy changes for good, between two starts of a move that isn't
// finished.
TEST_P(Move, AChangedBitInTheCopyIsNotTakenForNoCopy) {
  long finished = 0, waiting = 0;
  for (bool shared : { false, true }) {
    if (shared && !l.overlaps()) break;
    Chip c = shared ? boardWithSharedIdentity(l, r, stock, false) : stockBoard(120);
    for (long cut : { 45, 60, 120, 100000 }) {
      const Chip::Saved whole = c.save();
      c.cut_at = cut;
      tryMove(c, l);
      c.powerOn();
      const uint32_t at = l.spare_addr + (memcmp(&c.mem[l.spare_addr + 0x93000], "MC stock move", 13) == 0 ? 0x93000 : 0x86000);
      for (int i = 0; i < 400 * LONG; i++) {
        const Chip::Saved before = c.save();
        // The header, the mark that says it's finished, the key, or the rest.
        const uint32_t x = r(), part[] = { x % 32, 64 + x % 28, 4096 + x % 132, 4096 + x % 4096 };
        uint8_t b = c.mem[at + part[i % 4]] ^ (1 << r() % 8);
        c.poke(at + part[i % 4], b);
        const std::string where = "cut at " + std::to_string(cut) + ", bit in byte " + std::to_string(part[i % 4]);
        for (int k = 0; k < 4; k++) {
          c.powerOn();
          const StockResult res = startOnce(c, l, r, got);
          if (res == STOCK_POSTPONED || res == STOCK_MOVED) {
            ASSERT_TRUE(got[ID] == stock[ID]) << where;
            waiting += k == 3;
          } else {
            ASSERT_TRUE(got[ID] == stock[ID]) << where;
            finished += k == 3;
          }
        }
        c.restore(before);
        c.powerOn();
      }
      c.restore(whole);
      c.powerOn();
    }
  }
  printf("finished %ld, still waiting %ld\n", finished, waiting);
}

// The start that makes the move erases nothing old: on 16 MB boards stock's
// area is untouched, and on both the copy stays. A Wi-Fi update is refused in
// that start (it's what STOCK_MOVED and STOCK_POSTPONED mean) and works again
// after the next.
TEST_P(Move, OldDataIsErasedOnlyByALaterStart) {
  Chip c = stockBoard(50);
  const Bytes old(c.mem.begin() + STOCK_FS_ADDR, c.mem.begin() + (l.overlaps() ? l.new_addr : STOCK_FS_ADDR + STOCK_FS_SIZE));
  EXPECT_EQ(startOnce(c, l, r, got), STOCK_MOVED);
  SAME_FILES(got, stock);
  EXPECT_TRUE(std::equal(old.begin(), old.end(), c.mem.begin() + STOCK_FS_ADDR));
  EXPECT_STREQ(whereIs(c, l, stock[ID]), "copy");
  EXPECT_TRUE(fsHas(c, l.new_addr, l.new_size, stock[ID]));

  // Our area can't be mounted, for as many starts as you like: nothing changes.
  const Bytes before = c.mem;
  struct NoMount : Board {
    using Board::Board;
    bool newMount() override { return false; }
  };
  for (int i = 0; i < 5; i++) {
    NoMount b(c, l);
    EXPECT_EQ(moveStockSettings(b, l), STOCK_POSTPONED);
    SAME_FILES(b.run, stock);
    EXPECT_TRUE(c.mem == before);
  }

  EXPECT_EQ(startOnce(c, l, r, got), STOCK_FINISHED);
  SAME_FILES(got, stock);
  EXPECT_EQ(contains(c, STOCK_FS_ADDR, l.new_addr, stock[ID]), !l.overlaps());   // 16 MB: stock's own copy stays
  const StockResult res = startOnce(c, l, r, got);
  EXPECT_EQ(res, STOCK_NONE);
  SAME_FILES(got, stock);
}

// The supply gives out at the same operation at every start.
TEST_P(Move, FiftyPowerCutsAtTheSamePlace) {
  Chip c = stockBoard(60);
  bool done = false;
  for (long n = 0; !done; n += l.overlaps() ? 1 : 41) {
    const Chip::Saved before = c.save();
    done = true;
    for (int i = 0; i < (l.overlaps() ? 50 : 12); i++) {
      c.powerOn();
      c.cut_at = n;
      c.tear = (Tear)(i % 3);
      tryMove(c, l);
      if (!c.dead) break;
      done = false;
      ASSERT_NE(whereIs(c, l, stock[ID]), nullptr) << n << " start " << i;
    }
    c.powerOn();
    start(c, l, r, got);
    SAME_FILES(got, stock) << n;
    c.restore(before);
  }
}

// The move crashes every time. After a few starts it stops trying and runs on
// the old settings, until the power has been off.
TEST_P(Move, CrashesEndInARunOnTheOldSettings) {
  const Chip before = stockBoard(60);
  int stopped = 0;
  for (long n = 0; n < 200; n += 3) {
    Chip c = before;
    uint32_t crashes = 0;
    while (stockModeAfter(crashes) == STOCK_TRY) {
      c.powerOn();
      c.cut_at = n;
      tryMove(c, l);
      if (!c.dead) break;
      crashes++;
    }
    c.powerOn();
    if (stockModeAfter(crashes) != STOCK_READ_ONLY) continue;
    stopped++;
    const Bytes mem = c.mem;
    StockResult res;
    { Board b(c, l); res = moveStockSettings(b, l, STOCK_READ_ONLY); got = b.run; }
    ASSERT_TRUE(c.mem == mem) << n;   // nothing was written
    if (res == STOCK_POSTPONED) { SAME_FILES(got, stock) << n; }
    else { ASSERT_EQ(res, STOCK_LEFT_ALONE); ASSERT_TRUE(fsHas(c, l.new_addr, l.new_size, stock[ID])) << n; }
    c.powerOn();
    start(c, l, r, got);              // the power has been off
    SAME_FILES(got, stock) << n;
  }
  EXPECT_GT(stopped, 5);
  EXPECT_EQ(stockModeAfter(6), STOCK_HANDS_OFF);
}

TEST_P(Move, FlashThatFailsChangesNothingAndTheRepeaterRunsOn) {
  Chip c = stockBoard(20);
  c.fail_from = 0;
  const Bytes before = c.mem;
  EXPECT_EQ(start(c, l, r, got), STOCK_POSTPONED);
  SAME_FILES(got, stock);
  EXPECT_TRUE(c.mem == before);
  EXPECT_LT(c.reads, 60000);
}

TEST_P(Move, FlashThatCannotBeReadIsNotTakenForEmpty) {
  Chip c = stockBoard(20);
  c.fail_reads = true;
  const Bytes before = c.mem;
  EXPECT_EQ(start(c, l, r, got), STOCK_POSTPONED);
  EXPECT_TRUE(got.empty());
  EXPECT_TRUE(c.mem == before);
}

// One kind of call fails, every time, on steady power.
TEST_P(Move, OneCallThatAlwaysFails) {
  struct Failing : Board {
    int which;
    Failing(Chip& c, const StockLayout& l, int w) : Board(c, l), which(w) { }
    bool newFormat() override { return Board::newFormat() && which != 0; }
    bool newMatches(const char* n, uint32_t a, uint32_t len) override { return which != 1 && Board::newMatches(n, a, len); }
    bool newWrite(const char* n, uint32_t a, uint32_t len) override {
      return !(which == 2 && !strcmp(n, "/s_contacts")) && Board::newWrite(n, a, len);
    }
  };
  for (int which = 0; which < 3; which++) {
    Chip c = stockBoard(10);
    for (int i = 0; i < 10; i++) {
      Failing b(c, l, which);
      ASSERT_EQ(moveStockSettings(b, l), STOCK_POSTPONED);
      ASSERT_TRUE(b.run == stock);
      ASSERT_NE(whereIs(c, l, stock[ID]), nullptr) << which;
    }
    start(c, l, r, got);
    SAME_FILES(got, stock) << which;
  }
}

// The move was cut short. The owner went back to stock by USB, changed the key
// and the settings, and then came here again.
TEST_P(Move, NewerStockSettingsBeatAnUnfinishedCopy) {
  const Chip before = stockBoard(10);
  int tried = 0;
  for (long n = 0; ; n += l.overlaps() || n < 50 ? 1 : 97) {
    Chip c = before;
    c.cut_at = n;
    tryMove(c, l);
    if (!c.dead) break;
    c.powerOn();
    if (fsHas(c, l.new_addr, l.new_size, stock[ID])) continue;   // it was finished, bar the cleaning up
    const bool made_a_copy = std::string(whereIs(c, l, stock[ID])) == "copy";
    Files newer;
    {
      Spiffs fs(c, STOCK_FS_ADDR, STOCK_FS_SIZE);
      ASSERT_TRUE(fs.begin());
      newer[ID] = newIdentity(r);
      newer["/prefs.json"] = noise(r, 800);
      ASSERT_TRUE(fs.put(ID, newer[ID]) && fs.put("/prefs.json", newer["/prefs.json"]));
    }
    flashOurs(c, r);
    start(c, l, r, got);
    tried++;
    ASSERT_TRUE(got[ID] == newer[ID]) << n;
    ASSERT_TRUE(got["/prefs.json"] == newer["/prefs.json"]) << n;
    if (made_a_copy) { ASSERT_NE(whereIs(c, l, stock[ID]), nullptr) << n; }   // and the older one is kept
  }
  EXPECT_GT(tried, 20);
}

// Somebody's firmware is in the second slot, and two of its bytes look like
// the mark of stock's first block.
TEST_P(Move, FirmwareInTheSecondSlotIsNotTouched) {
  Chip c(chipSize(l));
  Files mine = randomSettings(r);
  live(c, l.new_addr, l.new_size, r, mine, 20);
  const Bytes app = noise(r, 0x150000);
  std::copy(app.begin(), app.end(), c.mem.begin() + l.spare_addr);
  const uint16_t mark = (uint16_t)(0x20140529u ^ 256 ^ 352);
  memcpy(&c.mem[STOCK_FS_ADDR + 252], &mark, 2);
  c.powerOn();
  const Bytes before = c.mem;
  tryMove(c, l);
  EXPECT_TRUE(c.mem == before);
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
    if (res == STOCK_POSTPONED) { EXPECT_TRUE(got.empty()) << seed; continue; }   // the identity was hit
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
  // It may be readable another time, so nothing is formatted or saved.
  const Bytes before = c.mem;
  for (int i = 0; i < 3; i++) {
    EXPECT_EQ(start(c, l, r, got), STOCK_POSTPONED);
    EXPECT_TRUE(got.empty());
    EXPECT_TRUE(c.mem == before);
  }
  at[80] ^= 0x10;
  EXPECT_EQ(start(c, l, r, got), STOCK_MOVED);
  SAME_FILES(got, stock);
}

// Stock's file system is there, but never had an identity. That isn't damage.
TEST_P(Move, StockWithoutAnIdentityStartsAsANewNode) {
  for (bool empty : { true, false }) {
    Chip c(chipSize(l));
    {
      Spiffs fs(c, STOCK_FS_ADDR, STOCK_FS_SIZE);
      ASSERT_TRUE(fs.begin());
      if (!empty) { ASSERT_TRUE(fs.put("/prefs.json", noise(r, 700))); }
    }
    flashOurs(c, r);
    EXPECT_EQ(start(c, l, r, got), STOCK_NONE);
    ASSERT_EQ(got.size(), 1u);
    const Files first = got;
    for (int i = 0; i < 3; i++) {
      EXPECT_EQ(start(c, l, r, got), STOCK_NONE);
      SAME_FILES(got, first);
    }
  }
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
    ASSERT_TRUE(res == STOCK_LEFT_ALONE || (res == STOCK_NONE && !l.overlaps())) << seed << " " << (int)res;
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
    Chip c = boardWithSharedIdentity(l, r, stock, true);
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
      EXPECT_TRUE(res == STOCK_MOVED ? got[ID] == stock[ID] : res == STOCK_NONE);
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
        Chip& c = whole;
        const Chip::Saved undamaged = c.save();
        const uint32_t len = how == 2 ? 4096 : 256;
        const Bytes junk = how == 0 ? noise(r, len) : Bytes(len, how == 1 ? 0x00 : 0xFF);
        for (uint32_t k = 0; k < len; k++) c.poke(l.new_addr + at + k, junk[k]);
        // SPIFFS repairs one block by itself when it mounts, with or without us.
        const Bytes before = oursArea(c, l);
        const Chip::Saved damaged = c.save();
        { Spiffs fs(c, l.new_addr, l.new_size); fs.mount(); }
        const Bytes repaired = oursArea(c, l);
        c.restore(damaged);
        ASSERT_NE(tryMove(c, l), STOCK_MOVED) << seed << " at " << at << " how " << how;
        ASSERT_TRUE(oursArea(c, l) == before || oursArea(c, l) == repaired) << seed << " at " << at << " how " << how;
        c.restore(undamaged);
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
  EXPECT_LE(c.reads, 8);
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
  EXPECT_LE(c.reads, 8);
}

TEST_P(Move, AfterTheMoveAStartCostsAFewReads) {
  Chip c = stockBoard(100);
  start(c, l, r, got);
  c.powerOn();
  Board b(c, l);
  moveStockSettings(b, l);
  EXPECT_EQ(c.ops, 0);
  EXPECT_LE(c.reads, 10);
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
