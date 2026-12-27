#ifdef KEEP_STOCK_SETTINGS

#include "StockSettings.h"

#include <string.h>

// ---- SPIFFS on flash, as ESP-IDF configures it for every board here:
// 4096-byte blocks of 16 pages, with 16-bit ids. The first page of a block
// lists the object id of each of the others, and ends with a magic number and
// an erase count.
static const uint32_t BLOCK = 4096, PAGE = 256, PAGES_PER_BLOCK = 16;
static const uint32_t MAGIC_AT = PAGE - 4;
static const uint32_t DATA_AT = 5, DATA_LEN = PAGE - DATA_AT;   // after a page header
static const uint32_t HDR_REFS_AT = 49, HDR_REFS = 103;         // page numbers in a file's first index page
static const uint32_t IX_REFS_AT = 8, IX_REFS = 124;            // and in the later ones
static const uint32_t NAME_AT = 13, NAME_LEN = 32;
static const uint16_t IX_FLAG = 0x8000, FREE16 = 0xFFFF;

struct Area {   // one file system
  uint32_t base, blocks;
  uint32_t pages() const { return blocks * PAGES_PER_BLOCK; }
  uint32_t pageAddr(uint32_t page) const { return base + page * PAGE; }
};

// ---- the copy, in the spare app slot. There's room for two. A move makes both,
// in case one goes bad, unless the other place has a different identity. A new
// one never overwrites the last good one. On 4 MB boards they sit at the very end
// of what was stock's second app slot, where few of stock's updates reach.
static const uint32_t SECTOR = 4096, BODY = SECTOR, BODY_MAX = 12 * SECTOR;
static const uint32_t NUM_COPIES = 2;
static const uint32_t COPY_AT[NUM_COPIES] = { 0x93000, 0x86000 };   // from the start of the slot
static const uint32_t FILE_MAX = 16 * 1024;
static const uint32_t STARTED_AT = 16, CLOSED_AT = 20, DONE_AT = 24, READY_AT = 64;
static const uint8_t TAG[16] = { 'M','C',' ','s','t','o','c','k',' ','m','o','v','e',' ','2', 0 };
static const uint32_t READY = 0x59444552;
static const uint32_t ERASE_STEP = 0x10000;
static const uint32_t READ_TRIES = 4, MOUNT_TRIES = 3, INSTALL_TRIES = 2;

struct Ready { uint32_t mark, seq, files, len, crc, touched, check; };   // touched: see oursWasTouched()
struct FileRecord { char name[NAME_LEN]; uint32_t len; };

// The identity comes first here and is written last, so that settings never
// sit beside an identity that isn't theirs.
static const char* const FILES[] = {
  "/identity/_main.id", "/prefs.json", "/com_prefs", "/s_contacts", "/regions2", "/fork_cfg",
  // The second copy of prefs.json. Stock has none; a board that once ran this
  // firmware on stock's layout does. It's read only if prefs.json isn't whole
  // (AtomicFile.h), so an old one can't replace newer settings.
  "/prefs.tmp",
  // BBN Brew 0.3 had a file for each feature. They're here if it was put on over
  // Wi-Fi: that way the board still has stock's layout.
  "/filter_cfg", "/spam_cfg", "/qos_cfg", "/meshclock", "/batt_cfg", "/fleet_cfg", "/fleet_seen", "/bot_cfg", "/ham_cfg",
  "/mqtt_prefs", "/bbn-ooh.json", "/bbn-any-region.json",
};
static const uint32_t NUM_FILES = sizeof(FILES) / sizeof(FILES[0]);

static uint16_t u16(const uint8_t* p) { return p[0] | (p[1] << 8); }
static uint32_t u32(const uint8_t* p) { return u16(p) | ((uint32_t)u16(p + 2) << 16); }

static uint32_t crc32(uint32_t crc, const uint8_t* p, uint32_t len) {
  crc = ~crc;
  while (len--) {
    crc ^= *p++;
    for (int i = 0; i < 8; i++) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1)));
  }
  return ~crc;
}

static void wipe(void* p, uint32_t len) {
  volatile uint8_t* v = (volatile uint8_t*)p;
  while (len--) *v++ = 0;
}

namespace {

struct Copy {
  uint32_t at = 0;        // offset in the spare slot
  bool tagged = false;    // something of ours is there
  bool whole = false;     // and it's a finished copy
  bool started = false;   // our area may have been changed since it was made
  bool done = false;      // it was written to our area, read back, and the move ended there
  bool closed = false;    // not needed any more, or only kept. Never installed
  Ready r;
};

enum Plan {
  NOTHING_TO_DO, LEAVE_ALONE, FROM_STOCK, FROM_COPY, NEW_NODE,
  FINISH,   // an earlier start did the move. Check it, then erase the old data
  WAIT,     // there's an old identity, but it can't be read. Touch nothing
};

class Mover {
  StockFlash& _f;
  const StockLayout& _l;
  const Area _stock = { STOCK_FS_ADDR, STOCK_FS_SIZE / BLOCK };
  const Area _ours;
  uint32_t _to = 0, _body_len = 0, _body_crc = 0;   // the copy being written
  uint32_t _last_found = 0;   // page of the last file copied
  Copy _copies[NUM_COPIES];
  Copy* _newest = nullptr;    // the newest whole one
  Copy* _copy = nullptr;      // the newest that isn't closed
  bool _read_failed = false;

  // Every decision here rests on this. One reading is never believed: two in a
  // row must be the same. And flash that can't be read must not look like flash
  // with nothing on it, so a failure stops the move.
  bool rd(uint32_t addr, void* dest, uint32_t len) {
    uint8_t again[64];
    uint8_t* to = (uint8_t*)dest;
    bool ok = true;
    for (uint32_t n; ok && len > 0; addr += n, to += n, len -= n) {
      n = len < sizeof(again) ? len : sizeof(again);
      bool had = false;
      ok = false;
      for (uint32_t i = 0; !ok && i < READ_TRIES; i++) {
        const bool got = _f.read(addr, again, n);
        ok = got && had && memcmp(again, to, n) == 0;
        had = got;
        if (got) memcpy(to, again, n);
      }
    }
    wipe(again, sizeof(again));
    if (!ok) _read_failed = true;
    return ok;
  }

  // ---- reading a file system

  bool magicOk(const Area& a, uint32_t block) {
    uint8_t m[2];
    // The number depends on how many blocks follow, so the last blocks of
    // stock's area also pass as an area of ours that ends in the same place.
    return rd(a.base + block * BLOCK + MAGIC_AT, m, 2)
        && u16(m) == (uint16_t)(0x20140529u ^ PAGE ^ (a.blocks - block));
  }

  // The ids of a block's 15 pages. Entry i is for page i + 1.
  bool readIds(const Area& a, uint32_t block, uint8_t ids[30]) { return rd(a.base + block * BLOCK, ids, 30); }

  static bool isIndex(uint16_t id) { return (id & IX_FLAG) && id != FREE16; }
  // Written, complete and not deleted.
  static bool liveIndex(const uint8_t* h) { return (h[4] & (u16(h + 2) ? 0x87 : 0xC7)) == (u16(h + 2) ? 0x80 : 0xC0); }
  static bool liveData(const uint8_t* h) { return (h[4] & 0x87) == 0x84; }

  // Is `page`, counted from the start of `a`, piece `span` of file `id`?
  bool isPieceOf(const Area& a, uint16_t page, uint16_t id, uint16_t span, bool need_live) {
    uint8_t h[5];
    if (page >= a.pages() || page % PAGES_PER_BLOCK == 0) return false;
    if (!rd(a.pageAddr(page), h, sizeof(h))) return false;
    return u16(h) == id && u16(h + 2) == span && (!need_live || liveData(h));
  }

  // Finds the next live file called `name`, from page `page` up to `end`.
  // Leaves its index page in `ix`.
  bool findFile(const Area& a, const char* name, uint32_t& page, uint8_t ix[PAGE], uint32_t end = 0) {
    uint8_t ids[30];
    uint32_t loaded = UINT32_MAX;
    if (end == 0) end = a.pages();
    for (; page < end; page++) {
      const uint32_t block = page / PAGES_PER_BLOCK, entry = page % PAGES_PER_BLOCK;
      if (entry == 0) continue;
      if (loaded != block) {
        if (!readIds(a, block, ids)) return false;
        loaded = block;
      }
      const uint8_t* id = ids + (entry - 1) * 2;
      if (!isIndex(u16(id))) continue;
      if (!rd(a.pageAddr(page), ix, PAGE)) return false;
      memcpy(ix, id, 2);   // they're the same, unless a power cut came between. SPIFFS uses this one
      if (u16(ix + 2) == 0 && liveIndex(ix) && strncmp((const char*)ix + NAME_AT, name, NAME_LEN) == 0) return true;
    }
    return false;
  }

  // The file's length if every piece of it is there, or 0. Longer files than
  // one index page can describe aren't settings, and count as damaged.
  uint32_t completeLength(const Area& a, const uint8_t ix[PAGE]) {
    const uint32_t len = u32(ix + 8);
    if (len == 0 || len > FILE_MAX) return 0;
    const uint16_t id = u16(ix) & ~IX_FLAG;
    for (uint32_t i = 0; i * DATA_LEN < len; i++) {
      if (!isPieceOf(a, u16(ix + HDR_REFS_AT + i * 2), id, i, true)) return 0;
    }
    return len;
  }

  bool readPiece(const Area& a, const uint8_t ix[PAGE], uint32_t i, void* dest, uint32_t len) {
    return rd(a.pageAddr(u16(ix + HDR_REFS_AT + i * 2)) + DATA_AT, dest, len);
  }

  // The next live file with a whole identity in it: a private key and its own
  // public key.
  bool findIdentity(const Area& a, uint32_t& page, uint8_t id[96]) {
    uint8_t ix[PAGE];
    for (; findFile(a, FILES[0], page, ix); page++) {
      if (completeLength(a, ix) >= 96 && readPiece(a, ix, 0, id, 96) && _f.identityOk(id)) return true;
    }
    wipe(id, 96);
    return false;
  }

  // Does `a` have an identity? With `same`, is one of them this one?
  // With `other`, is one of them different?
  bool hasIdentity(const Area& a, const uint8_t* same = nullptr, const uint8_t* other = nullptr) {
    uint8_t id[96];
    bool yes = false;
    for (uint32_t page = 0; !yes && findIdentity(a, page, id); page++) {
      yes = same ? memcmp(id, same, 96) == 0 : other ? memcmp(id, other, 96) != 0 : true;
    }
    wipe(id, sizeof(id));
    return yes;
  }

  // For when hasIdentity(_stock) says no. A damaged identity isn't the same as
  // none, unless its file is empty: it lists no first page.
  bool stockIdentityIsDamaged() {
    uint8_t ix[PAGE];
    for (uint32_t page = 0; findFile(_stock, FILES[0], page, ix); page++) {
      if (u16(ix + HDR_REFS_AT) != FREE16) return true;
    }
    return false;
  }

  // Its place is fixed, so this works for a damaged copy too.
  bool identityIn(const Copy& c, uint8_t id[96]) {
    return c.tagged && rd(_l.spare_addr + c.at + BODY + sizeof(FileRecord), id, 96) && _f.identityOk(id);
  }

  // ---- whose settings are they?

  bool newAreaIsUntouched() { return _l.overlaps() ? overlapIsAllStocks() : !newAreaUsed(); }

  bool stockMarksWhole() {
    uint32_t bad = 0;
    for (uint32_t b = 0; b < _stock.blocks; b++) {
      if (magicOk(_stock, b)) continue;
      // SPIFFS allows one, for a power cut while it erased. Not in our area,
      // where it could also be damage to settings of ours.
      if (++bad > 1 || (_l.overlaps() && _stock.base + b * BLOCK >= _l.new_addr)) return false;
    }
    return true;
  }

  // Areas apart: formatting ours put a magic number in every block of it.
  // Two are enough, since one could be chance.
  bool newAreaUsed() {
    uint32_t found = 0;
    for (uint32_t b = 0; b < _ours.blocks; b++) {
      if (magicOk(_ours, b) && ++found == 2) return true;
    }
    return false;
  }

  // Ours is the end of stock's, and an unused end looks just like an empty area
  // of ours. But index pages hold page numbers, which stock counts from the
  // start of its area and we count from the start of ours. So each one shows
  // who wrote it. Anything doubtful counts as ours.
  bool overlapIsAllStocks() {
    const uint32_t first = (_l.new_addr - _stock.base) / BLOCK;
    uint8_t ids[30], ix[PAGE];
    for (uint32_t b = first; b < _stock.blocks; b++) {
      if (!readIds(_stock, b, ids)) return false;
      for (uint32_t e = 0; e < PAGES_PER_BLOCK - 1; e++) {
        const uint16_t id = u16(ids + e * 2);
        if (!isIndex(id)) continue;
        const uint32_t page = b * PAGES_PER_BLOCK + e + 1;
        if (!rd(_stock.pageAddr(page), ix, PAGE)) return false;
        if (u16(ix) == FREE16) continue;       // power cut before it was written
        if (u16(ix) != id) return false;
        if (!liveIndex(ix)) continue;
        if (!wroteByStock(ix) || isTwin(ix, page)) return false;
      }
    }
    return true;
  }

  bool wroteByStock(const uint8_t ix[PAGE]) {
    const uint16_t id = u16(ix) & ~IX_FLAG, span = u16(ix + 2);
    const uint32_t refs = span ? IX_REFS : HDR_REFS, at = span ? IX_REFS_AT : HDR_REFS_AT;
    const uint32_t first_piece = span ? HDR_REFS + (span - 1) * IX_REFS : 0;
    bool any = false, stock = false;
    for (uint32_t i = 0; i < refs; i++) {
      const uint16_t ref = u16(ix + at + i * 2);
      if (ref == FREE16) continue;
      any = true;
      if (isPieceOf(_ours, ref, id, first_piece + i, true)) return false;   // ours
      if (isPieceOf(_stock, ref, id, first_piece + i, false)) stock = true;
    }
    return stock || !any;
  }

  // One file system never has two settings files of the same name, but a
  // leftover one beside ours does. This catches ours when it's damaged.
  bool isTwin(const uint8_t ix[PAGE], uint32_t page) {
    if (u16(ix + 2) != 0) return false;
    uint8_t other[PAGE];
    for (uint32_t i = 0; i < NUM_FILES; i++) {
      if (strncmp((const char*)ix + NAME_AT, FILES[i], NAME_LEN) != 0) continue;
      for (uint32_t p = 0; findFile(_stock, FILES[i], p, other); p++) {
        if (p != page) return true;
      }
    }
    return false;
  }

  // ---- the copies in the spare slot

  bool mark(uint32_t offset) {   // clears one word, and checks it
    const uint32_t zero = 0;
    uint8_t w[4];
    return _f.writeSpare(offset, &zero, sizeof(zero)) && rd(_l.spare_addr + offset, w, 4) && u32(w) == 0;
  }
  // A few bits that have changed don't set a mark, or clear it.
  static bool marked(const uint8_t* w) { return __builtin_popcount(~u32(w)) >= 8; }

  static uint32_t checkOf(const Ready& r) { return ~(r.mark ^ r.seq ^ (r.files * 5) ^ (r.len * 3) ^ r.crc ^ (r.touched * 7)); }

  bool bodyCrc(const Copy& c, uint32_t len, uint32_t& crc) {
    uint8_t buf[PAGE];
    crc = 0;
    bool ok = true;
    for (uint32_t at = 0; ok && at < len; at += sizeof(buf)) {
      const uint32_t n = len - at < sizeof(buf) ? len - at : sizeof(buf);
      ok = rd(_l.spare_addr + c.at + BODY + at, buf, n);
      crc = crc32(crc, buf, n);
    }
    wipe(buf, sizeof(buf));
    return ok;
  }

  void look(Copy& c) {
    uint8_t h[28], id[96];
    uint32_t crc, same = 0;
    c.tagged = c.whole = false;
    if (!rd(_l.spare_addr + c.at, h, sizeof(h))) return;
    for (uint32_t i = 0; i < sizeof(TAG); i++) same += h[i] == TAG[i];
    c.tagged = same >= 12;   // damage must not look like "no copy"
    c.started = c.tagged && marked(h + STARTED_AT);
    c.closed = c.tagged && marked(h + CLOSED_AT);
    c.done = c.tagged && marked(h + DONE_AT);
    c.whole = c.tagged && rd(_l.spare_addr + c.at + READY_AT, &c.r, sizeof(c.r)) && c.r.mark == READY
           && c.r.check == checkOf(c.r) && c.r.files > 0 && c.r.len <= BODY_MAX && bodyCrc(c, c.r.len, crc)
           && crc == c.r.crc && identityIn(c, id);
    wipe(id, sizeof(id));
  }

  void lookAtCopies() {
    _newest = _copy = nullptr;
    for (uint32_t i = 0; i < NUM_COPIES; i++) {
      _copies[i].at = COPY_AT[i];
      look(_copies[i]);
      Copy& c = _copies[i];
      if (c.whole && (!_newest || c.r.seq > _newest->r.seq)) _newest = &c;
      if (c.whole && !c.closed && (!_copy || c.r.seq > _copy->r.seq)) _copy = &c;
    }
  }

  Copy& other(const Copy* c) { return _copies[c == &_copies[0]]; }

  // Is it the newest copy's identity? In a damaged copy a few bytes may differ.
  bool isSameAsCopy(const Copy& c) {
    uint8_t id[96], id2[96];
    uint32_t same = 0;
    if (_copy && rd(_l.spare_addr + c.at + BODY + sizeof(FileRecord), id, 96) && identityIn(*_copy, id2)) {
      for (uint32_t i = 0; i < sizeof(id); i++) same += id[i] == id2[i];
    }
    wipe(id, sizeof(id));
    wipe(id2, sizeof(id2));
    return same >= 90;
  }
  bool isDifferent(const Copy& c) {   // a good identity, and another one
    uint8_t id[96];
    const bool good = identityIn(c, id);
    wipe(id, sizeof(id));
    return good && !isSameAsCopy(c);
  }

  bool append(const void* src, uint32_t len) {
    const uint8_t* p = (const uint8_t*)src;
    while (len > 0) {
      const uint32_t room = SECTOR - _body_len % SECTOR, n = len < room ? len : room;
      if (room == SECTOR && !_f.eraseSpare(_to + _body_len, SECTOR)) return false;
      if (!_f.writeSpare(_to + _body_len, p, n)) return false;
      _body_crc = crc32(_body_crc, p, n);
      _body_len += n;
      p += n;
      len -= n;
    }
    return true;
  }

  // Takes one file, if a whole one exists: into the copy, or into memory for
  // this run. False only if flash failed.
  //
  // A power cut can leave two versions. SPIFFS uses the first it comes to,
  // searching on from the last file it found and then from the start, so this
  // does the same, with the files in the order the repeater opens them.
  bool takeFile(const Area& a, uint32_t which, bool for_this_run, bool& taken) {
    uint8_t ix[PAGE], id[96];
    const uint32_t from = _last_found;
    taken = false;
    for (int half = 0; half < 2; half++) {
      const uint32_t end = half ? from : a.pages();
      if (end == 0) break;
      for (uint32_t page = half ? 0 : from; findFile(a, FILES[which], page, ix, end); page++) {
        const uint32_t len = completeLength(a, ix);
        if (len == 0) continue;
        if (which == 0) {
          const bool good = len >= sizeof(id) && readPiece(a, ix, 0, id, sizeof(id)) && _f.identityOk(id);
          wipe(id, sizeof(id));
          if (!good) continue;
        }
        if (!for_this_run && _body_len + sizeof(FileRecord) + len > BODY_MAX) return true;
        _last_found = page;
        taken = takeData(a, FILES[which], ix, len, for_this_run);
        return taken;
      }
    }
    return true;
  }

  bool takeData(const Area& a, const char* name, const uint8_t ix[PAGE], uint32_t len, bool for_this_run) {
    uint8_t buf[DATA_LEN];
    FileRecord rec;
    memset(&rec, 0, sizeof(rec));
    strncpy(rec.name, name, NAME_LEN - 1);
    rec.len = len;
    bool ok = for_this_run ? _f.runFile(name) : append(&rec, sizeof(rec));
    for (uint32_t i = 0; ok && i * DATA_LEN < len; i++) {
      const uint32_t left = len - i * DATA_LEN, n = left < DATA_LEN ? left : DATA_LEN;
      ok = readPiece(a, ix, i, buf, n) && (for_this_run ? _f.runData(buf, n) : append(buf, n));
    }
    wipe(buf, sizeof(buf));
    return ok;
  }

  // Copies stock's files to the spare slot. Changes nothing else. `closed` makes
  // one that's only kept.
  bool makeCopy(Copy& c, bool closed) {
    // If the power goes while it's erased, what's left mustn't look like damage.
    if (c.tagged && !mark(c.at + CLOSED_AT)) return false;
    Ready r;
    memset(&r, 0, sizeof(r));
    r.seq = _newest ? _newest->r.seq + 1 : 1;
    r.touched = oursWasTouched();
    if (!_f.eraseSpare(c.at, SECTOR) || !_f.writeSpare(c.at, TAG, sizeof(TAG))) return false;
    if (closed && !mark(c.at + CLOSED_AT)) return false;
    _to = c.at + BODY;
    _body_len = _body_crc = _last_found = 0;
    for (uint32_t i = 0; i < NUM_FILES; i++) {
      bool taken;
      if (!takeFile(_stock, i, false, taken) || _read_failed) return false;
      if (taken) r.files++;
      else if (i == 0) return false;
    }
    r.mark = READY;
    r.len = _body_len;
    r.crc = _body_crc;
    r.check = checkOf(r);
    if (!_f.writeSpare(c.at + READY_AT, &r, sizeof(r))) return false;
    look(c);   // reads all of it back
    if (!c.whole || c.r.seq != r.seq || c.r.crc != r.crc) return false;
    _newest = _copy = &c;
    return true;
  }

  // Two copies, or one if the other place has a different identity.
  bool makeCopies(bool closed) {
    Copy& first = other(_newest);
    Copy& second = other(&first);
    if (makeCopy(first, closed)) {
      if (!isDifferent(second)) makeCopy(second, closed);
      return true;
    }
    return !_newest && makeCopy(second, closed);   // the first place may be bad
  }

  // Calls use(record, address of its data) for each file in the copy. The
  // identity is first in the copy, and first or last here.
  template <typename F>
  bool eachFile(const Copy& c, bool identity_last, F use) {
    for (uint32_t k = identity_last; k < c.r.files + identity_last; k++) {
      FileRecord rec;
      uint32_t at = _l.spare_addr + c.at + BODY;
      for (uint32_t i = 0; ; i++) {
        if (!rd(at, &rec, sizeof(rec))) return false;
        at += sizeof(rec);
        if (i == k % c.r.files) break;
        at += rec.len;
      }
      if (!use(rec, at)) return false;
    }
    return true;
  }

  // ---- into our area

  // Starts from an empty area each time, so it can be repeated from any point.
  // Only ever called with a whole copy, which stays.
  bool install(Copy& c) {
    if (!c.started && !mark(c.at + STARTED_AT)) return false;
    c.started = true;
    bool ok = _f.newFormat();
    if (ok) _f.onStep(STOCK_STEP_FORMATTED);
    bool first = true;
    ok = ok && eachFile(c, true, [&](const FileRecord& rec, uint32_t at) {
      if (!_f.newWrite(rec.name, at, rec.len) || !_f.newMatches(rec.name, at, rec.len)) return false;
      if (first) _f.onStep(STOCK_STEP_FIRST_FILE);
      first = false;
      return true;
    });
    _f.newClose();
    if (ok) _f.onStep(STOCK_STEP_ALL_FILES);
    return ok && installed(c) && mark(c.at + DONE_AT);
  }

  // Is the copy's identity in our area? Read straight from flash.
  bool installed(const Copy& c) {
    uint8_t id[96];
    const bool yes = identityIn(c, id) && hasIdentity(_ours, id);
    wipe(id, sizeof(id));
    return yes;
  }

  // Mounts our area as every start will. With `id`, that must load from it too.
  // SPIFFS keeps a page it read wrong in its cache, so each try mounts again.
  bool mount(const uint8_t* id = nullptr) {
    for (uint32_t i = 0; i < MOUNT_TRIES; i++) {
      if (_f.newMount() && (!id || loads(id))) return true;
      _f.newClose();
    }
    return false;
  }

  // Does the mounted file system give this identity?
  bool loads(const uint8_t id[96]) {
    uint8_t got[96];
    const bool same = _f.newRead(FILES[0], got, sizeof(got)) && memcmp(got, id, sizeof(got)) == 0;
    wipe(got, sizeof(got));
    return same;
  }

  // Everything below erases or retires old data. It runs only when our area
  // has a whole identity, and never in the start that wrote it.

  void eraseSectors(uint32_t from, uint32_t len) {
    for (uint32_t at = from; at < from + len; at += SECTOR) _f.eraseSpare(at, SECTOR);
  }

  // `ours` is the identity in our area.
  void cleanUp(const uint8_t ours[96]) {
    uint8_t id[96];
    for (uint32_t i = 0; i < NUM_COPIES; i++) {
      Copy& c = _copies[i ^ (_copy == &_copies[0])];   // the one that was installed goes last
      if (!c.tagged) continue;
      const bool different = identityIn(c, id) && memcmp(id, ours, sizeof(id)) != 0;
      if (_read_failed) break;
      // The key goes first, and only then the copy is marked. So after a power
      // cut it's either whole, and our area is checked again, or it's nothing.
      if (!different) eraseSectors(c.at + BODY, SECTOR);
      if (!c.closed) mark(c.at + CLOSED_AT);
      if (different) continue;   // the only copy of another identity: keep it
      eraseSectors(c.at + BODY + SECTOR, BODY_MAX - SECTOR);
      _f.eraseSpare(c.at, SECTOR);
    }
    wipe(id, sizeof(id));
  }

  // Where our area is part of stock's, stock's leftovers must stop looking like
  // a board that has just come from stock, or they'd come back when the owner
  // erases our settings. All of this is in the spare slot, never in our area.
  // `erase` is only for a slot that has a copy of ours in it, so no firmware.
  void retireStock(bool erase) {
    if (!_l.overlaps()) return;
    if (erase) {
      for (uint32_t a = STOCK_FS_ADDR; a < _l.new_addr; a += ERASE_STEP) _f.eraseSpare(a - _l.spare_addr, ERASE_STEP);
      return;
    }
    if (!stockMarksThere()) return;
    const uint32_t zero = 0;   // only the marks. The files can still be recovered by hand
    for (uint32_t b = 0; b < MARKS_CHECKED; b++) {
      if (magicOk(_stock, b)) _f.writeSpare(STOCK_FS_ADDR - _l.spare_addr + b * BLOCK + MAGIC_AT, &zero, sizeof(zero));
    }
  }

  // One mark could be two bytes of somebody's firmware. Four in the first eight
  // blocks can't.
  static const uint32_t MARKS_CHECKED = 8;
  bool stockMarksThere() {
    uint32_t n = 0;
    for (uint32_t b = 0; b < MARKS_CHECKED; b++) n += magicOk(_stock, b);
    return n >= 4;
  }

  // ---- what to do

  Plan decide() {
    lookAtCopies();
    bool tagged = false, damaged = false;
    for (const Copy& c : _copies) {
      tagged = tagged || c.tagged;
      // Not finished and not started is a copy that was cut short. Stock's
      // files are all still there then, so it doesn't matter.
      damaged = damaged || (c.started && !c.whole && !c.closed && !isSameAsCopy(c));
    }
    // One of the two may be missing, after a power cut in stock.
    const bool from_stock = magicOk(_stock, 0) || magicOk(_stock, 1);
    if (!tagged && !from_stock) return NOTHING_TO_DO;   // nearly every board ends here

    if (_copy) {
      const bool is_there = installed(*_copy);
      if (is_there && _copy->done) return FINISH;
      if (!is_there && hasIdentity(_ours)) return LEAVE_ALONE;   // a build without this code has run since
      if (damaged) return WAIT;
      // A build without this code has saved settings since, but no identity.
      if (!oursWasTouched() && !newAreaIsUntouched()) return LEAVE_ALONE;
      return stockIsNewer() ? FROM_STOCK : FROM_COPY;
    }
    if (tagged && hasIdentity(_ours)) return LEAVE_ALONE;
    if (damaged) return WAIT;
    if (!from_stock) return NOTHING_TO_DO;
    if (!newAreaIsUntouched() || !stockMarksWhole()) {
      // A page that an old, cut-short save left in the shared area looks like
      // use of ours. Stock's identity is still readable, so it must not be lost
      // to a new one.
      if (_l.overlaps() && !hasIdentity(_ours) && hasIdentity(_stock)) return WAIT;
      return tagged || _l.overlaps() ? LEAVE_ALONE : NOTHING_TO_DO;
    }
    if (hasIdentity(_stock)) return FROM_STOCK;
    if (stockIdentityIsDamaged()) return WAIT;
    return _l.overlaps() ? NEW_NODE : NOTHING_TO_DO;
  }

  // Has our own code started to format our area, now or before an older copy?
  bool oursWasTouched() const {
    for (const Copy& c : _copies) {
      if (c.started || (c.whole && c.r.touched)) return true;
    }
    return false;
  }

  // There's a copy that was never installed. Has stock been used since?
  bool stockIsNewer() {
    if (!stockMarksWhole() || !hasIdentity(_stock)) return false;
    uint8_t id[96];
    const bool different = identityIn(*_copy, id) && !hasIdentity(_stock, id);
    wipe(id, sizeof(id));
    // If our formatting may have taken some of stock's files, only a different
    // identity shows that stock has run since. If not, stock's files are as
    // stock left them, and may have newer settings than the copy. But a new copy
    // mustn't replace one of another identity.
    return different || ((!_l.overlaps() || !oursWasTouched()) && !isDifferent(other(_copy)));
  }

  // Mounts our area as it is, and clears up what's left of a move. With
  // `finish` that's one of ours: our area must give its identity. False if the
  // repeater mustn't write to our area yet.
  bool keepOurs(bool finish) {
    uint8_t ours[96];
    uint32_t page = 0;
    const bool have = findIdentity(_ours, page, ours);
    bool may_format = !have && !finish;
    if (!have && _l.overlaps() && stockMarksThere()) {
      // Settings of ours without an identity. The repeater will make a new one,
      // and writing it could destroy stock's. So keep a copy first, closed.
      if (hasIdentity(_stock)) {
        if (!makeCopies(true)) return false;
      } else {
        may_format = !stockIdentityIsDamaged();
      }
    }
    // Stock's area may have another identity, if stock was used half-way.
    const bool erase = finish && !hasIdentity(_stock, nullptr, ours);
    const bool ok = !_read_failed && (mount(finish ? ours : nullptr) || (may_format && _f.newFormat()));
    if (ok) {
      retireStock(erase);
      if (finish) _f.onStep(STOCK_STEP_STOCK_ERASED);
      if (have && loads(ours)) cleanUp(ours);
    }
    wipe(ours, sizeof(ours));
    return ok;
  }

  // Hands over the files in `a` to run on, or nothing if it has no identity:
  // the old name must not appear with a new key.
  bool runFrom(const Area& a) {
    bool taken = false;
    _last_found = 0;
    for (uint32_t i = 0; i < NUM_FILES; i++) {
      if (!takeFile(a, i, true, taken)) _f.runDrop();
      if (i == 0 && !taken) return false;
    }
    return true;
  }

  // The repeater can't use our area in this start. It gets the old files, to
  // run on from memory.
  void handOver(Plan plan) {
    _f.newClose();
    if (plan == FROM_COPY || plan == FINISH) {
      eachFile(*_copy, false, [&](const FileRecord& rec, uint32_t at) {
        uint8_t buf[PAGE];
        bool ok = _f.runFile(rec.name);
        for (uint32_t i = 0; ok && i < rec.len; i += sizeof(buf)) {
          const uint32_t n = rec.len - i < sizeof(buf) ? rec.len - i : sizeof(buf);
          ok = rd(at + i, buf, n) && _f.runData(buf, n);
        }
        wipe(buf, sizeof(buf));
        if (!ok) _f.runDrop();
        return ok || at != _l.spare_addr + _copy->at + BODY + sizeof(rec);   // nothing without the identity
      });
      return;
    }
    if ((plan != FROM_STOCK && runFrom(_ours)) || runFrom(_stock)) return;
    uint8_t id[96];   // a damaged copy may still have a good key
    for (const Copy& c : _copies) {
      if (!identityIn(c, id)) continue;
      if (!_f.runFile(FILES[0]) || !_f.runData(id, sizeof(id))) _f.runDrop();
      break;
    }
    wipe(id, sizeof(id));
  }

  StockResult postpone(Plan plan) {
    handOver(plan);
    return STOCK_POSTPONED;
  }

public:
  Mover(StockFlash& f, const StockLayout& l) : _f(f), _l(l), _ours{ l.new_addr, l.new_size / BLOCK } { }

  StockResult run(StockMode mode) {
    Plan plan = decide();
    if (_read_failed || plan == WAIT) return postpone(plan);
    if (plan == NOTHING_TO_DO) return STOCK_NONE;
    if (mode == STOCK_READ_ONLY) {
      return plan == LEAVE_ALONE && hasIdentity(_ours) && mount() ? STOCK_LEFT_ALONE : postpone(plan);
    }
    if (plan == LEAVE_ALONE || plan == FINISH) {
      const bool finish = plan == FINISH;
      return !keepOurs(finish) ? postpone(plan) : finish ? STOCK_FINISHED : STOCK_LEFT_ALONE;
    }

    _f.onStep(STOCK_STEP_BEGIN);
    if (plan == NEW_NODE) {   // stock never had an identity, so there's none to lose
      _f.newFormat();
      _f.newClose();
      retireStock(false);
      return STOCK_NONE;
    }
    bool moved = false;
    if (plan == FROM_STOCK && makeCopies(false)) {
      plan = FROM_COPY;
      _f.onStep(STOCK_STEP_COPIED);
    }
    for (uint32_t i = 0; plan == FROM_COPY && !moved && i < INSTALL_TRIES; i++) moved = install(*_copy);
    handOver(plan);
    return moved ? STOCK_MOVED : STOCK_POSTPONED;
  }
};

}  // namespace

StockResult moveStockSettings(StockFlash& flash, const StockLayout& layout, StockMode mode) {
  return Mover(flash, layout).run(mode);
}

#endif
