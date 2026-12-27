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

// ---- the copy, in the spare app slot. Sector 0 has the attempts, one entry
// each, and the files follow from sector 1.
static const uint32_t SECTOR = 4096, BODY = SECTOR, BODY_MAX = 12 * SECTOR;
static const uint32_t FILE_MAX = 16 * 1024;
static const uint32_t MAX_ATTEMPTS = 8, ATTEMPT_AT = 64, ATTEMPT_LEN = 64, READY_AT = 16;
static const uint32_t CLOSED_AT = 32;
static const uint8_t TAG[16] = { 'M','C',' ','s','t','o','c','k',' ','m','o','v','e',' ','1', 0 };
static const uint32_t READY = 0x59444552;
static const uint32_t ERASE_STEP = 0x10000;

struct Ready { uint32_t mark, files, len, crc, check; };
struct FileRecord { char name[NAME_LEN]; uint32_t len; };

// The identity comes first here and is written last, so that settings never
// sit beside an identity that isn't theirs.
static const char* const FILES[] = {
  "/identity/_main.id", "/prefs.json", "/com_prefs", "/s_contacts", "/regions2", "/fork_cfg",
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

class Mover {
  StockFlash& _f;
  const StockLayout& _l;
  const Area _stock = { STOCK_FS_ADDR, STOCK_FS_SIZE / BLOCK };
  const Area _ours;
  uint32_t _body_len = 0, _body_crc = 0;
  uint32_t _last_found = 0;   // page of the last file copied

  // ---- reading a file system

  bool magicOk(const Area& a, uint32_t block) {
    uint8_t m[2];
    // The number depends on how many blocks follow, so the last blocks of
    // stock's area also pass as an area of ours that ends in the same place.
    return _f.read(a.base + block * BLOCK + MAGIC_AT, m, 2)
        && u16(m) == (uint16_t)(0x20140529u ^ PAGE ^ (a.blocks - block));
  }

  // The ids of a block's 15 pages. Entry i is for page i + 1.
  bool readIds(const Area& a, uint32_t block, uint8_t ids[30]) { return _f.read(a.base + block * BLOCK, ids, 30); }

  static bool isIndex(uint16_t id) { return (id & IX_FLAG) && id != FREE16; }
  // Written, complete and not deleted.
  static bool liveIndex(const uint8_t* h) { return (h[4] & (u16(h + 2) ? 0x87 : 0xC7)) == (u16(h + 2) ? 0x80 : 0xC0); }
  static bool liveData(const uint8_t* h) { return (h[4] & 0x87) == 0x84; }

  // Is `page`, counted from the start of `a`, piece `span` of file `id`?
  bool isPieceOf(const Area& a, uint16_t page, uint16_t id, uint16_t span, bool need_live) {
    uint8_t h[5];
    if (page >= a.pages() || page % PAGES_PER_BLOCK == 0) return false;
    if (!_f.read(a.pageAddr(page), h, sizeof(h))) return false;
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
      if (!_f.read(a.pageAddr(page), ix, PAGE)) return false;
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
    return _f.read(a.pageAddr(u16(ix + HDR_REFS_AT + i * 2)) + DATA_AT, dest, len);
  }

  bool goodIdentity(const uint8_t ix[PAGE], uint32_t len) {
    uint8_t id[96];
    const bool ok = len >= sizeof(id) && readPiece(_stock, ix, 0, id, sizeof(id)) && _f.identityOk(id);
    wipe(id, sizeof(id));
    return ok;
  }

  // ---- whose settings are they?

  // True only if the board has just come from stock: stock's file system is
  // whole, and nothing of ours has ever been written to our area.
  bool justCameFromStock() {
    if (!_l.overlaps() && newAreaUsed()) return false;
    uint32_t bad = 0;
    for (uint32_t b = 0; b < _stock.blocks; b++) {
      if (magicOk(_stock, b)) continue;
      // SPIFFS allows one, for a power cut while it erased. Not in our area,
      // where it could also be damage to settings of ours.
      if (++bad > 1 || (_l.overlaps() && _stock.base + b * BLOCK >= _l.new_addr)) return false;
    }
    return !_l.overlaps() || overlapIsAllStocks();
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
        if (!_f.read(_stock.pageAddr(page), ix, PAGE)) return false;
        if (u16(ix) == FREE16) continue;       // power cut before it was written
        if (u16(ix) != id) return false;
        if (!liveIndex(ix)) continue;
        if (!wroteByStock(ix) || hasTwin(ix, page)) return false;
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
  bool hasTwin(const uint8_t ix[PAGE], uint32_t page) {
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

  // ---- attempts

  bool haveTag() {
    uint8_t t[sizeof(TAG)];
    return _f.read(_l.spare_addr, t, sizeof(t)) && memcmp(t, TAG, sizeof(t)) == 0;
  }

  bool blankAt(uint32_t offset) {
    uint8_t w[4];
    return _f.read(_l.spare_addr + offset, w, 4) && u32(w) == 0xFFFFFFFF;
  }

  bool mark(uint32_t offset) {
    const uint32_t zero = 0;
    return _f.writeSpare(offset, &zero, sizeof(zero));
  }

  static uint32_t attemptAt(uint32_t n) { return ATTEMPT_AT + n * ATTEMPT_LEN; }

  // Each attempt is counted on flash before it starts, so a fault that
  // restarts the board can't repeat for ever. MAX_ATTEMPTS means none left.
  uint32_t beginAttempt() {
    if (!haveTag()) {
      if (!_f.eraseSpare(0, SECTOR) || !_f.writeSpare(0, TAG, sizeof(TAG))) return MAX_ATTEMPTS;
    }
    for (uint32_t n = 0; n < MAX_ATTEMPTS; n++) {
      if (blankAt(attemptAt(n))) return mark(attemptAt(n)) ? n : MAX_ATTEMPTS;
    }
    return MAX_ATTEMPTS;
  }

  // ---- the copy in the spare slot

  static uint32_t checkOf(const Ready& r) { return ~(r.mark ^ r.files ^ (r.len * 3) ^ r.crc); }

  bool bodyCrc(uint32_t len, uint32_t& crc) {
    uint8_t buf[PAGE];
    crc = 0;
    bool ok = true;
    for (uint32_t at = 0; ok && at < len; at += sizeof(buf)) {
      const uint32_t n = len - at < sizeof(buf) ? len - at : sizeof(buf);
      ok = _f.read(_l.spare_addr + BODY + at, buf, n);
      crc = crc32(crc, buf, n);
    }
    wipe(buf, sizeof(buf));
    return ok;
  }

  // A finished copy, if there is one. From then on it's what counts: our area
  // may already have been erased.
  bool findCopy(Ready& r) {
    for (uint32_t n = 0; n < MAX_ATTEMPTS; n++) {
      uint32_t crc;
      if (_f.read(_l.spare_addr + attemptAt(n) + READY_AT, &r, sizeof(r)) && r.mark == READY
          && r.check == checkOf(r) && r.len <= BODY_MAX && bodyCrc(r.len, crc) && crc == r.crc) return true;
    }
    return false;
  }

  bool append(const void* src, uint32_t len) {
    const uint8_t* p = (const uint8_t*)src;
    while (len > 0) {
      const uint32_t room = SECTOR - _body_len % SECTOR, n = len < room ? len : room;
      if (room == SECTOR && !_f.eraseSpare(BODY + _body_len, SECTOR)) return false;
      if (!_f.writeSpare(BODY + _body_len, p, n)) return false;
      _body_crc = crc32(_body_crc, p, n);
      _body_len += n;
      p += n;
      len -= n;
    }
    return true;
  }

  // Copies one file, if a whole one exists. False only if flash failed.
  //
  // A power cut can leave two versions. SPIFFS uses the first it comes to,
  // searching on from the last file it found and then from the start, so this
  // does the same, with the files in the order the repeater opens them.
  bool copyFile(uint32_t which, bool& copied) {
    uint8_t ix[PAGE];
    const uint32_t from = _last_found;
    copied = false;
    for (int half = 0; half < 2; half++) {
      const uint32_t end = half ? from : _stock.pages();
      if (end == 0) break;
      for (uint32_t page = half ? 0 : from; findFile(_stock, FILES[which], page, ix, end); page++) {
        const uint32_t len = completeLength(_stock, ix);
        if (len == 0 || (which == 0 && !goodIdentity(ix, len))) continue;
        if (_body_len + sizeof(FileRecord) + len > BODY_MAX) return true;
        _last_found = page;
        copied = appendFile(FILES[which], ix, len);
        return copied;
      }
    }
    return true;
  }

  bool appendFile(const char* name, const uint8_t ix[PAGE], uint32_t len) {
    uint8_t buf[DATA_LEN];
    FileRecord rec;
    memset(&rec, 0, sizeof(rec));
    strncpy(rec.name, name, NAME_LEN - 1);
    rec.len = len;
    bool ok = append(&rec, sizeof(rec));
    for (uint32_t i = 0; ok && i * DATA_LEN < len; i++) {
      const uint32_t left = len - i * DATA_LEN, n = left < DATA_LEN ? left : DATA_LEN;
      ok = readPiece(_stock, ix, i, buf, n) && append(buf, n);
    }
    wipe(buf, sizeof(buf));
    return ok;
  }

  // Without the identity nothing is copied: it would be a different repeater
  // under the old one's name.
  bool makeCopy(uint32_t attempt, Ready& r) {
    _body_len = _body_crc = _last_found = 0;
    memset(&r, 0, sizeof(r));
    for (uint32_t i = 0; i < NUM_FILES; i++) {
      bool copied;
      if (!copyFile(i, copied)) return false;
      if (copied) r.files++;
      else if (i == 0) break;
    }
    uint32_t crc;
    if (!bodyCrc(_body_len, crc) || crc != _body_crc) return false;
    r.mark = READY;
    r.len = _body_len;
    r.crc = crc;
    r.check = checkOf(r);
    if (!_f.writeSpare(attemptAt(attempt) + READY_AT, &r, sizeof(r)) || !findCopy(r)) return false;
    _f.onStep(STOCK_STEP_COPIED);
    return true;
  }

  // ---- into our area

  // Starts from an empty area each time, so it can be repeated from any point.
  bool install(const Ready& r) {
    if (!_f.newFormat()) return false;
    _f.onStep(STOCK_STEP_FORMATTED);
    for (uint32_t k = 1; k <= r.files; k++) {
      const uint32_t want = k % r.files;     // the first, the identity, goes last
      FileRecord rec;
      uint32_t at = _l.spare_addr + BODY;
      for (uint32_t i = 0; ; i++) {
        if (!_f.read(at, &rec, sizeof(rec))) return false;
        at += sizeof(rec);
        if (i == want) break;
        at += rec.len;
      }
      if (!_f.newWrite(rec.name, at, rec.len) || !_f.newMatches(rec.name, at, rec.len)) return false;
      if (k == 1) _f.onStep(STOCK_STEP_FIRST_FILE);
    }
    _f.onStep(STOCK_STEP_ALL_FILES);
    return true;
  }

  // An unfinished copy, but our area has an identity that isn't from it. So a
  // build without this code has run since, and made settings of its own.
  bool ranWithoutUs(const Ready& r) {
    uint8_t ix[PAGE], mine[96], copied[96];
    bool other = false;
    for (uint32_t page = 0; !other && findFile(_ours, FILES[0], page, ix); page++) {
      if (completeLength(_ours, ix) < sizeof(mine) || !readPiece(_ours, ix, 0, mine, sizeof(mine))) continue;
      other = r.files == 0
           || !_f.read(_l.spare_addr + BODY + sizeof(FileRecord), copied, sizeof(copied))
           || memcmp(mine, copied, sizeof(mine)) != 0;
    }
    wipe(mine, sizeof(mine));
    wipe(copied, sizeof(copied));
    return other;
  }

  // Where our area is part of stock's, stock's leftovers must go. If the owner
  // later erased our settings, the board would look as if it had just come from
  // stock. The part erased here is all in the spare slot, never in our area.
  void eraseStock(bool all) {
    if (!_l.overlaps()) return;
    for (uint32_t a = STOCK_FS_ADDR; a < _l.new_addr; a += ERASE_STEP) {
      _f.eraseSpare(a - _l.spare_addr, ERASE_STEP);
      if (!all) break;
    }
  }

  void eraseFiles() {   // they include the private key
    for (uint32_t at = 0; at < BODY_MAX; at += SECTOR) _f.eraseSpare(BODY + at, SECTOR);
  }

  void eraseCopy() {
    eraseFiles();
    // If it can't be erased, close it, so that it's never used again.
    if (!_f.eraseSpare(0, SECTOR) || haveTag()) mark(CLOSED_AT);
  }

public:
  Mover(StockFlash& f, const StockLayout& l) : _f(f), _l(l), _ours{ l.new_addr, l.new_size / BLOCK } { }

  StockResult run() {
    Ready copy;
    bool have_copy = false;
    if (haveTag()) {
      if (!blankAt(CLOSED_AT)) return STOCK_NONE;
      have_copy = findCopy(copy);
    }
    if (have_copy && ranWithoutUs(copy)) {
      eraseStock(false);
      eraseCopy();
      return STOCK_LEFT_ALONE;
    }
    if (!have_copy) {
      if (!magicOk(_stock, 0)) return STOCK_NONE;   // nearly every board ends here
      if (!justCameFromStock()) {
        eraseStock(false);
        return STOCK_LEFT_ALONE;
      }
    }

    for (uint32_t tries = 0; tries < MAX_ATTEMPTS; tries++) {
      const uint32_t attempt = beginAttempt();
      if (attempt == MAX_ATTEMPTS) break;
      if (!have_copy) have_copy = makeCopy(attempt, copy);
      if (!have_copy || !install(copy)) continue;
      _f.newClose();
      eraseStock(true);
      _f.onStep(STOCK_STEP_STOCK_ERASED);
      eraseCopy();
      return copy.files ? STOCK_MOVED : STOCK_NO_IDENTITY;
    }

    mark(CLOSED_AT);   // first, in case the rest is what fails
    _f.newFormat();
    _f.newClose();
    eraseStock(true);
    eraseFiles();
    return STOCK_GAVE_UP;
  }
};

}  // namespace

StockResult moveStockSettings(StockFlash& flash, const StockLayout& layout) {
  return Mover(flash, layout).run();
}

#endif
