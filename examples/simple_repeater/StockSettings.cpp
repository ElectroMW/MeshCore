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

// ---- the copy, in the spare app slot. There's room for two, so that a new one
// never overwrites the last good one. On 4 MB boards they sit at the very end
// of what was stock's second app slot, where few of stock's updates reach.
static const uint32_t SECTOR = 4096, BODY = SECTOR, BODY_MAX = 12 * SECTOR;
static const uint32_t NUM_COPIES = 2;
static const uint32_t COPY_AT[NUM_COPIES] = { 0x93000, 0x86000 };   // from the start of the slot
static const uint32_t FILE_MAX = 16 * 1024;
static const uint32_t STARTED_AT = 16, CLOSED_AT = 20, READY_AT = 64;
static const uint8_t TAG[16] = { 'M','C',' ','s','t','o','c','k',' ','m','o','v','e',' ','2', 0 };
static const uint32_t READY = 0x59444552;
static const uint32_t ERASE_STEP = 0x10000;
static const uint32_t TRIES_PER_START = 2;

struct Ready { uint32_t mark, seq, files, len, crc, touched, check; };   // touched: see oursWasTouched()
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

struct Copy {
  uint32_t at = 0;        // offset in the spare slot
  bool tagged = false;    // something of ours is there
  bool whole = false;     // and it's a finished copy
  bool started = false;   // our area may have been changed since it was made
  bool closed = false;    // it has done its job, or was overtaken. Never installed
  Ready r;
};

enum Plan { NOTHING_TO_DO, LEAVE_ALONE, FROM_STOCK, FROM_COPY, CLEAN_UP, NEW_NODE };

class Mover {
  StockFlash& _f;
  const StockLayout& _l;
  const Area _stock = { STOCK_FS_ADDR, STOCK_FS_SIZE / BLOCK };
  const Area _ours;
  uint32_t _to = 0, _body_len = 0, _body_crc = 0;   // the copy being written
  uint32_t _last_found = 0;   // page of the last file copied
  Copy _copies[NUM_COPIES];
  Copy* _copy = nullptr;      // the newest whole one
  bool _read_failed = false;
  uint32_t _tries = 0;

  // Flash that can't be read must not look like flash with nothing on it.
  bool rd(uint32_t addr, void* dest, uint32_t len) {
    if (_f.read(addr, dest, len)) return true;
    _read_failed = true;
    return false;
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

  bool identityIn(const Copy& c, uint8_t id[96]) {
    return c.whole && c.r.files > 0 && rd(_l.spare_addr + c.at + BODY + sizeof(FileRecord), id, 96) && _f.identityOk(id);
  }

  // ---- whose settings are they?

  // True only if the board has just come from stock: stock's file system is
  // whole, and nothing of ours has ever been written to our area.
  bool justCameFromStock() {
    return newAreaIsUntouched() && stockMarksWhole();
  }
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

  // ---- the copies in the spare slot

  bool mark(uint32_t offset) {   // clears one word, and checks it
    const uint32_t zero = 0;
    uint8_t w[4];
    return _f.writeSpare(offset, &zero, sizeof(zero)) && rd(_l.spare_addr + offset, w, 4) && u32(w) == 0;
  }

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
    uint8_t h[24];
    uint32_t crc;
    c.tagged = rd(_l.spare_addr + c.at, h, sizeof(h)) && memcmp(h, TAG, sizeof(TAG)) == 0;
    c.started = c.tagged && u32(h + STARTED_AT) != 0xFFFFFFFF;
    c.closed = c.tagged && u32(h + CLOSED_AT) != 0xFFFFFFFF;
    c.whole = c.tagged && rd(_l.spare_addr + c.at + READY_AT, &c.r, sizeof(c.r)) && c.r.mark == READY
           && c.r.check == checkOf(c.r) && c.r.len <= BODY_MAX && bodyCrc(c, c.r.len, crc) && crc == c.r.crc;
    uint8_t id[96];
    c.whole = c.whole && identityIn(c, id);
    wipe(id, sizeof(id));
  }

  void lookAtCopies() {
    _copy = nullptr;
    for (uint32_t i = 0; i < NUM_COPIES; i++) {
      _copies[i].at = COPY_AT[i];
      look(_copies[i]);
      if (_copies[i].whole && (!_copy || _copies[i].r.seq > _copy->r.seq)) _copy = &_copies[i];
    }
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

  // Takes one file of stock's, if a whole one exists: into the copy, or into
  // memory for this run. False only if flash failed.
  //
  // A power cut can leave two versions. SPIFFS uses the first it comes to,
  // searching on from the last file it found and then from the start, so this
  // does the same, with the files in the order the repeater opens them.
  bool takeFile(uint32_t which, bool for_this_run, bool& taken) {
    uint8_t ix[PAGE], id[96];
    const uint32_t from = _last_found;
    taken = false;
    for (int half = 0; half < 2; half++) {
      const uint32_t end = half ? from : _stock.pages();
      if (end == 0) break;
      for (uint32_t page = half ? 0 : from; findFile(_stock, FILES[which], page, ix, end); page++) {
        const uint32_t len = completeLength(_stock, ix);
        if (len == 0) continue;
        if (which == 0) {
          const bool good = len >= sizeof(id) && readPiece(_stock, ix, 0, id, sizeof(id)) && _f.identityOk(id);
          wipe(id, sizeof(id));
          if (!good) continue;
        }
        if (!for_this_run && _body_len + sizeof(FileRecord) + len > BODY_MAX) return true;
        _last_found = page;
        taken = takeData(FILES[which], ix, len, for_this_run);
        return taken;
      }
    }
    return true;
  }

  bool takeData(const char* name, const uint8_t ix[PAGE], uint32_t len, bool for_this_run) {
    uint8_t buf[DATA_LEN];
    FileRecord rec;
    memset(&rec, 0, sizeof(rec));
    strncpy(rec.name, name, NAME_LEN - 1);
    rec.len = len;
    bool ok = for_this_run ? _f.runFile(name) : append(&rec, sizeof(rec));
    for (uint32_t i = 0; ok && i * DATA_LEN < len; i++) {
      const uint32_t left = len - i * DATA_LEN, n = left < DATA_LEN ? left : DATA_LEN;
      ok = readPiece(_stock, ix, i, buf, n) && (for_this_run ? _f.runData(buf, n) : append(buf, n));
    }
    wipe(buf, sizeof(buf));
    return ok;
  }

  // Copies stock's files to the spare slot, beside the newest copy if there is
  // one. Changes nothing else. `closed` makes one that's only kept.
  bool makeCopy(bool closed) {
    // The second try uses the other place, in case the first one is bad.
    Copy& c = _copies[_copy ? _copy == &_copies[0] : _tries % NUM_COPIES];
    Ready r;
    memset(&r, 0, sizeof(r));
    r.seq = _copy ? _copy->r.seq + 1 : 1;
    r.touched = oursWasTouched();
    if (!_f.eraseSpare(c.at, SECTOR) || !_f.writeSpare(c.at, TAG, sizeof(TAG))) return false;
    if (closed && !mark(c.at + CLOSED_AT)) return false;
    _to = c.at + BODY;
    _body_len = _body_crc = _last_found = 0;
    for (uint32_t i = 0; i < NUM_FILES; i++) {
      bool taken;
      if (!takeFile(i, false, taken) || _read_failed) return false;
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
    _copy = &c;
    return true;
  }

  // Calls use(record, address of its data) for each file in the copy. The
  // identity is first in the copy, and last here.
  template <typename F>
  bool eachFile(const Copy& c, F use) {
    for (uint32_t k = 1; k <= c.r.files; k++) {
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
  // Only ever called with a whole copy.
  bool install(Copy& c) {
    if (!c.started && !mark(c.at + STARTED_AT)) return false;
    c.started = true;
    if (!_f.newFormat()) {
      _f.newClose();
      return false;
    }
    _f.onStep(STOCK_STEP_FORMATTED);
    bool first = true;
    const bool ok = eachFile(c, [&](const FileRecord& rec, uint32_t at) {
      if (!_f.newWrite(rec.name, at, rec.len) || !_f.newMatches(rec.name, at, rec.len)) return false;
      if (first) _f.onStep(STOCK_STEP_FIRST_FILE);
      first = false;
      return true;
    });
    _f.newClose();
    if (ok) _f.onStep(STOCK_STEP_ALL_FILES);
    return ok && installed(c);
  }

  // Is the copy's identity in our area? It's written last, so then the rest is
  // there too. Read straight from flash, not through SPIFFS and its cache.
  bool installed(const Copy& c) {
    uint8_t id[96];
    const bool yes = identityIn(c, id) && hasIdentity(_ours, id);
    wipe(id, sizeof(id));
    return yes;
  }

  // Everything below erases or retires old data. It runs only when our area
  // has a whole identity.

  void eraseSectors(uint32_t from, uint32_t len) {
    for (uint32_t at = from; at < from + len; at += SECTOR) _f.eraseSpare(at, SECTOR);
  }

  // `ours` is the identity in our area.
  void cleanUp(const uint8_t ours[96]) {
    uint8_t id[96];
    for (Copy& c : _copies) {
      if (!c.tagged) continue;
      const bool other = c.whole && identityIn(c, id) && memcmp(id, ours, sizeof(id)) != 0;
      if (!c.closed) c.closed = mark(c.at + CLOSED_AT);
      if (other) continue;   // the only copy of another identity: keep it, closed
      eraseSectors(c.at + BODY, BODY_MAX);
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
    bool tagged = false;
    for (const Copy& c : _copies) tagged = tagged || c.tagged;
    if (!tagged && !magicOk(_stock, 0)) return NOTHING_TO_DO;   // nearly every board ends here

    if (_copy) {
      if (installed(*_copy)) return CLEAN_UP;
      if (hasIdentity(_ours)) return LEAVE_ALONE;   // a build without this code has run since
      if (!_copy->closed) {
        // A build without this code has saved settings since, but no identity.
        if (!oursWasTouched() && !newAreaIsUntouched()) return LEAVE_ALONE;
        return stockIsNewer() ? FROM_STOCK : FROM_COPY;
      }
    }
    if (tagged && hasIdentity(_ours)) return LEAVE_ALONE;   // only remains of a copy
    if (!magicOk(_stock, 0)) return NOTHING_TO_DO;
    if (!justCameFromStock()) return LEAVE_ALONE;
    return hasIdentity(_stock) ? FROM_STOCK : NEW_NODE;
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
    uint8_t id[96], id2[96];
    bool newer = identityIn(*_copy, id) && !hasIdentity(_stock, id);
    if (!newer && (!_l.overlaps() || !_copy->started)) {
      // Stock's files are as stock left them, and may have newer settings than
      // the copy. But a new copy mustn't replace one of another identity.
      const Copy& other = _copies[_copy == &_copies[0]];
      newer = !identityIn(other, id2) || memcmp(id, id2, sizeof(id)) == 0;
      wipe(id2, sizeof(id2));
    }
    // Otherwise our formatting may have taken some of stock's files, and only a
    // different identity shows that stock has run since.
    wipe(id, sizeof(id));
    return newer;
  }

  // False if the repeater mustn't write to our area yet.
  bool leaveAlone() {
    if (!_l.overlaps() && !_copies[0].tagged && !_copies[1].tagged) return true;
    uint8_t ours[96];
    uint32_t page = 0;
    bool ok = true;
    if (findIdentity(_ours, page, ours)) {
      cleanUp(ours);
      retireStock(false);
    } else if (_l.overlaps() && stockMarksThere()) {
      // Settings of ours without an identity. The repeater will make a new one,
      // and writing it could destroy stock's. So keep a copy first, closed.
      if (hasIdentity(_stock)) {
        ok = makeCopy(true);
        if (!ok) { _tries++; ok = makeCopy(true); }
      }
      ok = ok && !_read_failed;
      if (ok) retireStock(false);
    }
    wipe(ours, sizeof(ours));
    return ok;
  }

  // The move isn't finished. Nothing is lost: hand over the old files to run on.
  StockResult postpone(Plan plan) {
    if (plan == FROM_COPY) {
      eachFile(*_copy, [&](const FileRecord& rec, uint32_t at) {
        uint8_t buf[PAGE];
        bool ok = _f.runFile(rec.name);
        for (uint32_t i = 0; ok && i < rec.len; i += sizeof(buf)) {
          const uint32_t n = rec.len - i < sizeof(buf) ? rec.len - i : sizeof(buf);
          ok = rd(at + i, buf, n) && _f.runData(buf, n);
        }
        wipe(buf, sizeof(buf));
        if (!ok) _f.runDrop();
        return true;   // the other files may be all right
      });
    }
    if (plan == FROM_STOCK) {
      _last_found = 0;
      bool taken;
      for (uint32_t i = 0; i < NUM_FILES; i++) {
        if (!takeFile(i, true, taken)) _f.runDrop();
      }
    }
    return STOCK_POSTPONED;
  }

public:
  Mover(StockFlash& f, const StockLayout& l) : _f(f), _l(l), _ours{ l.new_addr, l.new_size / BLOCK } { }

  StockResult run(StockMode mode) {
    Plan plan = decide();
    if (_read_failed) return postpone(plan);
    if (plan == NOTHING_TO_DO) return STOCK_NONE;
    if (mode == STOCK_READ_ONLY) return plan == CLEAN_UP || hasIdentity(_ours) ? STOCK_LEFT_ALONE : postpone(plan);
    if (plan == LEAVE_ALONE) return leaveAlone() ? STOCK_LEFT_ALONE : postpone(plan);

    if (plan != CLEAN_UP) _f.onStep(STOCK_STEP_BEGIN);
    if (plan == NEW_NODE) {   // stock's identity is damaged, so there's none to lose
      _f.newFormat();
      _f.newClose();
      retireStock(false);
      return STOCK_NO_IDENTITY;
    }
    for (_tries = 0; plan != CLEAN_UP && _tries < TRIES_PER_START; _tries++) {
      if (plan == FROM_STOCK && makeCopy(false)) {
        plan = FROM_COPY;
        _f.onStep(STOCK_STEP_COPIED);
      }
      if (plan == FROM_COPY && install(*_copy)) plan = CLEAN_UP;
    }
    uint8_t ours[96];
    uint32_t page = 0;
    if (plan != CLEAN_UP || !findIdentity(_ours, page, ours)) return postpone(plan);

    // Stock's area may have another identity, if stock was used half-way.
    retireStock(!hasIdentity(_stock, nullptr, ours));
    _f.onStep(STOCK_STEP_STOCK_ERASED);
    cleanUp(ours);
    wipe(ours, sizeof(ours));
    return STOCK_MOVED;
  }
};

}  // namespace

StockResult moveStockSettings(StockFlash& flash, const StockLayout& layout, StockMode mode) {
  return Mover(flash, layout).run(mode);
}

#endif
