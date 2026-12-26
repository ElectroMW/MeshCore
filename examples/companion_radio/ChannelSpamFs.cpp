// ChannelSpam's files on a companion: its settings, and the scorer's memory of
// names and convicted lines (the same formats the repeaters save), so a reboot
// does not start the warm-up again. Everything here runs from MyMesh::loop() or
// begin(), never inside a command handler.
//
// Where: the companion's second filesystem when it has one (ExtraFS, QSPI),
// which has room to spare; else its only one. On an nRF52 whose small internal
// filesystem also holds the contacts, the 8 KB name memory is saved only while
// a quarter of the filesystem would stay free after it, so it can never crowd
// out contacts, channels or prefs. Without a saved memory the filter still
// works; it just warms up again after a reboot.

#include <Arduino.h>
#include "MyMesh.h"
#include "../simple_repeater/PersistUtil.h"
#include "../simple_repeater/FsSpace.h"

#define CSPAM_CFG_FILE   "/cspam_cfg"
#define CSPAM_NAMES_FILE "/spam_names"
#define CSPAM_LINES_FILE "/spam_lines"
#define CSPAM_SAVE_FIRST_S  3600UL           // first memory save after switching on, and the retry
#define CSPAM_SAVE_EVERY_S  (6UL * 3600UL)   // then every six hours while it is learning

static uint16_t cspamCrc(uint16_t crc, const uint8_t* d, size_t n) {
  for (size_t i = 0; i < n; i++) {
    crc ^= (uint16_t)d[i] << 8;
    for (uint8_t b = 0; b < 8; b++) crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
  }
  return crc;
}

struct CspamCtx { SpamScorer* s; uint32_t now_s; };

// ---------------------------------------------------------------- settings (staged save, 3 bytes)

static bool cspamCfgWrite(File& f, void* ctx) {
  return f.write((const uint8_t*)ctx, CSPAM_CFG_BYTES) == CSPAM_CFG_BYTES;
}
static bool cspamCfgValid(File& f, void* ctx) {
  (void)ctx;
  uint8_t b[CSPAM_CFG_BYTES];
  return f.read(b, CSPAM_CFG_BYTES) == CSPAM_CFG_BYTES && ChannelSpam::cfgValid(b, CSPAM_CFG_BYTES);
}

// ---------------------------------------------------------------- name memory: header, generations, CRC

static bool cspamNamesWrite(File& f, void* ctx) {
  CspamCtx* c = (CspamCtx*)ctx;
  uint8_t hdr[SPAM_NAMES_HDR];
  c->s->namesHeader(c->now_s, hdr);
  const uint8_t* d = c->s->namesData();
  if (!d) return false;
  const uint16_t crc = cspamCrc(cspamCrc(0xFFFF, hdr, SPAM_NAMES_HDR), d, SPAM_NAMES_BYTES);
  const uint8_t cc[2] = { (uint8_t)(crc >> 8), (uint8_t)crc };
  return f.write(hdr, SPAM_NAMES_HDR) == SPAM_NAMES_HDR && f.write(d, SPAM_NAMES_BYTES) == SPAM_NAMES_BYTES
         && f.write(cc, 2) == 2;
}

// Streamed through a small buffer: no 8 KB stack copy.
static bool cspamNamesCheck(File& f, uint8_t* into) {
  uint8_t hdr[SPAM_NAMES_HDR];
  if (f.read(hdr, SPAM_NAMES_HDR) != SPAM_NAMES_HDR || !SpamScorer::namesHeaderValid(hdr)) return false;
  uint16_t crc = cspamCrc(0xFFFF, hdr, SPAM_NAMES_HDR);
  uint8_t buf[64];
  for (size_t off = 0; off < SPAM_NAMES_BYTES; off += sizeof(buf)) {
    if (f.read(buf, sizeof(buf)) != (int)sizeof(buf)) return false;
    crc = cspamCrc(crc, buf, sizeof(buf));
    if (into) memcpy(into + off, buf, sizeof(buf));
  }
  uint8_t cc[2];
  return f.read(cc, 2) == 2 && crc == (uint16_t)(cc[0] << 8 | cc[1]);
}
static bool cspamNamesValid(File& f, void* ctx) {
  (void)ctx;
  return cspamNamesCheck(f, NULL);
}

// ---------------------------------------------------------------- convicted lines

static bool cspamLinesWrite(File& f, void* ctx) {
  CspamCtx* c = (CspamCtx*)ctx;
  if (!c->s->hasState()) return false;
  uint8_t hdr[2], rec[8];
  c->s->convHeader(hdr);
  uint16_t crc = cspamCrc(0xFFFF, hdr, 2);
  if (f.write(hdr, 2) != 2) return false;
  for (int k = 0; k < SPAM_CONV_MAX; k++) {
    c->s->convRecord(c->now_s, k, rec);
    crc = cspamCrc(crc, rec, 8);
    if (f.write(rec, 8) != 8) return false;
  }
  const uint8_t cc[2] = { (uint8_t)(crc >> 8), (uint8_t)crc };
  return f.write(cc, 2) == 2;
}
static bool cspamLinesValid(File& f, void* ctx) {
  (void)ctx;
  uint8_t hdr[2], rec[8], cc[2];
  if (f.read(hdr, 2) != 2 || !SpamScorer::convHeaderValid(hdr)) return false;
  uint16_t crc = cspamCrc(0xFFFF, hdr, 2);
  for (int k = 0; k < SPAM_CONV_MAX; k++) {
    if (f.read(rec, 8) != 8) return false;
    crc = cspamCrc(crc, rec, 8);
  }
  return f.read(cc, 2) == 2 && crc == (uint16_t)(cc[0] << 8 | cc[1]);
}

// ---------------------------------------------------------------- single-copy save

#if defined(NRF52_PLATFORM)
static int cspamCountBlock(void* ctx, lfs_block_t) {
  (*(uint32_t*)ctx)++;
  return 0;
}
#endif

// Room for `bytes` in one copy (the old copy is reused), leaving a quarter of
// the filesystem free afterwards when it is the one that holds the contacts.
static bool cspamFits(FILESYSTEM* fs, const char* name, uint32_t bytes, bool shared) {
#if defined(NRF52_PLATFORM)
  uint32_t used = 0;
  fs->_lockFS();
  lfs_t* lfs = fs->_getFS();
  const uint32_t total = lfs->cfg->block_count;
  const int err = lfs_traverse(lfs, cspamCountBlock, &used);
  fs->_unlockFS();
  if (err != 0 || used > total) return false;   // unknown: a file we can live without is not risked
  uint32_t own = 0;
  if (fs->exists(name)) {
    File f = fsOpenRead(fs, name);
    if (f) { own = fsSpaceBlocksFor(f.size()); f.close(); }
  }
  const uint32_t need = fsSpaceBlocksFor(bytes) + FS_SPACE_MARGIN_BLOCKS + (shared ? total / 4 : 0);
  return total - used + own >= need;
#else
  (void)fs; (void)name; (void)bytes; (void)shared;
  return true;   // ESP32 and RP2040 filesystems have megabytes
#endif
}

static bool cspamSaveSingle(FILESYSTEM* fs, const char* name, PersistWriteFn w, void* ctx, PersistValidateFn v) {
  if (fs->exists(name)) fs->remove(name);   // free its blocks before the new copy needs them
  File f = fsOpenWrite(fs, name);
  if (!f) return false;
  bool ok = w(f, ctx);
  f.flush();
  f.close();
  if (ok) {
    File check = fsOpenRead(fs, name);
    ok = check && v(check, NULL);
    if (check) check.close();
  }
  if (!ok) fs->remove(name);   // never leave a partial file holding the space
  return ok;
}

// ---------------------------------------------------------------- MyMesh glue

FILESYSTEM* MyMesh::spamFs() const {
  FILESYSTEM* extra = _store->getSecondaryFS();
  return extra ? extra : _store->getPrimaryFS();
}

void MyMesh::spamBegin() {
  FILESYSTEM* fs = _store->getPrimaryFS();
  char path[64];
  if (chooseConfigToLoad(fs, CSPAM_CFG_FILE, cspamCfgValid, NULL, path, sizeof(path)) != PERSIST_LOAD_NONE) {
    File f = fsOpenRead(fs, path);
    if (f) {
      uint8_t b[CSPAM_CFG_BYTES];
      if (f.read(b, CSPAM_CFG_BYTES) == CSPAM_CFG_BYTES && ChannelSpam::cfgValid(b, CSPAM_CFG_BYTES)) spam.loadCfg(b);
      f.close();
    }
  }
  spam_save_at_s = spam.nowS(millis()) + CSPAM_SAVE_FIRST_S;
}

// Once per allocation of the scorer's memory: bring back the saved names and lines.
void MyMesh::spamRestore() {
  SpamScorer& s = spam.spamScorer();
  if (!s.takeRestore()) return;
  FILESYSTEM* fs = spamFs();
  const uint32_t now_s = spam.nowS(millis());
  spam_save_at_s = now_s + CSPAM_SAVE_FIRST_S;
  spam_save_mark = s.getScored();
  if (fs->exists(CSPAM_NAMES_FILE)) {
    uint8_t hdr[SPAM_NAMES_HDR];
    File f = fsOpenRead(fs, CSPAM_NAMES_FILE);
    bool ok = f && f.read(hdr, SPAM_NAMES_HDR) == SPAM_NAMES_HDR;
    if (f) f.close();
    f = fsOpenRead(fs, CSPAM_NAMES_FILE);   // checked as it loads (no seek on every filesystem)
    ok = ok && f && cspamNamesCheck(f, s.namesBuffer());
    if (f) f.close();
    if (ok) s.namesRestored(now_s, hdr);
    else {
      const uint8_t bad[SPAM_NAMES_HDR] = { 0 };
      s.namesRestored(now_s, bad);   // a bad copy: start clean, warming up
    }
  }
  if (fs->exists(CSPAM_LINES_FILE)) {
    File f = fsOpenRead(fs, CSPAM_LINES_FILE);
    const bool ok = f && cspamLinesValid(f, NULL);
    if (f) f.close();
    if (ok && (f = fsOpenRead(fs, CSPAM_LINES_FILE))) {
      uint8_t hdr[2], rec[8];
      if (f.read(hdr, 2) == 2) {
        for (int k = 0; k < SPAM_CONV_MAX && f.read(rec, 8) == 8; k++) s.convSet(now_s, k, rec);
      }
      f.close();
    }
  }
}

bool MyMesh::spamSaveMemory() {
  SpamScorer& s = spam.spamScorer();
  if (!s.hasState()) return false;
  FILESYSTEM* fs = spamFs();
  const bool shared = _store->getSecondaryFS() == NULL;
  CspamCtx c = { &s, spam.nowS(millis()) };
  bool ok = true;
  if (cspamFits(fs, CSPAM_LINES_FILE, SPAM_CONV_BYTES + 2, shared))
    ok = cspamSaveSingle(fs, CSPAM_LINES_FILE, cspamLinesWrite, &c, cspamLinesValid);
  else ok = false;
  if (cspamFits(fs, CSPAM_NAMES_FILE, SPAM_NAMES_HDR + SPAM_NAMES_BYTES + 2, shared))
    ok = cspamSaveSingle(fs, CSPAM_NAMES_FILE, cspamNamesWrite, &c, cspamNamesValid) && ok;
  else ok = false;
  return ok;
}

// From loop(): the settings when a command changed them, the memory on its schedule.
void MyMesh::spamService() {
  spamRestore();   // the scorer was just switched on: its memory is allocated only then
  const uint32_t now_s = spam.nowS(millis());
  if (spam_off_pending) {   // keep what it learned for next time, then free it
    spam_off_pending = false;
    if (spam.spamScorer().hasState() && spam.spamScorer().getScored() != spam_save_mark) spamSaveMemory();
    spam.setMode(CSPAM_OFF);
  }
  if (spam_cfg_dirty && now_s >= spam_cfg_retry_s) {
    uint8_t b[CSPAM_CFG_BYTES];
    spam.cfgBytes(b);
    FILESYSTEM* fs = _store->getPrimaryFS();
    if (saveStaged(fs, CSPAM_CFG_FILE, cspamCfgWrite, b, cspamCfgValid, NULL, cspamCfgValid, NULL)) spam_cfg_dirty = false;
    else spam_cfg_retry_s = now_s + 60;   // a full or failing disk is not hammered every pass
  }
  if (!spam.spamScorer().hasState()) return;
  if (now_s < spam_save_at_s) return;
  const uint32_t scored = spam.spamScorer().getScored();
  if (scored == spam_save_mark) {   // nothing new learned since the last save
    spam_save_at_s = now_s + CSPAM_SAVE_EVERY_S;
    return;
  }
  if (spamSaveMemory()) {
    spam_save_mark = scored;
    spam_save_at_s = now_s + CSPAM_SAVE_EVERY_S;
  } else {
    spam_save_at_s = now_s + CSPAM_SAVE_FIRST_S;   // full or failing: try again in an hour, not every pass
  }
}
