// ChannelSpamService.cpp: ChannelSpam's files on a companion. They hold its
// settings, and the scorer's memory of names and convicted lines, so a reboot
// does not start the warm-up again.
//
// Where: the companion's second filesystem when it has one (ExtraFS, QSPI),
// which has room to spare; else its only one. On an nRF52 whose small internal
// filesystem also holds the contacts, the 8 KB name memory is saved only while
// a quarter of the filesystem would stay free after it, so it can never crowd
// out contacts, channels or prefs. Without a saved memory the filter still
// works; it just warms up again after a reboot.

#include "ChannelSpamService.h"
#ifdef WITH_CHANNEL_SPAM
#include "../simple_repeater/PersistUtil.h"

#define CSPAM_CFG_FILE   "/cspam_cfg"
#define CSPAM_NAMES_FILE "/spam_names"
#define CSPAM_LINES_FILE "/spam_lines"
#define CSPAM_CFG_WAIT_MAX_S 3600UL   // a save that keeps failing is tried after 1 minute, then 2, 4, up to this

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
  const uint16_t crc = crc16_ccitt_update(crc16_ccitt_update(0xFFFF, hdr, SPAM_NAMES_HDR), d, SPAM_NAMES_BYTES);
  const uint8_t cc[2] = { (uint8_t)(crc >> 8), (uint8_t)crc };
  return f.write(hdr, SPAM_NAMES_HDR) == SPAM_NAMES_HDR && f.write(d, SPAM_NAMES_BYTES) == SPAM_NAMES_BYTES
         && f.write(cc, 2) == 2;
}

// Streamed through a small buffer: no 8 KB stack copy.
static bool cspamNamesCheck(File& f, uint8_t* into) {
  uint8_t hdr[SPAM_NAMES_HDR];
  if (f.read(hdr, SPAM_NAMES_HDR) != SPAM_NAMES_HDR || !SpamScorer::namesHeaderValid(hdr)) return false;
  uint16_t crc = crc16_ccitt_update(0xFFFF, hdr, SPAM_NAMES_HDR);
  uint8_t buf[64];
  for (size_t off = 0; off < SPAM_NAMES_BYTES; off += sizeof(buf)) {
    if (f.read(buf, sizeof(buf)) != (int)sizeof(buf)) return false;
    crc = crc16_ccitt_update(crc, buf, sizeof(buf));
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
  uint16_t crc = crc16_ccitt_update(0xFFFF, hdr, 2);
  if (f.write(hdr, 2) != 2) return false;
  for (int k = 0; k < SPAM_CONV_MAX; k++) {
    c->s->convRecord(c->now_s, k, rec);
    crc = crc16_ccitt_update(crc, rec, 8);
    if (f.write(rec, 8) != 8) return false;
  }
  const uint8_t cc[2] = { (uint8_t)(crc >> 8), (uint8_t)crc };
  return f.write(cc, 2) == 2;
}
static bool cspamLinesValid(File& f, void* ctx) {
  (void)ctx;
  uint8_t hdr[2], rec[8], cc[2];
  if (f.read(hdr, 2) != 2 || !SpamScorer::convHeaderValid(hdr)) return false;
  uint16_t crc = crc16_ccitt_update(0xFFFF, hdr, 2);
  for (int k = 0; k < SPAM_CONV_MAX; k++) {
    if (f.read(rec, 8) != 8) return false;
    crc = crc16_ccitt_update(crc, rec, 8);
  }
  return f.read(cc, 2) == 2 && crc == (uint16_t)(cc[0] << 8 | cc[1]);
}

// ---------------------------------------------------------------- single-copy save

#if defined(NRF52_PLATFORM)
// LittleFS v1 with 128-byte blocks holds about 118 bytes of a file in each.
static uint32_t cspamBlocks(uint32_t bytes) { return (bytes + 117) / 118; }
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
    if (f) { own = cspamBlocks(f.size()); f.close(); }
  }
  const uint32_t need = cspamBlocks(bytes) + 3 + (shared ? total / 4 : 0);
  return total - used + own >= need;
#elif defined(STM32_PLATFORM)
  return false;   // a very small filesystem
#else
  return true;    // ESP32 and RP2040 filesystems have far more than this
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

// ---------------------------------------------------------------- the service

void ChannelSpamService::begin(FILESYSTEM* fs, FILESYSTEM* extra, uint32_t now_ms) {
  _fs = fs;
  _extra = extra;
  char path[64];
  if (chooseConfigToLoad(fs, CSPAM_CFG_FILE, cspamCfgValid, NULL, path, sizeof(path)) != PERSIST_LOAD_NONE) {
    File f = fsOpenRead(fs, path);
    uint8_t b[CSPAM_CFG_BYTES];
    if (f && f.read(b, CSPAM_CFG_BYTES) == CSPAM_CFG_BYTES && ChannelSpam::cfgValid(b, CSPAM_CFG_BYTES)) spam.loadCfg(b);
    if (f) f.close();
  }
  spam.cfgBytes(_saved);
}

// Once per allocation of the scorer's memory: bring back the saved names and lines.
void ChannelSpamService::restore(uint32_t now_s) {
  SpamScorer& s = spam.spamScorer();
  if (!s.takeRestore()) return;
  FILESYSTEM* fs = _extra ? _extra : _fs;
  _memory_at_s = now_s + CSPAM_SAVE_FIRST_S;
  _memory_mark = s.getScored();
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

bool ChannelSpamService::saveMemory(uint32_t now_s) {
  SpamScorer& s = spam.spamScorer();
  if (!s.hasState()) return false;
  FILESYSTEM* fs = _extra ? _extra : _fs;
  const bool shared = _extra == NULL;
  CspamCtx c = { &s, now_s };
  bool ok = true;
  if (cspamFits(fs, CSPAM_LINES_FILE, SPAM_CONV_BYTES + 2, shared))
    ok = cspamSaveSingle(fs, CSPAM_LINES_FILE, cspamLinesWrite, &c, cspamLinesValid);
  else ok = false;
  if (cspamFits(fs, CSPAM_NAMES_FILE, SPAM_NAMES_HDR + SPAM_NAMES_BYTES + 2, shared))
    ok = cspamSaveSingle(fs, CSPAM_NAMES_FILE, cspamNamesWrite, &c, cspamNamesValid) && ok;
  else ok = false;
  return ok;
}

void ChannelSpamService::service(uint32_t now_ms) {
  const uint32_t now_s = spam.nowS(now_ms);
  SpamScorer& s = spam.spamScorer();
  restore(now_s);   // the scorer was just switched on: its memory is allocated only then
  if (_off_pending) {   // keep what it learned for next time, then free it
    _off_pending = false;
    if (s.hasState() && s.getScored() != _memory_mark) saveMemory(now_s);
    spam.setMode(CSPAM_OFF);
  }

  uint8_t b[CSPAM_CFG_BYTES];
  spam.cfgBytes(b);
  if (memcmp(b, _saved, sizeof(b)) == 0) {
    _cfg_wait_s = 0;
  } else if (_cfg_wait_s == 0 || now_s >= _cfg_try_s) {
    if (saveStaged(_fs, CSPAM_CFG_FILE, cspamCfgWrite, b, cspamCfgValid, NULL, cspamCfgValid, NULL)) {
      memcpy(_saved, b, sizeof(b));
      _cfg_wait_s = 0;
    } else {
      _cfg_wait_s = _cfg_wait_s == 0 ? 60 : (_cfg_wait_s * 2 < CSPAM_CFG_WAIT_MAX_S ? _cfg_wait_s * 2 : CSPAM_CFG_WAIT_MAX_S);
      _cfg_try_s = now_s + _cfg_wait_s;
    }
  }

  if (!s.hasState() || now_s < _memory_at_s) return;
  _memory_at_s = now_s + CSPAM_SAVE_EVERY_S;   // after a failure too: a full disk isn't written to for nothing
  const uint32_t scored = s.getScored();
  if (scored != _memory_mark && saveMemory(now_s)) _memory_mark = scored;
}

void ChannelSpamService::command(const char* sub, char* reply, uint32_t now_ms) {
  if (*sub == 0) {
    spam.formatStatus(reply, CSPAM_REPLY_MAX, now_ms);
  } else if (strcmp(sub, "off") == 0) {
    if (spam.getMode() != CSPAM_OFF) _off_pending = true;
    strcpy(reply, "OK - spam off");
  } else if (strcmp(sub, "mark") == 0 || strcmp(sub, "hide") == 0) {
    _off_pending = false;
    spam.setMode(sub[0] == 'm' ? CSPAM_MARK : CSPAM_HIDE);
    if (spam.spamScorer().hasState()) {
      snprintf(reply, CSPAM_REPLY_MAX, "OK - spam %s", sub);
    } else {
      spam.setMode(CSPAM_OFF);
      strcpy(reply, "Err - not enough free memory, spam off");
    }
  } else if (strcmp(sub, "last") == 0 || strncmp(sub, "last ", 5) == 0) {
    spam.formatLast(reply, CSPAM_REPLY_MAX, now_ms, sub[4] ? atoi(sub + 5) : 0);
  } else if (strncmp(sub, "threshold ", 10) == 0) {
    const int t = atoi(sub + 10);
    if (t < 1 || t > 100) {
      strcpy(reply, "Err - threshold is 1..100");
    } else {
      spam.setThreshold((uint8_t)t);
      snprintf(reply, CSPAM_REPLY_MAX, "OK - spam threshold %d", t);
    }
  } else if (strcmp(sub, "reset") == 0) {
    spam.resetCounters();
    strcpy(reply, "OK - spam counters and hidden list cleared");
  } else {
    strcpy(reply, "Err - usage: spam [off|mark|hide|last [N]|threshold N|reset]");
  }
}

#endif
