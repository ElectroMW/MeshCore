// FilterMemory.cpp: what the spam scorer and the flow guard have learned, kept
// across restarts. Three files, each expendable: without one, that part warms
// up again. The settings themselves are in the shared settings file.

#include "PacketFilter.h"
#include "LearnedFiles.h"
#include "CpuProfile.h"

// ---------------------------------------------------------------- spam name memory
// Header (SPAM_NAMES_HDR), the two Bloom generations, CRC-16 over header and
// generations, so a damaged header cannot pass on its range checks alone.

static uint16_t spamNamesCrc(uint16_t crc, const uint8_t* d, size_t n) {
  for (size_t i = 0; i < n; i++) {
    crc ^= (uint16_t)d[i] << 8;
    for (uint8_t b = 0; b < 8; b++) crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
  }
  return crc;
}

static bool spamNamesWrite(File& f, void* ctx) {
  FilterRules& filter = *(FilterRules*)ctx;
  uint8_t hdr[SPAM_NAMES_HDR];
  filter.spamScorer().namesHeader(filter.uptimeSeconds(), hdr);
  const uint8_t* d = filter.spamScorer().namesData();
  if (!d) return false;   // the scorer has no memory to save
  const uint16_t crc = spamNamesCrc(spamNamesCrc(0xFFFF, hdr, SPAM_NAMES_HDR), d, SPAM_NAMES_BYTES);
  const uint8_t c[2] = { (uint8_t)(crc >> 8), (uint8_t)crc };
  return f.write(hdr, SPAM_NAMES_HDR) == SPAM_NAMES_HDR && f.write(d, SPAM_NAMES_BYTES) == SPAM_NAMES_BYTES
         && f.write(c, 2) == 2;
}

// Stream the file through a small buffer: no 8 KB stack copy.
static bool spamNamesCheck(File& f, uint8_t* into) {
  uint8_t hdr[SPAM_NAMES_HDR];
  if (f.read(hdr, SPAM_NAMES_HDR) != SPAM_NAMES_HDR || !SpamScorer::namesHeaderValid(hdr)) return false;
  uint16_t crc = spamNamesCrc(0xFFFF, hdr, SPAM_NAMES_HDR);
  uint8_t buf[64];
  for (size_t off = 0; off < SPAM_NAMES_BYTES; off += sizeof(buf)) {
    if (f.read(buf, sizeof(buf)) != (int)sizeof(buf)) return false;
    crc = spamNamesCrc(crc, buf, sizeof(buf));
    if (into) memcpy(into + off, buf, sizeof(buf));
  }
  uint8_t c[2];
  if (f.read(c, 2) != 2) return false;
  return crc == (uint16_t)(c[0] << 8 | c[1]);
}

static bool spamNamesValidate(File& f, void* ctx) {
  (void)ctx;
  return spamNamesCheck(f, NULL);
}

// Once per allocation of the scorer's memory (boot with the scorer on, or the
// operator switching it on): bring back the saved names and convicted lines.
void FilterRules::loadSpamState(FILESYSTEM* fs) {
  if (!spam.takeRestore()) return;
  loadSpamNames(fs);
  loadSpamLines(fs);
}

void FilterRules::loadSpamNames(FILESYSTEM* fs) {
  // The hour before the first save is once per start. A spam lease that lapses
  // and comes back would otherwise have the file written every time.
  spam_on_s = uptimeSeconds();
  if (!spam_names_timed) {
    spam_names_timed = true;
    spam_names_saved_s = spam_on_s;
  }
  char path[64];
  PersistLoadSource src = chooseConfigToLoad(fs, SPAM_NAMES_FILE, spamNamesValidate, NULL, path, sizeof(path));
  if (src == PERSIST_LOAD_NONE) return;   // first boot: the scorer warms up before dropping
  File file = fsOpenRead(fs, path);
  if (!file) return;
  uint8_t hdr[SPAM_NAMES_HDR];
  bool ok = file.read(hdr, SPAM_NAMES_HDR) == SPAM_NAMES_HDR;
  file.close();
  file = fsOpenRead(fs, path);
  if (!file) return;
  ok = ok && spamNamesCheck(file, spam.namesBuffer());
  file.close();
  if (ok) spam.namesRestored(uptimeSeconds(), hdr);
  else {
    const uint8_t bad[SPAM_NAMES_HDR] = { 0 };
    spam.namesRestored(uptimeSeconds(), bad);   // bad copy: start clean
  }
}

// Save a file the node can live without as ONE copy: no scratch file and no
// backup. The name memory is 8 KB and the nRF52 filesystem 28 KB, so the three
// copies a staged save holds at its peak do not fit, and from then on neither
// does anything else. The price is a power cut during the write: the file fails
// its CRC at the next boot and the scorer warms up again (flags, no drops).
// Scratch and backup copies left by older firmware are removed first.
// in_place: the file's fixed size when it is small enough to be rewritten over
// itself (fsOpenRewrite), 0 to remove it first.
static bool saveSingle(FILESYSTEM* fs, const char* name, PersistWriteFn writeFn, void* ctx, PersistValidateFn validateFn,
                       size_t in_place = 0) {
  char other[64];
  persistPath(other, sizeof(other), name, PERSIST_TMP_SUFFIX);
  if (fs->exists(other)) fs->remove(other);
  persistPath(other, sizeof(other), name, PERSIST_BAK_SUFFIX);
  if (fs->exists(other)) fs->remove(other);
  if (!in_place && fs->exists(name)) fs->remove(name);   // free its blocks before the new copy needs them
  File f = in_place ? fsOpenRewrite(fs, name, in_place) : fsOpenWrite(fs, name);
  if (!f) return false;
  bool ok = writeFn(f, ctx);
  f.flush();
  f.close();
  if (ok) {
    File check = fsOpenRead(fs, name);
    ok = check && validateFn(check, NULL);
    if (check) check.close();
  }
  if (!ok) fs->remove(name);   // never leave a partial file holding the space
  return ok;
}

bool FilterRules::saveSpamNames(FILESYSTEM* fs) {
  if (!spam.hasState()) return false;   // switched off: the saved copy stays as it is
  // A write that runs out of space part way costs erases for nothing and can
  // leave LittleFS refusing new files until the next boot: ask first.
  if (fits_fn && !fits_fn(fits_ctx, SPAM_NAMES_FILE, SPAM_NAMES_HDR + SPAM_NAMES_BYTES + 2)) return false;
  return saveSingle(fs, SPAM_NAMES_FILE, spamNamesWrite, this, spamNamesValidate);
}

// Convicted-line file: 2-byte header (version, next slot), SPAM_CONV_MAX records
// of {fingerprint u32, seconds left u24, copies seen u8}, CRC-16 over all of it. Its own file so
// the name memory's format (and its warm-up) is untouched.
static bool spamLinesWrite(File& f, void* ctx) {
  FilterRules& filter = *(FilterRules*)ctx;
  SpamScorer& s = filter.spamScorer();
  if (!s.hasState()) return false;   // switched off: the saved lines stay as they are
  const uint32_t now_s = filter.uptimeSeconds();
  uint8_t hdr[2], rec[8];
  s.convHeader(hdr);
  uint16_t crc = spamNamesCrc(0xFFFF, hdr, 2);
  if (f.write(hdr, 2) != 2) return false;
  for (int k = 0; k < SPAM_CONV_MAX; k++) {
    s.convRecord(now_s, k, rec);
    crc = spamNamesCrc(crc, rec, 8);
    if (f.write(rec, 8) != 8) return false;
  }
  const uint8_t c[2] = { (uint8_t)(crc >> 8), (uint8_t)crc };
  return f.write(c, 2) == 2;
}

static bool spamLinesCheck(File& f) {
  uint8_t hdr[2], rec[8], c[2];
  if (f.read(hdr, 2) != 2 || !SpamScorer::convHeaderValid(hdr)) return false;
  uint16_t crc = spamNamesCrc(0xFFFF, hdr, 2);
  for (int k = 0; k < SPAM_CONV_MAX; k++) {
    if (f.read(rec, 8) != 8) return false;
    crc = spamNamesCrc(crc, rec, 8);
  }
  return f.read(c, 2) == 2 && crc == (uint16_t)(c[0] << 8 | c[1]);
}

static bool spamLinesValidate(File& f, void* ctx) {
  (void)ctx;
  return spamLinesCheck(f);
}

void FilterRules::loadSpamLines(FILESYSTEM* fs) {
  char path[64];
  if (chooseConfigToLoad(fs, SPAM_LINES_FILE, spamLinesValidate, NULL, path, sizeof(path)) == PERSIST_LOAD_NONE) return;
  File file = fsOpenRead(fs, path);
  if (!file) return;
  const bool ok = spamLinesCheck(file);
  file.close();
  if (!ok) return;   // a bad copy: start with no convicted lines
  file = fsOpenRead(fs, path);   // checked: now load it (no seek on every filesystem)
  if (!file) return;
  const uint32_t now_s = uptimeSeconds();
  uint8_t hdr[2], rec[8];
  if (file.read(hdr, 2) == 2) {
    for (int k = 0; k < SPAM_CONV_MAX && file.read(rec, 8) == 8; k++) spam.convSet(now_s, k, rec);
  }
  file.close();
}

bool FilterRules::saveSpamLines(FILESYSTEM* fs) {
  if (!spam.hasState()) return false;
  return saveSingle(fs, SPAM_LINES_FILE, spamLinesWrite, this, spamLinesValidate, SPAM_CONV_BYTES + 2);
}

// ---------------------------------------------------------------- flow guard baselines
// FlowGuard::stateEncode() bytes, then a CRC-16 over them.

void FilterRules::loadFlowState(FILESYSTEM* fs) {
  File file = fsOpenRead(fs, FLOW_STATE_FILE);
  if (!file) return;
  uint8_t buf[FLOW_STATE_MAX + 2];
  const int got = file.read(buf, sizeof(buf));
  file.close();
  if (got < 4) return;
  const size_t n = (size_t)got - 2;
  if (crc16_ccitt(buf, n) == getU16le(buf + n)) flow.stateDecode(buf, n);
}

// Called when FlowGuard::stateDue(), which also spaces out retries.
bool FilterRules::saveFlowState(FILESYSTEM* fs) {
  uint8_t buf[FLOW_STATE_MAX + 2];
  const size_t n = flow.stateEncode(buf, FLOW_STATE_MAX);
  putU16le(buf + n, crc16_ccitt(buf, n));
  File file = fsOpenRewrite(fs, FLOW_STATE_FILE, n + 2);
  if (!file) return false;
  const bool ok = file.write(buf, n + 2) == n + 2;
  file.close();
  return ok;
}

// ---------------------------------------------------------------- when

void FilterRules::loadLearned(FILESYSTEM* fs) {
  loadSpamState(fs);
  loadFlowState(fs);
}

void FilterRules::loopLearned(FILESYSTEM* fs, uint64_t now_ms) {
  CPUPROF_PROBE(P_FL_LEARNED);
  const uint32_t now_s = uptimeSecondsAt(now_ms);   // once a pass: no 64-bit divide per check
  if (enabled) flow.tick(now_s);
  if (enabled && flow.stateDue(now_s)) flow.stateSaved(now_s, saveFlowState(fs));
  loadSpamState(fs);   // the scorer was just switched on: its memory is allocated only then
  if (spam.hasState() && now_s - spam_names_saved_s >= spam_names_wait_s &&
      now_s - spam_on_s >= SPAM_NAMES_AGAIN_S) {
    spam_names_saved_s = now_s;
    if (spam.getScored() == spam_names_mark && !spam_names_failed) {
      spam_names_wait_s = SPAM_NAMES_SAVE_S;   // nothing was scored since the last save: nothing to write
    } else {
      const bool lines_ok = saveSpamLines(fs);   // the small file first: it fits when the large one may not
      if (saveSpamNames(fs) && lines_ok) {
        spam_names_mark = spam.getScored();
        spam_names_failed = false;
        spam_names_wait_s = SPAM_NAMES_SAVE_S;
      } else {   // a full or failing disk is not hammered: 1 h, 2 h, ... up to a day
        const uint32_t next = spam_names_failed ? spam_names_wait_s * 2 : SPAM_NAMES_FIRST_S;
        spam_names_wait_s = next > SPAM_NAMES_RETRY_MAX_S ? SPAM_NAMES_RETRY_MAX_S : next;
        spam_names_failed = true;
      }
    }
  }
}

bool FilterRules::dropLearned(FILESYSTEM* fs) {
  bool any = false;
  static const char* const files[] = { SPAM_NAMES_FILE, SPAM_LINES_FILE };
  for (const char* name : files) {
    if (fs->exists(name) && fs->remove(name)) any = true;
  }
  if (any) {   // leave the space free for a good while
    spam_names_timed = true;
    spam_names_saved_s = uptimeSeconds();
    spam_names_wait_s = SPAM_NAMES_RETRY_MAX_S;
    spam_names_failed = true;
  }
  return any;
}
