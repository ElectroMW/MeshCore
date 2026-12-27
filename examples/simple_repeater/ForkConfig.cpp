// ForkConfig.cpp, unified fork-owned config store. See ForkConfig.h for the
// format spec and compatibility rules.

#include "ForkConfig.h"
#include <MeshCore.h>
#include <stdlib.h>

// Unknown-field stash bounds. A build may have none of the features whose
// settings are in the file, so there is room for all of them. A full filter field (32 rules and 32 channels) is about
// 13 KB. Memory is taken only for what the file really holds.
#define FORK_UNKNOWN_MAX_TOTAL 16384u

static const char kForkMagic[4] = { 'F', 'R', 'K', '1' };

// The group numbers one file holds. A build writes at most FORK_MAX_CODECS of
// its own and FORK_UNKNOWN_MAX_FIELDS kept ones, so a file with more than this
// many can't be a good one.
#define FORK_FILE_MAX_GROUPS 64

struct ForkIdList {
  uint16_t ids[FORK_FILE_MAX_GROUPS];
  int n;
  ForkIdList() : n(0) {}
  bool has(uint16_t id) const {
    for (int i = 0; i < n; i++) if (ids[i] == id) return true;
    return false;
  }
  // False when `id` is already there, or there is no room.
  bool add(uint16_t id) {
    if (has(id) || n >= FORK_FILE_MAX_GROUPS) return false;
    ids[n++] = id;
    return true;
  }
};

ForkConfig::ForkConfig()
    : num_codecs_(0), num_refused_(0), load_state_(FORK_LOAD_OK), loaded_(false),
      legacy_pending_(false), fail_streak_(0), from_backup_(0), lost_(0), bad_values_(0), bad_in_file_(false),
      num_unknowns_(0), unknowns_lost_(0), unknown_bytes_(0) {
  for (int i = 0; i < FORK_UNKNOWN_MAX_FIELDS; i++) unknowns_[i].data = NULL;
}

ForkConfig::~ForkConfig() { freeUnknowns(); }

void ForkConfig::freeUnknowns() {
  for (int i = 0; i < num_unknowns_; i++) free(unknowns_[i].data);
  num_unknowns_ = 0;
  unknowns_lost_ = 0;
  unknown_bytes_ = 0;
}

bool ForkConfig::addCodec(uint16_t id, void* ctx, ForkWriteFn w, ForkReadFn r,
                          ForkResetFn reset, ForkDirtyFn d, ForkClearFn c,
                          ForkLegacyFn importLegacy, ForkLegacyFn removeLegacy) {
  if (id == 0 || findCodec(id) != NULL || num_codecs_ >= FORK_MAX_CODECS) {
    num_refused_++;
    return false;
  }
  ForkCodec& codec = codecs_[num_codecs_++];
  codec.id = id; codec.ctx = ctx; codec.write = w; codec.read = r;
  codec.reset = reset; codec.dirty = d; codec.clearDirty = c;
  codec.importLegacy = importLegacy; codec.removeLegacy = removeLegacy;
  codec.found = false;
  return true;
}

ForkCodec* ForkConfig::findCodec(uint16_t id) {
  for (int i = 0; i < num_codecs_; i++) {
    if (codecs_[i].id == id) return &codecs_[i];
  }
  return NULL;
}

bool forkLegacyExists(FILESYSTEM* fs, const char* path) {
  char bak[64];
  persistPath(bak, sizeof(bak), path, PERSIST_BAK_SUFFIX);
  return bootFileExists(fs, path) || bootFileExists(fs, bak);
}

void forkLegacyRemove(FILESYSTEM* fs, const char* path) {
  char tmp[64], bak[64];
  persistPath(tmp, sizeof(tmp), path, PERSIST_TMP_SUFFIX);
  persistPath(bak, sizeof(bak), path, PERSIST_BAK_SUFFIX);
  fs->remove(path);
  fs->remove(tmp);
  fs->remove(bak);
}

bool ForkConfig::anyDirty() const {
  for (int i = 0; i < num_codecs_; i++) {
    if (codecs_[i].dirty(codecs_[i].ctx)) return true;
  }
  return false;
}

void ForkConfig::clearFeaturesDirty() {
  for (int i = 0; i < num_codecs_; i++) codecs_[i].clearDirty(codecs_[i].ctx);
}

// ---------------------------------------------------------------- save

bool forkWriteContainerCb(File& f, void* ctx) {
  return ((ForkConfig*)ctx)->writeContainer(f);
}

bool ForkConfig::writeContainer(File& f) {
  if (f.write((const uint8_t*)kForkMagic, 4) != 4) return false;
  for (int i = 0; i < num_codecs_; i++) {
    const ForkCodec& codec = codecs_[i];
    // Measure pass: encode functions are pure reads of live state, so the
    // same encode into a sink yields the exact length before we write the
    // header. No seeking, no whole-message buffering.
    ForkSinkWriter sink;
    if (!codec.write(sink, codec.ctx)) return false;
    uint32_t len = sink.count();
    if (len > 0xFFFF) return false;
    uint8_t hdr[4];
    putU16le(hdr, codec.id);
    putU16le(hdr + 2, (uint16_t)len);
    if (f.write(hdr, sizeof(hdr)) != sizeof(hdr)) return false;
    ForkFileWriter out(f);
    if (!codec.write(out, codec.ctx)) return false;
    if (out.count() != len) return false;  // live state moved mid-save: retry later
    uint8_t trailer[2];
    putU16le(trailer, out.crc());
    if (f.write(trailer, sizeof(trailer)) != sizeof(trailer)) return false;
  }
  for (int i = 0; i < num_unknowns_; i++) {
    if (f.write(unknowns_[i].data, unknowns_[i].total) != unknowns_[i].total) return false;
  }
  return true;
}

// ---------------------------------------------------------------- scan

bool forkValidateFrameCb(File& f, void* ctx) {
  return ((ForkConfig*)ctx)->scanContainer(f, ForkConfig::SCAN_FRAME);
}

bool forkValidateWritebackCb(File& f, void* ctx) {
  return ((ForkConfig*)ctx)->scanContainer(f, ForkConfig::SCAN_VALIDATE);
}

// One framing pass (magic, field headers, lengths, CRC trailers) behind
// all three container consumers. In SCAN_DECODE a field that fails
// semantically (or a CRC mismatch slipping past the frame choice, which
// cannot happen for a static file) leaves only that feature at its reset
// defaults; other features still load.
bool ForkConfig::scanContainer(File& f, ScanMode mode) {
  ForkReader in(f);
  uint8_t magic[4];
  if (!in.readRaw(magic, 4) || memcmp(magic, kForkMagic, 4) != 0) return false;
  if (mode == SCAN_DECODE) freeUnknowns();
  ForkIdList seen;
  uint8_t firstByte;
  while (in.readByte(firstByte)) {
    // First byte singly so a clean EOF at a field boundary ends the loop
    // above; the remaining three header bytes must follow.
    uint8_t hb[4];
    hb[0] = firstByte;
    if (!in.readRaw(hb + 1, 3)) return false;
    // A number twice can only be damage, and which one is right can't be told.
    if (!seen.add(getU16le(hb))) return false;
    if (!scanGroup(in, hb, mode)) return false;
  }
  return !in.failed();
}

// One group, its header already read. False when the scan can't go on.
bool ForkConfig::scanGroup(ForkReader& in, const uint8_t hb[4], ScanMode mode) {
  const uint16_t id = getU16le(hb);
  if (id == 0) return false;
  uint16_t len = getU16le(hb + 2);
  uint32_t end = in.position() + len;
  ForkCodec* codec = findCodec(id);
  if (mode == SCAN_DECODE && codec != NULL) codec->found = true;
  // Capture unknown payloads verbatim for the stash, header bytes and
  // CRC trailer included (they are exactly what was read).
  uint8_t* stash = NULL;
  uint32_t stashTotal = (uint32_t)len + 6;
  if (mode == SCAN_DECODE && codec == NULL &&
      num_unknowns_ < FORK_UNKNOWN_MAX_FIELDS &&
      unknown_bytes_ + stashTotal <= FORK_UNKNOWN_MAX_TOTAL) {
    stash = (uint8_t*)malloc(stashTotal);
    if (stash != NULL) memcpy(stash, hb, 4);
  }
  if (mode == SCAN_DECODE && codec == NULL && stash == NULL) unknowns_lost_++;
  in.crcBegin();
  bool ok = true;
  if (mode != SCAN_FRAME && codec != NULL) {
    ok = codec->read(in, end, mode == SCAN_DECODE, codec->ctx);
  }
  if (in.failed()) ok = false;
  if (stash != NULL) {
    // Capture the payload verbatim into the stash (the pump still feeds
    // the CRC); lands exactly on `end`.
    if (len > 0 && !in.readInto(stash + 4, len)) ok = false;
  } else if (!in.recoverTo(end)) {
    // Resync past a codec that failed mid-message, so one malformed
    // field resets only its own feature instead of the rest of the file.
    ok = false;
  }
  uint16_t want = in.crc();
  in.crcEnd();
  uint8_t tb[2];
  if (!in.readRaw(tb, 2)) { free(stash); return false; }
  uint16_t stored = getU16le(tb);
  if (stored != want) ok = false;
  if (!ok) {
    if (mode != SCAN_DECODE) { free(stash); return false; }
    if (codec != NULL) {
      codec->reset(codec->ctx);
      if (stored == want) { bad_values_++; bad_in_file_ = true; }   // whole, but the values were refused
      else lost_++;
    }
    free(stash);
    return true;
  }
  if (stash != NULL) {
    stash[4 + len] = tb[0];
    stash[5 + len] = tb[1];
    unknowns_[num_unknowns_].data = stash;
    unknowns_[num_unknowns_].total = (uint16_t)stashTotal;
    num_unknowns_++;
    unknown_bytes_ += stashTotal;
  }
  return true;
}

// ---------------------------------------------------------------- damage

// True when a whole group starts at `pos` and its checksum is right.
bool ForkConfig::groupIntact(File& f, uint32_t pos, uint16_t& id, uint16_t& len) {
  const uint32_t size = f.size();
  uint8_t hb[4], tb[2];
  if (pos + 6 > size || !f.seek(pos)) return false;
  ForkReader in(f);
  if (!in.readRaw(hb, 4)) return false;
  id = getU16le(hb);
  len = getU16le(hb + 2);
  if (id == 0 || pos + 6 + len > size) return false;
  in.crcBegin();
  if (!in.skip(len)) return false;
  in.crcEnd();
  const uint16_t crc = in.crc();
  return in.readRaw(tb, 2) && getU16le(tb) == crc;
}

bool ForkConfig::haveGroup(uint16_t id) {
  const ForkCodec* codec = findCodec(id);
  if (codec != NULL) return codec->found;
  for (int i = 0; i < num_unknowns_; i++) {
    if (getU16le(unknowns_[i].data) == id) return true;
  }
  return false;
}

// Load every undamaged group we don't have yet from a damaged file, and return
// how many. The file must start correctly.
//
// A number the copy holds twice can't be settled from the copy: neither is
// loaded, and that feature takes the other copy's, or starts again. So the
// whole file is walked first, and what is loaded is picked from what was found.
//
// Damage inside a group costs that group: its length still leads to the next.
// A damaged length doesn't, so from there each byte is tried as the start of a
// group. To keep chance matches out, only ids this build knows count then. A
// group with another id straight after the damage is lost with it.
int ForkConfig::salvage(FILESYSTEM* fs, const char* path, int& known) {
  if (!bootFileExists(fs, path)) return 0;
  File f = fsOpenRead(fs, path);
  if (!f) return 0;
  int kept = 0;
  uint8_t hb[4];
  const uint32_t size = f.size();
  uint16_t ids[FORK_FILE_MAX_GROUPS];
  uint32_t at[FORK_FILE_MAX_GROUPS];
  int found = 0;
  if (f.read(hb, 4) == 4 && memcmp(hb, kForkMagic, 4) == 0) {
    uint32_t pos = 4;
    bool searching = false;
    while (pos + 6 <= size) {
      uint16_t id = 0, len = 0, id2, len2;
      if (groupIntact(f, pos, id, len) &&
          (!searching || id <= FORK_FIELD_LAST || findCodec(id) != NULL)) {
        if (found == FORK_FILE_MAX_GROUPS) break;   // no good file has this many
        ids[found] = id;
        at[found++] = pos;
        searching = false;
        pos += 6 + (uint32_t)len;
      } else if (!searching && groupIntact(f, pos + 6 + (uint32_t)len, id2, len2)) {
        pos += 6 + (uint32_t)len;
      } else if (!searching && pos + 6 + (uint32_t)len == size) {
        break;   // the damage was in the last group
      } else {
        searching = true;
        pos++;
      }
    }
  }
  for (int i = 0; i < found; i++) {
    bool twice = false;
    for (int j = 0; j < found; j++) twice = twice || (j != i && ids[j] == ids[i]);
    if (twice || haveGroup(ids[i]) || !f.seek(at[i])) continue;
    ForkReader in(f);
    if (in.readRaw(hb, 4) && scanGroup(in, hb, SCAN_DECODE)) {
      kept++;
      if (findCodec(ids[i]) != NULL) known++;
    }
  }
  f.close();
  return kept;
}

// ---------------------------------------------------------------- load

int ForkConfig::loadContainer(FILESYSTEM* fs) {
  char path[64], bak[64], tmp[64];
  persistPath(bak, sizeof(bak), FORK_CFG_FILE, PERSIST_BAK_SUFFIX);
  persistPath(tmp, sizeof(tmp), FORK_CFG_FILE, PERSIST_TMP_SUFFIX);
  PersistLoadSource src = chooseConfigToLoad(fs, FORK_CFG_FILE, forkValidateFrameCb, this,
                                             path, sizeof(path));
  // A save that replaces a damaged file removes it, then renames the new one
  // into its place. If power went between the two, the new file is complete.
  if (src == PERSIST_LOAD_NONE && !bootFileExists(fs, FORK_CFG_FILE) && bootFileExists(fs, tmp)) {
    File f = fsOpenRead(fs, tmp);
    bool whole = false;
    if (f) { whole = scanContainer(f, SCAN_FRAME); f.close(); }
    if (whole && fs->rename(tmp, FORK_CFG_FILE)) {
      src = PERSIST_LOAD_CANONICAL;
      strcpy(path, FORK_CFG_FILE);
    }
  }
  if (src != PERSIST_LOAD_NONE) {
    File f = fsOpenRead(fs, path);
    if (!f) return -1;
    bool ok = scanContainer(f, SCAN_DECODE);
    f.close();
    if (src == PERSIST_LOAD_RECOVERED) load_state_ = FORK_LOAD_BACKUP;
    return ok ? (int)src : -1;
  }
  if (bootFileExists(fs, FORK_CFG_FILE) || bootFileExists(fs, bak)) {
    // Newest first: the backup only fills in what the main copy has lost.
    freeUnknowns();
    int known = 0, fromBak = 0;
    int kept = salvage(fs, FORK_CFG_FILE, known);
    kept += salvage(fs, bak, fromBak);
    from_backup_ = fromBak;
    load_state_ = kept > 0 ? FORK_LOAD_PARTIAL : FORK_LOAD_UNREADABLE;
    if (kept > 0) return PERSIST_LOAD_RECOVERED;
  }
  return -1;
}

void ForkConfig::begin(FILESYSTEM* fs) {
  if (num_codecs_ == 0) return;
  int src = loadContainer(fs);
  if (src < 0) {
    for (int i = 0; i < num_codecs_; i++) codecs_[i].found = false;
  }
  if (unknowns_lost_ > 0) {
    MESH_DEBUG_PRINTLN("ForkConfig: no room to keep %d group(s) this build doesn't use", unknowns_lost_);
  }
  // Features with no field in the file import their old settings file once,
  // through its own loader (which includes the .bak fallback and any record
  // migration), or take their first-start values. The store is then written,
  // and the old files are removed only after that write commits.
  for (int i = 0; i < num_codecs_; i++) {
    if (codecs_[i].found) continue;
    if (load_state_ == FORK_LOAD_PARTIAL) lost_++;   // not in the file, or not whole
    codecs_[i].importLegacy(fs, codecs_[i].ctx);
    legacy_pending_ = true;
  }
  loaded_ = true;
  clearFeaturesDirty();
  if (legacy_pending_ || load_state_ == FORK_LOAD_PARTIAL) {
    // Now, not after the usual delay: until this is written, what was kept
    // from a damaged file is only in memory. The damaged file stays until the
    // new one has been written and checked.
    save_flag_.markDirty();
    save(fs);   // loop() tries again if this fails
  } else if (src == PERSIST_LOAD_RECOVERED) {
    save_flag_.markDirty();
  }
}

bool ForkConfig::saveNow(FILESYSTEM* fs) {
  bool ok = saveStaged(fs, FORK_CFG_FILE, forkWriteContainerCb, this,
                       forkValidateWritebackCb, this, forkValidateFrameCb, this);
  if (ok) {
    fail_streak_ = 0;
    bad_in_file_ = false;
    clearFeaturesDirty();
    save_flag_.clear();
    if (legacy_pending_) {
      legacy_pending_ = false;
      for (int i = 0; i < num_codecs_; i++) {
        if (!codecs_[i].found) codecs_[i].removeLegacy(fs, codecs_[i].ctx);
      }
    }
  }
  return ok;
}

void ForkConfig::save(FILESYSTEM* fs) {
  if (saveNow(fs)) return;
  if (fail_streak_ < 255) fail_streak_++;
  if (!save_flag_.isDirty()) save_flag_.markDirty();
  save_flag_.retryLater();
}

void ForkConfig::flush(FILESYSTEM* fs) {
  if (loaded_ && savePending()) save(fs);
}

void ForkConfig::loop(FILESYSTEM* fs) {
  if (anyDirty()) {
    // The store takes over each edit. A later one then shows up as new, and
    // after failed saves that means a prompt try instead of the long wait.
    clearFeaturesDirty();
    if (!save_flag_.isDirty() || save_flag_.failures() > 0) save_flag_.markDirty();
  }
  if (save_flag_.due()) save(fs);
}
