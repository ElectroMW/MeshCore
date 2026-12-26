// ForkConfig.cpp, unified fork-owned config store. See ForkConfig.h for the
// format spec and compatibility rules.

#include "ForkConfig.h"
#include "PacketFilter.h"
#include "BatteryGate.h"
#include "FleetManager.h"
#include "ChatBot.h"
#include "MeshClockSync.h"
#include "Radio2.h"
#include "HamMode.h"

#include <stdlib.h>

// Unknown-field stash bounds: at most 4 fields, each payload at most 2048 B,
// 4096 B total. Leave room for settings added by newer firmware.
#define FORK_UNKNOWN_MAX_FIELDS 4
#define FORK_UNKNOWN_MAX_PAYLOAD 2048u
#define FORK_UNKNOWN_MAX_TOTAL 4096u

static const char kForkMagic[4] = { 'F', 'R', 'K', '1' };
static constexpr unsigned kLegacyFeatures = 7;

ForkConfig::ForkConfig(FilterRules& filter, BatteryGate& batt, FleetManager& fleet,
                       ChatBot& bot, MeshClockSync& clock, Radio2& radio2, HamMode& ham)
    : filter_(filter), batt_(batt), fleet_(fleet), bot_(bot), clock_(clock),
      radio2_(radio2), ham_(ham), num_codecs_(0), loaded_(false),
      prev_any_dirty_(false), num_unknowns_(0), unknown_bytes_(0) {
  for (int i = 0; i < FORK_UNKNOWN_MAX_FIELDS; i++) unknowns_[i].data = NULL;
  addFeature(FORK_FIELD_BBN_FILTER, filter_);
  addFeature(FORK_FIELD_BATTERY, batt_);
  addFeature(FORK_FIELD_FLEET, fleet_);
  addFeature(FORK_FIELD_BOT, bot_);
  addFeature(FORK_FIELD_CLOCK, clock_);
  addFeature(FORK_FIELD_RADIO2, radio2_);
  addFeature(FORK_FIELD_HAM, ham_);
}

ForkConfig::~ForkConfig() { freeUnknowns(); }

void ForkConfig::freeUnknowns() {
  for (int i = 0; i < num_unknowns_; i++) free(unknowns_[i].data);
  num_unknowns_ = 0;
  unknown_bytes_ = 0;
}

bool ForkConfig::addCodec(uint16_t id, void* ctx, ForkWriteFn w, ForkReadFn r,
                          ForkResetFn reset, ForkDirtyFn d, ForkClearFn c) {
  if (id == 0 || findCodec(id) != NULL) return false;
  if (num_codecs_ >= (int)(sizeof(codecs_) / sizeof(codecs_[0]))) return false;
  ForkCodec& codec = codecs_[num_codecs_++];
  codec.id = id; codec.ctx = ctx; codec.write = w; codec.read = r;
  codec.reset = reset; codec.dirty = d; codec.clearDirty = c;
  return true;
}

const ForkCodec* ForkConfig::findCodec(uint16_t id) const {
  for (int i = 0; i < num_codecs_; i++) {
    if (codecs_[i].id == id) return &codecs_[i];
  }
  return NULL;
}

bool ForkConfig::anyDirty() const {
  for (int i = 0; i < num_codecs_; i++) {
    if (codecs_[i].dirty(codecs_[i].ctx)) return true;
  }
  return false;
}

void ForkConfig::clearAllDirty() {
  for (int i = 0; i < num_codecs_; i++) codecs_[i].clearDirty(codecs_[i].ctx);
  save_flag_.reset();
  prev_any_dirty_ = false;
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
  uint16_t id;
  uint16_t seen = 0;
  uint8_t firstByte;
  while (in.readByte(firstByte)) {
    // First byte singly so a clean EOF at a field boundary ends the loop
    // above; the remaining three header bytes must follow.
    uint8_t hb[4];
    hb[0] = firstByte;
    if (!in.readRaw(hb + 1, 3)) return false;
    id = getU16le(hb);
    if (id == 0) return false;
    uint16_t len = getU16le(hb + 2);
    uint32_t end = in.position() + len;
    const ForkCodec* codec = findCodec(id);
    if (codec != nullptr) {
      const uint16_t bit = 1u << (codec - codecs_);
      if (seen & bit) return false;
      seen |= bit;
    }
    // Capture unknown payloads verbatim for the stash, header bytes and
    // CRC trailer included (they are exactly what was read).
    uint8_t* stash = NULL;
    uint32_t stashTotal = (uint32_t)len + 6;
    if (mode == SCAN_DECODE && codec == NULL && len <= FORK_UNKNOWN_MAX_PAYLOAD &&
        num_unknowns_ < FORK_UNKNOWN_MAX_FIELDS &&
        unknown_bytes_ + stashTotal <= FORK_UNKNOWN_MAX_TOTAL) {
      stash = (uint8_t*)malloc(stashTotal);
      if (stash != NULL) memcpy(stash, hb, 4);
    }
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
      if (codec != NULL) codec->reset(codec->ctx);
      free(stash);
      continue;
    }
    if (stash != NULL) {
      stash[4 + len] = tb[0];
      stash[5 + len] = tb[1];
      unknowns_[num_unknowns_].data = stash;
      unknowns_[num_unknowns_].total = (uint16_t)stashTotal;
      num_unknowns_++;
      unknown_bytes_ += stashTotal;
    }
  }
  // Current core fields are always present. A future optional codec
  // registered after them can still load a file written by this build.
  constexpr uint16_t required = (1u << kLegacyFeatures) - 1;
  return !in.failed() && (seen & required) == required;
}

int ForkConfig::loadContainer(FILESYSTEM* fs) {
  char path[64];
  PersistLoadSource src = chooseConfigToLoad(fs, FORK_CFG_FILE, forkValidateWritebackCb, this,
                                             path, sizeof(path));
  if (src == PERSIST_LOAD_NONE) return -1;
  File f = fsOpenRead(fs, path);
  if (!f) return -1;
  bool ok = scanContainer(f, SCAN_DECODE);
  f.close();
  return ok ? (int)src : -1;
}

void ForkConfig::begin(FILESYSTEM* fs) {
  // A completed export arms a one-time re-import, so edits made by an
  // older BBN build are picked up when the owner returns to this firmware.
  const bool reimport = bootFileExists(fs, FORK_CFG_IMPORT_FILE);
  int src = reimport ? -1 : loadContainer(fs);
  if (src >= 0) {
    loaded_ = true;
    clearAllDirty();
    if (src == PERSIST_LOAD_RECOVERED) save_flag_.markDirty();
    return;
  }
  // No usable unified file: import the legacy per-feature stores once,
  // through their existing loaders (which include .bak fallback and the
  // filter's stepwise record migration), then write the unified file.
  // Keep the original files and backups so a failed upgrade can roll back.
  filter_.loadLegacyRules(fs);
  batt_.load(fs);
  fleet_.load(fs);
  bot_.load(fs);
  clock_.load(fs);
  radio2_.load(fs);
  ham_.load(fs);
  loaded_ = saveNow(fs);
  if (loaded_ && reimport && !fs->remove(FORK_CFG_IMPORT_FILE)) loaded_ = false;
  if (!loaded_) {
    // Keep serving and saving in the legacy format if storage is full or a
    // first migration cannot be verified. Try migration again on next boot.
    filter_.setForkManaged(false);
    batt_.setForkManaged(false);
    fleet_.setForkManaged(false);
    bot_.setForkManaged(false);
    clock_.setForkManaged(false);
    radio2_.setForkManaged(false);
    ham_.setForkManaged(false);
  }
}

bool ForkConfig::saveNow(FILESYSTEM* fs) {
  bool ok = saveStaged(fs, FORK_CFG_FILE, forkWriteContainerCb, this,
                       forkValidateWritebackCb, this, forkValidateFrameCb, this);
  if (ok) clearAllDirty();
  return ok;
}

const char* ForkConfig::legacyExportBlocker() {
  // Optional features can have settings the fixed legacy records cannot
  // express. Refuse before touching any per-feature file in that case.
  if (num_codecs_ != kLegacyFeatures || num_unknowns_) {
    return "Err - additional fork features have no legacy export";
  }
  if (!legacy_dev8_) {
    for (int i = 0; i < filter_.getNumRules(); ++i) {
      if (filter_.getRule(i)->ext) {
        return "Err - older releases cannot read node selectors; export legacy dev8";
      }
    }
  }
  return nullptr;
}

const char* ForkConfig::startLegacyExport(FILESYSTEM* fs, bool dev8) {
  if (!loaded_ || !fs) return "Err - fork config unavailable";
  if (legacy_step_ != LegacyStep::Idle) return "Err - legacy export already queued";
  const bool previous = legacy_dev8_;
  legacy_dev8_ = dev8;
  if (const char* error = legacyExportBlocker()) {
    legacy_dev8_ = previous;
    return error;
  }
  legacy_ready_ = false;
  legacy_status_ = "Legacy export in progress";
  legacy_step_ = LegacyStep::Fork;
  legacy_last_step_ms_ = millis();
  return nullptr;
}

const char* ForkConfig::legacyExportStatus() {
  if (legacy_ready_) {
    if (anyDirty() || save_flag_.isDirty() || legacyExportBlocker()) {
      legacy_ready_ = false;
      legacy_status_ = "Err - settings changed; export again";
    }
  }
  return legacy_status_;
}

const char* ForkConfig::writeLegacyStep(FILESYSTEM* fs) {
  switch (legacy_step_) {
    case LegacyStep::Fork:
      // Commit pending changes before touching any rollback copy.
      if (bootFileExists(fs, FORK_CFG_IMPORT_FILE) && !fs->remove(FORK_CFG_IMPORT_FILE)) {
        return "Err - could not disarm previous export";
      }
      return (!anyDirty() && !save_flag_.isDirty()) || saveNow(fs)
          ? nullptr : "Err - could not save fork config";
    case LegacyStep::Filter: return filter_.save(fs) ? nullptr : "Err - legacy filter write failed";
    case LegacyStep::Battery: return batt_.save(fs) ? nullptr : "Err - legacy battery write failed";
    case LegacyStep::Fleet: return fleet_.save(fs) ? nullptr : "Err - legacy fleet write failed";
    case LegacyStep::Bot: return bot_.save(fs) ? nullptr : "Err - legacy bot write failed";
    case LegacyStep::Clock: return clock_.save(fs) ? nullptr : "Err - legacy clock write failed";
    case LegacyStep::Radio2: return radio2_.save(fs) ? nullptr : "Err - legacy radio2 write failed";
    case LegacyStep::Ham: return ham_.save(fs) ? nullptr : "Err - legacy ham write failed";
    case LegacyStep::ImportMarker: {
      File marker = fsOpenRewrite(fs, FORK_CFG_IMPORT_FILE, 1);
      if (!marker) return "Err - could not arm legacy re-import";
      const uint8_t armed = 1;
      const bool written = marker.write(&armed, 1) == 1;
      marker.close();
      File verify = fsOpenRead(fs, FORK_CFG_IMPORT_FILE);
      uint8_t actual = 0;
      const bool verified = verify && verify.read(&actual, 1) == 1 && actual == armed;
      if (verify) verify.close();
      if (!written || !verified) {
        fs->remove(FORK_CFG_IMPORT_FILE);
        return "Err - could not verify legacy re-import";
      }
      return nullptr;
    }
    case LegacyStep::Idle: return "Err - legacy export is idle";
  }
  return "Err - invalid legacy export step";
}

void ForkConfig::serviceLegacyExport(FILESYSTEM* fs) {
  // The filesystem APIs are synchronous. Leave a full second in the normal
  // loop between verified writes, measured from the end of each write.
  if ((uint32_t)(millis() - legacy_last_step_ms_) < 1000) return;
  const char* error = legacyExportBlocker();
  if (!error && legacy_step_ != LegacyStep::Fork && (anyDirty() || save_flag_.isDirty())) {
    error = "Err - settings changed; export again";
  }
  if (!error) error = writeLegacyStep(fs);
  legacy_last_step_ms_ = millis();
  if (error || legacy_step_ == LegacyStep::ImportMarker) {
    legacy_step_ = LegacyStep::Idle;
    legacy_ready_ = !error;
    legacy_status_ = error ? error : "OK - legacy config verified";
  } else {
    legacy_step_ = static_cast<LegacyStep>(static_cast<uint8_t>(legacy_step_) + 1);
  }
}

void ForkConfig::save(FILESYSTEM* fs) {
  // Subsequent edits supersede an armed export. Retire its marker before
  // committing newer data so an interrupted save cannot re-import stale data.
  if ((bootFileExists(fs, FORK_CFG_IMPORT_FILE) && !fs->remove(FORK_CFG_IMPORT_FILE))
      || !saveNow(fs)) save_flag_.retryLater();
}

void ForkConfig::loop(FILESYSTEM* fs) {
  if (!loaded_) return;
  if (legacy_step_ != LegacyStep::Idle) {
    serviceLegacyExport(fs);
    return;
  }
  bool any = anyDirty() || save_flag_.isDirty();
  if (any && legacy_ready_) {
    legacy_ready_ = false;
    legacy_status_ = "Err - settings changed; export again";
  }
  if (any && !prev_any_dirty_) save_flag_.markDirty();
  prev_any_dirty_ = any;
  if (save_flag_.due()) save(fs);
}
