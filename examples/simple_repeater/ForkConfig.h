// ForkConfig.h, unified fork-owned config store.
// Fork-owned. One file, /fork_cfg, holding every fork feature's persisted
// config as individually identified primitive fields. Nothing in the new
// format is ever a whole struct image: each persisted value is written and
// read as its own primitive (fixed-width ints, floats, byte arrays, strings
// as byte arrays), addressed by a numeric field id inside its parent
// message.
//
// Format (frozen, append-only):
//   file:    "FRK1", then top-level fields until EOF
//   field:   u16le id, u16le length, value[length]
//   top:     u16le feature id, u16le length, message bytes, u16le CRC-16
//            over the message bytes (trailer, so writers stream)
//   message: a sequence of fields; a composite field's value is itself a
//            message (a filter rule, a channel, an MQTT broker)
//
// Id allocation: ids are u16 per message scope. Core ids grow upward from
// 1 in every scope (top-level and per-message) and never reach 0x8000.
// Downstream forks should allocate ids from 0x8000 upward in EVERY scope
// (your own feature ids, and fields you add inside core features), so your
// additions and core additions never collide when trees merge. 0 is
// reserved/invalid. If a downstream field is ever adopted into core, core
// allocates a core-range id for it and the core reader accepts both ids
// (writer emits only the core id); downstream files keep loading.
//
// Compatibility rules (the spec every codec must keep):
// - A field id's meaning, unit and primitive size never change. Renaming a
//   field (code name, docs) is free: ids are the identity, names are not on
//   disk. Changing a meaning or a type means a new id; the old id is
//   reserved forever and never reused.
// - Adding a field means a new id in that message. Old firmware skips it by
//   length; new firmware reading an old file takes the reset default.
// - Decoders tolerate at every level: unknown ids (skip by length), fields
//   in any order, duplicate singular fields (last wins), a primitive field
//   shorter than its destination (zero-fill) or longer (read the prefix,
//   skip the excess), and repeated elements in occurrence order (array
//   order). A top-level field whose CRC fails makes the whole file fall
//   back to the .bak copy via the usual staged-save choice. So does a
//   top-level id that appears twice (no writer ever repeats one), which can
//   only be damage. If that is damaged too, or missing, every top-level field
//   that's intact in either copy is kept, as long as the copy starts with the
//   magic (see salvage()); an id that a copy holds twice is taken from the
//   other copy, or else that feature starts again. The CRC doesn't cover the
//   id, so damage there is seen only when it makes a repeat.
// - Unknown top-level fields are preserved verbatim (bounded stash, see
//   ForkConfig.cpp) so the settings of a feature this build does not have
//   survive its saves, and are still there after a move to a build that has
//   it. Unknown fields nested inside a known feature are skipped and lost on
//   the next save by that firmware.
// - A known feature with no field in the file starts from its defaults (see
//   forkImportLegacy below). A missing field never rejects the file.
//
// Top-level feature ids, all reserved whether or not this build has the
// feature: 1 filter, 2 battery, 3 fleet, 4 bot, 5 mesh clock,
// 6 radio2, 7 ham, 8 MQTT observer. 9 (power) is reserved: cpu.freq and
// radio.rxps still ride in upstream /prefs.json and are not migrated here.

#ifndef _FORK_CONFIG_H
#define _FORK_CONFIG_H

#include <Arduino.h>
#include <string.h>
#include "PersistUtil.h"

// A build whose settings differ in format or meaning must use its own file, so
// that neither kind of build ever reads the other's. It sets this name once.
#ifndef FORK_CFG_FILE
  #define FORK_CFG_FILE "/fork_cfg"
#endif

#define FORK_FIELD_FILTER  1
#define FORK_FIELD_BATTERY 2
#define FORK_FIELD_FLEET   3
#define FORK_FIELD_BOT     4
#define FORK_FIELD_CLOCK   5
#define FORK_FIELD_RADIO2  6
#define FORK_FIELD_HAM     7
#define FORK_FIELD_MQTT    8
// 9 reserved (power), see header comment
#define FORK_FIELD_LAST    9

// ---------------------------------------------------------------- writers

// Byte sink for field encoding. Concrete writers differ only in where bytes
// go: nowhere (measure a message length) or the config file (with CRC
// accumulation). Nested messages are measured-then-written via composite(),
// so no bounded RAM buffer writer is needed.
class ForkWriter {
protected:
  uint32_t count_;
  virtual bool writeRaw(const uint8_t* data, size_t len) = 0;
public:
  bool emitRaw(const uint8_t* data, size_t len) {
    if (len == 0) return true;
    if (!writeRaw(data, len)) return false;
    count_ += (uint32_t)len;
    return true;
  }
  ForkWriter() : count_(0) {}
  virtual ~ForkWriter() {}
  uint32_t count() const { return count_; }

  bool header(uint16_t id, uint16_t len) {
    uint8_t h[4];
    putU16le(h, id);
    putU16le(h + 2, len);
    return emitRaw(h, sizeof(h));
  }
  bool u8f(uint16_t id, uint8_t v) { return header(id, 1) && emitRaw(&v, 1); }
  bool boolf(uint16_t id, bool v) { return u8f(id, v ? 1 : 0); }
  bool i8f(uint16_t id, int8_t v) { return u8f(id, (uint8_t)v); }
  bool u16f(uint16_t id, uint16_t v) { return header(id, 2) && emitRaw((const uint8_t*)&v, 2); }
  bool u32f(uint16_t id, uint32_t v) { return header(id, 4) && emitRaw((const uint8_t*)&v, 4); }
  bool floatf(uint16_t id, float v) {
    uint32_t bits;
    memcpy(&bits, &v, sizeof(bits));
    return u32f(id, bits);
  }
  bool bytesf(uint16_t id, const uint8_t* data, size_t len) {
    if (len > 0xFFFF) return false;
    return header(id, (uint16_t)len) && emitRaw(data, len);
  }
  // String field from a fixed char array: writes the bounded string length
  // (no NUL on disk). Fails if the array holds no NUL within cap, which a
  // live config cannot (setters validate termination).
  bool strf(uint16_t id, const char* s, size_t cap) {
    size_t n = 0;
    while (n < cap && s[n] != 0) n++;
    if (n == cap) return false;
    return bytesf(id, (const uint8_t*)s, n);
  }
  // Write one nested message field: measure with a sink pass, then emit the
  // header and encode again into this writer (the writeContainer pattern, one
  // level down). Pure-read encoders only; a length change between the passes
  // fails the save instead of framing a corrupt field. Defined below, where
  // ForkSinkWriter is complete.
  template <typename T>
  bool composite(uint16_t id, bool (*fn)(ForkWriter&, const T&), const T& value);
};

class ForkSinkWriter : public ForkWriter {
protected:
  bool writeRaw(const uint8_t*, size_t) override { return true; }
};

template <typename T>
bool ForkWriter::composite(uint16_t id, bool (*fn)(ForkWriter&, const T&), const T& value) {
  ForkSinkWriter sink;
  if (!fn(sink, value)) return false;
  uint32_t len = sink.count();
  if (len > 0xFFFF) return false;
  uint32_t before = count_;
  return header(id, (uint16_t)len) && fn(*this, value) && count_ - before == len + 4;
}

class ForkFileWriter : public ForkWriter {
  File& file_;
  uint16_t crc_;
protected:
  bool writeRaw(const uint8_t* data, size_t len) override {
    if (file_.write(data, len) != len) return false;
    crc_ = crc16_ccitt_update(crc_, data, len);
    return true;
  }
public:
  explicit ForkFileWriter(File& f) : file_(f), crc_(0xFFFF) {}
  uint16_t crc() const { return crc_; }
};

// ---------------------------------------------------------------- reader

// Sequential bounded reader over the config file. `pos` is the absolute
// file position; codecs pass explicit end positions down, so entering a
// composite is just `end = pos + length`. CRC accumulates over every byte
// read or skipped while enabled (one top-level field at a time).
// The seven helpers marked noinline are called from every codec. Inlined, each
// call site gets its own copy: on nRF52 (-Ofast) that cost about 45 KB of flash.
// Settings are read once per boot, so the calls cost nothing that matters.
class ForkReader {
  File& file_;
  uint32_t pos_;
  uint16_t crc_;
  bool crcOn_;
  bool failed_;
  __attribute__((noinline)) bool pump(void* dst, size_t n, bool eofIsFailure = true) {
    if (failed_) return false;
    if (n == 0) return true;
    if (file_.read((uint8_t*)dst, n) != n) {
      if (eofIsFailure) failed_ = true;
      return false;
    }
    pos_ += (uint32_t)n;
    if (crcOn_) crc_ = crc16_ccitt_update(crc_, (const uint8_t*)dst, n);
    return true;
  }
public:
  explicit ForkReader(File& f) : file_(f), pos_(0), crc_(0xFFFF), crcOn_(false), failed_(false) {}
  uint32_t position() const { return pos_; }
  bool failed() const { return failed_; }
  uint16_t crc() const { return crc_; }
  void crcBegin() { crc_ = 0xFFFF; crcOn_ = true; }
  void crcEnd() { crcOn_ = false; }

  // One byte, for container-level loops. False means EOF (not a failure).
  bool readByte(uint8_t& b) { return pump(&b, 1, false); }
  bool readRaw(void* dst, size_t n) { return pump(dst, n); }
  __attribute__((noinline)) bool skip(uint32_t n) {
    uint8_t buf[32];
    while (n > 0) {
      size_t chunk = n < sizeof(buf) ? n : sizeof(buf);
      if (!pump(buf, chunk)) return false;
      n -= (uint32_t)chunk;
    }
    return true;
  }
  // Read exactly n bytes into dst in 32-byte chunks (embedded File reads
  // are not trusted with one large request), feeding the CRC via pump().
  __attribute__((noinline)) bool readInto(uint8_t* dst, uint32_t n) {
    while (n > 0) {
      uint32_t chunk = n < 32 ? n : 32;
      if (!pump(dst, chunk)) return false;
      dst += chunk;
      n -= chunk;
    }
    return true;
  }
  bool skipTo(uint32_t target) {
    if (target < pos_) { failed_ = true; return false; }
    return skip(target - pos_);
  }
  // Resync to a known boundary after a codec failed at it (for example a
  // nested header claiming bytes past its message): clears failed_ and
  // skips the remainder, so the caller can treat the rest of a message or
  // file normally. A short-read/EOF failure simply fails again in skip().
  bool recoverTo(uint32_t target) {
    failed_ = false;
    return skipTo(target);
  }
  // Finish a nested composite field after its codec ran to `end`: a drained
  // codec skips any untaken tail, a failed one resyncs to the field end and
  // marks the element invalid, so the caller can end its prefix there and
  // keep loading the rest of the message. False only when even the resync
  // fails (a boundary or IO error the caller must not continue past).
  bool finishField(uint32_t end, bool& invalid) {
    if (failed()) {
      invalid = true;
      return recoverTo(end);
    }
    return skipTo(end);
  }
  // Next field header (u16 id + u16 length) in a message, for the usual
  // codec loop:
  //   while (in.nextField(end, id, len)) { switch (id) { ... } }
  //   if (in.failed()) return false;
  // False with failed() unset means the message is fully drained; false
  // with failed() set means the header or its claimed value crosses `end`.
  __attribute__((noinline)) bool nextField(uint32_t end, uint16_t& id, uint16_t& len) {
    if (position() >= end) return false;
    if (end - pos_ < 4) { failed_ = true; return false; }
    uint8_t hb[4];
    if (!pump(hb, 4)) return false;
    id = getU16le(hb);
    len = getU16le(hb + 2);
    if (id == 0 || len > end - pos_) { failed_ = true; return false; }
    return true;
  }
  // Primitive value of a field: zero-fills dst, reads min(len, dstSize),
  // skips any excess. False only on IO failure or boundary violation.
  __attribute__((noinline)) bool take(void* dst, size_t dstSize, uint16_t len) {
    memset(dst, 0, dstSize);
    size_t n = len < dstSize ? len : dstSize;
    if (n > 0 && !pump(dst, n)) return false;
    if (len > n) return skip((uint32_t)(len - n));
    return true;
  }
  // Typed primitive values, matching the writer's *f helpers. Each is
  // exactly take() at the destination's size.
  bool u8Value(uint16_t len, uint8_t& v) { return take(&v, sizeof(v), len); }
  bool i8Value(uint16_t len, int8_t& v) { return take(&v, sizeof(v), len); }
  bool u16Value(uint16_t len, uint16_t& v) { return take(&v, sizeof(v), len); }
  bool u32Value(uint16_t len, uint32_t& v) { return take(&v, sizeof(v), len); }
  bool floatValue(uint16_t len, float& v) { return take(&v, sizeof(v), len); }
  // Bool field (writer boolf): a byte other than 0/1 sets `invalid`.
  bool boolValue(uint16_t len, bool& v, bool& invalid) {
    uint8_t b = 0;
    if (!u8Value(len, b)) return false;
    v = (b != 0);
    if (b > 1) invalid = true;
    return true;
  }
  // Checked byte-array and string forms for codec loops: false only on IO
  // failure; a field that does not fit sets `invalid` (the destination is
  // zero-filled first and the bytes are skipped either way) so the caller
  // can mark its record invalid and keep draining the message. A string
  // field needs room for the NUL: len must be < cap.
  __attribute__((noinline)) bool bytesValue(uint16_t len, uint8_t* dst, size_t cap, bool& invalid) {
    memset(dst, 0, cap);
    if (len > cap) {
      invalid = true;
      return skip(len);
    }
    return pump(dst, len);
  }
  __attribute__((noinline)) bool stringValue(uint16_t len, char* dst, size_t cap, bool& invalid) {
    memset(dst, 0, cap);
    if (len >= cap) {
      invalid = true;
      return skip(len);
    }
    if (!pump(dst, len)) return false;
    dst[len] = 0;
    return true;
  }
};

// ---------------------------------------------------------------- container

typedef bool (*ForkWriteFn)(ForkWriter& out, void* ctx);
typedef bool (*ForkReadFn)(ForkReader& in, uint32_t endPos, bool apply, void* ctx);
typedef void (*ForkResetFn)(void* ctx);
typedef bool (*ForkDirtyFn)(void* ctx);
typedef void (*ForkClearFn)(void* ctx);
typedef void (*ForkLegacyFn)(FILESYSTEM* fs, void* ctx);

struct ForkCodec {
  uint16_t id;
  void* ctx;
  ForkWriteFn write;
  ForkReadFn read;
  ForkResetFn reset;
  ForkDirtyFn dirty;
  ForkClearFn clearDirty;
  ForkLegacyFn importLegacy;
  ForkLegacyFn removeLegacy;
  bool found;   // the loaded file had this feature's field
};

// This build has failedSaves() and the `settings` report. Code that also builds
// without them (such as Dale's learned files) checks this first.
#define FORK_HAS_SAVE_REPORT 1

#define FORK_MAX_CODECS 24          // features with settings
#define FORK_UNKNOWN_MAX_FIELDS 24  // groups kept for features this build doesn't have

// How start-up found the settings file.
enum ForkLoadState {
  FORK_LOAD_OK = 0,       // whole, or a new node with no file
  FORK_LOAD_BACKUP,       // damaged: the backup copy was used
  FORK_LOAD_PARTIAL,      // both copies damaged: every undamaged group was kept
  FORK_LOAD_UNREADABLE,   // both copies damaged with nothing usable: defaults
};

// Base for a feature that never had a settings file of its own. One that did,
// or that needs first-start values, defines these two itself:
// - forkImportLegacy() runs once at start-up when the store has no field for
//   the feature: a new node, or a build that has just gained the feature. It
//   loads the old file if there is one, or sets first-start values.
// - forkRemoveLegacy() runs after those settings are safely in the store.
struct ForkNoLegacy {
  void forkImportLegacy(FILESYSTEM* fs) { }
  void forkRemoveLegacy(FILESYSTEM* fs) { }
};

// For those two functions: an old settings file, with its backup and scratch copies.
bool forkLegacyExists(FILESYSTEM* fs, const char* path);
void forkLegacyRemove(FILESYSTEM* fs, const char* path);

// Adapters forwarding the store's function-pointer table to a feature's
// uniform fork* methods. Instantiated by ForkConfig::addFeature.
template <typename T>
static bool forkCallWrite(ForkWriter& out, void* ctx) { return ((T*)ctx)->forkWrite(out); }
template <typename T>
static bool forkCallRead(ForkReader& in, uint32_t end, bool apply, void* ctx) {
  return ((T*)ctx)->forkRead(in, end, apply);
}
template <typename T>
static void forkCallReset(void* ctx) { ((T*)ctx)->forkReset(); }
template <typename T>
static bool forkCallDirty(void* ctx) { return ((T*)ctx)->forkDirty(); }
template <typename T>
static void forkCallClear(void* ctx) { ((T*)ctx)->forkClearDirty(); }
template <typename T>
static void forkCallImport(FILESYSTEM* fs, void* ctx) { ((T*)ctx)->forkImportLegacy(fs); }
template <typename T>
static void forkCallRemove(FILESYSTEM* fs, void* ctx) { ((T*)ctx)->forkRemoveLegacy(fs); }

class ForkConfig {
public:
  ForkConfig();
  ~ForkConfig();

  // Register a feature object that implements forkWrite/forkRead/forkReset/
  // forkDirty/forkClearDirty/setForkManaged and the two legacy functions
  // above. Call from the feature's setup(), before begin(). The store holds at
  // most FORK_MAX_CODECS registered codecs. Downstream forks allocate ids from 0x8000
  // upward (see header comment):
  //   store.addFeature(0x8001, myFeature);
  // Adding a field to an existing feature needs no registration: pick the
  // next unused id in that message scope, add one write line and one read
  // case in the feature's codec.
  // Returns false (and registers nothing) for id 0, a duplicate id, or a
  // full table; addFeature then leaves the feature unmanaged, so its own
  // save path keeps working instead of being silently dropped.
  bool addCodec(uint16_t id, void* ctx, ForkWriteFn w, ForkReadFn r,
                ForkResetFn reset, ForkDirtyFn d, ForkClearFn c,
                ForkLegacyFn importLegacy, ForkLegacyFn removeLegacy);
  template <typename T>
  void addFeature(uint16_t id, T& obj) {
    if (addCodec(id, &obj, forkCallWrite<T>, forkCallRead<T>, forkCallReset<T>,
                 forkCallDirty<T>, forkCallClear<T>, forkCallImport<T>, forkCallRemove<T>)) {
      obj.setForkManaged(true);
    }
  }

  // With no features registered, begin() and loop() do nothing: a settings
  // file already on the node is left exactly as it is.
  void begin(FILESYSTEM* fs);
  void loop(FILESYSTEM* fs);
  void save(FILESYSTEM* fs);
  bool loaded() const { return loaded_; }
  // Save now if anything is waiting: the last chance before a reboot.
  void flush(FILESYSTEM* fs);

  // For the `settings` command.
  int numFeatures() const { return num_codecs_; }
  int featuresRefused() const { return num_refused_; }   // over the limit, or a bad or repeated id
  int unknownsKept() const { return num_unknowns_; }
  // Unknown fields that did not fit in memory at load. The next save loses them.
  int unknownsLost() const { return unknowns_lost_; }
  bool savePending() const { return anyDirty() || save_flag_.isDirty(); }
  // Failed saves in a row since the last good one. Unlike the timer's own count,
  // a new edit doesn't clear it: the edit is still not on flash.
  int failedSaves() const { return fail_streak_; }
  uint32_t msToNextTry() const { return save_flag_.msToNextTry(); }
  ForkLoadState loadState() const { return load_state_; }
  // What the last start did about damage, for features in this build:
  int featuresFromBackup() const { return from_backup_; }   // taken from the older copy
  int featuresLost() const { return lost_; }    // damaged, no other copy: start again
  int featuresBadValues() const { return bad_values_; }   // good checksum, values refused: reset
  // True until a save: the file still holds groups whose values were refused.
  bool badValuesInFile() const { return bad_in_file_; }

private:
  ForkCodec codecs_[FORK_MAX_CODECS];
  int num_codecs_;
  int num_refused_;
  ForkLoadState load_state_;

  LazySave save_flag_;
  bool loaded_;
  bool legacy_pending_;   // legacy files still to remove after the first unified save
  int fail_streak_;       // failed saves since the last good one
  int from_backup_, lost_, bad_values_;
  bool bad_in_file_;

  // Verbatim unknown top-level fields (whole encoded field incl. CRC),
  // rewritten untouched on every save. Bounded: see ForkConfig.cpp.
  struct UnknownField {
    uint8_t* data;
    uint16_t total;
  };
  UnknownField unknowns_[FORK_UNKNOWN_MAX_FIELDS];
  int num_unknowns_;
  int unknowns_lost_;
  uint32_t unknown_bytes_;

  bool anyDirty() const;
  void clearFeaturesDirty();
  ForkCodec* findCodec(uint16_t id);
  bool writeContainer(File& f);
  bool saveNow(FILESYSTEM* fs);
  // One framing pass for validation and loading. SCAN_FRAME checks
  // framing and CRCs only; SCAN_VALIDATE also decodes known fields
  // validate-only and fails on any invalid field; SCAN_DECODE applies
  // fields, resetting individual features that fail, and captures
  // unknown top-level fields into the stash.
  enum ScanMode { SCAN_FRAME, SCAN_VALIDATE, SCAN_DECODE };
  bool scanContainer(File& f, ScanMode mode);
  bool scanGroup(ForkReader& in, const uint8_t hb[4], ScanMode mode);
  static bool groupIntact(File& f, uint32_t pos, uint16_t& id, uint16_t& len);
  bool haveGroup(uint16_t id);
  // Loads the whole groups of a damaged copy; `known` counts those of this build's features.
  int salvage(FILESYSTEM* fs, const char* path, int& known);
  friend bool forkWriteContainerCb(File& f, void* ctx);
  friend bool forkValidateFrameCb(File& f, void* ctx);
  friend bool forkValidateWritebackCb(File& f, void* ctx);
  // Returns the load source, or -1 when nothing usable was decoded.
  int loadContainer(FILESYSTEM* fs);
  void freeUnknowns();
};

#endif // _FORK_CONFIG_H
