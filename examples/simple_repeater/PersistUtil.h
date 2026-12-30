// PersistUtil.h — persistence helpers shared by the simple_repeater fork's
// saved configs (filter and battery). Fork-owned code; the lazy dirty-save
// pattern and the per-platform file opens used to be spelled out in each
// config's markDirty()/loop()/load()/save(), which meant keeping several
// copies of the same platform #if blocks in step. New persisted configs
// should use these instead (CliUtil.h does the same for the CLI helpers).

#ifndef _PERSIST_UTIL_H
#define _PERSIST_UTIL_H

#include <Arduino.h>
#include <helpers/IdentityStore.h>   // FILESYSTEM typedef
#if defined(ESP32)
#include "BootFileIndex.h"

// Used during synchronous ESP32 repeater startup. It skips absent paths;
// the existing readers still validate all saved records.
class ScopedBootFileIndex {
public:
  explicit ScopedBootFileIndex(FILESYSTEM* fs);
  ~ScopedBootFileIndex();
  ScopedBootFileIndex(const ScopedBootFileIndex&) = delete;
  ScopedBootFileIndex& operator=(const ScopedBootFileIndex&) = delete;
  static bool missing(FILESYSTEM* fs, const char* path);
  static void invalidate(FILESYSTEM* fs);

private:
  static ScopedBootFileIndex* active_;
  FILESYSTEM* fs_;
  BootFileIndex names_;
};
#endif

inline bool bootFileExists(FILESYSTEM* fs, const char* path) {
#if defined(ESP32)
  if (ScopedBootFileIndex::missing(fs, path)) return false;
#endif
  return fs->exists(path);
}

// Every config saves lazily: a mutation marks it dirty and loop() writes it
// once this delay has passed (the ClientACL pattern), so a burst of CLI edits
// costs one flash write instead of one per edit.
#define LAZY_SAVE_DELAY_MS 3000

// A failed save is tried again after the same delay, and then each failure in
// a row doubles the wait, up to this.
// Trying every 3 s for ever would wear the flash out.
#define LAZY_SAVE_RETRY_MAX_MS 600000   // 10 minutes

// Dirty flag plus write-back timer for one persisted config.
//
// Elapsed time is computed in uint32_t so that a millis() wrap is handled for a
// full cycle. The host's `unsigned long` is 64-bit, so writing these fields as
// unsigned long would silently make host tests unable to model the wrap the MCU
// actually has.
class LazySave {
  bool dirty;
  uint8_t fails;   // failed tries in a row since the last edit or success
  uint32_t dirty_since;
  uint32_t delayMs() const {
    const uint8_t doublings = fails == 0 ? 0 : (fails < 9 ? fails - 1 : 8);
    const uint32_t ms = (uint32_t)LAZY_SAVE_DELAY_MS << doublings;
    return ms < LAZY_SAVE_RETRY_MAX_MS ? ms : LAZY_SAVE_RETRY_MAX_MS;
  }
public:
  LazySave() : dirty(false), fails(0), dirty_since(0) {}
  // An edit. It's tried after the normal short delay, however many tries
  // failed before it.
  void markDirty() { dirty = true; fails = 0; dirty_since = millis(); }
  bool isDirty() const { return dirty; }
  bool due() const { return dirty && (uint32_t)(millis() - dirty_since) >= delayMs(); }

  // For status replies.
  uint8_t failures() const { return fails; }
  uint32_t msToNextTry() const {
    const uint32_t gone = (uint32_t)(millis() - dirty_since), wait = delayMs();
    return dirty && gone < wait ? wait - gone : 0;
  }

  // The config reached the disk. Only call this after a confirmed write.
  void clear() { dirty = false; fails = 0; }

  // A save attempt failed: stay dirty and wait longer before the next try.
  // Without this, due() stays true on every loop iteration and a full or
  // failing filesystem is opened and truncated at firmware-loop speed.
  void retryLater() {
    if (!dirty) return;
    dirty_since = millis();
    if (fails < 255) fails++;
  }

  // Forget pending work entirely — a reload or a reset-to-defaults, which must
  // not inherit an edit the file no longer reflects.
  void reset() { dirty = false; fails = 0; dirty_since = 0; }
};

// Config integrity is length-checked at the file level: a truncated file is
// detected on load, but a torn write that happens to be exactly the right
// length is not. A record checksum can only be added when the record layout
// changes (see the fork invariant in AGENTS.md) — the filter's config v7 did
// exactly that, so each rule record there carries a CRC-16 over its payload.
// Channel records and every other config keep the length-only story until
// their own layout change adds one. No sidecar file: a second file is a second
// thing to go missing.

// CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF, no reflection, no final xor.
// Bitwise and table-free — config records are tiny and flash is scarcer than
// cycles here. First user: the filter's v7 rule record, over its payload bytes.
// The update form lets a streamed field (ForkConfig) accumulate the same CRC
// over bytes written or read in chunks; the one-shot form is unchanged.
inline uint16_t crc16_ccitt_update(uint16_t crc, const uint8_t* data, size_t len) {
  for (size_t i = 0; i < len; i++) {
    crc ^= (uint16_t)data[i] << 8;
    for (uint8_t b = 0; b < 8; b++) {
      crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
    }
  }
  return crc;
}
inline uint16_t crc16_ccitt(const uint8_t* data, size_t len) {
  return crc16_ccitt_update(0xFFFF, data, len);
}

// Config file integers are little-endian by definition, whatever the host
// byte order: encode and decode them explicitly, never by aliasing a u16.
inline void putU16le(uint8_t* dst, uint16_t v) {
  dst[0] = (uint8_t)(v & 0xFF);
  dst[1] = (uint8_t)(v >> 8);
}
inline uint16_t getU16le(const uint8_t* src) {
  return (uint16_t)src[0] | ((uint16_t)src[1] << 8);
}

// Open for reading, whatever the platform's default mode is.
inline File fsOpenRead(FILESYSTEM* fs, const char* name) {
#if defined(RP2040_PLATFORM)
  return fs->open(name, "r");
#else
  return fs->open(name);
#endif
}
// Open for writing, replacing whatever is there: the platforms that cannot
// truncate in place want the old file removed first.
inline File fsOpenWrite(FILESYSTEM* fs, const char* name) {
#if defined(ESP32)
  ScopedBootFileIndex::invalidate(fs);
#endif
#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
  fs->remove(name);
  return fs->open(name, FILE_O_WRITE);
#elif defined(RP2040_PLATFORM)
  return fs->open(name, "w");
#else
  return fs->open(name, "w", true);
#endif
}

// ---------------------------------------------------------------- staged save
//
// Truncating the live config in place destroys the only good copy the moment a
// write fails or power drops — and a battery-powered repeater is exactly where
// brownouts happen. So a save is staged: write a scratch file, read it BACK and
// validate it, keep the previous good file as a backup, and only then promote.
// The caller keeps its dirty flag until this reports success.
//
// Config record bytes are unchanged. This is machinery around the file, not a
// new format: `.tmp` and `.bak` are filesystem state, and neither is ever read
// as a config on its own terms (a boot ignores `.tmp` entirely — an uncommitted
// scratch file is not a config).
//
// Hardware note: this sequence is recoverable at the application level. It is
// not a proof of atomicity against a brownout at the filesystem layer.

#define PERSIST_TMP_SUFFIX ".tmp"
#define PERSIST_BAK_SUFFIX ".bak"

// `name` + suffix, bounded.
inline void persistPath(char* dst, size_t sz, const char* name, const char* suffix) {
  if (sz == 0) return;
  size_t n = strlen(name);
  size_t s = strlen(suffix);
  if (n + s >= sz) { dst[0] = 0; return; }
  memcpy(dst, name, n);
  memcpy(dst + n, suffix, s + 1);
}

// Write one config file's records, and validate a file's records. Both get an
// open File by reference and the caller's context; neither may depend on live
// feature state, because validation runs on a scratch file that must be checked
// without disturbing counters, rate history or suspension.
typedef bool (*PersistWriteFn)(File& f, void* ctx);
typedef bool (*PersistValidateFn)(File& f, void* ctx);

#if defined(NRF52_PLATFORM)
// Write a file over itself from the start. LittleFS puts the new blocks beside
// the old ones and changes the directory entry once, on close, so a power cut
// leaves the whole old file or the whole new one, and the directory's flash
// page is written once instead of once per remove, create, close and rename.
// A write that runs out of space is not committed.
// Records shorter than the file leave its old tail behind them: that mixture is
// removed and the file written afresh (three more directory writes, only when a
// config shrinks). saveStaged() keeps a good copy in the other file meanwhile.
inline bool fsRewriteWhole(FILESYSTEM* fs, const char* name, PersistWriteFn writeFn, void* ctx) {
  for (uint8_t pass = 0; pass < 2; pass++) {
    File f = fs->open(name, FILE_O_WRITE);   // existing or new
    if (!f) break;
    const bool ok = f.seek(0) && writeFn(f, ctx);
    const bool whole = f.position() >= f.size();
    f.close();
    if (!ok) break;
    if (whole) return true;
    fs->remove(name);
  }
  return false;
}

struct PersistCopySrc { FILESYSTEM* fs; const char* name; };
inline bool persistCopyWrite(File& dst, void* ctx) {
  PersistCopySrc* c = (PersistCopySrc*)ctx;
  File src = fsOpenRead(c->fs, c->name);
  if (!src) return false;
  uint8_t buf[64];
  bool ok = true;
  for (;;) {
    const int n = src.read(buf, sizeof(buf));
    if (n <= 0) break;
    if (dst.write(buf, n) != (size_t)n) { ok = false; break; }
  }
  src.close();
  return ok;
}

inline bool persistUsable(FILESYSTEM* fs, const char* name, PersistValidateFn fn, void* ctx) {
  File check = fsOpenRead(fs, name);
  if (!check) return false;
  const bool ok = fn(check, ctx);
  check.close();
  return ok;
}
#endif

// Save `name` as a staged transaction. Returns true only once the new canonical
// file is committed AND read back as valid; on any failure the caller must keep
// its dirty flag and retry later. Either the complete old config or the complete
// new one remains loadable — never a mixture.
// Three questions, three callbacks, because conflating them is a bug waiting to
// happen: `writeFn` writes records; `writebackFn` checks the scratch file holds
// exactly what we just wrote; `usableFn` only asks whether an existing file is a
// config this firmware could load at all — used for the canonical and backup, so
// a stale-but-valid config is never mistaken for an unusable one.
#if defined(NRF52_PLATFORM)
__attribute__((noinline))   // one shared copy, not one in every caller
#endif
inline bool saveStaged(FILESYSTEM* fs, const char* name,
                       PersistWriteFn writeFn, void* write_ctx,
                       PersistValidateFn writebackFn, void* writeback_ctx,
                       PersistValidateFn usableFn, void* usable_ctx) {
  char tmp[64], bak[64];
  persistPath(tmp, sizeof(tmp), name, PERSIST_TMP_SUFFIX);
  persistPath(bak, sizeof(bak), name, PERSIST_BAK_SUFFIX);

#if defined(NRF52_PLATFORM)
  // The nRF52 has no scratch file and no renames. The good canonical is copied
  // over the backup, then the new records are written over the canonical. A power
  // cut leaves each file whole, old or new, and the canonical is never absent.
  // It also means 2 writes, not 9, of the flash page holding the root directory:
  // a power cut while that page is being erased can lose the whole filesystem.
  fs->remove(tmp);   // left by older firmware
  // Nothing good on disk yet (a first save): the new records go to the backup
  // instead, so a power cut while the canonical is created finds them there.
  const bool good = fs->exists(name) && persistUsable(fs, name, usableFn, usable_ctx);
  if (good || !fs->exists(bak)) {
    PersistCopySrc src = { fs, name };
    if (!fsRewriteWhole(fs, bak, good ? persistCopyWrite : writeFn, good ? (void*)&src : write_ctx) ||
        !persistUsable(fs, bak, good ? usableFn : writebackFn, good ? usable_ctx : writeback_ctx)) return false;
  }
  // A canonical that fails the read-back is retried by the caller; until then
  // a boot loads the backup.
  return fsRewriteWhole(fs, name, writeFn, write_ctx) && persistUsable(fs, name, writebackFn, writeback_ctx);
#else
  // 1. write the scratch file. fsOpenWrite() recreates it, which the platforms
  //    that append to an existing file require.
  File f = fsOpenWrite(fs, tmp);
  if (!f) return false;
  bool ok = writeFn(f, write_ctx);
  f.flush();
  f.close();
  if (!ok) { fs->remove(tmp); return false; }

  // 2. read the scratch file back through the same validator. This is the only
  //    check this layer can make on the bytes: flush()/close() return void, so a
  //    successful write API call is not evidence the file is usable.
  {
    File check = fsOpenRead(fs, tmp);
    if (!check) { fs->remove(tmp); return false; }
    ok = writebackFn(check, writeback_ctx);
    check.close();
  }
  if (!ok) { fs->remove(tmp); return false; }

  // 3. preserve the current good config as the backup. An INVALID canonical
  //    must never displace a valid backup, so it is only removed (never
  //    rotated in) — which also means promotion needs no rename-over-existing.
  if (fs->exists(name)) {
    bool canonical_good = false;
    {
      File check = fsOpenRead(fs, name);
      if (check) { canonical_good = usableFn(check, usable_ctx); check.close(); }
    }
    if (canonical_good) {
      if (fs->exists(bak) && !fs->remove(bak)) return false;
      if (!fs->rename(name, bak)) return false;
    } else if (!fs->remove(name)) {
      return false;   // cannot clear it, so promotion would need rename-over
    }
  }

  // 4. promote. The backup is still valid if this fails.
  if (!fs->rename(tmp, name)) return false;
  return true;
#endif
}

// Which file a load took its config from, so the caller can mark a repair save.
enum PersistLoadSource {
  PERSIST_LOAD_NONE = 0,      // nothing usable: the caller keeps its defaults
  PERSIST_LOAD_CANONICAL,     // the live config
  PERSIST_LOAD_RECOVERED,     // the last-good backup: schedule a repair save
};

// Decide WHICH file to load: the canonical one when it validates, otherwise the
// last-good backup. This returns the chosen PATH rather than an open File because
// the nRF52/STM32 file type has no default constructor, so a File cannot be
// handed back through an out-parameter on every platform. The caller opens it.
//
// Only one file is open at a time — the Arduino filesystem API documents
// single-open use, so each attempt is opened, validated and closed in turn.
inline PersistLoadSource chooseConfigToLoad(FILESYSTEM* fs, const char* name,
                                            PersistValidateFn usableFn, void* ctx,
                                            char* out_path, size_t out_sz) {
#if defined(ESP32)
  // Arduino SPIFFS exists() already opens the file. Try the open directly
  // unless the startup directory scan proved the path absent.
  if (!ScopedBootFileIndex::missing(fs, name)) {
#else
  if (fs->exists(name)) {
#endif
    File f = fsOpenRead(fs, name);
    if (f) {
      bool ok = usableFn(f, ctx);
      f.close();
      if (ok) {
        if (strlen(name) < out_sz) { strcpy(out_path, name); return PERSIST_LOAD_CANONICAL; }
        return PERSIST_LOAD_NONE;
      }
    }
  }
  char bak[64];
  persistPath(bak, sizeof(bak), name, PERSIST_BAK_SUFFIX);
#if defined(ESP32)
  if (!ScopedBootFileIndex::missing(fs, bak)) {
#else
  if (fs->exists(bak)) {
#endif
    File f = fsOpenRead(fs, bak);
    if (f) {
      bool ok = usableFn(f, ctx);
      f.close();
      if (ok) {
        if (strlen(bak) < out_sz) { strcpy(out_path, bak); return PERSIST_LOAD_RECOVERED; }
        return PERSIST_LOAD_NONE;
      }
    }
  }
  return PERSIST_LOAD_NONE;
}

#endif // _PERSIST_UTIL_H
