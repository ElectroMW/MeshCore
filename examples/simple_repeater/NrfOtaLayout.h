// NrfOtaLayout.h - shared nRF52 OTA flash layout and status page record.
//
// This header is the single home for the fork's nRF52 OTA addresses and the
// append journal record format. It is included by the app (OtaUpdate.cpp via
// NrfSlotIo) and by the Stage0 loader, which boots before Arduino and before
// the SoftDevice, so nothing here may pull in Arduino headers. Keep it to
// stdint, stddef and one CRC helper.
//
// Two nRF52 layouts share this journal format. All nRF52 repeaters are
// nRF52840, 1 MB internal flash:
//
// Dual slot (no external flash boards, stripped builds):
//   0x00000 SoftDevice S140 to 0x26000 (v6) or 0x27000 (v7)
//   Stage0  1 page at SD end, never written by the app
//   0x28000 primary journal page
//   0x29000 Slot A, 98 pages to 0x8B000, running app, linked here
//   0x8B000 Slot B, 96 image pages, then swap scratch at 0xEB000
//   0xEC000 secondary journal page
//   0xED000 InternalFS 28 KB, bootloader above
//   Stage0 swaps Slot A and Slot B page by page (same link address, so
//   OP_COPY stays byte exact), journals each page, then jumps to Slot A.
//
// QSPI single slot (boards with external flash, full builds):
//   App one page after Stage0 at the SoftDevice end (0x27000 or 0x28000),
//   ending at 0xEB000 and linked there
//   0xEB000 secondary journal page, 0xEC000 primary, 0xED000 InternalFS
//   QSPI staged image at offset 0, backup of the running image at 1 MB.
//   The app stages into QSPI, appends a copy job, and resets. Stage0 backs
//   up the running internal image to the QSPI backup area, copies the staged
//   image inward, journals each page, then jumps to the app entry.
//
// Both tracks journal the same record types. A fresh image gets 3 trial
// boots without a confirm before Stage0 restores the backup or swaps back.
// The app confirms with the health probe once the radio answers and the
// running SHA matches the job. The app never writes Stage0.

#ifndef _NRF_OTA_LAYOUT_H
#define _NRF_OTA_LAYOUT_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace nrf_ota {

constexpr uint32_t kStatusAddr = 0x28000;
constexpr uint32_t kSlotA = 0x29000;
constexpr uint32_t kSlotB = 0x8B000;
constexpr uint32_t kSlotsEnd = 0xED000;
constexpr uint32_t kPageSize = 4096;
constexpr uint32_t kSlotPages = 98;
constexpr uint32_t kSlotSize = kSlotPages * kPageSize;
constexpr uint32_t kAppCapPages = 96;
constexpr uint32_t kAppCapSize = kAppCapPages * kPageSize;
// Dual slot swap uses one spare page beyond the app cap as a crash-safe
// backup for the in-flight page. The app cap is 96 pages inside a 98 page
// slot, so page 96 of Slot B is never image data.
constexpr uint32_t kDualBackupAddr = kSlotB + kAppCapPages * kPageSize;
constexpr uint32_t kDualStatusSpareAddr = kDualBackupAddr + kPageSize;
// QSPI single slot track. The internal app base is the linker ORIGIN
// (0x27000 for S140 v6 or 0x28000 for v7), one page after Stage0,
// exported as __app_base so the running length is the same on both
// SoftDevice versions. kQspiMaxSize is the staged region size
// in external flash; the usable staged size is the internal slot
// (kQspiStatusSpareAddr minus __app_base), which is smaller, so slotSize()
// reports the internal slot and Stage0 never copies past the spare page.
// QSPI needs 2 MB of external flash (staged at 0 plus backup at 1 MB).
// Boards with 1 MB flash (IS25LP080D) use dual slot instead.
constexpr uint32_t kQspiStatusAddr = 0xEC000;
constexpr uint32_t kQspiStatusSpareAddr = kQspiStatusAddr - kPageSize;
static_assert(kDualStatusSpareAddr + kPageSize == kSlotsEnd, "dual journal must fit");
constexpr uint32_t kQspiStagedOff = 0;
constexpr uint32_t kQspiBackupOff = 1048576;
constexpr uint32_t kQspiMaxSize = 1048576;

// CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF. Same polynomial as the OTA wire
// CRC in PersistUtil.h, duplicated here so Stage0 needs no Arduino header.
inline uint16_t crc16Ccitt(const uint8_t* data, size_t len) {
  uint16_t crc = 0xFFFF;
  for (size_t i = 0; i < len; i++) {
    crc ^= (uint16_t)data[i] << 8;
    for (uint8_t b = 0; b < 8; b++) {
      crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
    }
  }
  return crc;
}

inline uint16_t le16(const uint8_t* p) {
  return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

inline uint32_t le32(const uint8_t* p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

inline void putLe16(uint8_t* p, uint16_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
}

inline void putLe32(uint8_t* p, uint32_t v) {
  for (int k = 0; k < 4; k++) p[k] = (uint8_t)(v >> (8 * k));
}

// Status journal record types. Erased flash reads as 0xFF in the type byte,
// so an erased tail is free space and a torn write fails CRC and is ignored.
constexpr uint8_t kRecJob = 1;      // swap pending, full record
constexpr uint8_t kRecProgress = 2;  // swap resume point, compact record
constexpr uint8_t kRecSwapped = 3;  // swap complete, trial 0, full record
constexpr uint8_t kRecTrial = 4;    // trial incremented, full record
constexpr uint8_t kRecConfirm = 5;  // running image confirmed, full record

constexpr uint8_t kMagic0 = 0x4E;  // 'N'
constexpr uint8_t kMagic1 = 0x4F;  // 'O'
constexpr uint8_t kVersion = 1;

// Full record: 86 bytes on the wire. Field offsets are frozen for Stage0
// compatibility: only a new record type, never a moved field.
constexpr size_t kFullLen = 86;
constexpr size_t kFullMagicOff = 0;
constexpr size_t kFullTypeOff = 2;
constexpr size_t kFullVerOff = 3;
constexpr size_t kFullSeqOff = 4;
constexpr size_t kFullProgressOff = 6;
constexpr size_t kFullTrialOff = 8;
constexpr size_t kFullDirOff = 10;  // 0 = to staged (trial), 1 = to previous (confirm)
constexpr size_t kFullPadOff = 11;
constexpr size_t kFullSizeNewOff = 12;
constexpr size_t kFullSizeOldOff = 16;
constexpr size_t kFullShaNewOff = 20;
constexpr size_t kFullShaOldOff = 52;
constexpr size_t kFullCrcOff = 84;

// Compact progress record: 16 bytes on the wire.
constexpr size_t kProgressLen = 16;
constexpr size_t kProgressMagicOff = 0;
constexpr size_t kProgressTypeOff = 2;
constexpr size_t kProgressVerOff = 3;
constexpr size_t kProgressSeqOff = 4;
constexpr size_t kProgressPagesOff = 6;
constexpr size_t kProgressCrcOff = 14;

constexpr uint32_t kMaxTrialBoots = 3;

// Hardware watchdog (WDT at 0x40010000). Stage0 starts it for a copy job and
// for the trial boot that follows; the app starts it in setup() on every boot
// (ResetGuard.h) and feeds it from loop(). Both use this one configuration,
// because a running watchdog cannot be reconfigured. It pauses while the CPU
// sleeps, so event-driven sleep cannot trip it, and catches a spinning hang.
// A soft reset leaves it running; a power-on, brownout, pin or watchdog reset
// clears it.
constexpr uint32_t kWdtBase = 0x40010000;
constexpr uint32_t kWdtTimeoutS = 60;
inline volatile uint32_t& wdtReg(uint32_t off) { return *(volatile uint32_t*)(kWdtBase + off); }
inline bool wdtRunning() { return (wdtReg(0x400) & 1u) != 0; }
inline void wdtStart() {
  if (wdtRunning()) return;
  wdtReg(0x50C) = 0;                          // CONFIG: pause in sleep and debug halt
  wdtReg(0x504) = kWdtTimeoutS * 32768u - 1;  // CRV, 32.768 kHz ticks
  wdtReg(0x508) = 1;                          // RREN: RR[0]
  wdtReg(0x000) = 1;                          // TASKS_START
}
inline void wdtFeed() {
  if (wdtRunning()) wdtReg(0x600) = 0x6E524635u;
}

inline bool sealFull(uint8_t* rec) {
  uint16_t crc = crc16Ccitt(rec, kFullCrcOff);
  putLe16(rec + kFullCrcOff, crc);
  return true;
}

inline bool verifyFull(const uint8_t* rec) {
  if (rec[kFullMagicOff] != kMagic0 || rec[kFullMagicOff + 1] != kMagic1) return false;
  if (rec[kFullVerOff] != kVersion) return false;
  return crc16Ccitt(rec, kFullCrcOff) == le16(rec + kFullCrcOff);
}

inline bool sealProgress(uint8_t* rec) {
  uint16_t crc = crc16Ccitt(rec, kProgressCrcOff);
  putLe16(rec + kProgressCrcOff, crc);
  return true;
}

inline bool verifyProgress(const uint8_t* rec) {
  if (rec[kProgressMagicOff] != kMagic0 || rec[kProgressMagicOff + 1] != kMagic1) return false;
  if (rec[kProgressVerOff] != kVersion) return false;
  return crc16Ccitt(rec, kProgressCrcOff) == le16(rec + kProgressCrcOff);
}

struct JournalTail {
  bool empty = true;
  uint8_t last_type = 0;
  uint8_t last_full_type = 0;
  uint16_t last_seq = 0;
  uint16_t free_off = 0;
  uint16_t progress = 0;
  uint16_t trial = 0;
  uint8_t dir = 0;
  uint32_t size_new = 0;
  uint32_t size_old = 0;
  uint8_t sha_new[32] = {};
  uint8_t sha_old[32] = {};
};

inline uint16_t nextSeq(uint16_t seq) {
  return seq == UINT16_MAX ? 1 : (uint16_t)(seq + 1);
}

inline bool erased(const uint8_t* bytes, size_t len) {
  for (size_t i = 0; i < len; ++i) {
    if (bytes[i] != 0xFF) return false;
  }
  return true;
}

inline void scanJournalPage(const uint8_t* page, JournalTail& tail) {
  tail = JournalTail();
  size_t off = 0;
  while (off + kProgressLen <= kPageSize) {
    const uint8_t* rec = page + off;
    const uint8_t type = rec[kFullTypeOff];
    const bool progress = type == kRecProgress;
    const size_t len = progress ? kProgressLen : kFullLen;
    if (off + len > kPageSize) break;
    if (progress) {
      if (tail.last_full_type != kRecJob || !verifyProgress(rec)) break;
    } else if ((type != kRecJob && type != kRecSwapped && type != kRecTrial &&
                type != kRecConfirm) || !verifyFull(rec)) {
      break;
    }
    const uint16_t seq = le16(rec + kFullSeqOff);
    if (seq == 0 || (!tail.empty && seq != nextSeq(tail.last_seq))) break;
    tail.empty = false;
    tail.last_type = type;
    tail.last_seq = seq;
    tail.progress = le16(rec + kFullProgressOff);
    if (!progress) {
      tail.last_full_type = type;
      tail.trial = le16(rec + kFullTrialOff);
      tail.dir = rec[kFullDirOff];
      tail.size_new = le32(rec + kFullSizeNewOff);
      tail.size_old = le32(rec + kFullSizeOldOff);
      memcpy(tail.sha_new, rec + kFullShaNewOff, 32);
      memcpy(tail.sha_old, rec + kFullShaOldOff, 32);
    }
    off += len;
  }
  tail.free_off = off;
}

// Flash adapters expose two memory-mapped pages and page-relative erase/write.
// Never erase the page holding the newest valid record. A rollover starts the
// other page with a complete record, so either page alone can recover the job.
template <typename Flash>
class Journal {
 public:
  explicit Journal(Flash flash) : flash(flash) {}

  unsigned scan(JournalTail& tail) const {
    scanJournalPage(flash.page(0), tail);
    JournalTail other;
    scanJournalPage(flash.page(1), other);
    // Live pages are at most one page of records apart, including at wrap.
    const uint16_t distance = (uint16_t)(other.last_seq - tail.last_seq);
    if (!other.empty && (tail.empty || (distance != 0 && distance < 0x8000u))) {
      tail = other;
      return 1;
    }
    return 0;
  }

  bool appendFull(uint8_t type, uint16_t progress, uint16_t trial, uint8_t dir,
                  uint32_t size_new, uint32_t size_old, const uint8_t* sha_new,
                  const uint8_t* sha_old, bool rotate = false) {
    JournalTail tail;
    const unsigned active = scan(tail);
    return writeFull(active, tail, type, progress, trial, dir, size_new, size_old,
                     sha_new, sha_old, rotate);
  }

  bool appendProgress(uint16_t progress) {
    JournalTail tail;
    const unsigned active = scan(tail);
    if (tail.last_full_type != kRecJob) return false;
    if (!space(active, tail.free_off, kProgressLen)) {
      return writeFull(active, tail, kRecJob, progress, tail.trial, tail.dir,
                       tail.size_new, tail.size_old, tail.sha_new, tail.sha_old, true);
    }
    uint8_t rec[kProgressLen] = {kMagic0, kMagic1, kRecProgress, kVersion};
    putLe16(rec + kProgressSeqOff, nextSeq(tail.last_seq));
    putLe16(rec + kProgressPagesOff, progress);
    sealProgress(rec);
    return write(active, tail.free_off, rec, sizeof(rec));
  }

 private:
  Flash flash;

  bool space(unsigned page, size_t off, size_t len) const {
    return off + len <= kPageSize && erased(flash.page(page) + off, len);
  }

  bool write(unsigned page, size_t off, const uint8_t* rec, size_t len) {
    return flash.write(page, off, rec, len) && memcmp(flash.page(page) + off, rec, len) == 0;
  }

  bool writeFull(unsigned page, const JournalTail& tail, uint8_t type, uint16_t progress,
                 uint16_t trial, uint8_t dir, uint32_t size_new, uint32_t size_old,
                 const uint8_t* sha_new, const uint8_t* sha_old, bool rotate) {
    size_t off = tail.free_off;
    if (rotate || !space(page, off, kFullLen)) {
      if (!tail.empty) page ^= 1u;
      // The app flash cache can erase the page it writes. Its full records
      // always take this path, even when there is space on the current page.
      if (!flash.erase(page) || !erased(flash.page(page), kPageSize)) return false;
      off = 0;
    }
    uint8_t rec[kFullLen] = {kMagic0, kMagic1, type, kVersion};
    putLe16(rec + kFullSeqOff, nextSeq(tail.last_seq));
    putLe16(rec + kFullProgressOff, progress);
    putLe16(rec + kFullTrialOff, trial);
    rec[kFullDirOff] = dir;
    putLe32(rec + kFullSizeNewOff, size_new);
    putLe32(rec + kFullSizeOldOff, size_old);
    memcpy(rec + kFullShaNewOff, sha_new, 32);
    memcpy(rec + kFullShaOldOff, sha_old, 32);
    sealFull(rec);
    return write(page, off, rec, sizeof(rec));
  }
};

// Compact SHA-256 for Stage0, which links no library. Stage0 hashes the image
// it is about to copy against the digest in the job record, so a staged or
// backup image that reads back wrong is never written over the app. Byte at a
// time and small rather than fast. Good for inputs below 512 MB.
class Sha256Lite {
 public:
  Sha256Lite() : total(0) {
    static const uint32_t iv[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                                   0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    memcpy(h, iv, sizeof(h));
  }
  void update(const uint8_t* data, size_t len) {
    for (size_t i = 0; i < len; i++) {
      buf[total++ & 63u] = data[i];
      if ((total & 63u) == 0) block();
    }
  }
  void finish(uint8_t out[32]) {
    const uint32_t bits = total * 8u;
    uint8_t b = 0x80;
    update(&b, 1);
    b = 0;
    while ((total & 63u) != 56u) update(&b, 1);
    for (int k = 7; k >= 0; k--) {   // 64-bit big-endian length, high half zero
      b = k < 4 ? (uint8_t)(bits >> (8 * k)) : 0;
      update(&b, 1);
    }
    for (int i = 0; i < 32; i++) out[i] = (uint8_t)(h[i / 4] >> (8 * (3 - i % 4)));
  }

 private:
  uint32_t h[8];
  uint32_t total;
  uint8_t buf[64];

  static uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }
  void block() {
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
        0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
        0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
        0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
        0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
        0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
      w[i] = ((uint32_t)buf[4 * i] << 24) | ((uint32_t)buf[4 * i + 1] << 16) |
             ((uint32_t)buf[4 * i + 2] << 8) | buf[4 * i + 3];
    }
    for (int i = 16; i < 64; i++) {
      const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t v[8];
    memcpy(v, h, sizeof(v));
    // The working variables a..h stay in place and the names rotate one slot
    // per round instead (no array shift, which the compiler turns into a
    // memmove call that Stage0 does not link). 64 rounds end back in step.
    for (unsigned i = 0; i < 64; i++) {
      uint32_t& va = v[(0u - i) & 7u];
      const uint32_t vb = v[(1u - i) & 7u], vc = v[(2u - i) & 7u];
      uint32_t& vd = v[(3u - i) & 7u];
      const uint32_t ve = v[(4u - i) & 7u], vf = v[(5u - i) & 7u], vg = v[(6u - i) & 7u];
      uint32_t& vh = v[(7u - i) & 7u];
      const uint32_t s1 = rotr(ve, 6) ^ rotr(ve, 11) ^ rotr(ve, 25);
      const uint32_t ch = (ve & vf) ^ (~ve & vg);
      const uint32_t t1 = vh + s1 + ch + k[i] + w[i];
      const uint32_t s0 = rotr(va, 2) ^ rotr(va, 13) ^ rotr(va, 22);
      const uint32_t maj = (va & vb) ^ (va & vc) ^ (vb & vc);
      vd += t1;
      vh = t1 + s0 + maj;
    }
    for (int i = 0; i < 8; i++) h[i] += v[i];
  }
};

// Stage0 job gates, shared with the host tests.
//
// A job is "fresh" until its first progress record: nothing has been erased in
// the app area yet, so a job that cannot be done is cancelled and the app that
// is there boots. Past that point the app area is partly rewritten and the
// loader can only retry.
inline bool jobSizesValid(const JournalTail& tail, uint32_t cap, bool need_old) {
  if (tail.size_new == 0 || tail.size_new > cap) return false;
  return !need_old || (tail.size_old != 0 && tail.size_old <= cap);
}

// Ends a pending job without running it: a confirm record for the image that
// is installed now, which the job record calls the old one. The app then sees
// no update in flight (expectedRunning() is false, its boot marker is dropped).
template <typename J>
bool cancelJob(J& journal, const JournalTail& tail) {
  return journal.appendFull(kRecConfirm, 0, 0, 0, tail.size_old, tail.size_new, tail.sha_old,
                            tail.sha_new);
}

}  // namespace nrf_ota

#endif  // _NRF_OTA_LAYOUT_H
