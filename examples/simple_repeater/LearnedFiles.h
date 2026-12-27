// LearnedFiles.h: writing a file the repeater can live without, and whether
// there's room for one.
//
// The spam scorer's name memory is 8 KB. The nRF52's internal filesystem is
// 28 KB, and a save of the settings file needs room for three copies at its
// peak: the file, its .bak and the .tmp being written. So the name memory is
// written only when the settings could still be saved, somewhat grown, beside
// it. A write that runs out of space part way also costs erases for nothing.
//
// The arithmetic is pure and host-tested; the block count comes from the
// filesystem on nRF52 (LittleFS v1). The other platforms' filesystems are far
// larger than this file, except STM32, where it is never written.

#pragma once

#include "PersistUtil.h"
#include "ForkConfig.h"   // FORK_CFG_FILE

// LittleFS v1 with 128-byte blocks stores about 118 file bytes per block
// (measured by Dale Ruane: 4352 B in 37 blocks, 8208 B in 69).
#define LEARNED_BYTES_PER_BLOCK 118
#define LEARNED_MARGIN_BLOCKS 3       // spare for directory updates
#define LEARNED_SETTINGS_GROWTH 1024  // room left for the settings file to grow

inline uint32_t learnedBlocksFor(uint32_t bytes) {
  return (bytes + LEARNED_BYTES_PER_BLOCK - 1) / LEARNED_BYTES_PER_BLOCK;
}

// `free_blocks`: unused now. `own_blocks`: held by the old copy, which goes first.
// `settings_blocks`: held by the settings file and its copies, which a save reuses.
inline bool learnedFits(uint32_t free_blocks, uint32_t own_blocks, uint32_t new_bytes,
                        uint32_t settings_blocks, uint32_t settings_bytes) {
  return free_blocks + own_blocks + settings_blocks >=
         learnedBlocksFor(new_bytes) + 3 * learnedBlocksFor(settings_bytes + LEARNED_SETTINGS_GROWTH) + LEARNED_MARGIN_BLOCKS;
}

#if defined(NRF52_PLATFORM)
#include <Adafruit_LittleFS.h>

inline int learnedCountBlock(void* ctx, lfs_block_t) {
  (*(uint32_t*)ctx)++;
  return 0;
}

inline uint32_t learnedFileSize(FILESYSTEM* fs, const char* name, const char* suffix) {
  char path[64];
  persistPath(path, sizeof(path), name, suffix);
  if (!fs->exists(path)) return 0;
  File f = fsOpenRead(fs, path);
  if (!f) return 0;
  const uint32_t n = f.size();
  f.close();
  return n;
}

// Reads filesystem metadata only; nothing is written.
inline bool learnedFileFits(FILESYSTEM* fs, const char* name, uint32_t new_bytes) {
  uint32_t used = 0;
  fs->_lockFS();
  lfs_t* lfs = fs->_getFS();
  const uint32_t total = lfs->cfg->block_count;
  const int err = lfs_traverse(lfs, learnedCountBlock, &used);
  fs->_unlockFS();
  if (err != 0 || used > total) return false;   // unknown: this file isn't worth the chance
  const uint32_t settings = learnedFileSize(fs, FORK_CFG_FILE, "");
  return learnedFits(total - used, learnedBlocksFor(learnedFileSize(fs, name, "")), new_bytes,
                     learnedBlocksFor(settings) + learnedBlocksFor(learnedFileSize(fs, FORK_CFG_FILE, PERSIST_BAK_SUFFIX)) +
                       learnedBlocksFor(learnedFileSize(fs, FORK_CFG_FILE, PERSIST_TMP_SUFFIX)),
                     settings);
}
#elif defined(STM32_PLATFORM)
inline bool learnedFileFits(FILESYSTEM*, const char*, uint32_t) { return false; }
#else
inline bool learnedFileFits(FILESYSTEM*, const char*, uint32_t) { return true; }
#endif

// Open a small single-copy file to write `bytes` over it from the start. On the
// nRF52's LittleFS the new blocks are written first and the directory entry
// changes once, on close: one write to the directory's flash page instead of
// three (remove, create, close), and a power cut leaves the old copy whole.
// A file that would shrink, and every other platform, is recreated.
inline File fsOpenRewrite(FILESYSTEM* fs, const char* name, size_t bytes) {
#if defined(NRF52_PLATFORM)
  File f = fs->open(name, FILE_O_WRITE);   // existing or new, positioned at its end
  if (f && f.size() <= bytes && f.seek(0)) return f;
  if (f) f.close();
#else
  (void)bytes;
#endif
  return fsOpenWrite(fs, name);
}
