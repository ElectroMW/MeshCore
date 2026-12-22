#pragma once

// Will a staged save of `bytes` fit, now and on every later save?
//
// A staged config (PersistUtil.h saveStaged) needs room for three copies at
// its peak: the canonical file, its .bak, and the .tmp being written. On the
// nRF52's 28 KB internal filesystem a long rule list does not fit three times,
// and a save that cannot fit fails on every retry while the change lives in
// RAM only and is lost at the next reboot. The CLI asks here before it
// accepts a change that grows a config, so the operator gets an error instead
// of an OK that does not survive.
//
// The arithmetic is pure and host-tested; the block count comes from the
// filesystem on nRF52 (LittleFS v1). Other platforms have megabytes of
// filesystem and report "fits".

#include <stdint.h>

// LittleFS v1 with 128-byte blocks stores about 118 file bytes per block
// (measured: 4352 B in 37 blocks, 8208 B in 69).
#define FS_SPACE_BYTES_PER_BLOCK 118
// blocks kept spare for directory updates while the three copies coexist
#define FS_SPACE_MARGIN_BLOCKS 3

inline uint32_t fsSpaceBlocksFor(uint32_t bytes) {
  return (bytes + FS_SPACE_BYTES_PER_BLOCK - 1) / FS_SPACE_BYTES_PER_BLOCK;
}

// `free_blocks`: unused blocks now. `own_blocks`: blocks the config's own
// files (canonical, .bak, .tmp) hold now, which a save reuses.
inline bool fsStagedSetFits(uint32_t free_blocks, uint32_t own_blocks, uint32_t new_bytes) {
  return free_blocks + own_blocks >= 3 * fsSpaceBlocksFor(new_bytes) + FS_SPACE_MARGIN_BLOCKS;
}

// A single-copy file (PacketFilter.cpp saveSingle: the old copy is removed
// before the new one is written) needs its own size once, plus the margin.
inline bool fsSingleFits(uint32_t free_blocks, uint32_t own_blocks, uint32_t new_bytes) {
  return free_blocks + own_blocks >= fsSpaceBlocksFor(new_bytes) + FS_SPACE_MARGIN_BLOCKS;
}

#if defined(NRF52_PLATFORM)
#include <Adafruit_LittleFS.h>
#include "PersistUtil.h"

inline int fsSpaceCountBlock(void* ctx, lfs_block_t) {
  (*(uint32_t*)ctx)++;
  return 0;
}

inline uint32_t fsSpaceFileBlocks(FILESYSTEM* fs, const char* name, const char* suffix) {
  char path[64];
  persistPath(path, sizeof(path), name, suffix);
  if (!fs->exists(path)) return 0;
  File f = fsOpenRead(fs, path);
  if (!f) return 0;
  uint32_t n = fsSpaceBlocksFor(f.size());
  f.close();
  return n;
}

// Reads filesystem metadata only; nothing is written. `single`: a single-copy file.
inline bool fsStagedSaveFits(FILESYSTEM* fs, const char* name, uint32_t new_bytes, bool single = false) {
  uint32_t used = 0;
  fs->_lockFS();
  lfs_t* lfs = fs->_getFS();
  const uint32_t total = lfs->cfg->block_count;
  const int err = lfs_traverse(lfs, fsSpaceCountBlock, &used);
  fs->_unlockFS();
  if (err != 0 || used > total) return true;   // unknown: do not refuse on a guess
  const uint32_t own = fsSpaceFileBlocks(fs, name, "") +
                       fsSpaceFileBlocks(fs, name, PERSIST_BAK_SUFFIX) +
                       fsSpaceFileBlocks(fs, name, PERSIST_TMP_SUFFIX);
  return single ? fsSingleFits(total - used, own, new_bytes) : fsStagedSetFits(total - used, own, new_bytes);
}
#else
template <typename FS>
inline bool fsStagedSaveFits(FS*, const char*, uint32_t, bool = false) { return true; }
#endif
