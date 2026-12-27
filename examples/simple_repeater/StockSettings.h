// Keeps a repeater's identity and settings when its owner moves it from stock
// MeshCore by USB, on boards where our flash layout differs from stock's.
// How it works and what it does in each case: docs/keep_stock_settings.md.
//
// This file and StockSettings.cpp hold the decisions and use no ESP32 code, so
// the native tests run them. StockSettingsEsp32.cpp connects them to a board.
#pragma once

#include <stdint.h>

// Stock's default.csv: where its settings are.
#define STOCK_FS_ADDR   0x290000u
#define STOCK_FS_SIZE   0x160000u

// Our layout on this board.
struct StockLayout {
  uint32_t spare_addr;   // the second app slot. It isn't in use when this runs
  uint32_t new_addr;     // our settings area
  uint32_t new_size;

  // On 4 MB boards our area is the last part of stock's.
  bool overlaps() const { return new_addr < STOCK_FS_ADDR + STOCK_FS_SIZE; }
};

enum StockStep : uint8_t {   // in the order they happen
  STOCK_STEP_BEGIN,          // a move is about to start, or carry on
  STOCK_STEP_COPIED,         // a checked copy is in the spare slot
  STOCK_STEP_FORMATTED,      // our settings area is empty
  STOCK_STEP_FIRST_FILE,     // one file is in it
  STOCK_STEP_ALL_FILES,      // all files are in it, and read back the same
  STOCK_STEP_STOCK_ERASED,   // in a later start: only the copy is left to erase
};

// What the move needs from the board. Every call returns false if it failed.
class StockFlash {
public:
  virtual bool read(uint32_t addr, void* dest, uint32_t len) = 0;         // anywhere
  virtual bool writeSpare(uint32_t offset, const void* src, uint32_t len) = 0;
  virtual bool eraseSpare(uint32_t offset, uint32_t len) = 0;             // whole sectors

  virtual bool newFormat() = 0;                                           // and mount
  virtual bool newMount() = 0;                                            // never formats
  virtual bool newRead(const char* name, void* dest, uint32_t len) = 0;   // the start of a file
  virtual bool newWrite(const char* name, uint32_t src_addr, uint32_t len) = 0;
  virtual bool newMatches(const char* name, uint32_t src_addr, uint32_t len) = 0;
  virtual void newClose() = 0;                                            // unmount

  // Do these 96 bytes hold a public key, and the private key it belongs to?
  virtual bool identityOk(const uint8_t id[96]) = 0;

  // Our area can't be used in this start. These hand over the old files, one
  // after the other, to run on from memory: a name, then its data in pieces.
  virtual bool runFile(const char* name) = 0;
  virtual bool runData(const uint8_t* data, uint32_t len) = 0;
  virtual void runDrop() = 0;                                             // the last one isn't whole

  virtual void onStep(StockStep) { }
};

enum StockResult : uint8_t {
  STOCK_NONE,          // nothing to do: every normal start. Our area isn't mounted yet
  STOCK_LEFT_ALONE,    // this board has settings of its own. They're mounted
  STOCK_FINISHED,      // an earlier start moved everything. It's mounted and checked, and the old data is gone
  STOCK_MOVED,         // written and read back. The next start checks it. Don't mount our area
  STOCK_POSTPONED,     // not moved. Don't mount our area. The next start tries again
};

enum StockMode : uint8_t {
  STOCK_TRY,
  STOCK_READ_ONLY,     // write nothing: a move that's waiting is postponed
  STOCK_HANDS_OFF,     // don't even look. Not for moveStockSettings()
};

// `crashes` is how many starts in a row crashed, or hung until a watchdog
// stepped in, during the move. Power cuts don't count.
inline StockMode stockModeAfter(uint32_t crashes) {
  return crashes < 3 ? STOCK_TRY : crashes < 6 ? STOCK_READ_ONLY : STOCK_HANDS_OFF;
}

// Call before our settings area is mounted.
//
// Whatever fails, whichever reading is wrong, and whenever the power goes, a
// whole copy of the identity stays on flash. Stock's files and the copy are
// erased only in a later start than the one that made the move, once that has
// mounted our area without formatting it and loaded the same identity.
StockResult moveStockSettings(StockFlash& flash, const StockLayout& layout, StockMode mode = STOCK_TRY);
