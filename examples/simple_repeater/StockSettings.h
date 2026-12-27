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

enum StockStep : uint8_t {   // in the order they happen. Used to test power cuts
  STOCK_STEP_COPIED = 1,     // a checked copy is in the spare slot
  STOCK_STEP_FORMATTED,      // our settings area is empty
  STOCK_STEP_FIRST_FILE,     // one file is in it
  STOCK_STEP_ALL_FILES,      // all files are in it, and read back the same
  STOCK_STEP_STOCK_ERASED,   // only the copy in the spare slot is left to erase
};

// What the move needs from the board. Every call returns false if it failed.
class StockFlash {
public:
  virtual bool read(uint32_t addr, void* dest, uint32_t len) = 0;         // anywhere
  virtual bool writeSpare(uint32_t offset, const void* src, uint32_t len) = 0;
  virtual bool eraseSpare(uint32_t offset, uint32_t len) = 0;             // whole sectors

  virtual bool newFormat() = 0;                                           // and mount
  virtual bool newWrite(const char* name, uint32_t src_addr, uint32_t len) = 0;
  virtual bool newMatches(const char* name, uint32_t src_addr, uint32_t len) = 0;
  virtual void newClose() = 0;                                            // unmount

  // Do these 96 bytes hold a private key and the public key that belongs to it?
  virtual bool identityOk(const uint8_t id[96]) = 0;
  virtual void onStep(StockStep) { }
};

enum StockResult : uint8_t {
  STOCK_NONE,          // nothing to do: every normal start
  STOCK_LEFT_ALONE,    // this board has settings of its own. Stock's were retired
  STOCK_MOVED,         // identity and settings copied
  STOCK_NO_IDENTITY,   // stock's identity was damaged, so nothing was copied
  STOCK_GAVE_UP,       // failed too often. Starts as a new node
};

// Call before our settings area is mounted.
StockResult moveStockSettings(StockFlash& flash, const StockLayout& layout);
