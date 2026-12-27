// The nRF52's filesystem, for a PC: the real LittleFS v1 (the version the board
// package carries), set up as the board sets it up, on a stand-in for the flash
// and its one-page cache.
//
// The chip can only erase whole 4096-byte pages, and the cache writes a page back
// when it moves to another or when LittleFS syncs. For a power cut, the flash as it
// was after a chosen number of page writes is kept, and brought back by reboot().
#pragma once
#include "FileBase.h"
#include <string.h>
#include <string>
#include <vector>
extern "C" {
#include "lfs.h"
}

struct FakeFlash {
  static const uint32_t PAGE = 4096, PAGES = 7, BLOCK = 128;
  uint8_t mem[PAGE * PAGES], at_cut[PAGE * PAGES], cache[PAGE];
  int cached = -1;
  long writes = 0, root_writes = 0;   // page writes so far, and those to page 0
  long cut_after = -1;                // power goes once this many are done
  bool was_cut = false;
  std::vector<int> pages;             // the page of each write
  FakeFlash() { memset(mem, 0xFF, sizeof(mem)); }
  void flush() {
    if (cached < 0) return;
    if (memcmp(mem + cached * PAGE, cache, PAGE) != 0) {
      if (writes == cut_after) { memcpy(at_cut, mem, sizeof(mem)); was_cut = true; }
      memcpy(mem + cached * PAGE, cache, PAGE);
      writes++;
      if (cached == 0) root_writes++;
      pages.push_back(cached);
    }
    cached = -1;
  }
  void reboot() {
    if (was_cut) memcpy(mem, at_cut, sizeof(mem));
    cut_after = -1;
  }
  void write(uint32_t addr, const uint8_t* src, uint32_t len) {   // never crosses a page: blocks don't
    const int p = (int)(addr / PAGE);
    if (p != cached) { flush(); cached = p; memcpy(cache, mem + p * PAGE, PAGE); }
    if (src) memcpy(cache + addr % PAGE, src, len); else memset(cache + addr % PAGE, 0xFF, len);
  }
  void read(uint32_t addr, uint8_t* dst, uint32_t len) const {
    memcpy(dst, (int)(addr / PAGE) == cached ? cache + addr % PAGE : mem + addr, len);
  }
};

namespace Adafruit_LittleFS_Namespace {
enum { FILE_O_READ = 0, FILE_O_WRITE = 1 };
class File;
}

class Adafruit_LittleFS {
  lfs_t _lfs;
  lfs_config _cfg;
  static FakeFlash& fl(const lfs_config* c) { return *(FakeFlash*)c->context; }
public:
  FakeFlash& flash;
  bool mounted = false;
  explicit Adafruit_LittleFS(FakeFlash& f) : flash(f) {
    memset(&_lfs, 0, sizeof(_lfs));
    memset(&_cfg, 0, sizeof(_cfg));
    _cfg.context = &f;
    _cfg.read = [](const lfs_config* c, lfs_block_t b, lfs_off_t o, void* p, lfs_size_t n) { fl(c).read(b * FakeFlash::BLOCK + o, (uint8_t*)p, n); return 0; };
    _cfg.prog = [](const lfs_config* c, lfs_block_t b, lfs_off_t o, const void* p, lfs_size_t n) { fl(c).write(b * FakeFlash::BLOCK + o, (const uint8_t*)p, n); return 0; };
    _cfg.erase = [](const lfs_config* c, lfs_block_t b) { fl(c).write(b * FakeFlash::BLOCK, nullptr, FakeFlash::BLOCK); return 0; };
    _cfg.sync = [](const lfs_config* c) { fl(c).flush(); return 0; };
    _cfg.read_size = _cfg.prog_size = _cfg.block_size = FakeFlash::BLOCK;
    _cfg.block_count = FakeFlash::PAGE * FakeFlash::PAGES / FakeFlash::BLOCK;
    _cfg.lookahead = 128;
    f.cached = -1;
    mounted = lfs_mount(&_lfs, &_cfg) == 0;
  }
  ~Adafruit_LittleFS() { if (mounted) lfs_unmount(&_lfs); }
  void format() { lfs_format(&_lfs, &_cfg); mounted = lfs_mount(&_lfs, &_cfg) == 0; }
  lfs_t* _getFS() { return &_lfs; }
  bool exists(const char* p) { lfs_info i; return lfs_stat(&_lfs, p, &i) == 0; }
  bool remove(const char* p) { return lfs_remove(&_lfs, p) == 0; }
  bool rename(const char* a, const char* b) { return lfs_rename(&_lfs, a, b) == 0; }
  bool mkdir(const char* p) { return lfs_mkdir(&_lfs, p) == 0; }
  Adafruit_LittleFS_Namespace::File open(const char* p, uint8_t mode = 0);
};

namespace Adafruit_LittleFS_Namespace {
// The board package's File: one open file, on the heap, written from its end.
class File : public FileBase {
  Adafruit_LittleFS* _fs;
  lfs_file_t* _f = nullptr;
public:
  explicit File(Adafruit_LittleFS& fs) : _fs(&fs) {}
  bool open(const char* p, uint8_t mode) {
    _f = new lfs_file_t;
    if (lfs_file_open(_fs->_getFS(), _f, p, mode == FILE_O_WRITE ? LFS_O_RDWR | LFS_O_CREAT : LFS_O_RDONLY)) { delete _f; _f = nullptr; return false; }
    if (mode == FILE_O_WRITE) lfs_file_seek(_fs->_getFS(), _f, 0, LFS_SEEK_END);
    return true;
  }
  operator bool() const { return _f != nullptr; }
  using Print::write;
  size_t write(uint8_t c) override { return write(&c, 1); }
  size_t write(const uint8_t* b, size_t n) override { const lfs_ssize_t w = lfs_file_write(_fs->_getFS(), _f, b, n); return w < 0 ? 0 : w; }
  int read() override { uint8_t c; return read(&c, 1) > 0 ? c : -1; }
  int read(void* b, uint16_t n) { return lfs_file_read(_fs->_getFS(), _f, b, n); }
  int available() override { return (int)(size() - position()); }
  bool seek(uint32_t p) { return lfs_file_seek(_fs->_getFS(), _f, p, LFS_SEEK_SET) >= 0; }
  uint32_t position() { return lfs_file_tell(_fs->_getFS(), _f); }
  uint32_t size() { return lfs_file_size(_fs->_getFS(), _f); }
  void flush() override { lfs_file_sync(_fs->_getFS(), _f); }
  void close() { if (_f) { lfs_file_close(_fs->_getFS(), _f); delete _f; _f = nullptr; } }
};
}
inline Adafruit_LittleFS_Namespace::File Adafruit_LittleFS::open(const char* p, uint8_t mode) {
  Adafruit_LittleFS_Namespace::File f(*this);
  if (mode == Adafruit_LittleFS_Namespace::FILE_O_WRITE || exists(p)) f.open(p, mode);
  return f;
}
