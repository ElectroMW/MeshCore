// The ESP32's SPIFFS file system for a PC: the real SPIFFS library on a simulated
// flash chip that can lose power at any write or erase, fail them, or run full.
// Opening to write empties the file at once (SPIFFS_TRUNC, as the Arduino SPIFFS
// class does); writes are buffered as stdio does.
#pragma once
#include "FileBase.h"
#ifdef __cplusplus
#include "SpiffsChip.h"
#include <memory>

namespace fs {
class FS;
class File : public FileBase {
  struct Handle {
    spiffs* f = nullptr;
    spiffs_file h = -1;
    std::string out;   // stdio's buffer: what is written goes to SPIFFS in 4 KB pieces, and at close
    bool flush() {
      const bool ok = out.empty() || SPIFFS_write(f, h, (void*)out.data(), out.size()) == (s32_t)out.size();
      out.clear();
      return ok;
    }
    ~Handle() { if (h >= 0) { flush(); SPIFFS_close(f, h); } }
  };
  std::shared_ptr<Handle> _h;
public:
  File() {}
  File(spiffs* f, spiffs_file h) : _h(new Handle) { _h->f = f; _h->h = h; }
  operator bool() const { return _h && _h->h >= 0; }
  using Print::write;
  size_t write(uint8_t c) override { return write(&c, 1); }
  size_t write(const uint8_t* b, size_t n) override {
    if (!*this || n == 0) return 0;
    _h->out.append((const char*)b, n);
    if (_h->out.size() >= 4096 && !_h->flush()) return 0;
    return n;
  }
  int read() override { uint8_t c; return read(&c, 1) == 1 ? c : -1; }
  size_t read(uint8_t* b, size_t n) {
    if (!*this) return 0;
    const s32_t r = SPIFFS_read(_h->f, _h->h, b, n);
    return r < 0 ? 0 : (size_t)r;
  }
  int available() override {
    if (!*this) return 0;
    spiffs_stat st;
    const s32_t at = SPIFFS_lseek(_h->f, _h->h, 0, SPIFFS_SEEK_CUR);
    if (at < 0 || SPIFFS_fstat(_h->f, _h->h, &st) != SPIFFS_OK) return 0;
    return (int)(st.size - at);
  }
  int peek() override { return -1; }
  size_t size() const { spiffs_stat st; return *this && SPIFFS_fstat(_h->f, _h->h, &st) == SPIFFS_OK ? st.size : 0; }
  void close() { if (_h && _h->h >= 0) { _h->flush(); SPIFFS_close(_h->f, _h->h); _h->h = -1; } }
};

class FS {
public:
  Spiffs s;
  bool ok;
  FS(Chip& c, uint32_t size) : s(c, 0, size) { ok = s.mount(); }
  spiffs* f() { return s._fs.get(); }
  bool exists(const char* p) { spiffs_stat st; return ok && SPIFFS_stat(f(), p, &st) == SPIFFS_OK; }
  bool remove(const char* p) { return ok && s.remove(p); }
  bool mkdir(const char*) { return true; }
  bool rename(const char* a, const char* b) { return ok && SPIFFS_rename(f(), a, b) == SPIFFS_OK; }
  File open(const char* p, const char* m = "r", bool = false) {
    if (!ok) return File();
    const bool w = *m == 'w';
    const spiffs_file h = SPIFFS_open(f(), p, w ? (SPIFFS_CREAT | SPIFFS_TRUNC | SPIFFS_WRONLY) : SPIFFS_RDONLY, 0);
    return h < 0 ? File() : File(f(), h);
  }
};
}
using fs::File;
#endif
