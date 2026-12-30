// The Arduino file classes, on the real SPIFFS library and a simulated chip.
// Files behave as esp_spiffs.c and VFSImpl.cpp make them: opening one for
// writing empties it and writes the time, and its content goes out at the end.
#pragma once

#include <Stream.h>

#include "FlashChip.h"

extern uint32_t g_time;   // what the board's clock says

namespace fs {

class File : public Stream {
  struct Handle {
    Spiffs* fs;
    std::string name;
    bool writing;
    Bytes data;
    size_t pos = 0;
    ~Handle() {
      if (!writing || !fs->raw() || data.empty()) return;
      spiffs_file f = SPIFFS_open(fs->raw(), name.c_str(), SPIFFS_WRONLY, 0);
      if (f < 0) return;
      SPIFFS_write(fs->raw(), f, data.data(), data.size());
      SPIFFS_close(fs->raw(), f);
    }
  };
  std::shared_ptr<Handle> _h;
public:
  File() { }
  File(Spiffs* fs, const std::string& name, bool writing) : _h(new Handle{ fs, name, writing }) {
    if (!writing) fs->get(name, _h->data);   // nothing, or a part, if it's damaged
  }
  operator bool() const { return (bool)_h; }
  void close() { _h.reset(); }
  using Print::write;
  size_t write(uint8_t b) override { return write(&b, 1); }
  size_t write(const uint8_t* b, size_t n) override {
    if (!_h || !_h->writing) return 0;
    _h->data.insert(_h->data.end(), b, b + n);
    return n;
  }
  int available() override { return _h ? _h->data.size() - _h->pos : 0; }
  int read() override { return available() > 0 ? _h->data[_h->pos++] : -1; }
  size_t read(uint8_t* b, size_t n) { return readBytes(b, n); }
  time_t getLastWrite() {
    spiffs_stat s;
    uint32_t t = 0;
    if (_h && SPIFFS_stat(_h->fs->raw(), _h->name.c_str(), &s) == SPIFFS_OK) memcpy(&t, s.meta, sizeof(t));
    return t;
  }
};

class FS {
public:
  std::unique_ptr<Spiffs> on;

  bool exists(const char* name) {
    spiffs_stat s;
    return on && on->mounted() && SPIFFS_stat(on->raw(), name, &s) == SPIFFS_OK;
  }
  bool remove(const char* name) { return on && on->mounted() && on->remove(name); }
  void mkdir(const char*) { }
  File open(const char* name, const char* mode = "r", bool = false) {
    if (!on || !on->mounted()) return File();
    if (mode[0] == 'r') return exists(name) ? File(on.get(), name, false) : File();
    spiffs_file f = SPIFFS_open(on->raw(), name, SPIFFS_CREAT | SPIFFS_TRUNC | SPIFFS_WRONLY, 0);
    if (f < 0) return File();
    SPIFFS_fupdate_meta(on->raw(), f, &g_time);
    SPIFFS_close(on->raw(), f);
    return File(on.get(), name, true);
  }
};

}  // namespace fs
using fs::File;
