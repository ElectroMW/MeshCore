// The ESP32's filesystem, for a PC: opening to write empties the file at once,
// and each write, remove and rename is on flash when it returns. It can run out
// of space, and it can lose power before any of them, or half way through a write.
#pragma once
#include "FileBase.h"
#include <map>
#include <string>
#include <string.h>

struct PowerCut {};

namespace fs {
class FS;
class File : public FileBase {
  FS* _fs = nullptr;
  std::string _path;
  size_t _pos = 0;
  std::string* data() const;
public:
  File() {}
  File(FS* fs, const std::string& p) : _fs(fs), _path(p) {}
  operator bool() const { return _fs != nullptr; }
  using Print::write;
  size_t write(uint8_t c) override { return write(&c, 1); }
  size_t write(const uint8_t* b, size_t n) override;
  int read() override { uint8_t c; return read(&c, 1) ? c : -1; }
  size_t read(uint8_t* b, size_t n) {
    std::string* d = data();
    if (!d || _pos >= d->size()) return 0;
    n = std::min(n, d->size() - _pos);
    memcpy(b, d->data() + _pos, n);
    _pos += n;
    return n;
  }
  int available() override { std::string* d = data(); return d ? (int)(d->size() - _pos) : 0; }
  size_t size() const { std::string* d = data(); return d ? d->size() : 0; }
  void close() { _fs = nullptr; }
};
class FS {
public:
  std::map<std::string, std::string> files;
  size_t capacity = SIZE_MAX;
  long ops = 0, cut_at = -1;
  bool fail_rename = false;
  size_t used() const { size_t n = 0; for (auto& f : files) n += f.second.size(); return n; }
  void tick() { if (ops++ == cut_at) throw PowerCut(); }
  bool exists(const char* p) { return files.count(p) > 0; }
  bool remove(const char* p) { if (!exists(p)) return false; tick(); return files.erase(p) > 0; }
  bool mkdir(const char*) { return true; }
  bool rename(const char* a, const char* b) {   // SPIFFS won't rename over a file
    if (fail_rename || !exists(a) || exists(b)) return false;
    tick();
    files[b] = files[a];
    files.erase(a);
    return true;
  }
  File open(const char* p, const char* mode = "r", bool = false) {
    if (mode[0] == 'w') { tick(); files[p].clear(); return File(this, p); }
    return exists(p) ? File(this, p) : File();
  }
};
inline std::string* File::data() const { return _fs && _fs->files.count(_path) ? &_fs->files[_path] : nullptr; }
inline size_t File::write(const uint8_t* b, size_t n) {
  std::string* d = data();
  if (!d) return 0;
  if (_fs->ops == _fs->cut_at) d->append((const char*)b, n / 2);
  _fs->tick();
  const size_t used = _fs->used();
  n = std::min(n, _fs->capacity > used ? _fs->capacity - used : 0);
  d->append((const char*)b, n);
  return n;
}
}
using fs::File;
