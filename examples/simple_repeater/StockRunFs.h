// A small file system in memory, for a repeater whose move from stock isn't
// finished (see docs/keep_stock_settings.md). It runs on its old settings from
// here, so that nothing on flash is touched. Changes last until it restarts.
#pragma once

#include <FS.h>
#include <FSImpl.h>

#include <memory>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>

struct RunFile {
  std::string name;
  uint8_t* data = nullptr;
  size_t len = 0, cap = 0;

  explicit RunFile(const char* n) : name(n) { }
  RunFile(const RunFile&) = delete;
  ~RunFile() { free(data); }

  // False, with nothing changed, if it's too big or memory is short.
  bool append(const uint8_t* src, size_t n) {
    static const size_t MAX_LEN = 16 * 1024;
    if (n > MAX_LEN || len + n > MAX_LEN) return false;
    if (len + n > cap) {
      const size_t want = (len + n + 511) & ~(size_t)511;
      uint8_t* bigger = (uint8_t*)realloc(data, want);
      if (!bigger) return false;
      data = bigger;
      cap = want;
    }
    memcpy(data + len, src, n);
    len += n;
    return true;
  }
};
typedef std::shared_ptr<RunFile> RunFilePtr;

class RunFileHandle : public fs::FileImpl {
  RunFilePtr _file;
  size_t _pos;
  bool _writable;
public:
  RunFileHandle(RunFilePtr f, bool writable) : _file(f), _pos(writable ? f->len : 0), _writable(writable) { }
  size_t write(const uint8_t* buf, size_t size) override {   // always at the end
    if (!_file || !_writable || !_file->append(buf, size)) return 0;
    _pos = _file->len;
    return size;
  }
  size_t read(uint8_t* buf, size_t size) override {
    if (!_file || _pos >= _file->len) return 0;
    const size_t left = _file->len - _pos, n = size < left ? size : left;
    memcpy(buf, _file->data + _pos, n);
    _pos += n;
    return n;
  }
  bool seek(uint32_t pos, fs::SeekMode mode) override {
    if (!_file) return false;
    const size_t to = mode == fs::SeekSet ? pos : mode == fs::SeekCur ? _pos + pos : _file->len - pos;
    if (to > _file->len) return false;
    _pos = to;
    return true;
  }
  size_t position() const override { return _pos; }
  size_t size() const override { return _file ? _file->len : 0; }
  void flush() override { }
  bool setBufferSize(size_t) override { return true; }
  void close() override { _file.reset(); }
  time_t getLastWrite() override { return 0; }
  const char* path() const override { return _file ? _file->name.c_str() : nullptr; }
  const char* name() const override { return path(); }
  boolean isDirectory() override { return false; }
  fs::FileImplPtr openNextFile(const char*) override { return fs::FileImplPtr(); }
  boolean seekDir(long) override { return false; }
  String getNextFileName() override { return String(); }
  String getNextFileName(bool*) override { return String(); }
  void rewindDirectory() override { }
  operator bool() override { return (bool)_file; }
};

class RunFs : public fs::FSImpl {
  static const size_t MAX_FILES = 24;
  std::vector<RunFilePtr> _files;

  int find(const char* path) const {
    for (size_t i = 0; i < _files.size(); i++) {
      if (_files[i]->name == path) return i;
    }
    return -1;
  }
public:
  size_t started_with = 0;   // how many old files were handed over
  size_t count() const { return _files.size(); }

  RunFilePtr create(const char* path) {
    remove(path);
    if (_files.size() >= MAX_FILES || strcmp(path, "/packet_log") == 0) return RunFilePtr();
    _files.push_back(std::make_shared<RunFile>(path));
    return _files.back();
  }

  fs::FileImplPtr open(const char* path, const char* mode, const bool) override {
    const int i = find(path);
    const bool reading = !mode || mode[0] == 'r';
    RunFilePtr f;
    if (i >= 0 && (reading || mode[0] == 'a')) f = _files[i];
    else if (!reading) f = create(path);
    if (!f) return fs::FileImplPtr();
    return std::make_shared<RunFileHandle>(f, !reading);
  }
  bool exists(const char* path) override { return find(path) >= 0; }
  bool rename(const char* from, const char* to) override {
    if (find(from) < 0) return false;
    if (strcmp(from, to) == 0) return true;
    remove(to);
    _files[find(from)]->name = to;
    return true;
  }
  bool remove(const char* path) override {
    const int i = find(path);
    if (i < 0) return false;
    _files.erase(_files.begin() + i);
    return true;
  }
  bool mkdir(const char*) override { return true; }
  bool rmdir(const char*) override { return true; }
};
