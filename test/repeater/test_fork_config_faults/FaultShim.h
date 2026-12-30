// FaultShim.h: a stand-in filesystem that can run out of space, or lose power
// at any write, remove or rename. Written for the review of this code. It
// replaces NativeShim.h in this suite.
#pragma once
#ifdef __cplusplus
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>
inline char* ltoa(long value, char* str, int base) { str[0]=0; if (base==10) sprintf(str,"%ld",value); return str; }
struct PowerCut {};
class NativeFS;
class NativeFile {
public:
  NativeFS* fs = nullptr; std::string path; size_t pos = 0; bool valid = false; bool writing=false;
  operator bool() const { return valid; }
  size_t read(uint8_t* buf, size_t len);
  size_t write(const uint8_t* buf, size_t len);
  size_t size() const;
  bool seek(uint32_t to) { if (to > size()) return false; pos = to; return true; }
  void flush() {}
  void close() {}
};
class NativeFS {
public:
  std::map<std::string, std::vector<uint8_t>> files;
  long ops = 0;            // mutating ops so far
  long cut_at = -1;        // throw PowerCut just BEFORE mutating op number cut_at (0-based); for write: after half the bytes
  size_t capacity = SIZE_MAX;   // total bytes; writes beyond are short
  size_t write_open_attempts = 0; size_t bytes_written = 0;
  std::vector<std::string> log;
  size_t used() const { size_t n=0; for (auto& kv: files) n+=kv.second.size(); return n; }
  void tick(const std::string& what) { log.push_back(what); if (ops++ == cut_at) throw PowerCut(); }
  bool exists(const char* p) { return files.count(p) > 0; }
  bool remove(const char* p) { if (!files.count(p)) return false; tick(std::string("remove ")+p); return files.erase(p) > 0; }
  void mkdir(const char*) {}
  NativeFile open(const char* p) { NativeFile f; if (files.count(p)) { f.fs=this; f.path=p; f.valid=true; } return f; }
  NativeFile open(const char* p, const char* mode, bool = true) {
    if (mode && mode[0]=='w') { write_open_attempts++; tick(std::string("openw ")+p); files[p].clear(); NativeFile f; f.fs=this; f.path=p; f.valid=true; f.writing=true; return f; }
    return open(p);
  }
  bool rename(const char* from, const char* to) {
    if (!files.count(from)) return false;
    tick(std::string("rename ")+from+" -> "+to);
    files[to] = files[from]; files.erase(from); return true;
  }
};
inline size_t NativeFile::size() const { return fs && fs->files.count(path) ? fs->files[path].size() : 0; }
inline size_t NativeFile::read(uint8_t* buf, size_t len) {
  if (!fs || !fs->files.count(path)) return 0; auto& b = fs->files[path];
  if (pos >= b.size() || len == 0) return 0; size_t n = len < b.size()-pos ? len : b.size()-pos;
  memcpy(buf, b.data()+pos, n); pos += n; return n;
}
inline size_t NativeFile::write(const uint8_t* buf, size_t len) {
  if (!fs || !writing) return 0; auto& b = fs->files[path];
  if (fs->ops == fs->cut_at) { b.insert(b.end(), buf, buf+len/2); fs->ops++; throw PowerCut(); }
  fs->ops++;
  size_t room = fs->capacity > fs->used() ? fs->capacity - fs->used() : 0; size_t n = len < room ? len : room;
  b.insert(b.end(), buf, buf+n); fs->bytes_written += n; return n;
}
using FILESYSTEM = NativeFS;
using File = NativeFile;
#endif
