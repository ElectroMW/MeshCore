#pragma once

#include <stddef.h>
#include <stdint.h>

// A bounded negative lookup cache for one directory pass. Hash collisions
// cause an ordinary filesystem lookup, so they can never hide a saved file.
class BootFileIndex {
public:
  bool add(const char* path) {
    if (count_ == sizeof(names_) / sizeof(names_[0])) return false;
    names_[count_++] = hash(path);
    return true;
  }

  void complete() { complete_ = true; }
  void invalidate() { complete_ = false; }

  bool definitelyMissing(const char* path) const {
    if (!complete_ || path[0] != '/' || path[1] == '\0') return false;
    const uint32_t key = hash(path);
    for (size_t i = 0; i < count_; ++i) {
      if (names_[i] == key) return false;
    }
    return true;
  }

private:
  static uint32_t hash(const char* path) {
    if (path[0] == '/') ++path; // Directory entries may omit the leading slash.
    uint32_t result = 2166136261u;
    while (*path) {
      result = (result ^ static_cast<uint8_t>(*path++)) * 16777619u;
    }
    return result;
  }

  uint32_t names_[96];
  size_t count_ = 0;
  bool complete_ = false;
};
