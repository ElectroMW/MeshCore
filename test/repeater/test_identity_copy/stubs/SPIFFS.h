#pragma once

#include <FS.h>

struct SPIFFSFS : fs::FS {
  Chip* chip = nullptr;
  uint32_t base = 0, size = 0;

  bool begin(bool format) {
    if (on && on->mounted()) return true;
    on.reset(new Spiffs(*chip, base, size));
    if (on->mount() || (format && on->format())) return true;
    on.reset();
    return false;
  }
  void end() { on.reset(); }
  bool format() { return on && on->format(); }
  size_t totalBytes() { return info(true); }
  size_t usedBytes() { return info(false); }
private:
  size_t info(bool total) {
    u32_t t = 0, u = 0;
    if (on && on->mounted()) SPIFFS_info(on->raw(), &t, &u);
    return total ? t : u;
  }
};
extern SPIFFSFS SPIFFS;
