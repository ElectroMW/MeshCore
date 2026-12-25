#if defined(ESP32)
#include "PersistUtil.h"
#include "BootTiming.h"
#include <SPIFFS.h>
#include <dirent.h>
#include <errno.h>

ScopedBootFileIndex* ScopedBootFileIndex::active_ = nullptr;

ScopedBootFileIndex::ScopedBootFileIndex(FILESYSTEM* fs) : fs_(fs) {
  if (fs != &SPIFFS || active_) return;
  // The repeater mounts Arduino SPIFFS at its default VFS path, /spiffs.
  // readdir enumerates names without opening each file.
  BBN_BOOT_MARK("SPIFFS directory scan start");
  DIR* dir = opendir("/spiffs");
  if (!dir) {
    BBN_BOOT_MARK("SPIFFS directory scan unavailable");
    return;
  }
  for (;;) {
    errno = 0;
    struct dirent* entry = readdir(dir);
    if (!entry) {
      if (!errno) {
        names_.complete();
        active_ = this;
      }
      break;
    }
    if (!names_.add(entry->d_name)) break;
  }
  closedir(dir);
  BBN_BOOT_MARK(active_ == this ? "SPIFFS directory index ready" : "SPIFFS directory index unavailable");
}

ScopedBootFileIndex::~ScopedBootFileIndex() {
  if (active_ == this) active_ = nullptr;
}

bool ScopedBootFileIndex::missing(FILESYSTEM* fs, const char* path) {
  return active_ && active_->fs_ == fs && active_->names_.definitelyMissing(path);
}

void ScopedBootFileIndex::invalidate(FILESYSTEM* fs) {
  if (active_ && active_->fs_ == fs) active_->names_.invalidate();
}
#endif
