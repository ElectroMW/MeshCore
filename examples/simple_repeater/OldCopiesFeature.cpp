// OldCopiesFeature.cpp: gives back storage that BBN Brew 0.3.2 and 0.3.3 left in
// use. By Dale Ruane, from his spam-integration.
//
// They saved the spam filter's 8 KB name memory with a backup copy, and a cut
// save left a third. On the nRF52's 28 KB of storage that can leave no room to
// save settings. A downloaded spam model had a backup too. Current firmware
// makes no such copies, so they go at start-up. The files themselves stay, and
// so does a backup that is the only copy.

#include <Arduino.h>
#include "PersistUtil.h"
#include "RepeaterFeature.h"

class OldCopiesFeature : public RepeaterFeature {
public:
  void begin(FILESYSTEM* fs) override {
    static const char* const files[] = { "/spam_names", "/spam_lines", "/spam_model", "/spam_model_prev" };
    char path[24];
    for (const char* name : files) {
      persistPath(path, sizeof(path), name, PERSIST_TMP_SUFFIX);
      if (fs->exists(path)) fs->remove(path);
      if (!fs->exists(name)) continue;
      persistPath(path, sizeof(path), name, PERSIST_BAK_SUFFIX);
      if (fs->exists(path)) fs->remove(path);
    }
  }
};

RepeaterFeature& oldCopiesFeature() {
  static OldCopiesFeature feature;
  return feature;
}
