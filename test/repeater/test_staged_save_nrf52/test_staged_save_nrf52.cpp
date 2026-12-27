// A save of the shared settings file on the nRF52: the real store, on the real
// LittleFS. A power cut or full storage leaves the old settings or the new, and
// the save rewrites the root directory's flash page no more than it must.

#include <gtest/gtest.h>
#include <lfs.h>
#include <Arduino.h>
#include "ForkConfig.h"

struct Text : public ForkNoLegacy {
  std::string value;
  bool dirty = false;
  bool forkWrite(ForkWriter& out) { return out.emitRaw((const uint8_t*)value.data(), value.size()); }
  bool forkRead(ForkReader& in, uint32_t end, bool apply) {
    std::string v(end - in.position(), 0);
    if (!in.readInto((uint8_t*)&v[0], v.size())) return false;
    if (apply) value = v;
    return true;
  }
  void forkReset() { value.clear(); }
  bool forkDirty() const { return dirty; }
  void forkClearDirty() { dirty = false; }
  void setForkManaged(bool) {}
  void forkImportLegacy(FILESYSTEM*) {}
};

// One run of the firmware, from start-up.
struct Node {
  Adafruit_LittleFS fs;
  Text filter, clock;
  ForkConfig store;
  explicit Node(FakeFlash& flash) : fs(flash) {
    if (!fs.mounted) fs.format();
    store.addFeature(FORK_FIELD_FILTER, filter);
    store.addFeature(FORK_FIELD_CLOCK, clock);
    store.begin(&fs);
  }
  void edit(const std::string& v) {
    filter.value = v;
    filter.dirty = true;
    store.loop(&fs);
    g_mock_millis += LAZY_SAVE_DELAY_MS + 1;
    store.loop(&fs);
  }
};

static void put(FILESYSTEM& fs, const char* path, size_t n) {
  File f = fs.open(path, FILE_O_WRITE);
  const std::string s(n, 'x');
  f.write((const uint8_t*)s.data(), n);
  f.close();
}

static const std::string OLD(1500, 'o');

static void fill(FakeFlash& flash, size_t other) {
  Node n(flash);
  put(n.fs, "/_main.id", 96);
  if (other) put(n.fs, "/other", other);
  n.clock.value = "clock settings";
  n.edit("first");
  n.edit(OLD);
}

TEST(StagedSaveNrf52, APowerCutLeavesTheOldSettingsOrTheNew) {
  long cuts = 0;
  for (size_t other : { 0, 3500, 7000, 11000 }) {
    for (size_t size : { (size_t)10, OLD.size(), (size_t)2500 }) {   // shorter, the same, longer
      const std::string now(size, 'n');
      for (long k = 0;; k++) {
        FakeFlash flash;
        fill(flash, other);
        { Node n(flash); flash.writes = 0; flash.cut_after = k; n.edit(now); }
        const bool cut = flash.was_cut;
        flash.reboot();
        Node n(flash);
        const std::string at = std::to_string(size) + " bytes, cut after " + std::to_string(k) + ", " + std::to_string(other);
        EXPECT_TRUE(n.fs.mounted) << at;
        EXPECT_TRUE(n.filter.value == OLD || n.filter.value == now) << at;
        EXPECT_EQ(n.clock.value, "clock settings") << at;
        EXPECT_TRUE(n.fs.exists("/_main.id")) << at;
        if (!cut) { EXPECT_EQ(n.filter.value, now) << at; break; }
        cuts++;
      }
    }
  }
  EXPECT_GT(cuts, 40);
}

TEST(StagedSaveNrf52, ASaveRewritesTheRootPageAboutTwice) {
  FakeFlash flash;
  fill(flash, 5000);
  Node n(flash);
  flash.root_writes = 0;
  for (int i = 0; i < 20; i++) n.edit(std::string(1500, 'a' + i));
  EXPECT_LE(flash.root_writes, 60);   // 9 a save through a scratch file and renames
}

TEST(StagedSaveNrf52, FullStorageKeepsTheOldSettings) {
  int failed = 0;
  for (size_t other = 14000; other < 24000; other += 400) {
    FakeFlash flash;
    fill(flash, 0);
    { Node n(flash); put(n.fs, "/other", other); }
    const std::string now(4000, 'n');
    bool saved;
    { Node n(flash); n.edit(now); saved = !n.store.savePending(); }
    Node n(flash);
    EXPECT_EQ(n.filter.value, saved ? now : OLD) << other;
    EXPECT_EQ(n.clock.value, "clock settings") << other;
    if (!saved) failed++;
  }
  EXPECT_GT(failed, 0);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
