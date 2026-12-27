// A node upgraded from BBN Brew 0.3.2 or 0.3.3, on the nRF52's own filesystem.
#include <gtest/gtest.h>
#include <lfs.h>
#include <Arduino.h>
#include "RepeaterFeature.h"
#include "ForkConfig.h"

RepeaterFeature& oldCopiesFeature();

static bool put(FILESYSTEM& fs, const char* path, size_t n) {
  File f = fs.open(path, FILE_O_WRITE);
  if (!f) return false;
  const std::string s(n, 'x');
  const bool ok = f.write((const uint8_t*)s.data(), n) == n;
  f.close();
  return ok;
}

struct OldCopies : public ::testing::Test {
  FakeFlash flash;
  Adafruit_LittleFS fs{flash};
  void SetUp() override { if (!fs.mounted) fs.format(); }
};

TEST_F(OldCopies, SettingsFitAgainAfterTheUpgrade) {
  ASSERT_TRUE(put(fs, "/_main.id", 96));
  ASSERT_TRUE(put(fs, "/filter_cfg", 1500));
  ASSERT_TRUE(put(fs, "/spam_names", 8200));
  ASSERT_TRUE(put(fs, "/spam_names.bak", 8200));
  ASSERT_TRUE(put(fs, "/spam_names.tmp", 5000));   // a save that a power cut stopped
  ASSERT_FALSE(put(fs, "/new", 6000));
  fs.remove("/new");
  oldCopiesFeature().begin(&fs);
  EXPECT_TRUE(put(fs, "/new", 6000));
  EXPECT_TRUE(fs.exists("/spam_names"));
  EXPECT_FALSE(fs.exists("/spam_names.bak"));
  EXPECT_FALSE(fs.exists("/spam_names.tmp"));
}

TEST_F(OldCopies, TheOnlyCopyAndOtherFilesAreKept) {
  put(fs, "/spam_lines.bak", 100);
  put(fs, "/filter_cfg", 100);
  put(fs, "/filter_cfg.bak", 100);
  put(fs, "/fork_cfg.bak", 100);
  oldCopiesFeature().begin(&fs);
  for (const char* f : { "/spam_lines.bak", "/filter_cfg", "/filter_cfg.bak", "/fork_cfg.bak" }) EXPECT_TRUE(fs.exists(f)) << f;
}

TEST_F(OldCopies, NothingIsWrittenWhenThereIsNothingToFree) {
  put(fs, "/spam_names", 8200);
  flash.writes = 0;
  oldCopiesFeature().begin(&fs);
  EXPECT_EQ(flash.writes, 0);
}

// A spare copy is deleted only when the main file can be read.
TEST_F(OldCopies, ACopyIsKeptWhenItsMainFileIsMissingOrEmpty) {
  put(fs, "/spam_names.bak", 300);        // no main file
  put(fs, "/spam_names.tmp", 300);
  put(fs, "/spam_lines", 0);              // an empty main file
  put(fs, "/spam_lines.bak", 300);
  put(fs, "/spam_lines.tmp", 300);
  put(fs, "/spam_model", 400);            // a good one: its copies go
  put(fs, "/spam_model.bak", 400);
  oldCopiesFeature().begin(&fs);
  for (const char* f : { "/spam_names.bak", "/spam_names.tmp", "/spam_lines.bak", "/spam_lines.tmp" }) EXPECT_TRUE(fs.exists(f)) << f;
  EXPECT_FALSE(fs.exists("/spam_model.bak"));
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
