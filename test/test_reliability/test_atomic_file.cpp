// Native tests for the crash-safe prefs.json replacement (AtomicFile.h): the
// old file survives a failed or interrupted save, and an interrupted save
// that got as far as a complete temporary is finished at the next boot.

#include <gtest/gtest.h>

#include <string>

#include "helpers/AtomicFile.h"   // NativeShim.h (NativeFS) is force-included

#define P "/prefs.json"
#define T "/prefs.tmp"

struct AtomicFileTest : public ::testing::Test {
  NativeFS fs;

  void put(const char* path, const std::string& s) {
    fs.files[path].assign(s.begin(), s.end());
  }
  std::string get(const char* path) {
    auto& v = fs.files[path];
    return std::string(v.begin(), v.end());
  }
  bool complete(const std::string& s) {
    put("/x", s);
    bool ok = atomicJsonFileComplete(&fs, "/x", [this](const char* p) { return fs.open(p); });
    fs.remove("/x");
    return ok;
  }
  bool save(const std::string& content) {
    return atomicJsonSave(&fs, P, T,
                          [this](const char* p) { return fs.open(p); },
                          [this](const char* p) { return fs.open(p, "w"); },
                          [&content](NativeFile& f) {
                            return f.write((const uint8_t*)content.data(), content.size()) ==
                                   content.size();
                          });
  }
  void recover() {
    atomicJsonRecover(&fs, P, T, [this](const char* p) { return fs.open(p); });
  }
};

TEST_F(AtomicFileTest, CompletenessCheck) {
  EXPECT_TRUE(complete("{}"));
  EXPECT_TRUE(complete("{\"a\":1,\"b\":{\"c\":\"x\"}}\n"));
  EXPECT_TRUE(complete("{\"pw\":\"a}b{\\\"c\"}"));   // braces and quotes inside a string
  EXPECT_FALSE(complete(""));
  EXPECT_FALSE(complete("   "));
  EXPECT_FALSE(complete("{\"a\":1"));
  EXPECT_FALSE(complete("{\"a\":{\"b\":2}"));
  EXPECT_FALSE(complete("{\"a\":\"unterminated}"));
  EXPECT_FALSE(complete("{}{"));
  EXPECT_FALSE(complete("garbage{}"));
  EXPECT_FALSE(complete("}"));
  // longer than the read buffer, cut one byte short
  std::string big = "{\"k\":\"" + std::string(300, 'x') + "\"}";
  EXPECT_TRUE(complete(big));
  big.pop_back();
  EXPECT_FALSE(complete(big));
}

TEST_F(AtomicFileTest, SaveReplacesAndLeavesNoTemporary) {
  put(P, "{\"pw\":\"old\"}");
  ASSERT_TRUE(save("{\"pw\":\"new\"}"));
  EXPECT_EQ(get(P), "{\"pw\":\"new\"}");
  EXPECT_FALSE(fs.exists(T));
  EXPECT_EQ(fs.files.size(), (size_t)1);   // no .bak either
}

TEST_F(AtomicFileTest, FirstSaveWithNoOldFile) {
  ASSERT_TRUE(save("{\"pw\":\"new\"}"));
  EXPECT_EQ(get(P), "{\"pw\":\"new\"}");
}

TEST_F(AtomicFileTest, FullFilesystemKeepsTheOldFile) {
  put(P, "{\"pw\":\"old\"}");
  fs.fail_open = true;
  EXPECT_FALSE(save("{\"pw\":\"new\"}"));
  EXPECT_EQ(get(P), "{\"pw\":\"old\"}");
  fs.fail_open = false;
  fs.fail_write = true;
  EXPECT_FALSE(save("{\"pw\":\"new\"}"));
  EXPECT_EQ(get(P), "{\"pw\":\"old\"}");
  EXPECT_FALSE(fs.exists(T));
}

TEST_F(AtomicFileTest, ShortWriteIsCaughtByTheReadBack) {
  put(P, "{\"pw\":\"old\"}");
  fs.truncate_to = 5;   // the writes were accepted, the close lost the tail
  EXPECT_FALSE(save("{\"pw\":\"new\"}"));
  EXPECT_EQ(get(P), "{\"pw\":\"old\"}");
  EXPECT_FALSE(fs.exists(T));
}

TEST_F(AtomicFileTest, ResetBeforeTheSwapKeepsTheOldFile) {
  put(P, "{\"pw\":\"old\"}");
  put(T, "{\"pw\":\"ne");   // reset mid-write of the temporary
  recover();
  EXPECT_EQ(get(P), "{\"pw\":\"old\"}");
  EXPECT_FALSE(fs.exists(T));
}

TEST_F(AtomicFileTest, ResetAfterACompleteTemporaryKeepsTheOldFile) {
  put(P, "{\"pw\":\"old\"}");
  put(T, "{\"pw\":\"new\"}");   // reset before the old file was removed
  recover();
  EXPECT_EQ(get(P), "{\"pw\":\"old\"}");
  EXPECT_FALSE(fs.exists(T));
}

TEST_F(AtomicFileTest, ResetBetweenRemoveAndRenameIsFinishedAtBoot) {
  put(T, "{\"pw\":\"new\"}");   // old file already removed
  recover();
  ASSERT_TRUE(fs.exists(P));
  EXPECT_EQ(get(P), "{\"pw\":\"new\"}");
  EXPECT_FALSE(fs.exists(T));
}

TEST_F(AtomicFileTest, TornLegacyFileIsReplacedByACompleteTemporary) {
  put(P, "{\"pw\":\"ol");
  put(T, "{\"pw\":\"new\"}");
  recover();
  EXPECT_EQ(get(P), "{\"pw\":\"new\"}");
  EXPECT_FALSE(fs.exists(T));
}

TEST_F(AtomicFileTest, RecoverWithNothingToDo) {
  recover();
  EXPECT_TRUE(fs.files.empty());
  put(P, "{\"pw\":\"old\"}");
  recover();
  EXPECT_EQ(get(P), "{\"pw\":\"old\"}");
}
