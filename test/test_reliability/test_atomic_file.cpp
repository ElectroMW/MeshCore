// Native tests for the crash-safe prefs.json replacement (AtomicFile.h): the
// old file survives a failed or interrupted save, and an interrupted save
// that got as far as a complete temporary is finished at the next boot.

#include <gtest/gtest.h>

#include <map>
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

// ---------------------------------------------------------------- in place
// atomicJsonRewrite() needs a file that can be written over from the start. This
// stand-in behaves as LittleFS does: writes go to a private copy that replaces
// the stored file on close, bytes past the written part keep their old content,
// and a failed write is never committed.

struct RwStore {
  std::map<std::string, std::string> files;
  size_t room = SIZE_MAX;   // bytes a file may hold: a full filesystem
  bool exists(const char* p) { return files.count(p) > 0; }
};
struct RwFile {
  RwStore* st = nullptr;
  std::string path, data;
  size_t pos = 0;
  bool failed = false, writing = false;
  operator bool() const { return st != nullptr; }
  bool seek(uint32_t p) { pos = p; return true; }
  uint32_t position() const { return (uint32_t)pos; }
  uint32_t size() const { return (uint32_t)data.size(); }
  size_t read(uint8_t* buf, size_t len) {
    if (pos >= data.size()) return 0;
    size_t n = len < data.size() - pos ? len : data.size() - pos;
    memcpy(buf, data.data() + pos, n);
    pos += n;
    return n;
  }
  size_t write(const uint8_t* buf, size_t len) {
    if (pos + len > st->room) { failed = true; return 0; }
    if (data.size() < pos + len) data.resize(pos + len);
    memcpy(&data[pos], buf, len);
    pos += len;
    return len;
  }
  size_t write(uint8_t c) { return write(&c, 1); }
  void close() { if (writing && !failed) st->files[path] = data; }
};
static RwFile rwOpen(RwStore* st, const char* p, bool write) {
  RwFile f;
  if (!write && !st->exists(p)) return f;
  f.st = st; f.path = p; f.data = st->files[p]; f.writing = write;
  f.pos = write ? f.data.size() : 0;   // Adafruit FILE_O_WRITE opens at the end
  return f;
}
static bool rewrite(RwStore& st, const std::string& content) {
  return atomicJsonRewrite(&st, P,
                           [&st](const char* p) { return rwOpen(&st, p, false); },
                           [&st](const char* p) { return rwOpen(&st, p, true); },
                           [&content](RwFile& f) {
                             return f.write((const uint8_t*)content.data(), content.size()) == content.size();
                           });
}

TEST(AtomicRewrite, ReplacesAFileOfTheSameOrGreaterLength) {
  RwStore st;
  st.files[P] = "{\"a\":1}";
  EXPECT_TRUE(rewrite(st, "{\"a\":2}"));
  EXPECT_EQ(st.files[P], "{\"a\":2}");
  EXPECT_TRUE(rewrite(st, "{\"a\":2,\"pw\":\"secret\"}"));
  EXPECT_EQ(st.files[P], "{\"a\":2,\"pw\":\"secret\"}");
}

TEST(AtomicRewrite, AShorterObjectIsPaddedSoTheOldTailNeverShows) {
  RwStore st;
  st.files[P] = "{\"a\":1,\"pw\":\"secret\"}";
  const size_t old_len = st.files[P].size();
  EXPECT_TRUE(rewrite(st, "{\"a\":3}"));
  EXPECT_EQ(st.files[P], "{\"a\":3}" + std::string(old_len - 7, ' '));
  // and the padded file is what the boot-time check calls complete
  EXPECT_TRUE(atomicJsonFileComplete(&st, P, [&st](const char* p) { return rwOpen(&st, p, false); }));
}

TEST(AtomicRewrite, AFirstSaveIsLeftToTheTemporaryFile) {
  RwStore st;
  EXPECT_FALSE(rewrite(st, "{\"a\":1}"));
  EXPECT_FALSE(st.exists(P));   // no empty file was created
}

TEST(AtomicRewrite, AFullFilesystemKeepsTheOldFile) {
  RwStore st;
  st.files[P] = "{\"a\":1}";
  st.room = 10;
  EXPECT_FALSE(rewrite(st, "{\"a\":1,\"pw\":\"much longer\"}"));
  EXPECT_EQ(st.files[P], "{\"a\":1}");
}

TEST(AtomicRewrite, AnIncompleteResultIsReported) {
  RwStore st;
  st.files[P] = "{\"a\":1}";
  EXPECT_FALSE(rewrite(st, "{\"a\":1,\"b\":"));   // the caller falls back to the temporary file
}
