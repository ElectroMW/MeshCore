// A flash chip that can lose power at any write or erase, a SPIFFS file system
// on it, and the board that StockSettings.cpp sees.
#pragma once

#include <algorithm>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include <spiffs.h>
extern "C" {
#include <spiffs_nucleus.h>   // for the sizes of its buffers
}

#include "StockSettings.h"

typedef std::vector<uint8_t> Bytes;
typedef std::map<std::string, Bytes> Files;

enum Tear { TEAR_NOTHING, TEAR_HALF, TEAR_ALL };   // how much of the last operation happened

struct Chip {
  Bytes mem;
  long ops = 0;
  long cut_at = -1;       // power fails during this operation, counted from 0
  Tear tear = TEAR_NOTHING;
  bool dead = false;
  long fail_from = -1;    // writes and erases from this operation on fail, with the power on
  uint32_t fail_lo = 0, fail_hi = UINT32_MAX;   // only the ones at these addresses
  enum { FAIL_ALL, FAIL_ERASES, FAIL_WRITES } fail_what = FAIL_ALL;
  bool silent = false;    // these failures look like successes
  bool fail_reads = false;
  long reads = 0;
  long bad_read = -1;     // this one goes wrong, counted from 1
  long bad_len = 1;       // and this many in a row, all wrong in the same way
  bool bad_fails = false; // it fails. If not, one byte of it is wrong
  uint32_t bad_at = 0;
  uint8_t bad_mask = 1;   // the bits that are wrong in it

  // Going back to an earlier state, without a copy of the whole chip.
  struct Saved { size_t undo; long ops, cut_at, fail_from; bool dead; };
  std::vector<std::pair<uint32_t, Bytes>> undo;
  bool keep_undo = false;
  Saved save() { keep_undo = true; return { undo.size(), ops, cut_at, fail_from, dead }; }
  void restore(const Saved& s) {
    for (; undo.size() > s.undo; undo.pop_back()) std::copy(undo.back().second.begin(), undo.back().second.end(), mem.begin() + undo.back().first);
    ops = s.ops; cut_at = s.cut_at; fail_from = s.fail_from; dead = s.dead;
  }

  explicit Chip(size_t size) : mem(size, 0xFF) { }

  bool read(uint32_t addr, void* dest, uint32_t len) {
    reads++;
    if (dead || fail_reads || (size_t)addr + len > mem.size()) return false;
    const bool bad = bad_read > 0 && reads >= bad_read && reads < bad_read + bad_len;
    if (bad && bad_fails) return false;
    memcpy(dest, &mem[addr], len);
    if (bad) ((uint8_t*)dest)[bad_at % len] ^= bad_mask;
    return true;
  }
  bool write(uint32_t addr, const void* src, uint32_t len) {   // can only clear bits
    if (dead || (size_t)addr + len > mem.size()) return false;
    if (fails(addr, FAIL_WRITES)) return silent;
    const uint32_t n = done(len);
    remember(addr, n);
    for (uint32_t i = 0; i < n; i++) mem[addr + i] &= ((const uint8_t*)src)[i];
    return !dead;
  }
  bool erase(uint32_t addr, uint32_t len) {
    if (dead || addr % 4096 || len % 4096 || (size_t)addr + len > mem.size()) return false;
    if (fails(addr, FAIL_ERASES)) return silent;
    const uint32_t n = done(len);
    remember(addr, n);
    memset(&mem[addr], 0xFF, n);
    return !dead;
  }
  void poke(uint32_t addr, uint8_t b) { remember(addr, 1); mem[addr] = b; }
  void powerOn() { dead = false; cut_at = -1; ops = 0; reads = 0; }
  void repair() { fail_from = -1; fail_lo = 0; fail_hi = UINT32_MAX; fail_what = FAIL_ALL; fail_reads = silent = false; }

private:
  void remember(uint32_t addr, uint32_t n) {
    if (keep_undo && n) undo.push_back({ addr, Bytes(mem.begin() + addr, mem.begin() + addr + n) });
  }
  bool fails(uint32_t addr, int what) {
    if (fail_from < 0 || ops < fail_from || addr < fail_lo || addr >= fail_hi) return false;
    if (fail_what != FAIL_ALL && fail_what != what) return false;
    ops++;
    return true;
  }
  uint32_t done(uint32_t len) {
    if (ops++ != cut_at) return len;
    dead = true;
    return tear == TEAR_NOTHING ? 0 : tear == TEAR_HALF ? len / 2 : len;
  }
};

// What esp_spiffs.c and the Arduino SPIFFS class do.
class Spiffs {
  Chip& _chip;
  uint32_t _base, _size;
  std::unique_ptr<spiffs> _fs;
  Bytes _work, _fds, _cache;

  static Spiffs* self(spiffs* fs) { return (Spiffs*)fs->user_data; }
  static s32_t rd(spiffs* fs, u32_t a, u32_t n, u8_t* d) { return self(fs)->_chip.read(self(fs)->_base + a, d, n) ? 0 : -1; }
  static s32_t wr(spiffs* fs, u32_t a, u32_t n, u8_t* s) { return self(fs)->_chip.write(self(fs)->_base + a, s, n) ? 0 : -1; }
  static s32_t er(spiffs* fs, u32_t a, u32_t n) { return self(fs)->_chip.erase(self(fs)->_base + a, n) ? 0 : -1; }

public:
  Spiffs(Chip& chip, uint32_t base, uint32_t size) : _chip(chip), _base(base), _size(size) { }
  Spiffs(const Spiffs&) = delete;
  ~Spiffs() { end(); }

  bool mount() {
    end();
    _fs.reset(new spiffs());
    _fs->user_data = this;
    _work.assign(512, 0);
    _fds.assign(10 * sizeof(spiffs_fd), 0);
    _cache.assign(sizeof(spiffs_cache) + 10 * (sizeof(spiffs_cache_page) + 256), 0);
    spiffs_config c;
    memset(&c, 0, sizeof(c));
    c.hal_read_f = rd; c.hal_write_f = wr; c.hal_erase_f = er;
    c.phys_size = _size; c.phys_erase_block = 4096; c.log_block_size = 4096; c.log_page_size = 256;
    return SPIFFS_mount(_fs.get(), &c, _work.data(), _fds.data(), _fds.size(), _cache.data(), _cache.size(), NULL) == SPIFFS_OK;
  }
  bool format() {
    mount();   // for the configuration, whether it mounts or not
    SPIFFS_unmount(_fs.get());
    return SPIFFS_format(_fs.get()) == SPIFFS_OK && mount();
  }
  bool begin() { return mount() || format(); }
  bool mounted() const { return _fs && SPIFFS_mounted(_fs.get()); }
  spiffs* raw() { return _fs.get(); }
  void end() { if (_fs) SPIFFS_unmount(_fs.get()); _fs.reset(); }

  bool put(const std::string& name, const Bytes& data) {
    spiffs_file f = SPIFFS_open(_fs.get(), name.c_str(), SPIFFS_CREAT | SPIFFS_TRUNC | SPIFFS_WRONLY, 0);
    if (f < 0) return false;
    bool ok = true;
    for (size_t at = 0; ok && at < data.size(); at += 4096) {   // stdio's buffer
      const size_t n = std::min<size_t>(4096, data.size() - at);
      ok = SPIFFS_write(_fs.get(), f, (void*)&data[at], n) == (s32_t)n;
    }
    return SPIFFS_close(_fs.get(), f) == SPIFFS_OK && ok;
  }
  bool get(const std::string& name, Bytes& out) {
    out.clear();
    spiffs_file f = SPIFFS_open(_fs.get(), name.c_str(), SPIFFS_RDONLY, 0);
    if (f < 0) return false;
    uint8_t buf[512];
    s32_t n;
    while ((n = SPIFFS_read(_fs.get(), f, buf, sizeof(buf))) > 0) out.insert(out.end(), buf, buf + n);
    SPIFFS_close(_fs.get(), f);
    return true;
  }
  bool remove(const std::string& name) { return SPIFFS_remove(_fs.get(), name.c_str()) == SPIFFS_OK; }
};

struct Board : StockFlash {
  Chip& chip;
  StockLayout layout;
  Spiffs ours;
  std::vector<int> steps;
  std::map<std::string, Bytes> run;   // what a postponed move handed over
  std::string run_name;

  Board(Chip& c, const StockLayout& l) : chip(c), layout(l), ours(c, l.new_addr, l.new_size) { }

  bool inSpare(uint32_t offset, uint32_t len) const {
    return offset + len <= (layout.overlaps() ? layout.new_addr : 0xC90000u) - layout.spare_addr;
  }
  bool read(uint32_t addr, void* d, uint32_t n) override { return chip.read(addr, d, n); }
  bool writeSpare(uint32_t o, const void* s, uint32_t n) override { return inSpare(o, n) && chip.write(layout.spare_addr + o, s, n); }
  bool eraseSpare(uint32_t o, uint32_t n) override { return inSpare(o, n) && chip.erase(layout.spare_addr + o, n); }
  bool newFormat() override { return ours.format(); }
  bool newMount() override { return ours.mounted() || ours.mount(); }
  bool newRead(const char* name, void* d, uint32_t n) override {
    Bytes b;
    if (!ours.get(name, b) || b.size() < n) return false;
    memcpy(d, b.data(), n);
    return true;
  }
  void newClose() override { ours.end(); }
  bool newWrite(const char* name, uint32_t src, uint32_t len) override {
    Bytes b(len);
    return chip.read(src, b.data(), len) && ours.put(name, b);
  }
  bool newMatches(const char* name, uint32_t src, uint32_t len) override {
    Bytes want(len), got;
    return chip.read(src, want.data(), len) && ours.get(name, got) && got == want;
  }
  bool identityOk(const uint8_t id[96]) override {   // a stand-in for Ed25519
    for (int i = 0; i < 32; i++) {
      if (id[i] != (uint8_t)(id[32 + i] ^ id[64 + i] ^ 0x5A)) return false;
    }
    return true;
  }
  bool runFile(const char* name) override { run_name = name; run[run_name].clear(); return true; }
  bool runData(const uint8_t* d, uint32_t n) override { run[run_name].insert(run[run_name].end(), d, d + n); return true; }
  void runDrop() override { run.erase(run_name); }
  void onStep(StockStep s) override { steps.push_back(s); }
};
