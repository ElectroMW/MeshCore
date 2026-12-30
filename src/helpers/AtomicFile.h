#pragma once

// Crash-safe replacement of a small JSON file (prefs.json).
//
// The plain save removes or truncates the file and then writes it, so a reset
// or a full filesystem in between leaves an empty or half-written file: the
// node boots with default prefs and the admin password is gone. Here the new
// content goes to a temporary file first, is read back and checked, and only
// then replaces the old file. On the nRF52 no permanent second copy is kept: the
// temporary file exists only for the duration of a save. "Verify" compares the
// file, byte for byte, with what the save writes.
//
//   save:    write <tmp>, verify <tmp>, remove <path>, rename <tmp> -> <path>
//   recover: (at boot, before loading) if <path> is missing or incomplete and
//            a complete <tmp> exists, promote it; otherwise drop <tmp>
//
// A reset at any point leaves either the old file, or a complete temporary
// that recover promotes. A filesystem too full for the temporary fails the
// save and keeps the old file.
//
// ESP32 does not rename, and does not delete <tmp>. SPIFFS renames a file by
// writing a new index page for the new name and then deleting the old one, so a
// power cut between the two leaves <path> and <tmp> as two names for the same
// data, and a start-up that then deletes <tmp> deletes the data of <path> with
// it. Deleting a file is a cut-prone step as well: SPIFFS can leave a stale
// index page behind, which a later start-up may read in place of the new one, so
// that a file that was whole before the cut is found empty after it. There <tmp>
// is a permanent second copy, written first and never while it is the only one:
//
//   save:    write <tmp>, verify it, write <path> from it, verify it
//   recover: (at boot, before loading) if <path> is damaged and <tmp> is whole,
//            copy <tmp> over <path>. <tmp> is not touched. If the copy fails,
//            loading reads <tmp>.
//
// A cut during the write of <tmp> leaves <path> whole. A cut during the write of
// <path> leaves <tmp> whole, which recovery copies, and another cut while it does
// that leaves <tmp> still whole. Two cuts in two different saves can damage both.
// So can one cut, rarely: if a SPIFFS clean-up is moving <path> while <tmp> is
// being rewritten, the cut can damage the two together (4 cut positions in about
// 6,700, all in one layout of a board with 60 files; counted by the test).
//
// Templates over the filesystem and its open calls, so the same code runs on
// each platform's FS class and in the native tests. `openRead(path)` and
// `openWrite(path)` return a File (bool-testable, read(buf, len), close()).
// `writeFn(stream)` writes the content to any Stream and returns true on success.

#include <Arduino.h>   // Stream
#include <stddef.h>
#include <stdint.h>

#ifndef ATOMIC_STREAM_BASE
#define ATOMIC_STREAM_BASE Stream
#endif

// Takes the bytes of a save and compares them with a file, one by one, so that
// the check needs no copy in memory. same() is true when every byte equalled the
// file's and nothing but spaces follows (the in-place save pads with them).
template <typename F>
class AtomicCompare : public ATOMIC_STREAM_BASE {
  F& _f;
  uint8_t _buf[32];
  int _have = 0, _pos = 0;
  bool _same = true;
  int next() {
    if (_pos >= _have) {
      _have = (int)_f.read(_buf, sizeof(_buf));
      _pos = 0;
      if (_have <= 0) { _have = 0; return -1; }
    }
    return _buf[_pos++];
  }
public:
  using ATOMIC_STREAM_BASE::write;
  explicit AtomicCompare(F& f) : _f(f) {}
  size_t write(uint8_t c) override {
    if (_same && next() != (int)c) _same = false;
    return 1;
  }
  size_t write(const uint8_t* b, size_t n) {
    for (size_t i = 0; i < n; i++) write(b[i]);
    return n;
  }
  int available() override { return 0; }
  int read() override { return -1; }
  int peek() override { return -1; }
  void flush() {}   // pure in the nRF52's Stream
  bool same() {
    if (!_same) return false;
    for (int c; (c = next()) >= 0;) {
      if (c != ' ' && c != '\t' && c != '\r' && c != '\n') return false;
    }
    return true;
  }
};

// True when the stream holds one complete JSON object: it opens with '{', the
// braces outside strings balance, and nothing but whitespace follows the final
// '}'. A structural check, not a parser: it detects a truncated write.
template <typename F>
bool atomicJsonComplete(F& f) {
  uint8_t buf[64];
  int depth = 0;
  bool started = false, closed = false, in_str = false, esc = false;
  for (;;) {
    int n = (int)f.read(buf, sizeof(buf));
    if (n <= 0) break;
    for (int i = 0; i < n; i++) {
      char c = (char)buf[i];
      if (closed) {
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') return false;
      } else if (in_str) {
        if (esc) esc = false;
        else if (c == '\\') esc = true;
        else if (c == '"') in_str = false;
      } else if (c == '"') {
        if (!started) return false;
        in_str = true;
      } else if (c == '{') {
        started = true;
        depth++;
      } else if (c == '}') {
        if (depth == 0) return false;
        if (--depth == 0) closed = true;
      } else if (!started && c != ' ' && c != '\t' && c != '\r' && c != '\n') {
        return false;
      }
    }
  }
  return closed;
}

template <typename FS, typename OpenRead>
bool atomicJsonFileComplete(FS* fs, const char* path, OpenRead openRead) {
  if (!fs->exists(path)) return false;
  auto f = openRead(path);
  if (!f) return false;
  bool ok = atomicJsonComplete(f);
  f.close();
  return ok;
}

// True when <path> holds exactly what writeFn writes. Reads only.
template <typename FS, typename OpenRead, typename WriteFn>
bool atomicJsonSame(FS* fs, const char* path, OpenRead openRead, WriteFn writeFn) {
  if (!fs->exists(path)) return false;
  auto f = openRead(path);
  if (!f) return false;
  AtomicCompare<decltype(f)> cmp(f);
  const bool ok = writeFn(cmp) && cmp.same();
  f.close();
  return ok;
}

// Finish or drop an interrupted save. Call at boot, before loading <path>.
template <typename FS, typename OpenRead>
void atomicJsonRecover(FS* fs, const char* path, const char* tmp, OpenRead openRead) {
  if (!fs->exists(tmp)) return;
  if (!atomicJsonFileComplete(fs, path, openRead) &&
      atomicJsonFileComplete(fs, tmp, openRead)) {
    // <tmp> is the only good copy: if it can't be put in place now, it stays
    if (!fs->exists(path) || fs->remove(path)) fs->rename(tmp, path);
    return;
  }
  fs->remove(tmp);   // a leftover of an interrupted save: the old file stands
}

// `writeFn(file)` writes the content and returns true on success.
template <typename FS, typename OpenRead, typename OpenWrite, typename WriteFn>
bool atomicJsonSave(FS* fs, const char* path, const char* tmp, OpenRead openRead,
                    OpenWrite openWrite, WriteFn writeFn) {
  // If the last save removed <path> and then couldn't rename, <tmp> is the only
  // good copy: put it in place before writing over it.
  atomicJsonRecover(fs, path, tmp, openRead);
  if (fs->exists(tmp)) return false;
  auto f = openWrite(tmp);
  if (!f) return false;
  bool ok = writeFn(f);
  f.close();
  // read back: a full filesystem can accept the writes and lose them at close
  if (!ok || !atomicJsonSame(fs, tmp, openRead, writeFn)) {
    fs->remove(tmp);
    return false;   // the old file is untouched
  }
  if (fs->exists(path) && !fs->remove(path)) {
    fs->remove(tmp);
    return false;
  }
  // a reset here leaves only <tmp>: atomicJsonRecover() promotes it at boot
  return fs->rename(tmp, path);
}

// Put the content of <from> in <to>, over what <to> holds.
template <typename FS, typename OpenRead, typename OpenWrite>
bool atomicJsonCopy(FS* fs, const char* from, const char* to, OpenRead openRead, OpenWrite openWrite) {
  auto in = openRead(from);
  if (!in) return false;
  auto out = openWrite(to);
  bool ok = (bool)out;
  uint8_t buf[64];
  while (ok) {
    const int n = (int)in.read(buf, sizeof(buf));
    if (n <= 0) break;
    ok = out.write(buf, n) == (size_t)n;
  }
  in.close();
  if (out) out.close();
  return ok;
}

// True when both files exist and hold the same bytes.
template <typename FS, typename OpenRead>
bool atomicFilesEqual(FS* fs, const char* a, const char* b, OpenRead openRead) {
  if (!fs->exists(a) || !fs->exists(b)) return false;
  auto x = openRead(a);
  auto y = openRead(b);
  bool same = x && y;
  while (same) {
    uint8_t p[32], q[32];
    const int n = (int)x.read(p, sizeof(p));
    const int m = (int)y.read(q, sizeof(q));
    if (n <= 0 && m <= 0) break;
    same = n == m;
    for (int i = 0; same && i < n; i++) same = p[i] == q[i];
  }
  if (x) x.close();
  if (y) y.close();
  return same;
}

// ESP32: put right a save that a power cut stopped. Call at boot, before loading
// <path>. <tmp> stays: it is the second copy, and is only ever written while
// <path> is whole.
template <typename FS, typename OpenRead, typename OpenWrite>
bool atomicJsonRecoverCopy(FS* fs, const char* path, const char* tmp, OpenRead openRead, OpenWrite openWrite) {
  if (atomicJsonFileComplete(fs, path, openRead)) return true;
  if (!atomicJsonFileComplete(fs, tmp, openRead)) return false;   // nothing to put right with
  // <path> is damaged and <tmp> is whole: <tmp> is not touched, so a cut here, or
  // another one while this runs again at the next start, loses nothing
  // SPIFFS can hand out a page that it lists as free and that holds data, which
  // garbles one page of the copy and leaves the brackets right: compare the bytes,
  // try once more, and failing that leave <path> empty, so that loading reads <tmp>
  for (int i = 0; i < 2; i++) {
    if (atomicJsonCopy(fs, tmp, path, openRead, openWrite) && atomicFilesEqual(fs, tmp, path, openRead)) return true;
  }
  auto f = openWrite(path);
  if (f) f.close();
  return false;
}

// ESP32: the save described at the top. The old content stands until <tmp> is
// whole and checked, and <tmp> stands while <path> is written.
template <typename FS, typename OpenRead, typename OpenWrite, typename WriteFn>
bool atomicJsonSaveCopy(FS* fs, const char* path, const char* tmp, OpenRead openRead,
                        OpenWrite openWrite, WriteFn writeFn) {
  // <tmp> holds the only whole copy until this has put it in place
  if (!atomicJsonRecoverCopy(fs, path, tmp, openRead, openWrite) && atomicJsonFileComplete(fs, tmp, openRead)) return false;
  auto f = openWrite(tmp);
  if (!f) return false;
  bool ok = writeFn(f);
  f.close();
  // read back: a full filesystem can accept the writes and lose them at close
  if (!ok || !atomicJsonSame(fs, tmp, openRead, writeFn)) return false;   // <path> is untouched
  // a cut from here on leaves a whole <tmp>, which recovery copies over <path>
  if (!atomicJsonCopy(fs, tmp, path, openRead, openWrite)) return false;
  return atomicJsonSame(fs, path, openRead, writeFn);
}

// In-place save for a copy-on-write filesystem (LittleFS on nRF52). The file is
// written over from the start, and a shorter object is padded with spaces to the
// old length, which the loader ignores. LittleFS puts the new blocks beside the
// old ones and changes the directory entry once, on close, so a reset leaves the
// whole old file or the whole new one, and a write that runs out of space is not
// kept. Returns false when the result isn't complete: the caller then uses
// atomicJsonSave(), which also makes the first save. `openWrite(path)` returns
// the existing file open for writing (seek(), position(), size()).
template <typename FS, typename OpenRead, typename OpenWrite, typename WriteFn>
bool atomicJsonRewrite(FS* fs, const char* path, OpenRead openRead, OpenWrite openWrite, WriteFn writeFn) {
  if (!fs->exists(path)) return false;   // a first save goes through the temporary: never an empty file
  auto f = openWrite(path);
  if (!f) return false;
  bool ok = f.seek(0) && writeFn(f);
  while (ok && f.position() < f.size()) ok = f.write((uint8_t)' ') == 1;
  f.close();
  return ok && atomicJsonSame(fs, path, openRead, writeFn);
}
