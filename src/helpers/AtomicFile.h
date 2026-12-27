#pragma once

// Crash-safe replacement of a small JSON file (prefs.json).
//
// The plain save removes or truncates the file and then writes it, so a reset
// or a full filesystem in between leaves an empty or half-written file: the
// node boots with default prefs and the admin password is gone. Here the new
// content goes to a temporary file first, is read back and checked, and only
// then replaces the old file. No permanent second copy is kept: the temporary
// file exists only for the duration of a save.
//
//   save:    write <tmp>, verify <tmp>, remove <path>, rename <tmp> -> <path>
//   recover: (at boot, before loading) if <path> is missing or incomplete and
//            a complete <tmp> exists, promote it; otherwise drop <tmp>
//
// A reset at any point leaves either the old file, or a complete temporary
// that recover promotes. A filesystem too full for the temporary fails the
// save and keeps the old file.
//
// Templates over the filesystem and its open calls, so the same code runs on
// each platform's FS class and in the native tests. `openRead(path)` and
// `openWrite(path)` return a File (bool-testable, read(buf, len), close()).

#include <stddef.h>
#include <stdint.h>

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
  if (!ok || !atomicJsonFileComplete(fs, tmp, openRead)) {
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
  return ok && atomicJsonFileComplete(fs, path, openRead);
}
