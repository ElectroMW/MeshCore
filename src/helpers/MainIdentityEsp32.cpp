// ESP32: keeps a node's main identity through a power cut.
//
// When SPIFFS needs space, any save can make it clean up a block, and that can
// move the identity's file. A power cut at the wrong moment leaves the file
// unreadable, or breaks it at some later save. Nodes then made a new identity.
//
//   /identity/_main.id    as always, and the only one that other builds know
//   /identity/_main.bak   the same key, and when _main.id was written
//   NVS "main_id"         the key, while the two files are being written. It stays
//                         if SPIFFS is too full to take the copy
//
// SPIFFS moves one file at a time, so one power cut is very unlikely to break both
// (seen once, on a simulated board that had been through many cuts). But while one
// is broken or half written, writing it can move the other. NVS is a flash area of
// its own, so the key goes there first. Removing it from NVS leaves its bytes on
// flash until eraseStash().
//
// The main file always wins if it can be read. The copy is used only if it was
// made from the main file that's there now: after another build has changed the
// key, the time doesn't fit. A format removes both files.
#if defined(ESP32)

#include "IdentityStore.h"

#include <SPIFFS.h>
#include <ed_25519.h>
#include <nvs.h>
#include <nvs_flash.h>

static const char* const MAIN_FILE = "/identity/_main.id";
static const char* const COPY_FILE = "/identity/_main.bak";
static const char* const STASH = "main_id";
static const size_t KEY_SIZE = PRV_KEY_SIZE + PUB_KEY_SIZE;

namespace {

struct Copy {
  uint8_t key[KEY_SIZE];   // private, then public
  uint32_t main_time;
  uint32_t stays;          // in NVS: it's instead of the copy, not only for a moment

  Copy() { memset(this, 0, sizeof(*this)); }
  ~Copy() {
    memset(this, 0, sizeof(*this));
    __asm__ __volatile__("" : : "r"(this) : "memory");   // keep the memset
  }
  bool isPair() const {
    uint8_t pub[PUB_KEY_SIZE];
    ed25519_derive_pub(pub, key);
    return memcmp(pub, &key[PRV_KEY_SIZE], sizeof(pub)) == 0;
  }
  bool sameKey(const Copy& other) const { return memcmp(key, other.key, sizeof(key)) == 0; }
  bool isOf(const Copy& main) const { return sameKey(main) && main_time == main.main_time; }
};

bool readMain(mesh::LocalIdentity& id) {
  File f = SPIFFS.open(MAIN_FILE, "r");
  return f && id.readFrom(f);
}

// SPIFFS keeps this with the name, so it can be read when the content can't.
uint32_t mainTime() {
  File f = SPIFFS.open(MAIN_FILE, "r");
  return f ? (uint32_t)f.getLastWrite() : 0;
}

bool readCopy(Copy& c) {
  File f = SPIFFS.open(COPY_FILE, "r");
  return f && f.read((uint8_t*)&c, sizeof(c)) == sizeof(c) && c.isPair();
}

// A new file, not new content in the old one: after a power cut SPIFFS can have
// stray pages of the old file, and would put them back into it later.
File create(const char* name) {
  for (int i = 0; i < 4 && SPIFFS.exists(name); i++) SPIFFS.remove(name);
  return SPIFFS.open(name, "w", true);
}

bool stash(Copy& c, bool stays) {
  nvs_handle_t h;
  if (nvs_open(STASH, NVS_READWRITE, &h) != ESP_OK) return false;
  c.stays = stays;
  const bool ok = nvs_set_blob(h, "key", &c, sizeof(c)) == ESP_OK && nvs_commit(h) == ESP_OK;
  c.stays = 0;
  nvs_close(h);
  return ok;
}

bool readStash(Copy& c) {
  nvs_handle_t h;
  if (nvs_open(STASH, NVS_READONLY, &h) != ESP_OK) return false;
  size_t len = sizeof(c);
  const bool ok = nvs_get_blob(h, "key", &c, &len) == ESP_OK && len == sizeof(c) && c.isPair();
  nvs_close(h);
  return ok;
}

void dropStash() {
  nvs_handle_t h;
  if (nvs_open(STASH, NVS_READWRITE, &h) != ESP_OK) return;
  nvs_erase_all(h);
  nvs_commit(h);
  nvs_close(h);
}

bool mainIs(const Copy& c) {
  mesh::LocalIdentity id;
  Copy now;
  const bool read = readMain(id);
  id.writeTo(now.key, sizeof(now.key));
  return read && now.sameKey(c);
}

// The key is in the stash before this. It leaves it once both files are right.
bool writeFiles(mesh::LocalIdentity& id, Copy& c, bool main_too) {
  if (main_too) {
    File f = create(MAIN_FILE);
    if (f) id.writeTo(f);
    f.close();
    if (!mainIs(c)) return false;
  }
  c.main_time = mainTime();
  File f = create(COPY_FILE);
  if (f) f.write((const uint8_t*)&c, sizeof(c));
  f.close();
  Copy now;
  const bool copied = readCopy(now) && now.isOf(c);
  if (!mainIs(c)) return false;
  if (copied) dropStash(); else stash(c, true);
  return true;
}

}  // namespace

bool IdentityStore::isMain(const char* name) const {
  // Not for a repeater that runs from memory (see docs/keep_stock_settings.md).
  return _fs == &SPIFFS && strcmp(_dir, "/identity") == 0 && strcmp(name, "_main") == 0;
}

bool IdentityStore::loadMain(mesh::LocalIdentity& id) {
  Copy main, copy, stashed;
  bool read = false, good = false;
  // One wrong reading mustn't count as damage. SPIFFS keeps a page it read wrong
  // in its cache, so each try mounts again.
  for (int i = 0; i < 4 && !good; i++) {
    if (i > 0) {
      SPIFFS.end();
      SPIFFS.begin(false);
    }
    read = readMain(id);
    id.writeTo(main.key, sizeof(main.key));
    good = read && main.isPair();
  }
  main.main_time = mainTime();
  const bool has_copy = readCopy(copy), has_stash = readStash(stashed);

  if (good) {
    if (has_copy && copy.isOf(main)) {   // every normal start ends here
      if (has_stash) dropStash();
      return true;
    }
    if (has_stash && stashed.stays && stashed.isOf(main)) return true;   // or here
  } else {
    const bool has_main = SPIFFS.exists(MAIN_FILE);
    const auto fits = [&](const Copy& c) { return !has_main || c.main_time == main.main_time; };
    // The stash is never older than the copy. An empty file system was erased.
    if (has_stash && SPIFFS.usedBytes() > 0 && (!stashed.stays || fits(stashed))) {
      memcpy(main.key, stashed.key, sizeof(main.key));
    } else if (has_copy && fits(copy)) {
      memcpy(main.key, copy.key, sizeof(main.key));
    } else {
      return read;
    }
    id.readFrom(main.key, sizeof(main.key));
  }
  if (stash(main, false)) writeFiles(id, main, !good);
  return true;
}

bool IdentityStore::saveMain(const mesh::LocalIdentity& new_id) {
  mesh::LocalIdentity id = new_id;
  Copy c;
  id.writeTo(c.key, sizeof(c.key));
  const bool stashed = stash(c, false);
  return writeFiles(id, c, true) || stashed;   // the next start uses it from there
}

void IdentityStore::eraseStash() {
  // All of NVS, as companions do: deleting a key there leaves its bytes on flash.
  nvs_flash_erase();
  nvs_flash_init();
}

#endif
