// Connects StockSettings.cpp to a real board. Only the boards whose layout
// differs from stock's define KEEP_STOCK_SETTINGS, in their platformio.ini.
#if defined(ESP32) && defined(KEEP_STOCK_SETTINGS)

#include <Arduino.h>
#include <Mesh.h>
#include <SPIFFS.h>
#include <ed_25519.h>
#include <esp_flash.h>
#include <esp_ota_ops.h>
#include <esp_partition.h>
#include <esp_spiffs.h>

#include "RepeaterFeatures.h"
#include "helpers/IdentityStore.h"
#include "StockRunFs.h"
#include "StockSettings.h"

// How many starts in a row crashed during the move. Memory that a crash or a
// watchdog leaves alone and a power cut clears.
RTC_NOINIT_ATTR static uint32_t s_unfinished, s_unfinished_check;
static const uint32_t CHECK = 0x5E771265;

static std::shared_ptr<RunFs> s_run_fs;   // set if our area can't be used in this start

namespace {

// Writes go only to the spare app slot, through its partition, or to our
// settings area through SPIFFS. Nothing here can reach the running firmware.
class BoardFlash : public StockFlash {
  const esp_partition_t* _spare;
  RunFilePtr _run_file;
  bool _fail_writes = false;   // bench builds only

  template <typename F>
  bool eachChunk(uint32_t addr, uint32_t len, F use) {
    uint8_t buf[128];
    bool ok = true;
    while (ok && len > 0) {
      const uint32_t n = len < sizeof(buf) ? len : sizeof(buf);
      ok = read(addr, buf, n) && use(buf, n);
      addr += n;
      len -= n;
    }
    memset(buf, 0, sizeof(buf));
    __asm__ __volatile__("" : : "r"(buf) : "memory");   // keep the memset: it may have been the key
    return ok;
  }

public:
  BoardFlash(const esp_partition_t* spare) : _spare(spare) { }

  bool read(uint32_t addr, void* dest, uint32_t len) override {
    return esp_flash_read(NULL, dest, addr, len) == ESP_OK;
  }
  bool writeSpare(uint32_t offset, const void* src, uint32_t len) override {
    return !_fail_writes && esp_partition_write(_spare, offset, src, len) == ESP_OK;
  }
  bool eraseSpare(uint32_t offset, uint32_t len) override {
    const bool ok = !_fail_writes && esp_partition_erase_range(_spare, offset, len) == ESP_OK;
    delay(1);   // let the idle task run, for its watchdog
    return ok;
  }

  bool newFormat() override {
    if (_fail_writes) return false;
    newClose();
    if (newMount()) return SPIFFS.format();   // stays mounted
    // SPIFFS.format() would format a blank area twice, which takes a minute on
    // a 16 MB board. This does it once.
    esp_vfs_spiffs_conf_t conf = { "/spiffs", NULL, 1, true };
    disableCore0WDT();
    const bool ok = esp_vfs_spiffs_register(&conf) == ESP_OK;
    enableCore0WDT();
    if (ok) esp_vfs_spiffs_unregister(NULL);
    return ok && newMount();
  }
  bool newMount() override { return SPIFFS.begin(false); }
  void newClose() override {
    SPIFFS.end();
    // After a format that failed, SPIFFS.end() does nothing, and every later
    // mount in this start would fail.
    esp_vfs_spiffs_unregister(NULL);
  }

  bool newRead(const char* name, void* dest, uint32_t len) override {
    File f = SPIFFS.open(name, "r");
    return f && f.read((uint8_t*)dest, len) == len;
  }
  bool newWrite(const char* name, uint32_t src_addr, uint32_t len) override {
    if (_fail_writes) return false;
    File f = SPIFFS.open(name, "w", true);
    if (!f) return false;
    const bool ok = eachChunk(src_addr, len, [&](const uint8_t* p, uint32_t n) { return f.write(p, n) == n; });
    f.close();
    return ok;
  }
  bool newMatches(const char* name, uint32_t src_addr, uint32_t len) override {
    File f = SPIFFS.open(name, "r");
    if (!f || f.size() != len) return false;
    const bool ok = eachChunk(src_addr, len, [&](const uint8_t* p, uint32_t n) {
      for (uint32_t i = 0; i < n; i++) {
        if (f.read() != p[i]) return false;
      }
      return true;
    });
    f.close();
    return ok;
  }

  bool identityOk(const uint8_t id[96]) override {   // public key, then private key
    uint8_t pub[32];
    ed25519_derive_pub(pub, id + 32);
    return memcmp(pub, id, sizeof(pub)) == 0;
  }

  bool runFile(const char* name) override {
    _run_file = s_run_fs->create(name);
    return (bool)_run_file;
  }
  bool runData(const uint8_t* data, uint32_t len) override { return _run_file && _run_file->append(data, len); }
  void runDrop() override {
    if (_run_file) s_run_fs->remove(_run_file->name.c_str());
    _run_file.reset();
  }

  void onStep(StockStep step) override {
    if (step == STOCK_STEP_BEGIN) {
      Serial.println("Moving identity and settings from stock MeshCore.");
      Serial.println("DON'T UNPLUG THE BOARD. This can take 3 minutes.");
      Serial.flush();
    }
    // The rest is for bench builds: time and free stack at each step, a stop
    // to pull the power at, flash that fails from a step on, or a crash.
#ifdef STOCK_SETTINGS_BENCH
    Serial.printf("TEST BUILD: step %d at %lu ms, %u bytes of stack never used, %u of memory free\n", (int)step,
                  millis(), (unsigned)uxTaskGetStackHighWaterMark(NULL), (unsigned)ESP.getFreeHeap());
    Serial.flush();
#endif
#ifdef STOCK_SETTINGS_FAIL_AT
    if (step == STOCK_SETTINGS_FAIL_AT) _fail_writes = true;
#endif
#ifdef STOCK_SETTINGS_CRASH_AT
    if (step == STOCK_SETTINGS_CRASH_AT) abort();
#endif
#ifdef STOCK_SETTINGS_STOP_AT
    while (step == STOCK_SETTINGS_STOP_AT) {
      Serial.printf("TEST BUILD: stopped at step %d. Cut the power now.\n", (int)step);
      delay(2000);
    }
#endif
  }
};

const esp_partition_t* appSlot(esp_partition_subtype_t which) {
  return esp_partition_find_first(ESP_PARTITION_TYPE_APP, which, NULL);
}

bool lastStartCrashed() {
  switch (esp_reset_reason()) {
    case ESP_RST_PANIC: case ESP_RST_INT_WDT: case ESP_RST_TASK_WDT: case ESP_RST_WDT: return true;
    default: return false;   // power, brownout, a normal restart
  }
}

void setUnfinished(uint32_t n) {
  s_unfinished = n;
  s_unfinished_check = n ^ CHECK;
}

// Does what's needed before our area is mounted. False if it must not be
// mounted, and the repeater runs from s_run_fs.
bool settingsReady() {
  const esp_partition_t* first = appSlot(ESP_PARTITION_SUBTYPE_APP_OTA_0);
  const esp_partition_t* spare = appSlot(ESP_PARTITION_SUBTYPE_APP_OTA_1);
  const esp_partition_t* fs = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_SPIFFS, NULL);
  if (!first || !spare || !fs) return true;

  // USB flashing starts the first slot. If the second is running, this board
  // has been updated over Wi-Fi since, and the second slot isn't spare.
  const esp_partition_t* running = esp_ota_get_running_partition();
  if (!running || running->address != first->address) return true;

  // Only the two layouts we know. A board updated from stock over Wi-Fi still
  // has stock's layout, and its settings are where they always were.
  const bool layout_4mb = fs->address == 0x3D0000 && fs->size == 0x20000
                       && spare->address == 0x1F0000 && spare->size == 0x1E0000;
  const bool layout_16mb = fs->address == 0xC90000 && fs->size == 0x360000
                        && spare->address == 0x650000 && spare->size == 0x640000;
  if (!layout_4mb && !layout_16mb) return true;

  const bool counted = lastStartCrashed() && (s_unfinished ^ CHECK) == s_unfinished_check;
  const uint32_t crashes = counted ? s_unfinished : 0;
  const StockMode mode = stockModeAfter(crashes);
  setUnfinished(mode == STOCK_HANDS_OFF ? crashes : crashes + 1);

  s_run_fs = std::make_shared<RunFs>();
  StockResult result = STOCK_POSTPONED;
  if (mode != STOCK_HANDS_OFF) {
    BoardFlash flash(spare);
    const StockLayout layout = { spare->address, fs->address, fs->size };
    result = moveStockSettings(flash, layout, mode);
    setUnfinished(0);
  }
  if (result == STOCK_MOVED && esp_reset_reason() != ESP_RST_SW) {
    // The next start checks it and erases the old data. Starting again now does
    // that without the owner. Only once, so that this can't go round for ever.
    Serial.println("Moved from stock MeshCore. Restarting once to check it.");
    Serial.flush();
    ESP.restart();
  }
  if (result == STOCK_FINISHED) Serial.println("Moved from stock MeshCore: identity and settings kept.");
  if (result == STOCK_MOVED || result == STOCK_POSTPONED) {
    s_run_fs->started_with = s_run_fs->count();
    return false;
  }
  s_run_fs.reset();
  return true;
}

// While the move is unfinished: says so, and refuses what would destroy the
// old identity. On a 4 MB board a Wi-Fi update would write over all of it.
class UnfinishedMove : public RepeaterFeature {
  unsigned long _said = 0;
  bool _ever = false;

  static bool is(const char* command, const char* what) { return strncmp(command, what, strlen(what)) == 0; }

  void say() {
    Serial.println("SETTINGS NOT MOVED FROM STOCK YET. Nothing on flash was lost.");
    Serial.println(s_run_fs->started_with > 0 ? "Running on the old settings. Changes are lost at a restart."
                                              : "The old settings can't be read now, so this is a temporary new node.");
    Serial.println("Unplug the board and plug it in to try again. DON'T update it over Wi-Fi until it has worked.");
  }
public:
  void loop(FILESYSTEM*) override {
    if (_ever && millis() - _said < 60000) return;
    _ever = true;
    _said = millis();
    say();
  }
  bool handleCommand(uint32_t, char* command, char* reply, const ClientInfo*, Stream*) override {
    if (is(command, "settings")) {
      strcpy(reply, "> NOT SAVED: settings not moved from stock yet. Power off and on to try again");
      return true;
    }
    if (is(command, "start ota") || is(command, "erase") || is(command, "set prv.key")) {
      strcpy(reply, "Err - not until the settings are moved from stock. Power off and on to try again, or update by USB");
      return true;
    }
    return false;
  }
};

}  // namespace

// The file system the repeater should use.
fs::FS* startSettings() {
  if (settingsReady()) {
    // Already mounted, unless there was nothing to do. One failed reading
    // mustn't be a reason to format.
    if (!SPIFFS.begin(false) && !SPIFFS.begin(false)) SPIFFS.begin(true);
    return &SPIFFS;
  }
  static fs::FS run(s_run_fs);
  return &run;
}

// False if there's no identity, and the repeater should make one. One failed or
// wrong reading mustn't be a reason to. SPIFFS keeps a page it read wrong in its
// cache, so each try mounts again.
bool loadIdentity(IdentityStore& store, mesh::LocalIdentity& id) {
  bool loaded = store.load("_main", id);
  for (int i = 0; i < 3 && !s_run_fs; i++) {
    uint8_t pub[PUB_KEY_SIZE], prv[PRV_KEY_SIZE];
    id.writeTo(prv, sizeof(prv));
    ed25519_derive_pub(pub, prv);
    memset(prv, 0, sizeof(prv));
    __asm__ __volatile__("" : : "r"(prv) : "memory");
    if (loaded && memcmp(pub, id.pub_key, sizeof(pub)) == 0) break;
    SPIFFS.end();
    SPIFFS.begin(false);
    loaded = store.load("_main", id);
  }
  return loaded;
}

void addUnfinishedMove(RepeaterFeatures& features) {
  static UnfinishedMove feature;
  if (s_run_fs) features.add(feature);
}

#endif
