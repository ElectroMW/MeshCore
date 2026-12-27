// Connects StockSettings.cpp to a real board. Only the boards whose layout
// differs from stock's define KEEP_STOCK_SETTINGS, in their platformio.ini.
#if defined(ESP32) && defined(KEEP_STOCK_SETTINGS)

#include <Arduino.h>
#include <SPIFFS.h>
#include <ed_25519.h>
#include <esp_flash.h>
#include <esp_ota_ops.h>
#include <esp_partition.h>

#include "StockSettings.h"

namespace {

// Writes go only to the spare app slot, through its partition, or to our
// settings area through SPIFFS. Nothing here can reach the running firmware.
class BoardFlash : public StockFlash {
  const esp_partition_t* _spare;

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
    return esp_partition_write(_spare, offset, src, len) == ESP_OK;
  }
  bool eraseSpare(uint32_t offset, uint32_t len) override {
    const bool ok = esp_partition_erase_range(_spare, offset, len) == ESP_OK;
    delay(1);   // let the idle task run, for its watchdog
    return ok;
  }

  bool newFormat() override {
    SPIFFS.end();
    return SPIFFS.format() && SPIFFS.begin(false);
  }
  void newClose() override { SPIFFS.end(); }

  bool newWrite(const char* name, uint32_t src_addr, uint32_t len) override {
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

#ifdef STOCK_SETTINGS_STOP_AT   // bench builds only: stands in for a power cut
  void onStep(StockStep step) override {
    if (step != STOCK_SETTINGS_STOP_AT) return;
    while (true) {
      Serial.printf("TEST BUILD: stopped at step %d. Reset or cut the power now.\n", (int)step);
      delay(2000);
    }
  }
#endif
};

const esp_partition_t* appSlot(esp_partition_subtype_t which) {
  return esp_partition_find_first(ESP_PARTITION_TYPE_APP, which, NULL);
}

}  // namespace

void keepStockSettings() {
  const esp_partition_t* first = appSlot(ESP_PARTITION_SUBTYPE_APP_OTA_0);
  const esp_partition_t* spare = appSlot(ESP_PARTITION_SUBTYPE_APP_OTA_1);
  const esp_partition_t* fs = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_SPIFFS, NULL);
  if (!first || !spare || !fs) return;

  // USB flashing starts the first slot. If the second is running, this board
  // has been updated over Wi-Fi since, and the second slot isn't spare.
  const esp_partition_t* running = esp_ota_get_running_partition();
  if (!running || running->address != first->address) return;

  // Only the two layouts we know. A board updated from stock over Wi-Fi still
  // has stock's layout, and its settings are where they always were.
  const bool layout_4mb = fs->address == 0x3D0000 && fs->size == 0x20000
                       && spare->address == 0x1F0000 && spare->size == 0x1E0000;
  const bool layout_16mb = fs->address == 0xC90000 && fs->size == 0x360000
                        && spare->address == 0x650000 && spare->size == 0x640000;
  if (!layout_4mb && !layout_16mb) return;

  BoardFlash flash(spare);
  const StockLayout layout = { spare->address, fs->address, fs->size };
  switch (moveStockSettings(flash, layout)) {
    case STOCK_MOVED:       Serial.println("Moved from stock MeshCore: identity and settings kept"); break;
    case STOCK_NO_IDENTITY: Serial.println("Moved from stock MeshCore: old identity unreadable, starting as a new node"); break;
    case STOCK_GAVE_UP:     Serial.println("Moved from stock MeshCore: couldn't copy the settings, starting as a new node"); break;
    default: break;
  }
}

#endif
