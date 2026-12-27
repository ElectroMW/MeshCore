// NVS, as far as a power cut goes: a change happens or it doesn't. It counts as
// an operation of the same chip, so the tests cut the power there too.
#pragma once

#include <SPIFFS.h>

typedef int nvs_handle_t;
typedef int esp_err_t;
enum { ESP_OK = 0, ESP_ERR_NVS_NOT_FOUND = 0x1102 };
enum nvs_open_mode_t { NVS_READONLY, NVS_READWRITE };

struct Nvs {
  Bytes key;             // empty: nothing there
  bool broken = false;   // every call fails
  bool change(const Bytes& to) {
    Chip& c = *SPIFFS.chip;
    if (c.dead) return false;
    if (c.ops++ == c.cut_at) {
      c.dead = true;
      if (c.tear == TEAR_NOTHING) return false;
    }
    key = to;
    return !c.dead;
  }
};
extern Nvs g_nvs;

inline esp_err_t nvs_open(const char*, nvs_open_mode_t mode, nvs_handle_t* h) {
  *h = 1;
  return g_nvs.broken || (mode == NVS_READONLY && g_nvs.key.empty()) ? ESP_ERR_NVS_NOT_FOUND : ESP_OK;
}
inline void nvs_close(nvs_handle_t) { }
inline esp_err_t nvs_commit(nvs_handle_t) { return ESP_OK; }
inline esp_err_t nvs_set_blob(nvs_handle_t, const char*, const void* d, size_t n) {
  return g_nvs.change(Bytes((const uint8_t*)d, (const uint8_t*)d + n)) ? ESP_OK : -1;
}
inline esp_err_t nvs_get_blob(nvs_handle_t, const char*, void* d, size_t* n) {
  if (g_nvs.key.empty() || *n < g_nvs.key.size()) return ESP_ERR_NVS_NOT_FOUND;
  *n = g_nvs.key.size();
  memcpy(d, g_nvs.key.data(), *n);
  return ESP_OK;
}
inline esp_err_t nvs_erase_all(nvs_handle_t) { return g_nvs.change(Bytes()) ? ESP_OK : -1; }
