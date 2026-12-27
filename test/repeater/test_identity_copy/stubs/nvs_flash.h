#pragma once
#include <nvs.h>
inline esp_err_t nvs_flash_erase() { return g_nvs.change(Bytes()) ? ESP_OK : -1; }
inline esp_err_t nvs_flash_init() { return ESP_OK; }
