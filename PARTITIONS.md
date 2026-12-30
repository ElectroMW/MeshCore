# ESP32 boards: Wi-Fi or USB?

**Use either, on most boards.** Every ESP32 build here divides the board's storage exactly as today's standard
MeshCore does. So your identity and settings are kept when you move, apart from the boards listed below:

| | Over Wi-Fi | Over USB, without a full erase |
|---|---|---|
| From standard MeshCore to this firmware | Kept | Kept |
| From this firmware back to standard MeshCore | Kept | Kept |

**USB doesn't keep them on these boards. Save the key and settings first, then put them back afterwards:**

- **Heltec CT62, and the Xiao C3 Bluetooth companion,** if standard MeshCore v1.17.1 or older was the last thing
  flashed over USB. The CT62's Wi-Fi update doesn't fit either, so USB is the only way.
- **T-Beam S3 Supreme,** if standard MeshCore v1.13.0 or older was the last thing flashed over USB. Wi-Fi keeps
  them.

Standard MeshCore changed how it divides the storage on these boards after those versions.

- **Don't choose a full erase.** It deletes the identity and settings, whichever
  firmware you use.
- **Save the key first anyway,** in case something goes wrong. Over the USB console,
  run `get prv.key` and keep the result somewhere private. Anyone who has it can pose
  as your repeater. Note your settings, admin list and regions too.
- Over USB, use our `--esp32.bin` file. Over Wi-Fi, use the `--esp32-wifi-update.bin` file. Standard
  MeshCore's USB files have `merged` in their name, and its Wi-Fi files don't.

<!-- bbn-0.3.x:start: only for BBN Brew. No other release needs this section. -->
## Coming from BBN Brew 0.3.x

On some ESP32 boards, 0.3.2 and 0.3.3 put on over USB used a different layout. **Update those over Wi-Fi.** USB, with
this firmware or standard MeshCore, loses the identity and settings, so save the key and settings first if you must use it.
<!-- bbn-0.3.x:end -->

## Board notes

- **Station G2 and Station G3 (ESP32) repeaters** are built with `-fno-exceptions` and
  `-mno-target-align`, and the whole Station G2 and G3 range with `NO_RGB_LED`, which
  leaves out the framework's driver for an RGB LED these boards don't have
  ([`NoRgbLed.cpp`](src/helpers/NoRgbLed.cpp)). Nothing is dropped: nothing here uses C++
  exceptions, and the boards have no RGB LED. Measured on the Station G2 logging ESP-NOW
  bridge: about 94 KB smaller in all (Minimal build), of which about 13 KB is from
  `-mno-target-align` and `NO_RGB_LED`. On the core alone, without the filter, these
  settings make that build about 85 KB smaller (-85,436 bytes). That keeps the Wi-Fi update inside stock's 1,310,720-byte firmware
  area. All three builds (BBN Brew, Plus and Minimal) have it.

## For people who build their own

- The smallest firmware area is 1,310,720 bytes (`default.csv`), with the settings at
  `0x290000`. The repeaters with that area, 28 targets, are in
  [`must-fit-stock-slot.txt`](.github/layout/must-fit-stock-slot.txt). A build that's
  too big fails. The Tenstar C3 ESP-NOW bridges aren't listed, because they don't build
  at present.
- Many boards have a bigger firmware area in standard MeshCore, such as the Heltec V3
  and V4, Heltec CT62, T-Beam SX1262 and T-LoRa V2.1. They have the same one here.
- [`check_flash_layout.py`](.github/scripts/check_flash_layout.py) runs on every push. It
  fails if any target's layout differs from standard MeshCore's.
