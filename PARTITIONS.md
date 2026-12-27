# ESP32 flash layout: moving from stock MeshCore

**Only in the shelved branch `fix/bigger-esp32-storage`:** see [BIGGER-ESP32-STORAGE.md](BIGGER-ESP32-STORAGE.md).
No release after BBN Brew 0.3.x has this layout.

**Read this before moving one of the repeaters below from stock MeshCore.** Only
these 30 ESP32 repeater targets use a different flash layout from stock, to make room
for bigger firmware. Stock gives them `default.csv`: 1,310,720 bytes for the
firmware, and saved settings at `0x290000`.

| Boards | Layout | Room for firmware | Saved settings |
|---|---|---|---|
| 4 MB (22 targets) | `min_spiffs.csv` | 1920 KiB | 128 KiB at `0x3D0000` |
| 16 MB (8 targets) | `default_16MB.csv` | 6400 KiB | 3456 KiB at `0xC90000` |

A board that already has this layout needs nothing special. Updates work the
normal way, with `start ota` and the Wi-Fi page.

A board coming from stock is different:

- **The Wi-Fi page can't change the layout.** It replaces only the firmware, so
  the first move has to be made over USB.
- **Don't erase the board.** On its first start the new firmware copies the
  identity, settings, admin list and regions from the old place. An erase
  destroys them first. How it works:
  [keep_stock_settings.md](docs/keep_stock_settings.md).

## Moving a board from stock

1. Make a backup in case something goes wrong. Over the USB console, run
   `get prv.key` and keep the key somewhere safe and private. Anyone who has it
   can pose as your repeater. Note your settings, admin list and regions too.
2. Flash the **merged** image over USB, **without** erasing. An app-only image
   isn't enough.
3. Leave it powered for three minutes. The first start takes longer than usual,
   above all on 16 MB boards, and then the board restarts once by itself.
4. Check that the repeater has its old identity before you put it back in
   service. If it hasn't, put the key back with `set prv.key <hex>`, restart,
   and enter your settings again.

If the serial console says `SETTINGS NOT MOVED FROM STOCK YET`, nothing is lost.
Unplug the board and plug it in to try again. **Don't update it over Wi-Fi
until the move has worked:** on a 4 MB board that can destroy the old identity.

Going back to stock later is a new start on 4 MB boards. On 16 MB boards stock
finds the settings it had before the move.

## Boards affected

4 MB boards (`min_spiffs.csv`):

```text
Ebyte_EoRa-S3_Repeater
Generic_E22_sx1262_repeater
Generic_E22_sx1262_repeater_bridge_espnow
Generic_E22_sx1268_repeater
Generic_E22_sx1268_repeater_bridge_espnow
LilyGo_T3S3_sx1262_repeater
LilyGo_T3S3_sx1262_repeater_bridge_espnow
LilyGo_T3S3_sx1276_repeater
LilyGo_T3S3_sx1276_repeater_bridge_espnow
nibble_screen_connect_repeater_
nibble_screen_connect_repeater_bridge_espnow_
nibble_zero_connect_repeater_
nibble_zero_connect_repeater_bridge_espnow_
Tenstar_C3_sx1262_repeater
Tenstar_C3_sx1262_repeater_bridge_espnow
Tenstar_C3_sx1268_repeater
Tenstar_C3_sx1268_repeater_bridge_espnow
ThinkNode_M2_Repeater
ThinkNode_M2_Repeater_bridge_espnow
ThinkNode_M5_Repeater
ThinkNode_M5_Repeater_bridge_espnow
Xiao_C3_repeater
```

16 MB boards (`default_16MB.csv`):

```text
LilyGo_TBeam_1W_repeater
LilyGo_TBeam_1W_repeater_bridge_espnow
Station_G2_repeater
Station_G2_repeater_bridge_espnow
Station_G2_logging_repeater
Station_G2_logging_repeater_bridge_espnow
Station_G3_ESP32_repeater
Station_G3_ESP32_logging_repeater
```

Everything else keeps stock's layout. Companions, room servers, terminal
chat, sensors and modems, even on the same boards as the repeaters above, use
exactly the flash layout stock MeshCore gives them. A move from stock to one of
those needs no special steps, and identity and settings carry over. Only the
repeaters listed here use the bigger layouts.

A check on every push (`.github/scripts/check_flash_layout.py`) fails if any
other target changes layout. The repeaters allowed to differ are listed in
`.github/layout/repeater-targets.txt`.

On the 4 MB boards the settings area is smaller than stock's, but normal
settings take only about 10 KiB. A debug build that logs packets to flash fills
it sooner.
