# ESP32 repeaters: Wi-Fi or USB?

**Moving one of the repeaters below from standard MeshCore? Update it over Wi-Fi if you can.** Wi-Fi keeps
its identity and settings, and is the simplest way. USB keeps them too, but only **without an erase**, and the first start
then has to copy them to a new place.

The steps are in the [release notes](./RELEASE_NOTES.md#how-to-install). This page says which boards it
matters for, and why.

## Boards affected

Only these repeaters. Look for the start of your file's name.

| Board | File names start with |
|---|---|
| Ebyte EoRa-S3 | `Ebyte_EoRa-S3_Repeater` |
| Generic ESP32 with an E22 radio | `Generic_E22_sx1262_repeater`, `Generic_E22_sx1268_repeater` |
| LilyGo T3S3 | `LilyGo_T3S3_sx1262_repeater`, `LilyGo_T3S3_sx1276_repeater` |
| LilyGo T-Beam 1W | `LilyGo_TBeam_1W_repeater` |
| Station G2 | `Station_G2_repeater`, `Station_G2_logging_repeater` |
| Station G3 (ESP32) | `Station_G3_ESP32_repeater`, `Station_G3_ESP32_logging_repeater` |
| Tenstar C3 | `Tenstar_C3_sx1262_repeater`, `Tenstar_C3_sx1268_repeater` |
| ThinkNode M2 | `ThinkNode_M2_Repeater` |
| ThinkNode M5 | `ThinkNode_M5_Repeater` |
| Xiao C3 | `Xiao_C3_repeater` |

**Not listed?** Then Wi-Fi and USB both keep your identity and settings, as long as you don't choose a full
erase. That includes every companion radio and room server, even on the boards above.

## Why it matters

A board's storage is divided into areas, one for the firmware and one for the saved identity and settings.
On these repeaters, our USB file makes the firmware area bigger, which moves the settings area.

- **Over Wi-Fi,** only the firmware is replaced. The areas stay where they were, so the repeater finds its
  identity and settings.
- **Over USB,** the areas move. On its first start the new firmware copies the identity, settings, admin list and regions
  from the old place to the new one. A full erase would destroy them first. How it works, and what can still go wrong:
  [keep_stock_settings.md](docs/keep_stock_settings.md). This hasn't been tried on many boards yet.

Our Wi-Fi files for these boards are small enough to fit the standard firmware area.

## After you've moved

- **Moved over Wi-Fi? Stay on Wi-Fi** for later updates. If you ever flash the USB file, don't erase, and
  [save the key](./RELEASE_NOTES.md#before-you-start) before you do.
- **Flashed over USB?** The areas have already moved. Later updates over Wi-Fi or USB keep your identity and
  settings.

## If you have to use USB

If the repeater won't start, or you can't use its Wi-Fi page:

1. [Save the key and settings](./RELEASE_NOTES.md#before-you-start), if the repeater still answers.
2. Flash the `--esp32.bin` file **without** erasing.
3. Leave the power on for three minutes. The first start takes longer than usual, above all on the Station G2, Station G3
   and T-Beam 1W. Then the repeater restarts once by itself.
4. Send `get public.key` and check that it's the same as before. If it isn't,
   [put the key back](./RELEASE_NOTES.md#over-usb), restart, and enter your settings again.

If the serial console says `SETTINGS NOT MOVED FROM STOCK YET`, nothing is lost. Unplug the board and plug it in to try
again. **Don't update it over Wi-Fi until the move has worked:** on a 4 MB board that can destroy the old identity.

## Going back to standard MeshCore

| Your repeater | Over Wi-Fi | Over USB |
|---|---|---|
| Not in the list above | Keeps everything | Keeps everything, without a full erase |
| In the list, only ever updated over Wi-Fi | Keeps everything | Keeps everything, without a full erase |
| In the list, and flashed with our USB file | Keeps everything | **Wipes the identity and settings.** Save the key first, do a full erase, then put the key back |

For Wi-Fi, use the standard file **without** `merged` in its name. For USB, use the one with it.

## For people who build their own

30 repeater targets differ from standard MeshCore. Besides the ones above, they are the ESP-NOW bridge builds of
the same boards and the nibble Screen Connect and Zero Connect repeaters. We don't publish files for those. The
full list is in [`.github/layout/repeater-targets.txt`](./.github/layout/repeater-targets.txt), and
[`check_flash_layout.py`](./.github/scripts/check_flash_layout.py) fails if any other target changes.

`build.sh` puts two files in `out/`: the one ending `-merged.bin` is for USB, the other `.bin` for the Wi-Fi page.

| Boards | Layout | Room for firmware | Saved settings |
|---|---|---|---|
| Standard MeshCore, all 30 targets | `default.csv` | 1280 KiB | at `0x290000` |
| Ours, 4 MB boards (22 targets) | `min_spiffs.csv` | 1920 KiB | 128 KiB at `0x3D0000` |
| Ours, 16 MB boards (8 targets) | `default_16MB.csv` | 6400 KiB | 3456 KiB at `0xC90000` |

28 of the 30 must fit the standard 1,310,720-byte firmware area, or their build fails. They are listed in
[`must-fit-stock-slot.txt`](./.github/layout/must-fit-stock-slot.txt). The other two, the Tenstar C3 ESP-NOW
bridges, don't build at present.

On the 4 MB boards our settings area is smaller than the standard one. Normal settings need only about
10 KiB. A debug build that logs packets fills it sooner.
