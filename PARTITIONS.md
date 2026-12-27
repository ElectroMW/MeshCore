# ESP32 boards: Wi-Fi or USB?

**Use either.** Every ESP32 build here divides the board's storage exactly as standard MeshCore does. So your
identity and settings are kept when you move:

| | Over Wi-Fi | Over USB, without a full erase |
|---|---|---|
| From standard MeshCore to this firmware | Kept | Kept |
| From this firmware back to standard MeshCore | Kept | Kept |

- **Don't choose a full erase.** It deletes the identity and settings, whichever firmware you use.
- **[Save the key and settings](./RELEASE_NOTES.md#before-you-start) first anyway,** in case something goes
  wrong.
- Over USB, use our `--esp32.bin` file. Over Wi-Fi, use the `--esp32-wifi-update.bin` file. Standard
  MeshCore's USB files have `merged` in their name, and its Wi-Fi files don't.

The steps are in the [release notes](./RELEASE_NOTES.md#how-to-install).

## For people who build their own

- `build.sh` puts two files in `out/`: the one ending `-merged.bin` is for USB, the other `.bin` for the Wi-Fi
  page.
- On most boards the firmware can be up to 1,310,720 bytes (`default.csv`), and the settings are at `0x290000`.
- Some boards have a bigger firmware area in standard MeshCore too, such as the Heltec CT62, T-Beam SX1262 and
  T-LoRa V2.1. They have the same one here.
- [`check_flash_layout.py`](./.github/scripts/check_flash_layout.py) runs on every push. It fails if any target's
  layout differs from standard MeshCore's.
- 28 repeater targets come close to the limit. They're listed in
  [`must-fit-stock-slot.txt`](./.github/layout/must-fit-stock-slot.txt), and a build that's too big fails. The
  Tenstar C3 ESP-NOW bridges aren't listed, because they don't build at present.
