# MeshCore: Remote-Configurable Repeater Firmware (NOC schema 02)

This is a feature fork of [MeshCore](https://github.com/meshcore-dev/MeshCore).
This release, **NOC schema 02**, is stock MeshCore v1.19.0 plus jhuebert's packet filter, Dale Ruane's
additions to it,
his mesh clock sync and the NOC receiver, plus two upstream fixes, and nothing more. Everything else
(clients, protocols, build system) is the same as upstream; see the
[upstream README](https://github.com/meshcore-dev/MeshCore#readme) for the general
project, hardware support, and getting-started guide.

**Installing it?** Follow the **[release notes](./RELEASE_NOTES.md)** from the top. They cover saving your
repeater's identity, choosing the right file, installing it, and what to do afterwards.

**Not tested on hardware yet.**

## What this build adds

### Packet filter

A remote-configurable drop-rule engine for the `simple_repeater` firmware.
Rules match on packet type, route type, region, hop count, length, SNR, channel,
and (on decrypted payloads) channel identity and sender/text patterns. Rules are
managed over the repeater CLI, locally via serial or **remotely over the mesh**
by an authenticated admin. No rebuild, no physical access.

For incident response, the filter can pause transit forwarding for one hour
and exempt packets authenticated against up to five full public keys.
See [temporary forwarding pause](FILTER.md#temporary-forwarding-pause).

Independently of the rules, flood-route adverts can be rate-limited per
originating node: each node's advert is forwarded at most once per window
(up to 30 days), taming advert storms on busy channels while still relaying
each node about once per window.

Dale Ruane's filtering adds:

- a **spam scorer** for floods of group text (`filter spam`; off by default)
- a **flow guard**, which shows who is using the airtime and can hold back floods (`filter flow`; only counts by default)
- **airtime control** and **request limits** for a busy mesh (`qos` and `req`; off by default)
- rules for single nodes and exact names (`src=`, `dst=`, `peer=`, `srcname=`)

Full guides: **[FILTER.md](./FILTER.md)**, **[SPAM.md](./SPAM.md)** and **[FLOW.md](./FLOW.md)**.

### NOC receiver

The repeater can receive signed rules from a network operations centre (NOC) on a
public hashtag channel, and apply them as temporary filter rules. It trusts no
publisher until you enroll one with `noc trust`, and it applies rules only while the
repeater's clock is set. Local rules always run first, and the NOC never overrides an
admin's setting, including "off".
Guide: **[docs/noc_receiver.md](./docs/noc_receiver.md)**.

### Mesh clock sync

A repeater with no GPS and no battery-backed RTC can estimate UTC from signed adverts it
hears (`clock mesh on`; off by default). With the NOC, use `clock mesh mode trusted`
and pin up to 3 of your own nodes' keys with `clock mesh trusted add`.
Guide: **[MESHCLOCK.md](./MESHCLOCK.md)**.

### The `settings` command

`settings` tells you whether the repeater's saved settings are safe: `> saved`,
`> saving soon` or `> NOT SAVED ...`, and what happened to the settings file at the
last start. It changes nothing. See
[FILTER.md](./FILTER.md#checking-that-your-settings-are-saved).

## Getting the firmware

Download it from the [Releases page](https://github.com/ElectroMW/MeshCore/releases). For a new board, use
the [web flasher](https://meshcore-flasher.thebuzzard.uk), which works over USB.

**Moving an ESP32 repeater from standard MeshCore? Update it over Wi-Fi.** On some boards, flashing over
USB wipes the repeater's identity and settings. [PARTITIONS.md](./PARTITIONS.md) lists them. nRF52 boards,
such as the RAK4631, update over Bluetooth. The steps are in the
[release notes](./RELEASE_NOTES.md#how-to-install).

Some boards that standard MeshCore supports have no file here. See
[Boards this build doesn't support](#boards-this-build-doesnt-support).

There are three releases, each built from its own branch:

| Release | What it is | Branch | Tags |
|---|---|---|---|
| BBN Brew | Everything in this fork | `bbn-brew` | `bbn-brew-v*` |
| NOC schema 01 | jhuebert's packet filtering and the NOC feed, nothing more | `repeater-filter-noc-schema-01` | `noc-schema-01-v*` |
| NOC schema 02 | Schema 01 plus Dale's filtering | `repeater-filter-noc-schema-02` | `noc-schema-02-v*` |

This README describes NOC schema 02.

<!-- unsupported-boards:start -->
## Boards this build doesn't support

Standard MeshCore has firmware for these boards, but this build ships no file for them. You won't find a download for them in the release, and the release build leaves them out rather than publish firmware that can't run.

### Boards with too little program space

These boards use the STM32WL chip, which has 256 KB of program space. The repeater firmware in this build is far bigger than that, so it can't be built for them.

- **LilyGo T3-STM32** (`LilyGo_T3_STM32_repeater`): no repeater firmware (about 78 KB too big). Still in the release as companion radio firmware.
- **LilyGo T3-STM32 with INA219 power monitor** (`LilyGo_T3_STM32_repeater_ina219`): no repeater firmware (about 82 KB too big). Still in the release as companion radio firmware.
- **RAKwireless RAK3172 (RAK3x72)** (`RAK_3x72_repeater`): no repeater firmware (about 62 KB too big). Still in the release as companion radio firmware.
- **Seeed Wio-E5 dev board** (`wio-e5_repeater`): no repeater firmware (about 62 KB too big). Still in the release as companion radio firmware.
- **Seeed Wio-E5 mini** (`wio-e5-mini_repeater`): no repeater firmware (about 69 KB too big). Still in the release as companion radio firmware.
- **ST NUCLEO-WL55JC dev board** (`nucleo_wl55jc_repeater`): no repeater firmware (about 59 KB too big). Still in the release as companion radio and room server firmware.
- **Tiny Relay** (`Tiny_Relay_repeater`): no repeater firmware (about 62 KB too big). Still in the release as companion radio firmware.

### Boards whose firmware slot is too small

The ESP32 on this board is set up with a 1.875 MB slot for the firmware, to leave room for storage on its 4 MB flash. The repeater firmware in this build is bigger than that slot.

- **LilyGo T-LoRa V2.1-1.6** (`LilyGo_TLora_V2_1_1_6_repeater`): no repeater firmware (about 13 KB too big). Still in the release as companion radio and room server firmware.

### Companions that are too big for the board

The Bluetooth companion firmware is bigger than the 1.25 MB slot these boards have for it. Standard MeshCore's own version is too big as well, and isn't in its releases either.

- **B&Q Station G2** (`Station_G2_companion_radio_ble`): no Bluetooth companion radio firmware (about 17 KB too big). Still in the release as repeater, USB companion radio and room server firmware.
- **B&Q Station G3** (`Station_G3_ESP32_companion_radio_ble`): no Bluetooth companion radio firmware (about 18 KB too big). Still in the release as repeater, USB companion radio and room server firmware.

### Companions that don't compile

The companion firmware clashes with the library that runs this board's solar charger, so it doesn't compile. Standard MeshCore has the same fault, and has no companion for this board in its releases either.

- **Heltec MeshSolar** (`Heltec_mesh_solar_companion_radio_ble`): no Bluetooth companion radio firmware. Still in the release as repeater and room server firmware.
- **Heltec MeshSolar** (`Heltec_mesh_solar_companion_radio_usb`): no USB companion radio firmware. Still in the release as repeater and room server firmware.

This build only makes repeater, room server and companion radio (USB and Bluetooth) firmware. Other kinds of firmware that standard MeshCore offers for some boards, such as KISS modem, sensor, terminal chat and Wi-Fi, Ethernet or serial companions, aren't built here.

<!-- unsupported-boards:end -->
