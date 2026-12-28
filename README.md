# MeshCore: BBN Brew

BBN Brew is a feature fork of [MeshCore](https://github.com/meshcore-dev/MeshCore) for the BBN community and anyone else
who wants the same tools. It is standard MeshCore v1.19.0 plus everything in this fork: jhuebert's packet filter and
repeater features, Dale Ruane's filtering, the NOC receiver, and BBN's own additions. The clients and protocols are
the same as upstream; see the [upstream README](https://github.com/meshcore-dev/MeshCore#readme) for the general
project, hardware support, and getting-started guide.

`ver` shows both versions: `v1.19.0 (Build: ...) [BBN Brew ...]`.

**Installing it?** Follow the **[release notes](./RELEASE_NOTES.md)** from the top. They cover saving your
repeater's identity, choosing the right file, installing it, and what to do afterwards.

**Tested on real hardware, as repeaters:** Heltec V4 (ESP32-S3), RAK4631 (nRF52840) and SenseCAP Solar P1
(nRF52840), so both the ESP32 and the nRF52 chip families. Updates were tested over USB (RAK4631), Wi-Fi
(Heltec V4) and Bluetooth (RAK4631, SenseCAP Solar P1). From BBN Brew 0.1.0 (SenseCAP Solar P1) this build
was tested; from 0.3.2 and 0.3.3 (RAK4631, Heltec V4) an earlier test build of it, which stores settings the
same way. In each test the board kept its identity and settings.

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

### BBN Brew extras

- **Fleet management** (`fleet`): one message on a private channel runs commands on many repeaters. It can't change
  passwords or permissions, read or set the private key, sign, erase, or use admin recovery.
- **Battery gate** (`battery`), **ham mode** (`ham`), **chat bot** (`bot`) and **power settings** (`set cpu.freq`, `set radio.rxps`).
- **Dead-pair backoff** and `rssi=` rules in the packet filter. See [FILTER.md](./FILTER.md).
- **The `any` region**: [ANY_REGION.md](./ANY_REGION.md).
- **Out of Hours adverts**: [OUT_OF_HOURS.md](./OUT_OF_HOURS.md).
- **MQTT observer** builds, for boards with Wi-Fi.

Everything here is off until you turn it on, with two exceptions:

- **The `any` region** lets scoped messages of unknown regions through unless you deny it.
- **Out of Hours** is automatic when the repeater has a saved position: its regular adverts wait for midnight to 06:00 local
  time. Messages are relayed at all hours. To turn it off, see [OUT_OF_HOURS.md](./OUT_OF_HOURS.md).

### The `settings` command

`settings` tells you whether the repeater's saved settings are safe: `> saved`,
`> saving soon` or `> NOT SAVED ...`, and what happened to the settings file at the
last start. It changes nothing. See
[FILTER.md](./FILTER.md#checking-that-your-settings-are-saved).

## Getting the firmware

Download it from the [Releases page](https://github.com/ElectroMW/MeshCore/releases). For a new board, use
the [web flasher](https://meshcore-flasher.thebuzzard.uk), which works over USB.

**Moving an ESP32 repeater from standard MeshCore? Update it over Wi-Fi.** On most boards
USB keeps the identity and settings too, if you don't choose a full erase. [PARTITIONS.md](./PARTITIONS.md) lists the
boards where it doesn't. nRF52 boards,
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

This README describes BBN Brew.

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
