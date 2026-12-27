# MeshCore: Remote-Configurable Repeater Firmware (NOC schema 01)

This is a feature fork of [MeshCore](https://github.com/meshcore-dev/MeshCore).
This release, **NOC schema 01**, is stock MeshCore v1.19.0 plus jhuebert's packet filter,
his mesh clock sync and the NOC receiver, and nothing more. Everything else (supported
boards, clients, protocols, build system) is the same as upstream; see the
[upstream README](https://github.com/meshcore-dev/MeshCore#readme) for the general
project, hardware support, and getting-started guide.

New since v1.0.0, and what was taken out, is in **[RELEASE_NOTES.md](./RELEASE_NOTES.md)**.
Read it before you upgrade a repeater that already runs v1.0.0.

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

A small on-device behaviour scorer (`filter spam shadow`, then `filter spam drop`
once it says `warmed up`; off by default) can flag or drop decrypted group-text
floods from new names, repeated lines, fast resends and hub surges. Learned state is
RAM-only (under 4 KB of lazily allocated heap) and the weights are fixed at build time.
Inspired by Dale Ruane's repeater SpamScorer work in PR #41 and PR #54, and by
Flackrat's openHop SpamGuard (clean-room implementation, no shared code).

Full guides: **[FILTER.md](./FILTER.md)** and **[SPAM.md](./SPAM.md)**.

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

### Updating

Updates use the standard methods and nothing else: Bluetooth on nRF52 boards, the
Wi-Fi update page on ESP32 boards, or flashing over USB. There are no extra update
paths in this build.

## Boards and flash layout

30 ESP32 repeater targets use a larger firmware slot than stock. **Moving one of them
from stock MeshCore needs a full erase and a merged flash over USB**, and your identity
key must be backed up first. Read **[PARTITIONS.md](./PARTITIONS.md)** before you do
it. A repeater already running v1.0.0 has this layout and needs nothing special.

## Getting the firmware

Prebuilt firmware for each release is on the
[Releases page](https://github.com/ElectroMW/MeshCore/releases). Boards that
standard MeshCore supports but this build can't run are listed under
[Boards this build doesn't support](#boards-this-build-doesnt-support), and
have no file in the release.
There are three releases, each built from its own branch:

| Release | What it is | Branch | Tags |
|---|---|---|---|
| BBN Brew | Everything in this fork | `bbn-brew` | `bbn-brew-v*` |
| NOC schema 01 | jhuebert's packet filtering and the NOC feed, nothing more | `repeater-filter-noc-schema-01` | `noc-schema-01-v*` |
| NOC schema 02 | Schema 01 plus Dale's spam scoring | `repeater-filter-noc-schema-02` | `noc-schema-02-v*` |

This README describes NOC schema 01. Flash as you would stock firmware, then follow
[FILTER.md](./FILTER.md) to set your first rules over the CLI, and
[docs/noc_receiver.md](./docs/noc_receiver.md) to enroll a NOC publisher.

<!-- unsupported-boards:start -->
## Boards this build doesn't support

Standard MeshCore has firmware for these boards, but this build ships no file for them. You won't find a download for them in the release, and the release build leaves them out rather than publish firmware that can't run.

### Boards with too little program space

These boards use the STM32WL chip, which has 256 KB of program space. The repeater firmware in this build is far bigger than that, so it can't be built for them.

- **LilyGo T3-STM32** (`LilyGo_T3_STM32_repeater`): no repeater firmware (about 76 KB too big). Still in the release as companion radio firmware.
- **LilyGo T3-STM32 with INA219 power monitor** (`LilyGo_T3_STM32_repeater_ina219`): no repeater firmware (about 79 KB too big). Still in the release as companion radio firmware.
- **RAKwireless RAK3172 (RAK3x72)** (`RAK_3x72_repeater`): no repeater firmware (about 59 KB too big). Still in the release as companion radio firmware.
- **Seeed Wio-E5 dev board** (`wio-e5_repeater`): no repeater firmware (about 59 KB too big). Still in the release as companion radio firmware.
- **Seeed Wio-E5 mini** (`wio-e5-mini_repeater`): no repeater firmware (about 66 KB too big). Still in the release as companion radio firmware.
- **ST NUCLEO-WL55JC dev board** (`nucleo_wl55jc_repeater`): no repeater firmware (about 56 KB too big). Still in the release as companion radio and room server firmware.
- **Tiny Relay** (`Tiny_Relay_repeater`): no repeater firmware (about 59 KB too big). Still in the release as companion radio firmware.

### Boards whose firmware slot is too small

The ESP32 on this board is set up with a 1.875 MB slot for the firmware, to leave room for storage on its 4 MB flash. The repeater firmware in this build is bigger than that slot.

- **LilyGo T-LoRa V2.1-1.6** (`LilyGo_TLora_V2_1_1_6_repeater`): no repeater firmware (about 10 KB too big). Still in the release as companion radio and room server firmware.

This build only makes repeater, room server and companion radio (USB and Bluetooth) firmware. Other kinds of firmware that standard MeshCore offers for some boards, such as KISS modem, sensor, terminal chat and Wi-Fi, Ethernet or serial companions, aren't built here.

<!-- unsupported-boards:end -->
