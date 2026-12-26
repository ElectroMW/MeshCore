# BBN Brew

BBN Brew is MeshCore repeater firmware for the BBN community and anyone else
who wants the same tools. It combines stable
[MeshCore releases](https://github.com/meshcore-dev/MeshCore/releases) with
[Dale's Spam9b work](https://github.com/dale-ruane/MeshCore/tree/spam9b-full-build)
and features such as the `any` region fallback and Out of Hours advert
scheduling. The goal is to give operators more control over their repeaters
while working with existing MeshCore clients.

For general setup and supported hardware, see the
[upstream MeshCore README](https://github.com/meshcore-dev/MeshCore#readme).

Run `ver` to see both firmware versions. For example,
`v1.19.0 (Build: ...) [BBN Brew 0.2.0]` identifies BBN Brew 0.2.0 on
MeshCore v1.19.0. Each new feature integrated into `bbn-brew` bumps the
minor version and resets the patch in [BbnBrewVersion.h](./src/helpers/BbnBrewVersion.h).

## Pre-release checks

Merge firmware changes into `bbn-brew-dev` first. Promote a tested candidate
to `bbn-brew` manually when cutting a release.

The BBN Brew build check runs on branch updates, pull requests, and before
the firmware release workflow builds its assets. It runs the native tests
and builds representative repeater, companion and room-server firmware
for ESP32, nRF52 and RP2040 boards. It builds each target again from the
stock MeshCore revision in the candidate's history. The log comparison
reports warnings and errors shared by both builds and those seen in only
one. A warning shared with a successful stock build does not block release.
BBN build errors, new warnings and bad flash artifacts still block release.
A missing or failed stock build cannot clear BBN warnings. The workflow
keeps both logs and records the stock commit used.

Check the **BBN Brew Build Checks** run for the exact release candidate
before tagging. Hardware boot and flashing tests remain separate.

## What this fork adds

### 📡 Packet filter

A remote-configurable drop-rule engine for the `simple_repeater` firmware.
Rules match on packet type, route type, region, hop count, channel, and
(on decrypted payloads) channel identity and sender/text patterns. Rules are
managed over the repeater CLI, locally via serial or **remotely over the mesh**
by an authenticated admin. No rebuild, no physical access.

Independently of the rules, flood-route adverts can be rate-limited per
originating node: each node's advert is forwarded at most once per window
(up to 30 days), taming advert storms on busy channels while still relaying
each node about once per window.

→ Full guide, including the complete predicate reference and CLI commands:
**[FILTER.md](./FILTER.md)**

### 🧹 Spam scorer

A small on-device model scores every decrypted Public and #hashtag message for
flooding behaviour: sender names that rotate through random throwaways, bursts
through one repeater, the same line sent again and again, one name posting
fast however it rewords each message. It looks at how a
message is sent, never at what it says. Run it in shadow mode to see what it
would catch, then let it drop the floods. Explicit filter rules always win, and
the repeater remembers the names it has seen across reboots so regulars are not
mistaken for newcomers. Lines it has convicted as floods are remembered for a
week, and replies to a flagged sender are held. New weights can be loaded
without reflashing and spread between trusted repeaters over LoRa, signed by
the operator's own key.

→ Full guide: **[SPAM.md](./SPAM.md)**

### `any` region fallback

Repeaters can forward scoped floods whose region is unknown, allowing region
scoping to roll out gradually. Explicit region rules still take precedence.

[Usage and rollout guide](./ANY_REGION.md)

### Out of Hours advert scheduling

Schedule a repeater's or room server's periodic adverts within a daily UTC
window. Adverts due outside the window are spread across the next one.

[Out of Hours usage guide](./OUT_OF_HOURS.md)

### Remote diagnostics and recovery

Use `cli.probe.*` to check whether a repeater received a test command and how far
its reply got. If a bad timestamp blocks ordinary remote CLI, an existing admin
can use `admin prepare` and `admin confirm` to run one command through a one-time
code. [Repeater CLI reference](./docs/cli_commands.md)

An admin can run `identity sign <data_hex>` over the mesh or USB to sign a
verification challenge from a service. The reply contains the signature in
hex. The service verifies the versioned owner-proof message.
[Identity signing CLI reference](./docs/cli_commands.md#sign-an-owner-proof-challenge-with-this-nodes-identity)

### Repeater settings on ESP32

BBN Brew imports existing filter rules and channels, battery gate, fleet,
bot, mesh clock, radio2 and ham settings into one file on first boot. USB
export prepares those settings for an earlier BBN Brew build.
[Upgrade and rollback commands](./docs/cli_commands.md#repeater-settings-upgrade-and-rollback)

### Radio and telemetry fixes

The SX1262 AGC workaround helps prevent receive lockup after strong off-channel
interference. Sensor detection keeps the INA219 driver from taking over an
INA260 address and lets BME280 and BMP280 sensors reach their own drivers on
BSEC-enabled builds.

### 🚦 Flow guard

Where the spam scorer judges one message, the flow guard judges the effect on
the mesh. It counts airtime by where traffic enters (first hop and channel),
needs no channel keys, and flags a source that takes a quarter of everything
the repeater hears while running at several times its own usual week. It only
reports by default; in `hold` mode it stops repeating that source's far
traffic while the mesh is busy. Local traffic is never held, a hub that is
always busy is judged against itself, and an operator allowlist exempts the
hubs and channels you depend on.

→ Full guide: **[FLOW.md](./FLOW.md)**

### 🔋 Battery gate

A configurable low-battery cut-off: below a set voltage the repeater stops
forwarding (but stays reachable and keeps advertising); when the battery
recovers it resumes automatically. Debounce + hysteresis keep it from
flapping, and the admin can check voltage and tune thresholds over the mesh.

→ Full guide: **[BATTERY.md](./BATTERY.md)**

### 🛟 Watchdog and reset counter

A repeater nobody can reach has to recover by itself. Every repeater build
starts a watchdog at boot and feeds it from the main loop: the nRF52 hardware
watchdog (60 s, paused while the CPU sleeps, so `powersaving` and `radio.rxps`
cannot trip it) or, on ESP32, a 120 s loop watchdog. An nRF52 HardFault resets
the node instead of halting it. The node counts the boots that followed a
watchdog, fault or CPU lockup reset in `/rst_log`:

```text
resets          ->  resets: boot=normal wdt=2 fault=0 lockup=0
resets clear    ->  OK - reset counters cleared
```

`boot=` is why this boot happened. Each counter stops at 99 and a full counter
is not rewritten, so a node stuck in a reset loop stops writing flash. Limits:
the nRF52 watchdog cannot be stopped once started and keeps running across a
soft reset into the bootloader, and because it pauses in sleep it does not
catch a task that blocks forever with the CPU asleep.

### ⚡ Power profile

Three runtime knobs take an idle repeater from ~54 mA to ~4 mA: ESP32 light
sleep (`powersaving`), the radio's receive duty cycle (`radio.rxps`) and the CPU
clock (`cpu.freq`). All are persisted and revertible from the CLI. The
duty-cycle levels are chosen so the datasheet's preamble-capture guarantee still
holds, so the savings do not quietly turn into lost packets.

Credit where it is due: `powersaving` is upstream MeshCore, and the RXPS
duty-cycle subsystem is ported from **EasySkyMesh**
([IoTThinks/MeshCore](https://github.com/IoTThinks/MeshCore),
`PowerSaving-v18` + the SX1262 post-preamble-timer fix from `Dev-PS18`,
PR #27 by Dom4n); this fork added the `cpu.freq` setting, the port and the
guide.

→ Full guide: **[POWER.md](./POWER.md)**

### 📻 Second radio preset

One transceiver, two LoRa presets. The repeater keeps its normal preset as the
protected home channel and visits a second preset for short windows, so it can
repeat adverts and group flood traffic between two nearby networks, or simply
listen to a second preset. Direct messages, ACKs, path returns and traces never
cross, replies go back on the preset the request arrived on, and the existing
packet filter applies to both. Off by default: with radio2 off the node behaves
like stock firmware.

→ Full guide, including the policy recipes, CLI reference and tradeoffs:
**[RADIO2.md](./RADIO2.md)**

### 📢 Ham mode (licensed amateur operators)

For licensed operators who want more range on traffic anyone can read. With
ham mode on, publicly readable traffic (the Public channel, the #hashtag
channels you list, adverts, ACKs and traces) goes out at the power you set
with `ham tx`, while encrypted traffic keeps using the normal `set tx` power.
The node schedules a zero-hop callsign advert if it has not scheduled a local
advert in the last 10 minutes. Actual air time depends on the radio and queue.
Packets themselves are unchanged, so stock nodes and apps are unaffected.
Off by default: with ham mode off the node behaves like stock firmware.

Adapted from [NebraskaMesh/MeshCore-Ham](https://github.com/NebraskaMesh/MeshCore-Ham)
by KF0WXX for the Nebraska Mesh community; see the Acknowledgements in HAM.md.

→ Full guide, including the classification table, setup and the legal notes:
**[HAM.md](./HAM.md)**

### 🕒 Mesh clock sync

A repeater with no GPS, NTP, or battery-backed RTC can estimate UTC from signed
adverts it hears. When enabled (`clock mesh on`), it waits for a batch of distinct
sources to agree on the median before stepping the RTC; it is off by default.
Advert timestamps earlier than the firmware build timestamp are rejected and
never enter the batch. Public adverts are not a root of trust, so this is for
plausible time on clockless nodes, not authoritative timekeeping.

→ Full guide: **[MESHCLOCK.md](./MESHCLOCK.md)**

### 🛰️ Fleet management (remote CLI scripts)

Broadcast CLI jobs to a whole fleet of repeaters through one private keyed
channel. Set once per repeater (`fleet chan set` + tags + `fleet on`), a group
text message on that channel executes as a small script (deferred, and at
most once per job key per boot) on every repeater whose tags the job targets.
Every admin command works remotely: radio settings, filter rules, node names,
reboots. Re-send jobs freely to catch nodes that were offline; duplicates are
ignored automatically; tags address sub-fleets (by location, board type, or
rollout stage) and `!ack` makes nodes answer in-channel.

The channel key is the credential: holding the PSK is equivalent to
serial-console access on every member, so PSK hygiene is the whole security
model. The feature supersedes the battery gate: fleet jobs run, and
fleet-channel traffic relays, even while a low battery has suspended
forwarding.

→ Full guide, including recipes, the two-phase and scheduled-cutover
patterns, and the security model: **[FLEET.md](./FLEET.md)**

### 📶 MQTT observer

An optional firmware build that publishes the traffic a repeater hears to one
or two MQTT brokers, turning the node into a live feed for map, coverage, and
packet-analysis tools, no computer or companion app attached to it. It
captures **before** the packet filter and battery gate, so it observes packets
the node will not forward, and it uplinks its own adverts by default so the
node appears in the feed. ESP32 boards only; two broker slots with
Ed25519-signed JWT or username/password auth, TLS with a valid clock, and a
bounded best-effort queue that rides out broker outages.

→ Full guide, including the build targets, broker setup, CLI reference, and the
message schema: **[MQTT_OBSERVER.md](./MQTT_OBSERVER.md)**

### 📲 LoRa OTA

ESP32 repeaters are updated over the mesh with the
**[MeshCoreRepeaterManager](https://github.com/jhuebert/MeshCoreRepeaterManager)** app, the supported
way to run an update. It talks to a stock companion over Bluetooth or TCP,
stages the image in the inactive A/B slot, verifies it before applying, and
boots it only when you confirm. If the new image cannot start its radio, the
repeater flips back on its own.

nRF52 repeaters are also supported through `*_repeater_ota` builds: external
QSPI staging on boards with external flash, and a stripped dual slot on boards
without it. Boards without a supported slot report the feature unsupported.
The `ota status`, `ota abort` and `ota rollback` CLI commands are for
diagnostics.

→ Full guide: **[OTA.md](./OTA.md)**

> **Partition change:** the 28 ESP32 repeaters still using `default.csv`, and
> the other roles on those boards, need a full erase and merged reflash for OTA
> headroom: 20 move to `min_spiffs.csv`, 8 16 MB boards to `default_16MB.csv`.
> See [OTA.md](./OTA.md#action-required-esp32-repeater-partition-change) for the
> affected targets and the backup procedure.

### 🌐 Online OTA (observer builds)

Observer repeaters can update straight from a GitHub release over WiFi. Set
the version and the expected SHA-256 with `ota fetch ver` and `ota fetch sha`,
then `ota fetch start` downloads the board's image in the background; `ota
status` shows progress and `ota apply` reboots into the verified image. No
manifest, GitHub API call or phone is needed, and the usual SHA-256 gate and
rollback still apply.

→ Full guide: **[ONLINE_OTA.md](./ONLINE_OTA.md)**

### 🤖 Chat bot

An opt-in responder that answers `test`/`ping`/`help` chatter on one keyed
channel with the sender tagged and the path it arrived on, no companion, no
internet, no contact table. **Most meshes do not need a bot:** every reply costs
airtime for everyone, so enable it only with a reason, and then give it its own
channel with no other bots on it. Off by default; no rebuild needed.

→ Full guide: **[BOT.md](./BOT.md)**

## Why run this instead of stock repeater firmware?

Stock repeaters forward everything they hear, until the battery dies. This
fork is for operators who want policy and resilience at the node:

- **Shared / community nodes**: mute noisy senders or channels that eat your
  airtime, without asking anyone to change their setup.
- **OpenHop-style policy, nothing extra to run**: the rule engine is modelled
  after the policy filters in [OpenHop](https://github.com/openhop-dev) and
  lives entirely in the repeater firmware, so you get about the same
  functionality with just the node itself, no computer, companion app, or
  other hardware needed.
- **Solar / off-grid sites**: the node goes quiet *while it can still answer
  you*, instead of disappearing dark, and wakes itself when there's sun again.
- **Fleet operators**: run several repeaters (a region, a club's network, a
  set of towers) and push settings to all of them with one broadcast message
  instead of one admin session each: radio preset cutovers, advert hygiene,
  filter policy, rollouts and rollbacks.
- **Licensed amateur operators**: send publicly readable traffic at amateur
  power while encrypted traffic stays at unlicensed power, with the callsign
  included in adverts on a 10-minute ID timer.

## Getting the firmware

Prebuilt binaries for all supported boards are on the
[Releases page](https://github.com/jhuebert/MeshCore/releases), except the
STM32WLE5 boards (wio-e5, wio-e5-mini, the wio-e5 bridge, RAK3172 and Tiny
Relay), which no longer fit the fork's repeater firmware and ship no build.
Two channels:

| Channel | Branch | Based on | Tags |
|---|---|---|---|
| dev | `repeater-filter` | `repeater-filter-stable` (fork work, lands on stable) | `v*-dev.N` |
| stable | `repeater-filter-stable` | upstream `main` releases | `v*` |

Flash as you would stock firmware, then follow
[FILTER.md](./FILTER.md) to set your first rules over the CLI,
[FLEET.md](./FLEET.md) if you are running a fleet,
[POWER.md](./POWER.md) if the node runs on solar or battery,
[RADIO2.md](./RADIO2.md) if it should listen on a second preset,
[HAM.md](./HAM.md) if you are a licensed operator using dual TX power,
[MQTT_OBSERVER.md](./MQTT_OBSERVER.md) if you flashed an observer build, or
[ONLINE_OTA.md](./ONLINE_OTA.md) to update one over WiFi.
Observer builds ship in the same releases as the plain repeater firmware.


## NOC policy feed

BBN Brew can apply signed, temporary NOC filter and Spam9b settings from trusted
publishers. It can also pause forwarding and allow verified adverts from selected
keys. Fresh trusted NOC updates can pass the pause while normal routing still
applies. See the [NOC guide](docs/noc_receiver.md) for setup and packet behavior.
