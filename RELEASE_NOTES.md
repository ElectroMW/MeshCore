# Release notes: NOC schema 01

Older releases are on the [Releases page](https://github.com/ElectroMW/MeshCore/releases).

## v1.1.0 (release candidate rc.1, firmware reports `schema-01-v1.1.0-rc.1`)

**Hardware results: not yet in.** This candidate has been built and tested on a computer.
Results from real boards will be added here before the final release. Until then, treat
every statement below about what a board does as expected, not proven.

This release is stock MeshCore v1.19.0 (plus two upstream fixes, below), jhuebert's packet filter, his
mesh clock sync, and the NOC receiver. Everything else the fork used to carry has been removed.

### What is new

- **`settings` command.** It says whether your repeater's saved settings are safe: `> saved`,
  `> saving soon`, or `> NOT SAVED: ...` with the number of failed tries. It also reports what
  happened to the settings file at the last start (damaged, used the backup, and so on). It changes
  nothing. A failed save is now tried again, a little later each time, and anything waiting is written
  before a `reboot` or `poweroff` you send as an admin.
- **A damaged settings file no longer wipes everything.** The repeater falls back to its backup copy, and
  if that is damaged too it keeps every group of settings that is still whole.
- **NOC receiver:**
  - `noc caps` shows what the repeater understands and what happened to the last NOC update
    (`last=`), and whether the clock is right (`clock=`).
  - `noc rules` shows the NOC rules that are active.
  - **A clock check.** The NOC feed is only applied while the repeater's clock is right, so that a
    recorded old message can't be replayed. `noc clockgate off` turns the check off (not recommended).
  - **Channel-tag rules** are on by default for a new repeater. If one arrives while you have them
    turned off, only that rule is skipped, not the whole update.
  - The NOC can now send the additive rules of schema version 02 (see [docs/noc_receiver.md](./docs/noc_receiver.md)).
- **Spam scorer, documented.** Turn it on with `filter spam shadow`, wait for `filter spam` to say
  `warmed up` (6 hours, or 128 different sender names), then `filter spam drop`. See [SPAM.md](./SPAM.md).
- **Owner guides:** [FILTER.md](./FILTER.md), [SPAM.md](./SPAM.md) and [MESHCLOCK.md](./MESHCLOCK.md)
  are updated for this build.
- **Two upstream fixes:** the SX1262 AGC lock-up fix (upstream PR 3824) and the safer sensor
  detection (upstream PR 4067).
- With the NOC, use `clock mesh mode trusted` and pin your own nodes' keys. See [MESHCLOCK.md](./MESHCLOCK.md).

### What is gone

Everything below was in v1.0.0 and is not in this build. The commands answer `Unknown command` (or
`Err - usage` for a `filter` subcommand), as on stock firmware.

- Battery gate (`battery ...`).
- The fork's power settings: `cpu.freq`, `radio.rxps`, `radio.fem.rxps` and the receive duty cycle.
  Stock `powersaving` is unchanged. A solar repeater that relied on the fork's settings will use more
  power.
- Dead-pair backoff (`filter deadpair ...`).
- The `rssi=` filter condition. `filter add rssi=...` is refused.
- Fleet management (`fleet ...`), the chat bot (`bot ...`), ham mode (`ham ...`), the second radio
  preset (`radio2 ...`) and the MQTT observer.
- Extra update methods: LoRa OTA, BLE OTA, Wi-Fi OTA ops, online OTA (`ota ...`), the `*_repeater_ota`
  builds and the serial seed installer. Updates use the standard ways only: Bluetooth on nRF52 boards,
  the Wi-Fi update page on ESP32 boards, or USB.
- `get cad` no longer adds `; channel busy: N` to its reply.

### What happens to your saved settings

Settings for removed features are **kept in the file but not used**. They are written back with every
save, so they are not lost, and they come back if you return to v1.0.0.

- The settings of the battery gate, fleet, bot, second radio and ham mode, and the MQTT observer, are kept
  as they are.
- The dead-pair on/off switch is kept and does nothing.
- A filter rule that has an `rssi=` condition is kept, but **it never matches**. The word `unsupported` is
  shown after its action in `filter list` and `filter get`, and `filter` ends with `; N unsupported`. See
  FILTER.md, "Rules saved with an rssi condition".
- **Not kept:** the fork's power settings (`cpu.freq`, `radio.rxps`, `radio.fem.rxps`). They are stored in
  the general settings file, which this build does not copy forward. They are dropped the next time that
  file is saved, and v1.0.0 would then start with its defaults. This comes from reading the code, not from
  a test.

Tested on a computer, using v1.0.0's own code: a settings file with all eight groups filled in loads here,
is written back with the six groups of removed features byte for byte unchanged, and v1.0.0's code still
reads the result.

### Before you upgrade a repeater that runs v1.0.0

1. **Run `filter list`.** Look at every rule.
   - A **`forward` rule that has `rssi=`** no longer protects that traffic after the upgrade, because the rule
     never matches. The drop rules below it then catch what it used to let through. **Change those drop
     rules, or turn them off with `filter disable <number>`, before you upgrade.**
   - A line that ends in `..` was cut short to fit the reply. Run `filter get <number>` on it to see all of it,
     because an `rssi=` can be hidden in the part that was cut.
   - A `drop` rule that has `rssi=` simply stops dropping.
2. **If you use the NOC, make a note of the clock.** After the upgrade the repeater needs its clock set before
   NOC rules apply. Check it with `clock`.
3. Your settings are kept. You do not need to back them up for this release, but `get prv.key` and a copy of
   your settings is always a good idea before any flash.

### After you upgrade

- **Set the clock before the NOC rules can apply.** Use `time <UTC Unix seconds>`, then `noc caps` should show
  `clock=ok`. Boards without a clock chip or GPS lose the time at a restart, so set it again after one. Until
  it is set the repeater still relays the NOC feed, and applies none of it. With `clock mesh on` the repeater
  can find the time itself from adverts, but use `clock mesh mode trusted` when you run the NOC.
- **Channel-tag rules:** a saved `chanhash` value is kept from v1.0.0. If you had it off and want channel-tag
  rules from the NOC, run `noc chanhash on`. A repeater that never had the value saved starts with it on.
- Run `settings`. It should say `> saved`, with `N for other builds kept` after it (the groups of removed
  features).
- Run `filter` and check that it does not end in `unsupported`, or deal with those rules (see above).

### How to go back to v1.0.0

Flash the v1.0.0 firmware (`noc-schema-01-v1.0.0`) the same way you flashed this one. It reads the same settings
file. The groups of removed features were kept, so the battery gate, fleet, bot, second radio, ham mode and the
`rssi=` rules work again as they were, and the NOC keys, groups, channel and channel-tag setting are kept.
v1.0.0 has no clock check and ignores that setting. The fork's power settings come back as defaults (see above).

### Not proven yet

Standard updates on a RAK and a Heltec V4, the live NOC bench, and the first-day behaviour on real boards.
Results will be added here.
