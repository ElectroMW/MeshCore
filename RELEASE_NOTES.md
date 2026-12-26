- **LoRa and online firmware updates removed.** Repeaters no longer accept
  firmware over the mesh or download it themselves: the `ota stage`, `ota apply`,
  `ota fetch`, `ota status`, `ota abort`, `ota rollback` and `ota net` commands
  and the mesh OTA frames are gone, as are the `*_repeater_ota` nRF52 builds and
  their Stage0 loader and seed installer. Update with `start ota` (Bluetooth DFU
  on nRF52, the Wi-Fi update page on ESP32) or over USB. A frame from an old
  updater is ignored. Leftover update files on a board are ignored and settings
  are kept. Partition tables are unchanged.
- **Filter: match who a packet is from or to, and edit rules in place.**
  `src=`, `dst=` and `peer=` take up to 8 node IDs (public key prefixes) and
  match adverts, logins, private messages, requests, replies and path returns;
  `srcname=` matches a group-text sender name exactly, look-alike spellings
  included. `filter insert <idx> ...` and `filter replace <idx> ...` place a
  rule at an index or swap one in place. Together they block a known sender
  fleet-wide in one job, or lock a repeater to a list of clients. Existing
  configs load unchanged. See [FILTER.md](./FILTER.md#lock-a-repeater-to-named-clients).
- **Fleet replies follow the scope the request arrived on.** An `!ack` reply,
  including one from an `!at` job, now floods on the same region scope as the
  message that asked for it instead of always using the default region. An
  unscoped request is mirrored unscoped (unless the node refuses unscoped flood
  on its wildcard Region); a direct or unresolved request still falls back to
  the default scope. The byte-identical retry reuses the captured scope. Battery
  alerts and adverts are unchanged. See [FLEET.md](./FLEET.md).
- **Radio2 deferred apply is bounded.** `radio2 off` used to wait for the outbound queue to drain before retuning to the primary preset. A reply the companion never acknowledged could keep that queue busy forever, leaving the node stuck on the secondary preset and unresponsive until a power cycle. The change now applies about ten seconds after the command even if a packet is still queued. See [RADIO2.md](./RADIO2.md).
- **Release artifacts keep the `v` prefix.** The local release build and `build.sh` now produce `<env>-v<version>.<ext>` names that match the firmware's download URL. Existing dev.12 and dev.13 assets were renamed in place so published URLs work again.
- **RXPS catch-up from EasySkyMesh.** The noise-floor estimate now skips the
  first 20 ms after every continuous-RX start, so an unsettled RSSI reading
  cannot drag it to the clamp. On SX1262, a preamble with no packet behind it
  now ends the receive window quickly instead of holding full receive current
  until the post-preamble timer expires, and levels 1-9 round the RX window
  down instead of up. Level 10 and raw periods are unchanged, and the off path
  is untouched.
- **Release naming changed.** Tags are now `v<version>` instead of
  `filter-v<version>`, release titles say `Firmware <version>`, release app
  assets are `<env>-v<version>.bin`, and the firmware version string is the
  same sha-free `v<version>`. Existing tags, titles and assets were renamed in
  place, so older asset URLs no longer work. Old tag refs remain as aliases and
  branch names are unchanged.
- The release build and local `build.sh` now produce matching sha-free version
  strings and asset names.
- **Advert rate limiter rebuilt as a time-bucketed Bloom filter.** It keeps the
  same ~4 KiB of RAM, remembers admitted origins without early eviction, and
  hashes the full 32-byte public key. With origins spread across the window,
  the estimated false-positive rate is roughly 1 in 500 at 1,600 origins.
  Windows are never shorter than configured (48 h means 48 h 04 m to
  54 h 56 m). `cache N` reports live admissions even after an idle period and
  is no longer capped at 512, so the `cache` field in the status and
  `filter ratelimit` replies drops the old `/512` suffix. Changing the
  rate-limit window clears the advert history.
- **Docs:** a README paragraph that describes the fork as more than a packet
  filter, fleet recipes and updated user guides.
- **Battery gate:** suspending and resuming now each require three consecutive
  qualifying readings, about 60 seconds from the first qualifying reading to
  confirmation. Suspend latency rises from about 30 seconds to 60 seconds;
  resume goes from one reading to three.
- **RXPS no longer probes a sleeping radio to estimate airtime.** A failed
  RadioLib modem query could leave the duty-cycled receiver silent and stall
  queued transmissions. SX1262 and LR1110 now calculate airtime from the
  configured LoRa settings while RXPS is armed.
