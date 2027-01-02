# Release notes: NOC schema 01 (Minimal), v2.0.0

This is standard MeshCore v1.19.0 with jhuebert's packet filter and the NOC receiver, and nothing else added.
It is version **2.0.0** because the filter underneath is now jhuebert's own, and the NOC receiver sits on top
of it. Room servers and companion radios get standard MeshCore.

The filter starts switched on, but with no rules, so it drops nothing. The spam scorer starts **off**. Everything
else waits until you set it up. The guides are [FILTER.md](./FILTER.md) and
[docs/noc_receiver.md](./docs/noc_receiver.md).

## What changed from earlier versions

**What owners will notice**

- **Schema 01 now runs on Jason's packet filter,** with SpamGuard-lite (the spam scorer) off by default.
- **The forwarding pause (`filter pause`), the mesh clock, dead-pair backoff and `rssi` rules are gone.** They
  are in BBN Brew only.
- **A feed rule for a channel you haven't added does nothing until you add it.** `noc rules` ends such a rule
  with `channel=not-added`. Before, the repeater read channels it hadn't been given.
- **A feed let-through on a `#` channel you haven't added is refused, along with the rest of its update.**
  `noc caps last` then shows `last=rejected`. The blocks beside it would otherwise stop what the let-through was
  meant to pass.
- **Deleting a channel while a feed let-through on it is active ends every rule from that update, at the next packet the filter checks.** Rules from
  other updates stay.
- **Rules on unfamiliar names (field 15) are left out,** because Jason's scorer doesn't know which names are
  new. `noc caps` counts them under `skipped`.
- **"Ignore capitals" (field 1E) works on sender and text patterns,** with no `[ ]` classes. Each small letter
  becomes 4 bytes for the filter (`x` becomes `[xX]`), so the rewritten pattern may be at most 63 bytes (text) or 31
  (sender), and no single `|` alternative may hold more than about 13 letters: a text pattern takes about 15 letters
  in all, a sender pattern about 7. `free offer|click here` (19 letters) is left out. A rule that doesn't fit is left out, and a let-through that
  doesn't fit refuses its update.
- **`filter off` turns off rules only** (jhuebert's change #71): yours and the feed's. The spam scorer and the
  advert limiter keep running on their own settings. To switch everything off as before, also run
  `filter spam off` and `filter ratelimit advert 0`. While the rules are off, your forward rules don't protect
  anyone from the spam scorer. New: `filter enable all` turns every rule and the filter back on.
- **A repeater whose clock isn't set yet can use the NOC feed.** Until the clock is set (`clock sync` from your
  app, or `time`), the NOC's own updates keep a time floor:
  - every rule is a block, and runs for at most 20 minutes;
  - an update with a let-through waits for the clock;
  - `noc caps` shows `clock=feed`;
  - `noc clockgate strict` keeps the old behaviour: nothing from the NOC applies until the clock is set.
- **A feed let-through on a channel this build can't read is refused, along with the rest of its update,** and
  if you delete the channel while one is active, the rest of that update ends too. The built-in channels (field `01`, such as Public) count
  too: each needs its channel added. `noc caps last` then shows `last=rejected`.
- **`noc caps` also shows `host=jh1 kinds=...`:** the filter that applies the rules, and which kinds of
  condition it runs itself.
- **`noc caps` no longer shows the last update; use `noc caps last`.**

**Not in this release any more.** These were in the v1.1.0 test builds (never released) and are in BBN Brew only:

- the two fixes from the main MeshCore project (PR 3824, the SX1262 receive fix, and PR 4067, safer sensor
  detection);
- `set tx` refusing a power the radio or board can't do, and the board power limits;
- damage-proof settings, the `settings` command, and the longer feature list (back to 12);
- `filter pause`, mesh clock sync, dead-pair backoff, `rssi` rules.

**Station G2 and Station G3 (ESP32) repeaters** are now built with `-fno-exceptions`, `-mno-target-align` and
`NO_RGB_LED`. Nothing is dropped: nothing here uses C++ exceptions, and these boards have no RGB LED. It makes the
Station G2 logging ESP-NOW bridge about 94 KB smaller, which keeps the Wi-Fi update inside stock's firmware area.
All three builds (BBN Brew, Plus and Minimal) have it. Details: [PARTITIONS.md](./PARTITIONS.md#board-notes).

## Before you start

**Start with a repeater you can reach with a USB cable.** Run it for a few days before you update one that's hard
to get to.

**New board?** You have nothing to save. Go straight to [Over USB](#over-usb).

**Save your repeater's key and settings.** The key is your repeater's identity. Without it, a repeater
that loses its settings comes back as a new one.

1. Connect the repeater by USB. In Chrome or Edge, open [flasher.meshcore.io](https://flasher.meshcore.io),
   choose **Console** and select your device.
2. Run `get prv.key` and save the result somewhere private. **Anyone who has this key can pose as your
   repeater**, so never share it or post a screenshot. This command works only over USB.
3. Save the results of `get name`, `get radio`, `get tx`, `get lat`, `get lon`, `get guest.password`,
   `get acl` and `region`. Also `filter list` and `filter chan list`.
4. Make a note of your admin password. The repeater can't show it.
5. Close the console.

Can't reach the USB port? The Wi-Fi and Bluetooth updates below keep the key and settings, but you
won't have a copy if something goes wrong. In the app, send `get public.key` and save the reply, so that
you can check the identity afterwards.

**Find your file** on the [Releases page](https://github.com/ElectroMW/MeshCore/releases). Open this
release, choose **Show all assets**, and search the page for your board. If the board comes with
different radio chips, such as SX1262 and SX1276, pick the file for yours. A repeater with the wrong one
won't start.

| Your board | File ending | Use it for |
|---|---|---|
| ESP32 | `--esp32-wifi-update.bin` | The Wi-Fi update page, and nothing else |
| ESP32 | `--esp32.bin` | USB, and nothing else |
| nRF52, such as the RAK4631 | `--nrf52.zip` | Bluetooth |
| nRF52 | `--nrf52.uf2` | USB |
| RP2040, such as the Pico W | `--rp2040.uf2` | USB. These boards have no wireless update |

**Never put the USB file on the Wi-Fi page.** It won't install. In our tests the repeater restarted on its old
firmware, but don't rely on that.

## How to install

| You have | Do this |
|---|---|
| An ESP32 repeater or room server on standard MeshCore | [Update over Wi-Fi](#from-standard-meshcore-over-wi-fi-esp32) |
| An nRF52 repeater or room server on standard MeshCore | [Update over Bluetooth](#from-standard-meshcore-over-bluetooth-nrf52) |
| A new board, a companion radio, an RP2040 board, or an M5Stack Unit C6L | [Flash over USB](#over-usb) |

Whichever you use, **don't cut the power** during the update or while the repeater starts. Allow a minute
for it to start, and longer after a full erase.

### From standard MeshCore over Wi-Fi (ESP32)

This keeps your repeater's identity and settings. So does [USB](#over-usb) on most boards,
if the repeater is easy to reach. A Heltec CT62 may need USB: see [PARTITIONS.md](./PARTITIONS.md).

1. Download the `--esp32-wifi-update.bin` file to a phone or laptop. You need to be close enough to the
   repeater to join its Wi-Fi.
2. In the MeshCore app, log in to the repeater as admin and open its command line. Send `start ota`. The
   reply is `Started: http://192.168.4.1/update`.
3. Join the Wi-Fi network `MeshCore-OTA`. It has no password. If your phone warns that it has no
   internet, stay connected.
4. Open the address from the reply in a browser. Leave **Firmware** selected, not Filesystem. Choose the file.
5. Wait about a minute. **The page may stay at 100% or lose its connection**, whether the update worked or was
   refused. The repeater restarts either way.
6. Give the repeater a minute to start, then [check that it worked](#first-steps-afterwards). If it was refused,
   the repeater is still running its old firmware. Check that you have the right file and try again.

### From standard MeshCore over Bluetooth (nRF52)

This keeps your repeater's identity and settings.

**Do this only when you can stay close until it finishes, and could reach the repeater with a USB cable if you
had to.** If the upload breaks off partway, most boards then turn Bluetooth off and wait for USB. The identity
and settings are still safe. The MeshCore FAQ recommends the
[OTAFIX bootloader](https://github.com/oltaco/Adafruit_nRF52_Bootloader_OTAFIX), which lets you try again over
Bluetooth instead. Install it before you put a repeater somewhere hard to reach.

1. Download the `--nrf52.zip` file to your phone. Don't unzip it.
2. Install Nordic's free app, **nRF Device Firmware Update**. In its settings, turn on **Packet receipt
   notifications** and set **Number of Packets** to 8.
3. In the MeshCore app, log in to the repeater as admin and open its command line. Send `start ota`. The
   reply starts `OK - mac:`.
4. Stand near the repeater. In the Nordic app, choose the zip file, select your repeater and tap **Upload**.
   It can take 5 to 10 minutes. Don't walk away or close the app.
5. Give the repeater a minute to start, then [check that it worked](#first-steps-afterwards).

**If the upload breaks off,** try it again once. If the app can't find the repeater, connect it by USB. It appears as
a USB drive: copy the `--nrf52.uf2` file to it. If no drive appears, press **RESET** twice quickly. The
[MeshCore FAQ](./docs/faq.md#7-other-questions) has more tips.

### Over USB

**Already in service with standard MeshCore?** Most boards keep their identity and settings, as long as you
don't choose a full erase. Check the exceptions in [PARTITIONS.md](./PARTITIONS.md) first.

1. Open the [flasher](https://meshcore-flasher.thebuzzard.uk) in Chrome or Edge. For **Firmware type**, choose
   **NOC Schema 1** (this build, Minimal). Then choose this release and your board, connect the board, and follow the page.
2. nRF52 and RP2040 boards can use the `.uf2` file instead. Put the board in update mode, so that it
   appears as a USB drive, then copy the file to it. On most nRF52 boards, press **RESET** twice quickly.
   On most RP2040 boards, hold **BOOTSEL** while you plug it in.
3. Give the board a minute to start.

**New repeater, or one that was wiped?** Open the console as in [Before you start](#before-you-start):

- **To bring back an old identity,** run `set prv.key` followed by a space and your saved key, then `reboot`.
- Set your radio with `set radio <frequency>,<bandwidth>,<spreading factor>,<coding rate>`, using the
  values for your area or the ones you saved. Then run `reboot`.
- Set its name with `set name <name>`.
- **Change the admin password** with `password <new password>`. A new repeater starts with `password`.
- Enter the rest of your saved settings.

## First steps afterwards

These are for repeaters. On a room server, send `ver` and check that the build date has changed.

1. **Check the version.** Send `noc caps`. The reply should include `fw=schema-01-v2.0.0` and `host=jh1`. If it's
   `Unknown command`, the repeater is still on its old firmware. (`ver` doesn't settle it: it says
   `v1.19.0`, as standard MeshCore does.)
2. **Check the identity.** The name and `get public.key` should be the same as before.
3. **Set the clock.** Use the clock sync button in the MeshCore app. Over USB, send
   `time <UTC Unix seconds>` instead. Then `noc caps` should end with `clock=ok`. This build has no mesh clock
   sync: until the clock is set, NOC rules run under the feed time floor (`clock=feed`, see above).
4. **Turn on spam scoring, if you want it.** It is off. Send `filter spam shadow` on the first day. It counts
   spam but drops nothing. When `filter spam` says `warmed up`, send `filter spam drop`.
5. **Join a NOC, if you want to.** See [docs/noc_receiver.md](./docs/noc_receiver.md).

To write your own rules, see [FILTER.md](./FILTER.md).

## Known limits

- **Tested boards:** Heltec V4 (ESP32-S3) and RAK4631 (nRF52840), as repeaters: updates over Wi-Fi and
  Bluetooth from standard MeshCore v1.19.0 and back to it, keeping the identity and settings, and a night
  repeating on each. The other boards are built the same way but haven't been run on a real board.
- **This build doesn't have the SX1262 receive lock-up fix** (PR 3824 of the main MeshCore project; BBN Brew
  has it). On the bench, after one update in six, a RAK4631 received nothing until it was restarted. A few
  minutes after an update, check that the repeater is hearing traffic (`stats-packets`). If it isn't, restart
  it: power it off and on, or send `reboot` over USB. It can't hear a `reboot` sent over LoRa.
- **Many boards forget the time.** nRF52 and RP2040 boards with no clock chip or GPS lose it at every
  restart, including the one after an update. ESP32 boards lose it in a power cut. Until the clock is set again,
  NOC rules run under the feed time floor (`clock=feed`, see above), or do nothing with `noc clockgate strict`.
- **Spam scoring starts learning again after every restart**, and drops nothing until it says `warmed up`.
- **Rules saved by an older version that use `rssi`** are kept, and never match.

## How to go back

You can return to standard MeshCore. Use v1.19.0 or later, because older versions may not read the settings
saved by this one. The filter, spam and NOC settings stop working.

- **ESP32 over Wi-Fi:** this keeps the identity and settings, on every board. Use the same steps as above, with
  the standard file that does **not** have `merged` in its name.
- **ESP32 over USB:** this keeps them too, as long as you don't choose a full erase, unless your board is one of
  the exceptions in [PARTITIONS.md](./PARTITIONS.md). Use the standard file that has `merged` in its name.
- **nRF52, over Bluetooth or USB:** this keeps the identity and settings.
