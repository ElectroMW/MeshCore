# Release notes: NOC schema 02 (Plus), v2.0.0

This is [NOC schema 01](https://github.com/ElectroMW/MeshCore/releases) (Minimal) with our patches to jhuebert's
packet filter, Dale Ruane's filtering, relay protection and mesh clock sync, and nothing else added. It's standard
MeshCore v1.19.0 with these additions for repeaters:

- a **packet filter**, to choose what your repeater passes on
- a **spam scorer**, to drop floods of junk messages. It's Dale's, and replaces the one in schema 01
- a **flow guard**, **airtime control** and **request limits**, for a busy mesh
- **relay protection**, so that none of these delays or drops the NOC's own messages
- **clock sync** from the mesh, for repeaters with no clock of their own
- a **NOC receiver**, to take filter rules from a network operations centre (NOC) you trust

It is version **2.0.0** because the filter underneath is now jhuebert's own. The filter starts switched on, but
with no rules, so it drops nothing. The flow guard counts traffic and changes nothing. Everything else waits until
you set it up. The guides are [FILTER.md](./FILTER.md), [SPAM.md](./SPAM.md),
[FLOW.md](./FLOW.md), [MESHCLOCK.md](./MESHCLOCK.md) and [docs/noc_receiver.md](./docs/noc_receiver.md). Room
servers and companion radios get standard MeshCore.

## What changed from earlier versions

**What owners will notice**

- **The filter is now jhuebert's own, with Dale's filtering on top.** Your rules, channels and spam settings are kept.
- **`filter off` turns off rules only** (jhuebert's change #71): yours and the feed's. Dale's spam scorer, the flow
  guard, airtime control and request limits keep running on their own settings. To switch everything off as
  before, also run `filter spam off`, `filter flow off`, `qos off`, `req off` and `filter ratelimit advert 0`.
  - `filter off` also stops a spam setting sent by the NOC. Your own spam setting stays as it is, and the NOC's
    acts again when you send `filter on`, if it hasn't run out.
  - With `filter off`, the spam scorer still scores, drops and holds replies, as `filter spam` is set.
  - With `filter off`, the flow guard still flags or holds, as `filter flow` is set. The flow guard starts in
    flag mode, so the repeater still reads its stored channels while the filter is off, unless you send
    `filter flow off`.
  - The airtime saved by the flow guard is counted while the rules are off.
  - While the rules are off, your forward rules don't protect anyone from the spam scorer.
- **`srcname=` now follows `case=any`.** Before, it ignored it. With `case=any`, `srcname=spam` also matches `SPAM`
  or `Spam`, and a look-alike capital such as a Cyrillic one counts too. Write the name in lowercase; with
  `case=any` a name with a capital is refused, as patterns are. `srcname=` alone is enough for `case=any`.
- **The NOC's rules on the built-in channels (Public, `#test`, `#wardriving`, `#ping`, `#bot`, `#testing`,
  `#weather`) work even if you deleted the channel.** Their keys are known, so the NOC's rules read those
  messages with them, as they already do for other `#` channels. Your own rules, the spam scorer and the flow
  guard still can't read them, and a channel you do store is used as before. `noc rules` no longer says
  `channel=not-added` for them.
- **"Ignore capitals" (field 1E) from the NOC now works on sender and text patterns,** in full, with `[ ]`
  classes and long patterns. A NOC pattern with a capital is left out.
- **Deleting a channel that isn't a `#` channel while a feed let-through on it is active ends every rule from
  that update.** A `#` channel goes on with the key worked out from its name, as before.
- **A repeater whose clock isn't set yet can use the NOC feed.** Until the clock is set (`clock sync` from your
  app, `time`, or from the mesh if you turned on `clock mesh on`), the NOC's own updates keep a time floor:
  - every rule is a block, and runs for at most 20 minutes;
  - a spam setting from the NOC also runs for at most 20 minutes, counted again from each time the NOC sends it;
  - an update with a let-through waits for the clock;
  - `noc caps` shows `clock=feed`;
  - `noc clockgate strict` keeps the old behaviour: nothing from the NOC applies until the clock is set.
- **A NOC let-through on a channel this build can't read is refused, along with the rest of its update,** and if you
  delete the channel while one is active, the rest of that update ends too. A private channel you haven't added counts; `#` and built-in
  channels are read without being added.
- **`noc caps` also shows `host=jh2 kinds=0007FFFF`:** the filter that applies the rules, and which kinds of
  condition it runs itself.
- **`noc caps` no longer shows the last update; use `noc caps last`.**
- **This build doesn't have the forwarding pause.** A pause setting copied from a BBN Brew repeater is ignored.

**Not in this release any more.** These were in the v1.1.0 test builds (never released) and are in BBN Brew only:

- the two fixes from the main MeshCore project (PR 3824, the SX1262 receive fix, and PR 4067, safer sensor
  detection);
- `set tx` refusing a power the radio or board can't do, and the board power limits;
- damage-proof settings, the `settings` command, and the longer feature list (back to 12);
- `filter pause`, dead-pair backoff, `rssi` rules.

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
   **NOC Schema 2** (this build, Plus). Then choose this release and your board, connect the board, and follow the page.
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

1. **Check the version.** Send `noc caps`. The reply should include `fw=schema-02-v2.0.0` and `host=jh2`. If it's
   `Unknown command`, the repeater is still on its old firmware. (`ver` doesn't settle it: it says
   `v1.19.0`, as standard MeshCore does.)
2. **Check the identity.** The name and `get public.key` should be the same as before.
3. **Set the clock.** Use the clock sync button in the MeshCore app. Over USB, send
   `time <UTC Unix seconds>` instead. Then `noc caps` should end with `clock=ok`.
4. **Turn on spam scoring, if you want it.** Send `filter spam shadow` on the first day. It counts spam but
   drops nothing. When `filter spam` says `warmed up`, which takes an hour from the first message, look at
   `filter spam last`. If you agree with it, send `filter spam drop`.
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
- **Spam scoring warms up once.** It drops nothing until it says `warmed up`. The names it has seen are saved to
  flash about an hour after it first starts, then every two days (on nRF52 only if there is room beside your
  settings), so after a restart it carries on. It warms up
  again only if that file is lost, for example after a full erase or a power cut during the save.
- **Coming from schema 01:** your spam mode and threshold are kept, and learning starts again. This scorer is
  meant to run at a threshold of 90. **Using `drop` or `shadow`? Send `filter spam threshold 90`.**
  If you never set either, send `filter spam default` instead.
- **Rules saved by an older version that use `rssi`** are kept, and never match.

## How to go back

You can return to standard MeshCore. Use v1.19.0 or later, because older versions may not read the settings
saved by this one. The filter, spam, clock sync and NOC settings stop working.

- **ESP32 over Wi-Fi:** this keeps the identity and settings, on every board. Use the same steps as above, with
  the standard file that does **not** have `merged` in its name.
- **ESP32 over USB:** this keeps them too, as long as you don't choose a full erase, unless your board is one of
  the exceptions in [PARTITIONS.md](./PARTITIONS.md). Use the standard file that has `merged` in its name.
- **nRF52, over Bluetooth or USB:** this keeps the identity and settings.
