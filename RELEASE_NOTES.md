# Release notes: BBN Brew

BBN Brew is standard MeshCore v1.19.0 with everything in this fork. The packet filter, spam scorer, flow guard,
airtime control, request limits, clock sync and NOC receiver are the same as in
[NOC schema 02](https://github.com/ElectroMW/MeshCore/releases). BBN Brew adds, for repeaters:

- **fleet management**: one message on a private channel runs commands on many repeaters (`fleet`)
- a **battery gate**, which stops relaying while the battery is low (`battery`)
- **ham mode**, for licensed amateurs (`ham`), and a small **chat bot** (`bot`)
- **power settings**: processor speed (`set cpu.freq`), and finer control of listening in bursts to save power (`set radio.rxps`)
- **dead-pair backoff** (`filter deadpair`) and an `rssi=` condition for filter rules
- the **`any` region**, for scoped messages whose region your repeater doesn't know. It's **on by default**: they're relayed
  unless you deny it. Standard MeshCore doesn't relay them ([ANY_REGION.md](./ANY_REGION.md))
- **Out of Hours** adverts, also on room servers. It's **on by default if your repeater has a saved position**: regular
  adverts wait for midnight to 06:00 local time, apart from the first of each type after a restart. Messages are relayed at all
  hours ([OUT_OF_HOURS.md](./OUT_OF_HOURS.md))
- **MQTT observer** builds for some Wi-Fi boards, and `sys`
- `identity sign`, which proves you control a repeater. It works over USB, and over the mesh for an admin once the
  default admin password has been changed. A proof made over the mesh says so, and shows an admin, not the owner.
- a **way back in for an admin** whose commands are refused because of a wrong clock: send `admin prepare`, then
  `admin confirm <code> <command>`. In 0.3 the command went in `admin prepare`; that form now gives an error.

A power cut while settings are being saved is now far less likely to lose them. When a save fails, the reply
says `NOT SAVED`.

## What's new in 0.8.0

**What owners will notice**

- **The packet filter is now jhuebert's latest,** with Dale Ruane's filtering on top, as in Plus (NOC schema 02)
  2.0.0. Your rules, channels, spam settings, forwarding-pause keys, dead-pair switch and `rssi=` rules are kept.
- **`filter off` turns off rules only** (jhuebert's change #71): yours and the feed's. The spam scorer, the flow
  guard, airtime control, request limits and the advert limiter keep running on their own settings. To switch
  everything off as before, also send `filter spam off`, `filter flow off`, `qos off`, `req off` and
  `filter ratelimit advert 0`.
  - With `filter off`, the spam scorer still scores, drops and holds replies, as `filter spam` is set.
  - With `filter off`, the flow guard still flags or holds, as `filter flow` is set. It starts in flag mode, so
    the repeater still reads its stored channels while the filter is off, unless you send `filter flow off`.
  - Dead-pair backoff and the forwarding pause still stop with `filter off`, as before.
  - While the rules are off, your forward rules don't protect anyone from the spam scorer.
- **`filter off` now stops a NOC's spam setting too.** With the filter off, only your own spam mode and threshold
  apply, and your own setting is never changed. The NOC's setting is kept and runs out on its own timer, so
  `filter on` brings it back if it hasn't expired. The spam scorer keeps its own switch.
- **New `case=any` for filter rules:** `sender=`, `text=` and `srcname=` then ignore capitals, so `text=free` also
  matches `FREE`. Write the pattern in lowercase; with `case=any` a pattern with a capital is refused.
- **The NOC's rules on the built-in channels (Public, `#test`, `#wardriving`, `#ping`, `#bot`, `#testing`,
  `#weather`) work even if you deleted the channel.** Their keys are known. Your own rules, the spam scorer and
  the flow guard still can't read those messages, and a channel you do store is used as before.
- **"Ignore capitals" from the NOC now works on sender and text patterns,** in full. A NOC pattern with a capital
  is left out.
- **Deleting a channel that isn't a `#` channel while a NOC let-through on it is active ends every rule from that
  update.** A `#` channel goes on with the key worked out from its name, as before.
- **A NOC let-through on a private channel you haven't added is now refused,** rather than accepted and doing
  nothing. Its whole update is refused. (BBN reads `#` and built-in channels without them being added.)
- **A repeater whose clock isn't set yet can use the NOC feed.** Until the clock is set (`clock sync` from your app,
  `time`, or from the mesh if you turned on `clock mesh on`), the NOC's own updates keep a time floor:
  - leases are at most 20 minutes;
  - updates with let-throughs wait for the clock;
  - `noc caps` shows `clock=feed`;
  - `noc clockgate strict` keeps the old behaviour: nothing from the NOC applies until the clock is set.
- **`noc caps` also shows `host=jh2 kinds=...`:** the filter that applies the rules, and which kinds of condition
  it runs itself. **It no longer shows the last update; use `noc caps last`.**

- **During a forwarding pause (`filter pause on`), each NOC feed part gets past once.** A recording of a part this
  repeater can't use, such as one for another node, is no longer carried every time it is played again.
  - The repeater remembers the last 48 parts it let through, for 2 hours: two hours of one NOC at its busiest. If
    more fresh parts than that arrive, the extra ones are held until the oldest is 2 hours old, and `filter pause`
    shows how many with `; held <n>`.
  - Only an exact repeat is refused. An older part from the same NOC that this repeater never heard still gets
    past once.
  - On a repeater with no clock set, or with `noc clockgate off`, a part it doesn't apply can get past once every
    2 hours.
- **`sys` shows the average time of one pass of the main loop:** `avg <last minute>/<since boot>us`. It goes down
  when the firmware does less, so use it to compare builds. With power saving off, the cpu % is measured against
  the fastest the loop has run since the restart, so it can rise when the loop gets faster.
- **The filter's background work reads the clock once per pass,** instead of up to six times: a little less work
  on every pass of the main loop.

**Fixes from the main MeshCore project** (already in 0.7.0, but not listed in its notes)

- **SX1262 radios:** the fix for the receiver getting stuck after strong interference is now the main project's
  own version, for every board with this radio, and it is applied again each time the radio's gain control is reset. We keep
  our own addition to it: if the radio can't be read, its setting is left alone instead of being overwritten.
- **Sensors:** the BME680 air-quality driver claims an address only if a BME680 or BME688 answers; the INA219 driver no longer takes another TI
  chip for its own; INA chips' maker IDs are read in a fixed order.

**Station G2: no VL53L0X distance sensor.** To make room, BBN Brew's Station G2 builds leave out the driver for
the VL53L0X distance sensor. A VL53L0X on a Station G2's I2C port no longer reports. Other boards keep it, and so
do Plus and Minimal on the Station G2.

## If you have BBN Brew 0.3.2 or 0.3.3

**Your settings come with you:** the identity, name, radio, passwords, regions, Out of Hours, filter rules, spam mode and
threshold, `qos`, `req`, clock sync, battery, fleet, ham, bot and MQTT. The first start moves most of them into one new file.

**You need to be near the repeater to update it.** On an nRF52 board, such as the RAK4631,
[update over Bluetooth](#from-standard-meshcore-over-bluetooth-nrf52): the steps from standard MeshCore are the same ones.
Updates over LoRa and over the internet are gone.

**On an ESP32 board?** Update over Wi-Fi, not USB, or back up first. See [PARTITIONS.md](./PARTITIONS.md#coming-from-bbn-brew-03x).

**What has gone**

- The second radio (`radio2`).
- Updates over LoRa and online, and spam models sent over LoRa (`ota`, `model`). The new spam model is part of the firmware.
- `identity sign` on room servers and sensors. Repeaters keep it.

**What may work differently**

- **Transmit power has a limit on some boards.** Station G2: 19 dBm. E22P boards: 20 dBm. More can damage the board's
  amplifier. Meshnology W12: 13 dBm, standard MeshCore's limit for it, which gives about 28 dBm. A higher saved power
  becomes the limit. These are the settings of the radio chip; the amplifier adds to them. They aren't legal limits. Those vary by country, so check your local rules.
- **An SX1276 radio saved at 18 or 19 dBm sends at 17.** The chip can't do 18 or 19. Set 20 if you want more, and check your local rules.
- **The admin password can't be blank.** Standard MeshCore allows it when a guest password is set.
- **Listening in bursts:** a power-saving level you saved as a plain number (`radio.rxps`) now listens longer each time, so that it
  hears every standard sender. It uses more power than before.
- **Amplifier power saving is off** unless you turn it on.
- **The spam filter has a new model and starts work at once.** It keeps the names it had learned, so if yours was set to
  `drop`, it goes on dropping straight after the update. Your threshold is kept: the score still runs from 0 to 100, but
  the new model is meant for 90. If you had set another value, look at `filter spam last` for
  a few days, or send `filter spam threshold 90`.
- **A request threshold of 101** (never) becomes 100, the highest there is now.

**Going back to 0.3 loses the settings that were moved.** Its filter rules, spam, `qos`, `req`, clock sync, battery, fleet,
ham and bot settings start from their defaults. The identity, name, radio, passwords, regions, Out of Hours and MQTT settings
stay. If you then return to this version, it finds the moved settings again, and ignores changes you made to them on 0.3.
Save the replies to `filter list`, `filter chan list` and the rest before you update if you might go back.

## Before you start

**Start with a repeater you can reach with a USB cable.** Run it for a few days before you update one that's hard
to get to. This is a new release and few boards have been tested.

**New board?** You have nothing to save. Go straight to [Over USB](#over-usb).

**Save your repeater's key and settings.** The key is your repeater's identity. Without it, a repeater
that loses its settings comes back as a new one.

1. Connect the repeater by USB. In Chrome or Edge, open [flasher.meshcore.io](https://flasher.meshcore.io),
   choose **Console** and select your device.
2. Run `get prv.key` and save the result somewhere private. **Anyone who has this key can pose as your
   repeater**, so never share it or post a screenshot. This command works only over USB.
3. Save the results of `get name`, `get radio`, `get tx`, `get lat`, `get lon`, `get guest.password`,
   `get acl` and `region`.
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

Is your board not there? See [Boards this build doesn't support](./README.md#boards-this-build-doesnt-support).

## How to install

| You have | Do this |
|---|---|
| An ESP32 repeater or room server on standard MeshCore | [Update over Wi-Fi](#from-standard-meshcore-over-wi-fi-esp32) |
| An nRF52 repeater or room server on standard MeshCore | [Update over Bluetooth](#from-standard-meshcore-over-bluetooth-nrf52) |
| A new board, a companion radio, an RP2040 board, or an M5Stack Unit C6L | [Flash over USB](#over-usb) |

Whichever you use, **don't cut the power** during the update or while the repeater starts. Allow a minute
for it to start, and longer after a full erase.

### From standard MeshCore over Wi-Fi (ESP32)

This keeps your repeater's identity and settings.

1. Download the `--esp32-wifi-update.bin` file to a phone or laptop. You need to be close enough to the
   repeater to join its Wi-Fi.
2. In the MeshCore app, log in to the repeater as admin and open its command line. Send `start ota`. The
   reply is `Started: http://192.168.4.1/update`.
3. Join the Wi-Fi network `MeshCore-OTA`. It has no password. If your phone warns that it has no
   internet, stay connected.
4. Open the address from the reply in a browser. Leave **Firmware** selected, not Filesystem. Choose the file.
5. Wait about a minute. **The page may stay at 100% or lose its connection**, whether the update worked or was
   refused. The repeater restarts either way.
6. Give the repeater a minute to start, then [check that it worked](#first-steps-afterwards). If it was refused, the repeater
   is still running its old firmware. Check that you have the right file and try again.

### From standard MeshCore over Bluetooth (nRF52)

This keeps your repeater's identity and settings.

**Do this only when you can stay close until it finishes, and could reach the repeater with a USB cable if you
had to.** If the upload breaks off partway, most boards then turn Bluetooth off and wait for USB. The identity
and settings are still safe. The MeshCore FAQ recommends the
[OTAFIX bootloader](https://github.com/oltaco/Adafruit_nRF52_Bootloader_OTAFIX), which lets you try again over
Bluetooth instead. If the board then doesn't show up for the retry, press its reset button once. Install it
before you put a repeater somewhere hard to reach.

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

**Board already in service?** Never choose a full erase: it wipes the identity and settings. Without one, a move from
standard MeshCore keeps them on most boards. **Read [PARTITIONS.md](./PARTITIONS.md) first** if you have a Heltec CT62, a Xiao C3
Bluetooth companion, a T-Beam S3 Supreme, or any ESP32 board on BBN Brew 0.3.x: USB can wipe those too.

1. Open the [flasher](https://meshcore-flasher.thebuzzard.uk) in Chrome or Edge. For **Firmware type**, choose
   the BBN Brew entry. Then choose this release and your board, connect the board, and follow the page.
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

1. **Check the version.** Send `ver`. The reply should end with `[BBN Brew ...]` and the version of this release.
2. **Check the identity.** The name and `get public.key` should be the same as before.
3. **Set the clock.** Use the clock sync button in the MeshCore app. Over USB, send
   `time <UTC Unix seconds>` instead. Then `noc caps` should end with `clock=ok`.
4. **Turn on spam scoring, if you want it.** Send `filter spam shadow` on the first day. It counts spam but
   drops nothing. When `filter spam` says `warmed up`, which takes an hour from the first message, look at
   `filter spam last`. If you agree with it, send `filter spam drop`.
   See [SPAM.md](./SPAM.md).
5. **Join a NOC, if you want to.** See [docs/noc_receiver.md](./docs/noc_receiver.md).
6. Send `settings`. It should say `> saved`.

To write your own rules, start with [FILTER.md](./FILTER.md#quick-start).

## Known limits

- **Tested on real hardware, as repeaters:** Heltec V4 (ESP32-S3), RAK4631 (nRF52840) and SenseCAP Solar P1
  (nRF52840), so both the ESP32 and the nRF52 chip families. Updates to 0.8.0 were tested over Wi-Fi
  (Heltec V4, from earlier 0.8.0 test builds, then to standard MeshCore v1.19.0 and back to 0.8.0), USB
  (RAK4631, from 0.7.0 and back to 0.7.0 again) and Bluetooth (RAK4631 from 0.3.3; SenseCAP Solar P1 from a
  0.7.0 test build). In each test the board kept its identity and settings.
- **Xiao C3 and Tenstar C3:** these builds haven't been run on a real board. Try one within easy reach
  first, not one on a mast.
- **Many boards forget the time.** nRF52 and RP2040 boards with no clock chip or GPS lose it at every
  restart, including the one after an update. ESP32 boards lose it in a power cut. Until the clock is set again,
  NOC rules run under the feed time floor (`clock=feed`, see above), or do nothing with `noc clockgate strict`.
- **Coming from NOC schema 01:** your spam mode and threshold are kept, and learning starts again. This scorer is
  meant to run at a threshold of 90, not schema 01's 80. **Using `drop` or `shadow`? Send `filter spam threshold 90`.**
  If you never set either, send `filter spam default` instead.
- **Going to version 1.0.0 of NOC schema 01 or 02:** first delete filter rules that have `rssi=` together with `src=`, `dst=`,
  `peer=` or `srcname=`. Those versions know `rssi=` but not the others, so such a rule would act on more messages than you meant.
- **Out of Hours after a restart:** the first periodic advert of each type goes out at its normal time, even outside
  the window. So a repeater that restarts every night, or only has power by day, still sends adverts.
- **If you fill the filter completely on a RAK4631**, it may not all save. `settings` then says `NOT SAVED`.

## How to go back

You can return to standard MeshCore. Use v1.19.0 or later, because older versions may not read the settings
saved by this one. The settings of everything BBN Brew adds stop working.

- **ESP32 over Wi-Fi:** this keeps the identity and settings. Use the same steps as above, with
  the standard file that does **not** have `merged` in its name.
- **ESP32 over USB:** on most boards this keeps them too, with the standard file that has `merged` in its name and **no full
  erase**. [PARTITIONS.md](./PARTITIONS.md) lists the exceptions. Save the key first.
- **nRF52, over Bluetooth or USB:** this keeps the identity and settings.
