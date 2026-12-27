# Keeping a repeater's settings when it moves from stock

30 ESP32 repeater builds use a different flash layout from stock MeshCore (see
[PARTITIONS.md](../PARTITIONS.md)), so their settings are in a different place.
Companions, room servers and everything else keep stock's layout and don't need
any of this.

When an owner moves one of these boards from stock by USB, without erasing it,
the first start copies the identity and settings across.

| | Stock's settings | Ours | Second app slot |
|---|---|---|---|
| 4 MB boards | `0x290000` to `0x3F0000` | `0x3D0000` to `0x3F0000` | `0x1F0000` to `0x3D0000` |
| 16 MB boards | `0x290000` to `0x3F0000` | `0xC90000` to `0xFF0000` | `0x650000` to `0xC90000` |

## The code

| File in `examples/simple_repeater` | What it does |
|---|---|
| `StockSettings.h`, `.cpp` | Every decision. No ESP32 code, so the native tests run it |
| `StockSettingsEsp32.cpp` | Flash and SPIFFS on a real board, and the warnings |
| `StockRunFs.h` | Files in memory, for a start on which the move couldn't be finished |
| `main.cpp` | Calls it where the settings are mounted |

It's compiled only for the repeaters with `-D KEEP_STOCK_SETTINGS=1` in their
own section of `platformio.ini`. `.github/scripts/check_keep_settings_flag.py`
fails if those aren't exactly the ones with the larger layouts. On these boards
a normal start costs a few small flash reads.

The tests are in `test/repeater/test_stock_settings`. They use the real SPIFFS
library on a simulated flash chip that can lose power at any write, and get any
reading wrong.

## What happens on the first start

**The rules:**

- A whole copy of the identity is on flash at every moment.
- The start that makes the move erases nothing old. A later start does, once it
  has mounted our area the normal way and loaded the same identity from it.
- No decision rests on one reading. Everything is read until two readings in a
  row are the same. If they never are, nothing is written.
- Our area is never formatted because a mount failed, while an old identity is
  about. "Can't be read" isn't "not there".

The first start:

1. Says on serial that a move is starting, and not to unplug the board.
2. Reads stock's files and puts two copies in the second app slot, which isn't
   in use yet. Reads them back, then marks them finished.
3. Formats our settings area, writes the files from the copy, and compares each
   one. The identity goes last. Then it marks the copy as done.
4. Restarts the board, once, by itself.

The second start:

1. Mounts our area without formatting it, and loads the identity from it.
2. If it's the same as in the copy: erases the rest of stock's area (4 MB boards
   only), then the copies. The repeater then runs normally, and Wi-Fi updates work.
3. If not, it tries again twice. Then it changes nothing, and runs as below.

A power cut at any point is safe: the next start carries on, for as many starts
as it takes. If the copy isn't marked as done, our area is written again from
the copy, whatever is in it. Power cuts aren't counted.

## If the move can't be finished

**Nothing is erased and our area isn't mounted.** The repeater runs on its old
identity and settings, from memory:

- It's the same node, with the same name, key, radio settings and admins.
- Changes made while it runs like this are lost at a restart.
- Each new start tries again.
- A warning is printed on serial every minute, and `settings` says it too.
- `start ota`, `erase` and `set prv.key` are refused. On a 4 MB board a Wi-Fi
  update would be written over the copy and stock's area, which can be the only
  places that have the identity.

If the old identity can't be read, the board runs as a temporary new node with
default settings. The new identity is only in memory: it's never saved, so it
can't replace the old one, and it's different after every restart.

If it stays like this after several restarts, the old data is damaged for good.
If `get prv.key` works and the public key is the old one, write the key down.
Then erase the board over USB, flash it again, and put the key back with
`set prv.key`.

If the move *crashes*, or hangs until a watchdog steps in, three times in a row,
the next three starts write nothing and run on the old settings. If those crash
too, later ones don't look at the old data at all, and run as a temporary new
node. So a board can always start. Taking the power off starts the count again.

## What is copied

Files copied: the identity, `/prefs.json`, `/com_prefs`, `/s_contacts`,
`/regions2` and `/fork_cfg`. From a board that got this firmware or BBN Brew 0.3
over Wi-Fi, and so still has stock's layout, also `/prefs.tmp` and the files of the BBN Brew features.
`/prefs.tmp` is a second copy of `/prefs.json` and can be older than it: it's
used only if `/prefs.json` isn't whole. Packet logs aren't copied. A file is copied only if every
page of it is there. The identity's public key must also match its private key.
**Without a good identity nothing is copied:** the repeater must not appear under
the old one's name with a different key. The key is never printed.

## How it tells boards apart

These are checked in order, and the first that fits decides.

| Board | How it's recognised | What happens |
|---|---|---|
| Updated from stock over Wi-Fi | The layout is still stock's | Nothing. Its settings never moved |
| Updated over Wi-Fi since it got our layout | It's running from the second app slot | Nothing |
| The move isn't over | A finished copy is in the second slot | Carries on. If stock's files are still whole, or stock has a new identity, it copies them again first. If our area has a different identity, it's left alone |
| A copy that's damaged, and no good one | It has our tag, and a mark that our area may have been changed, but its checksum is wrong | Nothing is written. Runs as in "If the move can't be finished" |
| Blank, erased, or no stock data left | No copy, and neither of stock's first two blocks has a SPIFFS mark. Read twice | Nothing. It starts as any new board does |
| Already in use on our layout, with stock's leftovers | See below | Our area isn't touched |
| 4 MB, a doubtful page in the shared area, stock's identity readable, ours has none | Stock's marks or the shared area don't look untouched, but stock still has a whole key pair | Nothing is written. Runs as in "If the move can't be finished" |
| Stock's identity is damaged | Stock's area has an identity file, but not a whole key pair in it | Nothing is written. Runs as in "If the move can't be finished" |
| Stock never had an identity | Stock's file system is whole, and has no identity file or an empty one | Starts as a new node |
| Just came from stock | None of the above | Settings are copied |

**16 MB boards:** the two areas are apart. Formatting ours marks all 864 of its
blocks, and two marks are enough to show that it has been used. So damage, or
the owner's `erase`, can't make it look unused.

**4 MB boards:** our area is the last 32 blocks of stock's, and the marks in
them are the same for both. A mount of our area there *succeeds*, and shows
pieces of stock's files. So the marks can't tell. Instead, all of these must be
true before anything is copied:

- Every block of our area has its mark, and at most one is missing before it.
- Every index page in our area is stock's. Index pages hold page numbers, and
  stock counts from `0x290000` where we count from `0x3D0000`. A number that
  fits our count, or neither, means the page isn't stock's.
- No settings file in our area has a second file of the same name in the rest of
  stock's.

Anything doubtful counts as ours and isn't touched. When a 4 MB board with
leftovers is found to be in use already, the marks in stock's first 8 blocks are
cleared, once. That stops the leftovers coming back if the owner later erases
the settings on purpose. It's done only if at least 4 of the 8 marks are right,
so that two bytes of somebody's firmware can't be taken for one.

## Why 16 MB boards don't get a layout of their own

A layout that keeps settings at `0x290000` would suit boards coming from stock.
But boards on our releases already have theirs at `0xC90000`, and a new layout
would move those instead. It would also leave two layouts to support for good.
Copying needs no new layout and is the same code as for 4 MB boards.

## Going back to stock by USB

- **4 MB:** stock finds no settings and starts as a new node, unless the board
  is erased and set up by hand. If it then comes back to ours, it brings
  stock's new settings.
- **16 MB:** stock's own copy is still at `0x290000`, so it starts with the
  settings it had before the move. If it then comes back to ours, it has the
  settings it had here.

## Limits

- A board moved without an erase to a build from before this code has already
  made a new identity. That one is kept, not stock's. On some 4 MB boards that
  build can't save anything, because stock's identity is in the shared space and
  it trips over it. Then there's nothing to keep, and stock's settings are
  copied if they can still be read.
- On a 4 MB board like that, one case can't be told apart: the owner used
  `erase` and then flashed this build over USB without a restart in between.
  Stock's old settings come back.
- If a power cut left stock with two versions of a file, the one SPIFFS itself
  would read is copied. If it left a doubtful page in our area (4 MB boards
  only, where stock's area and ours overlap), and stock's identity can still be
  read, the move waits and the repeater runs on stock's identity, as in "If the
  move can't be finished". It never starts as a new node. Such a board keeps
  waiting at every start, because nothing is written to it until the owner
  decides: a doubtful page is not something the code can clear safely.
- After stock is used again in the middle of a move, stock's new identity wins,
  even if stock made it by itself because the old one was gone. The old one stays
  in the second app slot, unused, until a Wi-Fi update. The same goes for a stock
  identity found beside settings of ours.
- Packet logs, and what the packet filter had learned (such as names and spam
  models), aren't copied. It learns them again.
- The second copy of the identity, `/identity/_main.bak` (see
  `src/helpers/MainIdentityEsp32.cpp`), isn't copied either. The first normal
  start makes a new one from the identity that was moved.

## How an identity can still be lost

- **SPIFFS reads one block's mark wrong when it mounts.** It then takes that block
  for half-erased, and erases it. This is in the SPIFFS library, and can happen
  on any ESP32 MeshCore board at any start. During a move the copy covers it. From
  the moment the second start has erased the copy, nothing does.
- **The owner erases the board.** A backup of the private key is the only help.
- **An unfinished move on a 4 MB board, and then an update over Wi-Fi by a build
  that doesn't refuse it.** That means going to an older build of ours, or to
  stock, by USB first. The update can overwrite the only copy. The serial warning
  says not to.
- **Flash that goes bad after it was read back,** or that loses what was written.
- **Our area is damaged later,** after the move. This code doesn't protect
  against that: the old data is gone by then on a 4 MB board. If only the
  identity's file is damaged, as by a power cut during a save, every ESP32 build
  has a second copy of it. See `src/helpers/MainIdentityEsp32.cpp`.
- **Going back to stock halfway, twice, with a new key each time.** There's room
  for two copies, so the oldest key goes.
- **An identity that's already damaged** when the board comes from stock. Nothing
  is written over it, but the repeater can't use it.

## Bench plan

None of this has run on a board yet. Use a bench board that nobody depends on,
with a test identity whose private key has been written down. The builds are in
`test/repeater/bench_stock_settings`. They're quiet and on a frequency of their
own. Write down the serial output every time, and compare the public key, name,
radio settings, admins and regions before and after.

| Check | How |
|---|---|
| Real stock | Stock v1.19.0 release, set up with admins and regions, then `bench_v4_4mb` by USB without an erase. The same with `bench_v4_16mb` |
| Our v1.0.0 by USB | v1.0.0 release, set up, then this build. Its own settings must stay. Once on a board that had been erased, once with stock's leftovers |
| Our v1.0.0 by Wi-Fi | The same, by Wi-Fi: once starting from the first app slot and once from the second, with and without leftovers |
| Restart | After every move the board must restart by itself, once, and `start ota` must work after that |
| Forced failure | `bench_v4_4mb_fail2` after stock. It must run on the old identity, print the warning, and refuse `start ota`. Restart it 8 times or more. Then `bench_v4_4mb` must finish the move |
| Crashes | `bench_v4_4mb_crash2` after stock. After three crashes it must run on the old settings. Then `bench_v4_4mb` must finish the move |
| Interrupted starts | `bench_v4_4mb_stop1`, `_stop3`, `_stop5` and `bench_v4_16mb_stop3`: cut the power at the stop, 8 times or more each. Then the normal build must finish the move |
| Real power cuts | Pull the plug, not the reset button, at random moments of a normal move, 20 times or more. Include some while the format runs |
| Stack and time | The bench builds print them at each step. Free stack must stay over 1.5 KB. The whole start should take under a minute on 4 MB and three minutes on 16 MB |
| Normal start | The start after the move, and the start of a blank board, must take no longer than before |
| Back to stock | As in "Going back to stock by USB" above |
