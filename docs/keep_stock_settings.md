# Keeping a repeater's settings when it moves from stock

30 ESP32 repeater builds use a different flash layout from stock MeshCore (see
[PARTITIONS.md](../PARTITIONS.md)), so their settings are in a different place.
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
| `StockSettingsEsp32.cpp` | Flash and SPIFFS on a real board |
| `main.cpp` | Calls it just before the settings are mounted |

It's compiled only where a board's `platformio.ini` has
`-D KEEP_STOCK_SETTINGS=1`. Other builds don't contain it. On a board that has
it, a normal start costs two small flash reads.

The tests are in `test/repeater/test_stock_settings`. They use the real SPIFFS
library on a simulated flash chip that can lose power at any write.

## What happens on the first start

1. Read stock's files and put a copy at the start of the second app slot, which
   isn't in use yet. Nothing of stock's has been changed so far.
2. Check the copy, then mark it finished.
3. Format our settings area, write the files from the copy, and compare each
   one. The identity goes last.
4. On 4 MB boards, erase the rest of stock's area.
5. Erase the copy.

If the power goes before the mark in step 2, the next start begins again, with
stock's files untouched. After it, the next start repeats step 3 from the copy.
Each attempt is counted on flash before it begins. After 8 that don't finish,
the repeater starts as a new node instead of trying for ever.

Files copied: the identity, `/prefs.json`, `/com_prefs`, `/s_contacts`,
`/regions2` and `/fork_cfg`. Packet logs aren't. A file is copied only if every
page of it is there. The identity's public key must also match its private key.
**Without a good identity nothing is copied,** and the repeater starts as a new
node: it must not appear under the old one's name with a different key. The key
is never printed.

## How it tells boards apart

These are checked in order, and the first that fits decides.

| Board | How it's recognised | What happens |
|---|---|---|
| Updated from stock over Wi-Fi | The layout is still stock's | Nothing. Its settings never moved |
| Updated over Wi-Fi since it got our layout | It's running from the second app slot | Nothing |
| The copying was cut short | A finished copy is in the second slot | Carries on from it, unless our area has a different identity |
| Blank, erased, or no stock data left | Stock's first block has no SPIFFS mark | Nothing |
| Already in use on our layout, with stock's leftovers | See below | Our area isn't touched |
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
leftovers is found to be in use already, the first 64 KiB of stock's area is
erased, once. That stops the leftovers coming back if the owner later erases
the settings on purpose.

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

- **Only repeaters.** Companion, room server and other firmware for these boards
  has the same change of layout, and still starts empty.
- A board moved without an erase to a build from before this code has already
  made a new identity. That one is kept, not stock's. On some 4 MB boards that
  build can't save anything, because stock's identity is in the shared space and
  it trips over it. Then there's nothing to keep, and stock's settings are
  copied if they can still be read.
- On a 4 MB board like that, one case can't be told apart: the owner used
  `erase` and then flashed this build over USB without a restart in between.
  Stock's old settings come back.
- If a power cut left stock with two versions of a file, the one SPIFFS itself
  would read is copied. If it left a doubtful page in our area, the repeater
  starts as a new node.
- Packet logs, and files that only an older version of a feature used, aren't
  copied.
