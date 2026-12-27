# This branch is on the shelf: bigger ESP32 storage

`fix/bigger-esp32-storage` is **not merged into any release**. Every release uses standard MeshCore's
flash layout, so owners can move to it and back over Wi-Fi or USB and keep everything.

It's here in case a repeater's firmware ever gets too big for that layout, which holds 1,310,720 bytes.

## What's in it

It's `jhubert_core` plus two things:

1. **Jason Huebert's bigger layout,** for 30 repeater targets. See [PARTITIONS.md](PARTITIONS.md).
2. **The settings move,** our own code. The bigger layout keeps the settings in a different place, so on
   the first start this copies the identity and settings across. See
   [docs/keep_stock_settings.md](docs/keep_stock_settings.md).

## Never separate them

**The layout without the move loses the owner's identity and settings** when a board comes from
standard MeshCore over USB. The move without the layout does nothing.

- Merge the whole branch, or none of it. Don't cherry-pick from it.
- If only some repeaters need it, take the others out of both: the `; repeater-layout` line and the
  `-D KEEP_STOCK_SETTINGS=1` line in their own section, and `.github/layout/repeater-targets.txt`.
  `check_flash_layout.py` and `check_keep_settings_flag.py` fail if the three don't agree. Then list those
  others in `.github/layout/must-fit-stock-slot.txt`, which this branch empties.

## With the second identity copy

The branch `fix/identity-copy` isn't in here. Neither needs the other. A build can have both: then the move
runs first, and the next start makes the second copy from the identity that was moved. Two things to do in
the merge:

- `loadIdentity()` in `StockSettingsEsp32.cpp` is no longer needed, because `IdentityStore::load()` then has
  the same retries. Leaving it in does no harm.
- Commit `6628ea71` in this branch's history has the two together, with a test of a move over an old second
  copy (`TheMoveFromStockLeavesNoStaleCopy`). Bring that test across.

## Before it's used

- **It has never run on a real board.** Do the bench plan at the end of
  [docs/keep_stock_settings.md](docs/keep_stock_settings.md) first.
- The way back to standard MeshCore over USB doesn't keep the settings on 4 MB boards.
- Change the documents for owners to match. The ones in the releases say that USB keeps everything.
