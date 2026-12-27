# Adding features to the repeater

The repeater can carry added features, such as a packet filter or clock sync,
on top of the stock firmware. This page says what the shared code does, and how
a feature plugs in without disturbing the others.

The shared code has no features of its own. A build with none behaves like
stock MeshCore, with the same commands, relaying and defaults. The one
difference is that ESP32 boards keep a second copy of the identity, in case the
power fails during a save: see `src/helpers/MainIdentityEsp32.cpp`. The flash
layout is stock's on every board: see [PARTITIONS.md](../PARTITIONS.md).

Most of this code is by Jason Huebert, from
[his MeshCore fork](https://github.com/jhuebert/MeshCore).

## What the shared code holds

All of it is in `examples/simple_repeater`.

| File | What it's for |
|---|---|
| `RepeaterFeature.h` | The hooks a feature can use |
| `RepeaterFeatures.h`, `.cpp` | Calls each feature's hooks in turn |
| `RepeaterFeatureList.cpp` | Which features are in this build, and in what order |
| `ForkConfig.h`, `.cpp` | One settings file for all features |
| `PersistUtil.h` | Delayed saves, and saves that keep the old copy until the new one is checked |
| `CliUtil.h`, `.cpp` | Reading commands, building replies, and splitting a sender's name from a message |
| `KeyedChannel.h` | Channel keys and matching |
| `BuildEpoch.h` | The time the firmware was built |

`MyMesh` has one line at each place a hook is called. Features don't edit
`MyMesh`, `main.cpp`, `ForkConfig` or `platformio.ini`.

A change to something only one feature uses, such as a radio driver, belongs
with that feature.

**A new hook always goes in this shared code first,** never on a feature's own
branch. If two branches each added a hook to `MyMesh` or `RepeaterFeature.h`,
they would clash when merged, and only some builds would have it.

## Adding a feature

1. Put the feature in files of its own in `examples/simple_repeater`. Every
   repeater build compiles that folder, so no build file changes.
2. Write a class based on `RepeaterFeature`, overriding only the hooks it
   needs, and a function that returns the one instance.
3. Add one line under the right heading in `RepeaterFeatureList.cpp`:

   ```cpp
   RepeaterFeature& greetFeature(); features.add(greetFeature());
   ```

4. Put its tests in `test/repeater/test_<name>/`, with a `platformio.ini` that
   starts with `extends = native_repeater`. The unit test workflow finds it.

There's a complete small example, which the tests build and run, in
[`ExampleFeature.cpp`](../test/repeater/test_repeater_features/ExampleFeature.cpp).
It adds a `greet` command and saves its text.

The order of the headings matters, because every hook runs from top to bottom
and some can stop the features below. For example, a feature that answers
messages goes below the filter, so that it never answers a message the filter
dropped. A new heading is added in the shared code too.

There's room for 24 features. If one doesn't fit, `settings` says so.

A feature that needs another one shouldn't reach into it. Put the code that
joins them in a small file of its own, on the branch that has both. When no
branch has both, it may live on one of the two, if it switches itself on only
when the other feature is there and stops the build with an error when only
half of it is there. `noc_base` does this for the filter.

## Settings

All features share one file, `/fork_cfg`. Each has a group in it with a fixed
number, listed in `ForkConfig.h`. Numbers and formats never change, so old
files stay readable.

- **A group for a feature this build doesn't have** is kept, unread, and
  written back with every save. The owner can move to another build and back
  without losing it.
- **A feature with no group in the file** starts from its defaults, or from
  the old settings file it had before the shared one.
- **A damaged file** falls back to its backup, the copy from the save before.
  A group number that appears twice counts as damage: no build writes one
  twice, and nothing says which of the two is right.
- **If both copies are damaged, or there's no backup,** every undamaged group is
  kept, and only the features whose groups were damaged start again. A number
  that one copy holds twice is taken from the other copy, or if that has no
  whole group with it either, that feature starts again; neither of the two is
  used. The damaged file is replaced only once a good one has been written and
  checked.
- **With no features**, the file is neither read nor written.

What can't be saved from a damaged file:

- If a group's length is damaged, the next group has to be searched for. The
  search recognises only numbers 1 to 9 and those of features in this build.
  A group with any other number straight after the damage is lost too.
- The checksum doesn't cover a group's number. If that is damaged, the group
  passes for another feature's, unless the number it now has is already in the
  file: then both are set aside as above.
- If the first four bytes are wrong, that copy isn't used at all.

### When saves happen

A change is saved about 3 seconds after it's made. If the save fails, for
example because the flash is full, it's tried again after 3 seconds, then
6, then 12, doubling up to every 10 minutes, so that the flash isn't worn out. A
new change is tried promptly again. So is anything still waiting when an admin
reboots the repeater or powers it off by command.

A feature with a file of its own gets the same timing from `LazySave` in
`PersistUtil.h`. It should also write any waiting change in `beforeReboot()`.

Two rules for a feature:

- **Don't mark yourself changed on a timer.** Each change gives the save a
  fresh start at 3 seconds, so a feature that marks itself changed every few
  seconds keeps the back-off from ever growing, and wears the flash out while
  saves are failing. Mark a change when a setting really changes.
- **A command that wipes settings must delete all three files:** the main file,
  its `.bak` and its `.tmp`. The backup would otherwise bring the settings back
  at the next start.

### Checking

`settings` shows whether everything is saved. It changes nothing.

| Reply | Meaning |
|---|---|
| `> saved` | Nothing is waiting, and every feature's settings are in the file |
| `> saving soon` | A change will be saved in a few seconds |
| `> NOT SAVED: 3 failed, next try in 12 s` | The change is in use, but would be lost if the power went. It stays this way after a new change, until a save works |
| `> nothing waiting to save` | Not `saved`: a feature isn't kept in the shared file, or a group with bad values is still in the file |

`saved` is never said when any of those is true. After it may come what
happened at the last start, in plain words:

- `file was damaged, used the older copy`: the whole backup was used
- `file was damaged`, with `1 restored from the older copy` for a group the
  backup filled in, and `1 reset` for a feature whose group wasn't whole in
  either copy
- `file was unreadable, all reset`
- `1 had bad values, reset`: the group's checksum was right, but this build
  refused the values, so that feature started again. `(file not rewritten)`
  means the file still holds them until the next save

And last: `6 for other builds kept`, `LOST` when there was no room for some, and
`2 features NOT ADDED` when the list was full. A reply that is too long is cut
and ends in `...`, with the worst news first.

Inside a group it's different: a field the feature doesn't know is skipped, and
lost at the next save. So when part of a feature is removed, keep reading its
fields. This matters most for a filter rule. If a rule had a condition this
build can't check, ignoring the condition would make the rule match more
packets than its owner meant. Keep the rule, but don't apply it.

A build whose settings mean something different must keep its own file. It sets
the name in one place, `FORK_CFG_FILE`. Neither build then opens the other's.

### Moving to and from noc-schema-01-v1.0.0

That release has seven groups. It accepts a file with any of them missing, and
gives those features their defaults.

- **Upgrading:** the file loads as it is. Nothing is written until a setting
  changes, and then the groups of removed features are kept.
- **Going back:** the older build finds all its groups, including those of
  features that were removed in between, so they work again as they did before.
