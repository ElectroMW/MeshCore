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
- **A damaged group** resets that one feature. A damaged file falls back to
  its backup.
- **With no features**, the file is neither read nor written.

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
