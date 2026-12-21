# Repeater Spam Scorer: User Guide

A small on-device model that scores every decrypted group text 0 to 100 for
how much it looks like flooding, and can drop the floods. It judges **how** a
message is sent, never **what** it says: rotating sender names, bursts through
one repeater, the same line sent again and again. A message nobody else is
repeating, from a name the repeater has seen before, scores low whatever its
content.

It is part of the [packet filter](./FILTER.md): commands live under
`filter spam`, and the filter must be on for the scorer to run. Its companion,
the [flow guard](./FLOW.md), judges volume instead: who is using the airtime,
including on channels the repeater cannot read.

---

## What it does

Each group text the repeater can decrypt (Public, and the `#hashtag` channels in
the filter's channel store) is scored as it arrives. Depending on the mode, the
repeater then:

| Mode | Behaviour |
|---|---|
| `off` | Nothing is scored (the default unless the build sets otherwise) |
| `shadow` | Every message is scored and counted; messages at or above the threshold are **flagged** but still forwarded |
| `drop` | As `shadow`, and flagged messages are **not forwarded** |

Start in `shadow`, watch what it flags for a while (`filter spam last`), and
only then switch to `drop`.

Private channels and direct messages are encrypted with keys the repeater does
not have, so they are never scored and always pass through.

## Quick start

```text
filter on
filter spam shadow
filter spam              # status: mode, threshold, counters, name memory
filter spam last         # the most recent flagged messages (`last 3` skips the newest 3)
filter spam threshold 80 # optional, see below
filter spam drop         # once you are happy with what it flags
```

## How a message is scored

The model is a 26-input, 16-hidden-unit network (about 450 weights, stored as
8-bit values) running on
things the repeater sees for itself:

- **The sender name:** its shape (length, capitals, digits, spaces, symbols,
  symbols that real names rarely use such as `%`, `$`, `<` or `=`, and how often
  it switches between letters, digits and symbols) and whether this repeater
  has seen the name in the last one to two weeks. Floods that rotate through
  random throwaway names stand out here.
- **The first repeater on the flood path (the "hub"):** how many messages and
  distinct names came through it in the last 10 minutes, how many of those
  names were new in the last hour, how many of those new names have the same
  shape as this one (one generator tends to make names alike), and how long
  since its previous message.
- **The text:** its length, whether it carries a link, and how often the same
  line (ignoring case, punctuation and numbers) was seen recently, and how
  often this sentence was seen over about a week from any name.
- **The packet:** payload length and hop count.

- **The sender's own repeats:** how many times this same name sent this same
  line in the last 6 hours.
- **The sender's rate:** how many messages this name sent in the last 10
  minutes and the last hour, whatever the text, so changing a word in every
  message does not hide a flood.
- **Convicted lines:** whether the line was convicted earlier (see below).
- **Fast resends:** how many times in the last hour this name sent one of its
  own sentences again within 20 seconds (see below).

"The same line" means the same set of words: runs of three or more letters,
in any order and any case, once a message has at least four of them. Counters,
emoji, symbols and reordered sentences fold together, so `1. NEVER trust X` and
`ALWAYS ... NEVER trust X 2.` count as one line. A leading `@[name]` mention is
kept, so a bot's replies to different people stay apart. Shorter messages are
compared character by character, ignoring case, punctuation and numbers.

It does not read meaning into the text, keep the text, or look for words.
Text in other scripts and emoji-only messages get fingerprints of their own,
so they are not mistaken for repeats of each other.

### Floods from one name

A familiar name is not a free pass. Once one name has sent the same sentence ten
times in 6 hours, its next copy scores 100, and that includes bots answering
the same thing over and over. Short text such as `test` never counts here:
radio testing from a stable name is normal.

### Convicted lines

Some lines come back days later under fresh names. The repeater remembers up to
128 lines for 7 days once one is convicted:

- one name sent it 10 or more times in 6 hours, or
- 3 or more names sent it within 6 hours, with at least 2 of those posts from
  names the repeater had never seen.

A later copy of a convicted line scores 100 whatever the model says when it
comes from a name the repeater does not know, or while the line is being pushed
(the sender repeating it, or two or more copies in the last 6 hours). A regular
using the line once is left to the model, so three throwaway posts cannot
silence the regulars who use a common line. A link shared by regulars is not
convicted, because their names are familiar. Only the 32-bit fingerprint and an expiry are kept, never the text.
The list is saved to flash (`/spam_lines`) with the name memory and restored at
boot with the time each line has left.

### Fast resends

Some senders blast a sentence several times within a minute, then change the
wording and do it again, so no single line repeats enough to count as a flood.
The repeater counts each time a name resends one of its own sentences within
20 seconds, over the last hour and across changes of text. A few fast resends
raise the score, and a name with five fast resends that repeats the same line
again scores 100. The count is only applied to a repeat of a line: someone
resending under a regular's name cannot mark the regular's own new messages.

Short text (fewer than four words of three letters or more, such as `test`,
`ping` or bot commands) never counts, so radio tests are not affected. Replies
that start with `@[name]` do count: a prefix is no way round the rule. A bot
answering different people sends different lines, so it is not affected.

### Replies to a flagged sender

When a message from a name the repeater did not know is flagged, the name is
remembered for 30 minutes. Familiar names are not: anyone can borrow a
regular's name, and that must not get replies to the regular held.
Messages that mention them (`@[name]`) in that time are **held**: dropped in
`drop` mode, only counted in `shadow` mode, and never dropped during the
warm-up. This stops bots and others from repeating a flood back onto the mesh
by replying to it. Up to 16 flagged senders are remembered at once.

### Rules come first

The scorer sees every decrypted group text, so its history stays complete, but
it decides only when no filter rule matched. An explicit `forward` rule (for
example for a channel you trust) always wins over the scorer.

### The threshold

A message is flagged when its score is at or above the threshold (default 90,
range 1 to 100). Lower catches more floods and risks more false drops. Check
`filter spam last` in shadow mode before lowering it.

## Name memory and the warm-up

"Never seen this sender name" is one of the strongest signals, so the
repeater keeps a compact memory of the names it has seen (an 8 KB Bloom filter
that ages names out over one to two weeks). That memory is saved to flash
(`/spam_names`) once an hour and restored at boot, so a reboot does not make
every regular look new.

A new name is not learned while another new name has come through the same
first repeater in the last hour. Campaigns rotate through throwaway names and
often come back to them, and this keeps those names looking new. A regular's
own earlier messages never count against learning their name, and a message
with no name is never treated as familiar.

With nothing to restore (the first boot on this firmware, or a damaged file),
the scorer still scores and flags but **does not drop for 24 hours** while it
relearns who the regulars are. `filter spam` shows which state it is in:

| Status ends with | Meaning |
|---|---|
| `warming up Nh (no drops)` | No saved memory yet: flags only, drops start in N hours |
| `names restored` | Memory was restored from flash at boot |
| `names learned` | Warm-up finished without a restore |

A repeater needs to have been up for an hour for the first save to happen.
Reboot it sooner and it warms up again. A firmware update that changes the
memory's format also starts a fresh warm-up.

## Command reference

All commands begin with `filter spam`. They work over serial and remote admin.

| Command | Effect |
|---|---|
| `filter spam` | Status, e.g. `spam drop; threshold 80; scored 1520; flagged 41; dropped 39; replies held 3; lines 6; names restored` |
| `filter spam off` / `shadow` / `drop` | Set the mode (saved) |
| `filter spam threshold <1-100>` | Set the flag threshold (saved) |
| `filter spam last [model] [<skip>]` | The flagged messages and held replies of about the last day (64 kept, in RAM), newest first, as many as fit one reply; it ends with the command for the next page. `model` lists only the model's own calls (no `*`, no replies). Never the message text. See below |
| `filter spam reset` | Zero the counters and the `last` list. The name memory and convicted lines are kept |

A `filter spam last` entry reads `12m Public MeshNews h3 s100* -8dB @82 drop`:
age, channel, sender (shortened), hops, score, the SNR it arrived at, the first
repeater on its path and what happened. A `*` after the score means a
spam-on-sight rule set it, not the model: a convicted line, a sentence
repeated 10 times, or 5 fast resends. The outcome is `drop`, `flag` (flagged
but forwarded: shadow mode, warming up, or a filter rule decided first),
`held` (a reply to a flagged sender, not forwarded) or `reply` (one counted, in
shadow mode or while warming up). Check drops you did not expect here; the SNR
and first hop also show whether a flood came from one nearby transmitter.
Rule-set entries are nearly always a burst already proven to be spam, so
`filter spam last model` is the quicker daily check: in a replay of five days
of a busy mesh it was a few pages where the full log was over twenty.

Mode and threshold are saved in `/spam_cfg`. Counters and the `last` list live
in RAM and reset on reboot.

## Updating the model without new firmware

The weights built into the firmware are the starting model. An operator can
replace them with their own, and repeaters can pass a new model on to each
other over LoRa, without reflashing.

### Who may change the model

Two keys decide it, and a model needs both:

- **The owner key** says what may be installed. You sign each model package
  with your own Ed25519 key, and a repeater installs only packages signed by
  the owner key it was given. Without an owner key it installs nothing.
- **The trusted list** says where a model may be fetched from: up to 8
  neighbouring repeaters, by public key. A repeater only acts on offers from a
  trusted neighbour, and the offer itself is signed by that neighbour.

So a stranger can neither push a model nor pose as a trusted neighbour.

### How a model spreads

It moves one hop at a time and is never flooded:

1. A repeater holding a signed model announces it to its direct neighbours
   (a zero-hop beacon: version, size, its own key, signed) every 6 to 6.5
   hours, and within a few minutes of installing a new one.
2. A neighbour with an older model, which trusts the sender, asks for it.
3. The signed package (684 bytes) comes over in six zero-hop chunks of up to
   136 bytes, at most one a minute, and is only kept if it matches the
   announcement.
4. The complete package must carry the owner's signature, be built for the
   inputs this firmware computes (its feature set), and be newer than the
   model in use. Only then is it installed, saved and announced onwards.

A firmware that adds a new input ignores packages for the old inputs and keeps
its built-in model until a matching package arrives.

### Setting it up

```text
model owner <your 64-hex-digit public key>   # on every repeater
model trust add <neighbour's public key>     # the repeaters it may fetch from
model trust list
model                                        # status
```

A repeater's public key is shown by `get public.key`. Trust works per
direction: for two repeaters to swap models both ways, each trusts the other.

### Making and loading a model

`bin/spam_model_tool.py` (Python 3, `cryptography` and `pyserial`) does the
signing and loading over USB serial:

```text
bin/spam_model_tool.py keygen              # once: your owner key, kept off the repeaters
bin/spam_model_tool.py pubkey              # the key for `model owner`
bin/spam_model_tool.py pack SpamModel.h --version 2027010100
bin/spam_model_tool.py sign spam_2027010100.unsigned.bin
bin/spam_model_tool.py push spam_2027010100.signed.bin --port /dev/ttyACM0
```

`pack` turns any `SpamModel.h` for this firmware's feature set into a
620-byte package. Its version must be higher than the model in use. The
private key stays on your computer (`~/.config/meshcore/model_owner.key`, or
`MODEL_OWNER_KEY`): anyone holding it can sign models your repeaters accept.

### Commands

| Command | Effect |
|---|---|
| `model` | Status, e.g. `model spam v2026120830 (lora); sync on; owner 1a2b3c4d; trusted 2; in 1 out 3 refused 0 served 4` |
| `model sync on` / `off` | Take part in LoRa model sync (saved) |
| `model owner <hex>` | Set the owner key (saved) |
| `model trust add <hex>` / `trust del <8+ hex>` / `trust list` | Manage the trusted repeaters (saved) |
| `model put <offset> <hex>` / `model commit` | Load a signed package in pieces and check and install it (the tool does this) |
| `model rollback` | Back to the previous package, or the built-in model. The rolled-back version is never installed again |
| `model beacon` | Announce the held model now |

`in` counts models installed, `out` beacons sent, `refused` packages turned
down and `served` chunks sent to neighbours. A refusal shows its reason after
`last:`. The installed package and the one before it are kept in flash
(`/spam_model`, `/spam_model_prev`) and restored at boot. The settings live in
`/model_cfg`. Saves happen outside the command handler, so the commands are
safe over remote admin.

## Limits and good to know

- **Only what it can decrypt.** Add a `#hashtag` channel to the filter's
  channel store (`filter chan add #name`) for the scorer to see it.
- **Behaviour, not opinion.** A single rude message from a regular scores low.
  A harmless line pushed through 30 rotating names scores high.
- **Each repeater sees its own slice of the mesh.** A repeater far from where a
  flood enters may see only part of a burst and score it lower than one next to
  the source.
- **Memory:** about 2 KB of RAM for the `filter spam last` log, and about 17 KB
  for the scorer (a 512-entry event ring with a name-shape
  byte per entry, the two 4 KB Bloom generations, 1 KB of convicted lines, the
  1 KB line-week sketch, the flagged-sender list and the model weights, kept in
  RAM so an update can replace them), an 8 KB names file and a
  1 KB lines file. The line-week sketch is not saved: it starts again after a
  reboot.
- **The first name of a burst is learned.** After a quiet spell, the first
  throwaway name a campaign sends is learned like any other newcomer, because
  nothing yet marks it as a burst. If the campaign reuses that one name later,
  those messages score lower; every other name in the burst stays new.
- **Builds can ship in shadow mode:** `-D SPAM_DEFAULT_MODE=1` sets the mode a
  node starts in when it has no saved config. A saved config always wins.
- **The model is data.** `SpamModel.h` is generated from labelled traffic and
  can be replaced without touching the scorer, in a build or over LoRa (see
  above). The parity vectors in
  `test/test_spam_scorer/vectors.h` are synthetic, so the tests carry nothing
  from a real mesh.
