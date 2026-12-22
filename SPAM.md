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

The model is a 30-input, 16-hidden-unit network (about 500 weights, stored as
8-bit values and read straight from flash) running on
things the repeater sees for itself:

- **The sender name:** its shape (length, capitals, digits, spaces, symbols,
  symbols that real names rarely use such as `%`, `$`, `<` or `=`, and how often
  it switches between letters, digits and symbols) and whether this repeater
  has seen the name in the last one to two weeks. Floods that rotate through
  random throwaway names stand out here.
- **The first repeater on the flood path (the "hub"):** how many messages and
  distinct names came through it in the last 10 minutes, how many of those
  names were new in the last hour, how many of those new names have the same
  shape as this one (one generator tends to make names alike), how many of
  them look random (see below), and how long since its previous message.
- **The text:** its length, whether it carries a link, and how often the same
  line (ignoring case, punctuation and numbers) was seen recently, from how
  many different names, and how often this sentence was seen over about a week
  from any name.
- **Near copies:** how many sentences this name sent in the last hour, and how
  many other new names sent in the last 6 hours, that are this sentence with a
  word or two changed (see below).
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
times in 6 hours and is in a burst (this is at least its third message in ten
minutes), its next copy scores 100, and that includes bots answering the same
thing over and over. A bot that posts one template on a schedule (every quarter
of an hour, say) is never in a burst: no rule holds it, and the model alone
does not hold a name the repeater knows repeating a line nobody else sends,
until that name is in a burst and past four copies. Short text such as `test`
never counts here: radio testing from a stable name is normal.

One more rule looks at how fast one name is sending, and it applies to text of
any length:

- **Rate:** a name that has sent 15 messages in the last 10 minutes scores 100
  on the next when the model also scores that message 50 or more. People in a
  lively chat reach 15 messages in ten minutes; the model's doubt is what
  tells a flood from a conversation.

A radio test every few minutes does not reach it. A bot or sensor that sends more
than one message a minute for ten minutes may be held while it keeps that up;
use an explicit `forward` rule for a channel where that is wanted.

An earlier "dense repeats" rule (4 near copies of a sentence at 8 messages in
ten minutes) was removed: over ten months of traffic it held bots answering
with a template and people repeating themselves about three times as often as
it held floods, and no attack in the test corpora needed it.

### The fleet channel is never scored

Packets that verify under the repeater's fleet channel key (`fleet chan`) are
operator commands and node replies: short, repeated and bursty by nature. The
scorer does not see them, learns nothing from them, and neither it nor the
flow guard holds them, whether or not fleet management is enabled on this
node. Explicit filter rules still apply to that channel.

### Look-alike characters

Before a text is hashed or counted, look-alikes are folded to plain
ASCII: Cyrillic and Greek letters that look like Latin ones (only inside a
word that also has an ASCII letter, so text written in those alphabets is
untouched), fullwidth forms, zero-width characters, soft hyphens and combining
marks on a letter. An ad spelt `jоin the nеw mеsh` is the same line as the
plain one. Emoji sequences are not changed. Names are deliberately not
folded: `Sаm` with a Cyrillic `а` stays a different, new name instead of
inheriting the standing of the regular called `Sam`.

### Near copies

Changing one word per message gives every message a different fingerprint. So
each sentence also gets a 16-bit signature with one bit per word, and two
sentences whose signatures differ in at most two bits count as near copies.
Text with a `@[name]` mention has no signature for the model, so a bot's replies
to different people are never near copies of each other, and nor has short text. Only the
signature is kept, for as long as the message is in the event ring.

### One line, however it is dressed

The rules on this page that count copies of a line (campaigns
and relays below) use a wider idea of "the same
line" than the model does:

- two sentences are the same line when two separate 16-bit word signatures
  both differ in at most two bits, so one changed word does not make a new
  line and unrelated sentences do not collide by chance;
- or when their letter skeletons match: the consonants `b d f g h k l m n q r
  t u v w z` in order, everything else ignored (eight or more of them). Vowels
  swapped for lookalike letters from another alphabet and invisible characters
  inside words leave the skeleton unchanged;
- `@[name]` mentions are left out first, so one line sent at a list of people
  is one line. The exception is an answer: when the first name mentioned
  posted on that channel in the last hour, the message is a reply and these
  rules leave it alone. That is what keeps a bot answering testers out.

### Campaigns

- **New names:** when four or more names the repeater did not know posted one
  line within the hour, and they outnumber the familiar names that posted it
  in the last 6 hours (every one of them is counted, not only the latest
  posters), the next unknown name posting it scores 100, and so does a name
  posting it again. It does not matter how slowly they come or through which
  repeaters. The other way round, a newcomer's first copy of a line that more
  familiar names than new ones posted (a net check-in) is not held by the
  model either, and such a line is not convicted.
- **Kept up by familiar names:** when three or more other names each posted a
  line at least twice, with six copies from other names in the last 10
  minutes, a name posting it again scores 100. This is for old accounts and
  borrowed names taking turns. Everyone's first copy is left alone.

A roll call or a relayed emergency is neither: its names are mostly familiar
and each posts the line once.

### Relays vouch for a sender

Someone repeating an urgent line every half minute looks like the repeats
above. When three familiar names have each relayed a long line once (word for
word, or with a word such as `RELAY` added), its first poster is vouched for:
for 2 hours, up to 24 of their messages that a repeat rule or the model would
have held pass instead (at a score of 25 or under). Four names can be vouched
for at once; a fifth replaces an expired vouch or the one with the fewest
passes left. The vouch is for the sender (name hash and name shape), not only
for the relayed line, because the updates that follow a call for help have to
pass as well. New names relaying do not count, and a vouch does not lift the
convicted-line, campaign, random-name or rate rules, nor a train of resends
within 20 seconds of each other.

### Visitors

At an event many first-time names arrive through one repeater, and the model
on its own holds names in such a burst. A new name with no odd symbols in it,
sending fewer than six messages an hour, whose line nobody else has posted, is
not held by the model alone (its score is capped at 25) when:

- it is back after two minutes or more with another line of its own, or
- it is its first message and such returning visitors have sent at least five
  messages through that repeater in the hour, and at least one in five of the
  new names' messages there.

Throwaway names post one shared line or do not come back, so they gain
nothing, and every rule above still applies to a visitor.

### Random-looking names

A name counts as random-looking when it is a single run of 8 to 12 characters
that is not just hex digits (default names are key prefixes) and either has no
lowercase letters, or mixes letters and at least two digits while switching
between them three or more times: `QX7ZP2AB`, `x7Kq2LmP9w`. Ordinary names,
callsigns after a name and words with a number on the end do not. That is
what the model is shown. The spam-on-sight rule below is stricter about names
without lowercase: capitals alone, or capitals with a number on the end
(`IGGYMONSTER`, `ROBBIE1977`), are shouted names and callsigns, so it needs
an odd symbol or digits mixed in among the letters (`4WY1OS07`, `E*)AU$)+`).

One such newcomer is usually just a newcomer. A new random-looking name scores
100 when another new random-looking name came through the same first repeater
in the last hour, or when its sentence is a near copy of one another new name
sent in the last 6 hours.

Single-use names that arrive one at a time, hours apart, give those counts
nothing to add up. So a new name on its own also scores 100 when two things
are both true: the model already finds the message doubtful (50 or more), and
the name looks generated by a stricter test: 8 to 12 bytes, no lowercase, no
space or emoji, and either two or more odd signs (`:,%$=<>#*+|?\";[]{}~^` or a
Latin-1 sign such as `£`), or a change between letters, digits and signs at
every second character with no sign at all or more than one (`Q+7T/M42`,
`4WY1OS07`). A callsign with a suffix has exactly one sign (`M0ABC-10`,
`2E0XYZ/P`) and never counts; nor does a device name with a serial
(`MSN|RAK3400`). Replies to a name flagged only this way are not held.

### Convicted lines

Some lines come back days later under fresh names. The repeater remembers up to
128 lines for 7 days once one is convicted:

- one name sent it 10 or more times in 6 hours and at least one other name
  sent it too, or
- 3 or more names sent it within 6 hours, at least 3 of them names the
  repeater had never seen, and those are most of the names,

and in both cases only once its copies span at least five minutes. One account
alone, or one burst of throwaway posts, convicts nothing: a line is taken from
everyone only when several senders kept pushing it over time. (The account
alone is still held by the rules above.) A line that mostly regulars send, such
as a net check-in or a relayed emergency call, is never convicted, whoever
joins in.

A later copy of a convicted line scores 100 whatever the model says when it
comes from a name the repeater does not know, or from a name that has already
sent it in the last 6 hours. A regular using the line once is left to the
model, so a campaign cannot silence the regulars who use a common line. A link shared by regulars is not
convicted, because their names are familiar. Only the 32-bit fingerprint, an
expiry and a count of copies seen since are kept, never the text. When all 128
slots are in use, a newly convicted line replaces the one seen least since its
conviction, so a run of junk lines cannot push out the ones still being sent.
The list is saved to flash (`/spam_lines`) with the name memory and restored
with the time each line has left. A lines file written by older firmware is
ignored.

### Fast resends

Some senders blast a sentence several times within a minute, then change the
wording and do it again, so no single line repeats enough to count as a flood.
The repeater counts each time a name resends one of its own sentences within
20 seconds, over the last hour and across changes of text. A few fast resends
raise the score, and a name with five fast resends that repeats the same line
again scores 100. The count is only applied to a repeat of a line: someone
resending under a regular's name cannot mark the regular's own new messages.
When that repeat itself comes within 20 seconds it is held whoever sends it;
when it comes more slowly, a sender that others vouched for (see "Relays vouch
for a sender") is let through.

Short text (fewer than four words of three letters or more, such as `test`,
`ping` or bot commands) never counts, so radio tests are not affected. Replies
that start with `@[name]` do count: a prefix is no way round the rule. A bot
answering different people sends different lines, so it is not affected.

### Slow repeats

An advert account does the opposite: one link or notice, a few times a day,
for days. Nothing above counts that, because no window of minutes or hours
holds enough copies. The repeater keeps a week-long count of each sentence per
name (about a week: the counts are halved every 3.5 days), and a count of
everything each name sent. A message is a slow repeat, and scores 100, when
all of these hold:

- the name already sent this sentence 5 or more times in the week;
- the sentence is at least one in 8 of everything the name sent in that time,
  so a regular who talks a lot and repeats a link now and then is left alone;
- the name sent it fewer than 5 times in the last 6 hours: more than that is
  a schedule (a bot's banner) or a flood, which the rules above judge;
- the model finds the message doubtful (50 or more).

The name is compared by its letters only, so `Promo Tess`, `Promo.Tess` and
`PROMO, TESS!` share one count. The sentence is compared by its words and its
digits: a sign put in front of it changes nothing, and a bot's template with
new numbers every time is a new sentence every time. Messages with a mention,
short text, and messages from a name sending six or more an hour are not
counted. A sender others vouched for is let through, as for fast resends.
Both counts live in RAM only and start again after a reboot.

### Replies to a flagged sender

When a rule on this page (not the model alone) flags a message from a name the
repeater did not know, the name is remembered for 30 minutes. Familiar names
are not: anyone can borrow a regular's name, and that must not get replies to
the regular held. Messages that mention them (`@[name]`) in that time, from a
name that is itself in a burst (its third message in ten minutes or later, as
a bot answering a flood is), are **held**: dropped in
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
(`/spam_names`) an hour after the scorer starts and then every two days if
anything was scored (each save erases flash pages, and a remote node's flash
has to last years; on nRF52 the save is skipped while the filesystem has no room for it), and restored at boot, so a reboot does not make every
regular look new. It is kept as a single copy (no backup or scratch file): the
filesystem on nRF52 boards is 28 KB and has no room for three. If power fails
during that write, the file is rejected at the next boot and the scorer warms
up again. A save that fails is tried again after 1 hour, then 2, 4 and so on up
to a day, and config edits are always written first. With the scorer `off` none of this memory is held:
switching it off frees it, and switching it on again loads the last saved copy.

A new name is not learned while another new name has come through the same
first repeater in the last hour. Campaigns rotate through throwaway names and
often come back to them, and this keeps those names looking new. A name that
stays is learned all the same: three different lines over ten minutes or more,
at fewer than six messages an hour, is a visitor at an event, not a throwaway. A regular's
own earlier messages never count against learning their name, and a message
with no name is never treated as familiar. On top of that, at most 16 new
names are learned in an hour over all first repeaters together (32 with names
that stay): the first hop of a packet is the sender's to choose, so spreading
throwaway names over many forged first hops must not fill the memory.

With nothing to restore (the first boot on this firmware, or a damaged file),
the scorer still scores and flags but **does not drop for the first hour** while it
hears who is about. (This was 24 hours. Measured on ten months of traffic, the
false-flag rate in the hours after a cold start is no higher than the steady
rate, while a day without drops let a whole flood through.) `filter spam` shows which state it is in:

| Status ends with | Meaning |
|---|---|
| `warming up Nh (no drops)` | No saved memory yet, or one saved before its first hour was up: flags only, drops start within N hours |
| `names restored` | Memory was restored from flash at boot |
| `names learned` | Warm-up finished without a restore |

A repeater needs to have been up for an hour for the first save to happen.
Reboot it sooner and it warms up again. A memory saved part of the way through
its warm-up (the first message came some time after boot) records the minutes
still owed, and the repeater that restores it finishes them before it drops. Names first seen in the two days before
a reboot may look new again afterwards. A firmware update that changes the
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
repeated 10 times, 5 fast resends, the rate rule, or a
random-looking new name in a burst. The outcome is `drop`, `flag` (flagged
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
   (a zero-hop beacon: version, size, its own key and a hash of each chunk,
   signed) every 6 to 6.5
   hours, and within a few minutes of installing a new one.
2. A neighbour with an older model, which trusts the sender, asks for it.
3. The signed package (764 bytes) comes over in six zero-hop chunks of up to
   136 bytes, at most one burst a minute. Requests heard between bursts are
   answered together in the next one, so one station asking over and over
   cannot keep another from the model. A chunk is only kept if it arrives
   within two minutes of this repeater's own request and its bytes hash to
   what the signed announcement says for that chunk (8 bytes of SHA-512).
   Requests and chunks are not signed, but a junk or damaged chunk fails its
   hash and is dropped as it arrives, so it cannot take the real one's place
   or spoil a download. Chunks still missing are asked for again (after 2
   minutes, then 4, up to an hour) while the announcement stays valid.
   The announcement format is versioned: firmware from before the chunk
   hashes and this firmware ignore each other's announcements, so update the
   repeaters that pass models to each other together.
4. The complete package must carry the owner's signature, be in the current
   package format, be built for the inputs this firmware computes (its feature
   set), hold only usable numbers, and be newer than the model in use. Only
   then is it installed, saved and announced onwards.

A firmware that adds a new input ignores packages for the old inputs and keeps
its built-in model until a matching package arrives. Every number in a package
is checked before it is used: one that is not a finite number, or is beyond
any real weight, refuses the whole package even with a valid signature
(`last: unusable values`). Packages made by an older `spam_model_tool.py` are
refused as `old package format`: pack them again.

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
700-byte package. Its version must be higher than the model in use. The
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
- **Memory:** about 2 KB of RAM for the `filter spam last` log. The scorer
  itself holds 32 bytes while it is `off`. Switched on, it takes about 20 KB
  from the heap (a 512-entry event ring with a name-shape byte, a near-copy
  signature, a second word signature and a letter skeleton per entry, the two
  4 KB Bloom generations, 1.2 KB of convicted lines, the 1 KB line-week sketch,
  1.5 KB of slow-repeat counts and the flagged-sender list) and gives it
  back when switched off. If that memory cannot be had, nothing is scored and
  everything is forwarded. The built-in weights are read from flash; a model
  received as a package takes another 0.7 KB of heap. On flash: an 8 KB names
  file and a 1 KB lines file. The line-week sketch and the slow-repeat counts
  are not saved: they start again after a reboot.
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
