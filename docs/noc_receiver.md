# NOC receiver and the filter schemas

The repeater can receive signed NOC v1.1.0 Group Data on the public hashtag
channel `#noc` under pilot application ID `0xFFB7`. It trusts no publishers
by default. Configure it over USB or through the repeater CLI after logging
in as an admin over LoRa. Guest, read-only and read-write logins do not grant
NOC configuration access. NOC feed packets and fleet scripts cannot configure
the receiver.

The filter rules need the packet filter. In a build without it, the repeater
applies no rules, but still relays the feed. `noc caps` shows `schemas=none` and
has no `fields`, a trusted part reads `last=unsupported` in `noc caps last`, and there is no
`noc rules` command.

## Setting up a repeater

The repeater applies NOC rules only while its clock is right. Set the clock when you
trust the NOC:

1. `noc trust <public-key>`, with the key the NOC publishes.
2. Set the clock: use your app's clock sync, or `time <UTC Unix seconds>`. Check it with
   `clock`. The time is UTC.
3. `noc caps`. It should show `clock=ok`. Rules arrive with the NOC's next update, which
   may take 15 minutes or more. Then `noc caps last` says `last=applied` and `noc rules` lists them.

**Set the clock again after a restart** unless the board has a clock chip or a GPS fix.
nRF52 and RP2040 boards without a clock chip lose the time at every restart. ESP32 boards keep it
over a reboot and lose it in a power cut. Until the clock is set, the repeater judges the feed by
its own time floor (see "Feed time floor"): it applies blocking rules for 20 minutes at a time,
and nothing that lets traffic through. `noc caps` then shows `clock=feed`. With
`noc clockgate strict` it relays the feed to others and applies none of it until the clock is set.

In a build with mesh clock sync, `clock mesh on` lets the repeater set its own clock from the adverts it hears. **With the NOC, use
`clock mesh mode trusted`** and add the keys of nodes you trust with `clock mesh trusted add`. In the
default mode, `mesh`, one person with many keys can move your clock. Setting the clock this way can
take a long time after a restart, so set the time yourself as well when you turn it on.

`time` and clock sync can't move a clock backwards. If the clock was set too far ahead,
use `clkreboot`, then set the time again.

| Command | Effect |
| --- | --- |
| `noc` | Show the channel, key and group counts, channel-tag setting, schema handler count and whether the clock is set. USB also lists the keys and groups |
| `noc rules [n]` | Show one active feed rule, with its schema, ID, publisher, seconds left and drop, forward or shadow count. `channel=not-added` at the end means it does nothing until you add its channel |
| `noc caps` | Report the supported filter schema IDs, the channel-tag and spam-feed settings, the host and its condition kinds, the firmware version, how many rules were skipped, and whether the clock is set |
| `noc caps last` | Report what happened to the last feed part: its result, its signed revision if it has one, and its age |
| `noc keys [n]` | Read one full public key with its index and total |
| `noc groups [n]` | Read one full group name with its index and total |
| `noc trust <public-key>` | Enroll a publisher by full 64-digit hexadecimal public key |
| `noc untrust <public-key>` | Revoke a publisher and end its rules at once |
| `noc join <group name>` / `noc leave <group name>` | Change which named targets can apply rules. After `leave`, rules already received run to the end of their lease |
| `noc channel #name` | Override the public hashtag channel |
| `noc chanhash on` / `noc chanhash off` | Allow feed rules that match a Group Data or group-text channel tag (the default), or skip them. See "Channel-tag rules" |
| `noc clockgate on` / `noc clockgate strict` / `noc clockgate off` | Turn the clock check on (the default: with the clock unset, the feed time floor), strict (with the clock unset, nothing applies) or off. See "Clock check" |
| `noc reset` | Clear all publisher and group enrollment, restore `#noc`, and turn on channel-tag rules and the clock check |

`noc caps` returns one line, for example
`NOC schemas=01,02 chanhash=on spamfeed=off fields=1E host=jh2 kinds=0007FFFF fw=schema-02-v2.0.0 clock=ok`
(schema-02 firmware; BBN Brew shows the same with `fw=bbn-brew-v0.8.0`), or
`NOC schemas=01 chanhash=on spamfeed=unsupported fields=1E host=jh1 kinds=00003F7F fw=schema-01-v2.0.0 clock=ok`
(schema-01 firmware).
**`noc caps` no longer shows the last update; use `noc caps last`,** which replies for example `last=applied rev=1798333323 ago=34s`.
`fields` is the highest rule field the build understands, as two hex digits. A rule that carries a
higher field is skipped whole, so a publisher can use it to decide whether to send a fallback rule.
`host` names the packet filter the rules are applied through (`jh1` is Jason's filter, as in Schema 1;
`jh2` is ours with Dale's filtering, as in Schema 2 and BBN Brew),
and `kinds` is eight hex digits, one bit for each condition kind that filter runs itself (bit 0 is the
lowest digit's lowest bit; the order is `NocKind` in NocHost.h). A kind outside the mask is one the filter
can't run, so a rule that needs it is left out. `jh1` has bits 0 to 6 and 8 to 13 (`00003F7F`): packet types, both
routes, hops, length, channel tag, stored channel, sender and text patterns, ignore capitals (in part, see `1E`),
first repeater, throttle and let-through. It has no unadded-channel reading, no unfamiliar names (`15`), no
spam policy and no schema 02. `jh2` has every bit, 0 to 18 (`0007FFFF`): `jh1`'s, ignore
capitals in full, channels you haven't added, node lists (`13`) and exact sender names (`12`) in its own filter,
unfamiliar names (`15`), the spam setting (`E1`) and schema 02. A build with no filter shows neither token. With a filter, both are always there.
`fw` is the NOC firmware version (v1.0.0 has no `noc caps` command). `noc caps last` replies with `last`, the result of the most recent
feed part received on the NOC channel: `applied`, `replay`, `rejected`, `untrusted`, `unsupported`,
`notarget` (valid but addressed to someone else), `invalid`, `noclock`, `tooold`, `toonew`, or `none`
since boot. The clock check section explains the last three. `rev` is the signed
revision, present only for a fresh signed part (applied, rejected, unsupported, notarget or noclock).
A part refused as `replay`, `tooold` or `toonew` and an untrusted or invalid frame carry none.
`ago` is seconds since it arrived. The result is
kept in RAM only. `skipped` appears only when the latest applied update held rules this repeater
left out, and counts them over all parts of that update. A rule is left out if it holds anything this
build doesn't accept (see "What is refused and what is left out"), or a channel tag while `chanhash` is `off`. A spam setting (`E1`) is left out, and
counted here, while `filter spam feed` is `off`. Anyone can send junk on the public channel,
which changes `last` to `invalid` or `untrusted` and does nothing else. Check `noc rules` too. With
`filter off`, feed rules don't act, although `last` can still say `applied`. `clock` is `ok`, `feed` while the clock is unset and parts are judged by the feed time floor, `unset` while the clock is unset with `noc clockgate strict`, or `off` if the clock check is off. Fields are appended, so parse by `key=value`.
Schema IDs are two-digit hexadecimal values separated by commas, or `none`
when no filter schema handler is registered. `chanhash` is `on` or `off`.
`spamfeed` is `on`, `off`, or `unsupported` on builds without schema `02`.
Use `noc keys [n]` to check whether a particular publisher is enrolled.

Pages are numbered from 1. Omit the page to read the first entry. Each page
fits in one LoRa reply, including a full 64-digit key or 63-byte group name.
A successful `noc trust` reply shows the first and last four bytes of the
stored key. If a reply is lost, send the command again as a fresh CLI
message. Repeating a successful trust or join returns `OK - already set`
and does not write to flash.

If the repeater can't save a change:

- `noc untrust`, `noc reset`, `noc leave`, `noc chanhash off`, `noc clockgate strict` and `noc clockgate on` (from off) still take effect
  at once. The reply starts `Err - NOT SAVED`, and the old settings return after a restart. `noc` shows
  `NOT SAVED` until a save works. The repeater doesn't retry by itself: send the command again, or
  make any other NOC change.
- `noc trust`, `noc join`, `noc channel`, `noc chanhash on`, `noc clockgate off` and `noc clockgate on` (from strict) change nothing.

Known schema IDs accept any nonzero schema version. A newer version may
add fields or records while keeping the existing encodings and meanings.
The receiver applies the rules it understands from that part and skips
unsupported rules. An incompatible format requires a new schema ID.
Firmware with the earlier exact-version check requires this update once
before it can accept newer versions.

Publish strictly increasing, nonzero revisions per publisher, in UTC Unix seconds. A part
can apply only once in the current revision. A newer refresh renews the rules
it carries, and a clear takes effect immediately. Rule leases (one hour by default) run on
the repeater's uptime from the moment a part is received, so changing the clock doesn't
lengthen or shorten them.

## Clock check

Anyone can record a signed part and send it again later. The clock check refuses it:

| `last=` | Meaning | What to do |
| --- | --- | --- |
| `noclock` | With `noc clockgate strict`: the clock reads earlier than the time this firmware was built, so it isn't set | Set the clock |
| `tooold` | The part's revision is more than 2 hours behind the clock | Nothing, if `clock` shows the right UTC time: it was an old recording. Otherwise correct the clock |
| `toonew` | The part's revision is more than 10 minutes ahead of the clock | Correct the clock: it is slow |
| `replay` | This part, or a newer revision, has already been applied. Repeats are normal | Nothing. If every new update shows this, see "Clearing a held revision" |

- The limits apply to each part by itself, on arrival. All parts of one update carry the same
  revision, so a part that arrives late can be refused after others were applied. Its rules keep
  their earlier lease, and the next update carries them again.
- The newest applied revision of each publisher is kept in RAM only. Receiving the feed never
  writes to flash.
- After a restart, a recording less than 2 hours old can apply once if it comes before the next
  update. If it holds a rule that was since withdrawn, that rule can run for its whole lease again, up
  to 24 hours. A newer update ends it only if it names that rule. `noc untrust` ends it at once.
- Moving the clock never makes an applied revision or an older one new again.
- **Clearing a held revision.** If the NOC once sent a revision far in the future and the repeater took
  it, current updates show `replay`. `noc clockgate off` then `noc clockgate on` forgets the held
  revisions of all publishers. `noc untrust` then `noc trust` does it for one, and ends its rules. No
  restart is needed. Like a restart, this lets a recording less than 2 hours old apply once.
- Anyone who can set the repeater's clock can choose which recordings look current. That covers
  admins, GPS, and with `clock mesh on` the nodes whose adverts it uses. Use `clock mesh mode trusted`
  to limit those to keys you choose.
- `noc clockgate off` applies parts whatever the clock says. An old recording can then apply once
  after every restart, for as long as its rules' leases last (up to 24 hours).

`noc trust`, `noc untrust`, `noc reset`, `noc rules` and the other admin commands work whatever
the clock says.

### Feed time floor

A clock earlier than the time this firmware was built counts as unset. With `noc clockgate on`
(the default) the repeater then judges each part by the feed instead of the clock, so that a
repeater with no clock chip gets its rules back within about 15 minutes of a power cut. It keeps,
for each publisher and in RAM only, the highest revision heard since the restart (the floor):

- A part signed more than 2 hours before this firmware was built, or older than the floor, shows
  `tooold`.
- The floor rises by at most the uptime since it last rose, plus 10 minutes. A part further ahead
  shows `toonew` and leaves the floor alone.
- Two updates that agree win: the last part refused as `toonew` is remembered, and a later part
  whose revision is as far past it as the time between them (within 10 minutes) is accepted, and the
  floor moves to it. So a floor stuck at an old recording catches up with the real feed within one
  refresh. One part alone never moves it.
- A part that holds a let-through (`0C`), or an action this build doesn't know, is refused whole
  (`rejected`), so a part whose age can't be judged can only narrow.
- Every rule it applies runs at most 20 minutes, and `18` doesn't renew it. Shorter leases keep
  their length. A clear (`E2`) works as usual.
- The floor, and a revision applied under it, are forgotten 2 hours after the floor last rose, and as
  soon as the clock is set. A revision far in the future then stops the feed for 2 hours at most.
- Once the clock is set, the strict check above is back.

Someone near the repeater who holds genuine recordings, and keeps the real feed from reaching it, can
keep old blocking rules running 20 minutes at a time, no faster than real time. They can't let
anything through or forge a rule. Once a real part has applied, older recordings no longer do.
Owners who want none of this use `noc clockgate strict`: nothing applies until the clock is set.

## Channels by name

In schema-02 firmware, a rule can name a channel (field `07`) that you haven't added with `filter chan add`.

- **A public `#` channel works anyway.** The repeater works out its key from the name, as
  `filter chan add #name` does, and holds it in RAM for as long as the rule runs. It isn't added to
  `filter chan list`, takes none of your 32 places and is never saved.
- **Only the feed's rules see those messages.** Your own rules, the spam scorer, the flow guard, the bot and
  the counters go on as if the repeater couldn't read the channel.
- **The feed can't silence your bot.** If the bot, or another feature, listens on a channel you haven't added
  to the filter, a feed rule can stop its messages being relayed, but the bot still sees and answers them. On a
  channel you have added, a message that a rule drops is hidden from the bot, as before.
- **New names are counted only on channels you've added.** A rule that counts unfamiliar names (`15`), or slows
  only those (`1B`), matches nothing elsewhere, because names are learned only there and everyone would be new.
  `noc rules` ends such a rule with `channel=not-added` until you add the channel.
- **Long names work too.** The name can have up to 31 bytes, and the key comes from its exact bytes, so capitals
  count. `filter chan add` takes names of up to 15.
- **A readable channel is readable for every feed rule.** A rule on a tag and words (`06` with `02`, `03`, `12`,
  `16` or `17`) does nothing while no key fits the message. Once any feed rule, from any publisher, names that
  channel, the first rule starts acting on it too.
- **Your own entry comes first.** If you add the channel, before or during the rule, your entry is used and your
  own filters see its messages.
- **Any other name needs you to add it.** A private channel's key can't be worked out from its name. Until
  you add it the rule does nothing, and `noc rules` ends with `channel=not-added`. A let-through on such a
  channel is refused, with its whole part, as in schema-01 firmware: `noc caps last` shows `last=rejected`. The built-in channel
  numbers (field `01`: Public, `#test` and the rest) are the exception on builds that read channels you
  haven't added (Plus and BBN Brew): their keys are known, so a rule on one works with or without your entry,
  and `noc rules` doesn't say `not-added`. Your own entry still comes first, and your own filters, the spam
  scorer and the flow guard still treat such a message as unread, and a let-through on one is applied. On
  Minimal they do nothing until you add the channel, and a let-through on one you haven't added refuses
  its part; a feed that wants them to work everywhere there names them with field `07`.
- **Removing a channel under a live let-through.** A `#` channel's let-through goes on with the key
  worked out from its name. One on a channel without `#` can't, so, as in schema-01 firmware, every rule
  that came in the same part, from that publisher, ends at once.

Schema-01 firmware matches a channel named in a rule (field `07`) by name, against the channels you
have added with `filter chan add`.

- **A channel you haven't added matches nothing.** A block or slow-down rule on it is kept, and starts
  acting once you add the channel. Until then `noc rules` ends the rule with `channel=not-added`. That goes
  for `#` channels as well: schema-01 firmware doesn't work out their keys from the name.
- **A let-through on a channel you haven't added is refused, with its whole part.** That is any channel
  by name, `#` or not, and any built-in channel number (field `01`, `Public` say). It would match
  nothing, and the blocks signed beside it would then stop what it was meant to let through. `noc caps last`
  shows `last=rejected`, and the rules from before stay until they run out. Add the channel and the next
  update applies.
- **Removing a channel under a live let-through ends its part.** If you `filter chan del` a channel that a
  feed let-through names, every rule that came in the same part, from that publisher, ends at the next packet the
  filter checks, and `noc rules` then no longer lists them (with `filter off`, at the first packet after `filter on`). They come back with the publisher's next update, if you add the
  channel again.
- **The exact bytes are the name**, so capitals count. `filter chan add` takes names of up to 15 bytes, so a
  longer name in a rule never matches here.
- The built-in channel numbers (field `01`) are the same: each needs its channel added, and a let-through
  on one you haven't added refuses its part. A rule naming several needs every one added.

## Channel-tag rules

Some rules match a channel by its one-byte on-air tag (field `06`), for channels whose key the
repeater doesn't have. Other channels can share the tag. `noc chanhash off` turns these rules off.
The repeater then skips each one, removes an earlier rule with the same ID from the same publisher,
and applies the rest of the part. `noc caps` counts the skipped rules. It turns off every
"not readable here" rule (field `1A`) as well.

After `noc chanhash on`, skipped rules arrive with the publisher's next update. The update the
repeater already holds isn't applied again, even if it's repeated.

## Upgrading from v1.0.0, and going back

- **Channel-tag rules are now on by default.** A repeater with NOC settings saved by v1.0.0 keeps
  its saved value, which is off unless you turned it on. Run `noc chanhash on` if you want these rules.
- **The clock must be set**, or no rules apply. See "Setting up a repeater".
- v1.0.0 rejected a whole part if it held a channel-tag rule while the setting was off. Now only
  that rule is skipped.

Going back to v1.0.0 keeps the keys, groups, channel and channel-tag setting. v1.0.0 has no clock
check and ignores that setting.

## Schema 01 rules

Schema 01 version 01 supports flooded request and advert profiles (`12` and
`13`), extended group text filters (`E0`) and publisher-scoped clears
(`E2 01 <id>`). It shares the local filter evaluator and keeps up to 16 feed
rules in a separate RAM table. Manual rules run first. Extended rules select
a channel and support sender and text patterns, throttle,
and hop bounds. A part with broken framing, or with more rules than fit, applies no rules. The
[protocol diagrams](https://github.com/ElectroMW/meshcore-noc-protocol/tree/main)
show the rule fields, aliases and target encodings.

The channel alias bytes are `01` Public, `02` #test, `03` #wardriving,
`04` #ping, `05` #bot, `06` #testing and `07` #weather. Public is the built-in
channel, separate from the `#public` hashtag. Each alias requires a matching
local filter channel key.
Extended group text rules can instead select one channel by its exact name (see "Channels by name") or,
unless `noc chanhash` is off, one channel tag. An E3 rule selects flooded packet types
and can also set hop limits or a throttle. E3 advert rules can use a verified
origin key or independent throttle budgets for verified advert origins.
Rules for requests and transit direct messages use aggregate throttles.
Both E0 and E3 support first-relay and path-chain matches, payload length,
region and path width. Rules can set an order and a lease of 15 minutes to
24 hours. E0 still needs a channel selector and E3 still needs a payload-type
mask. A rule this build doesn't accept is left out, and its previous version
from the same publisher and schema is cleared.
Exact sender name (`12`) rules apply in schema-02 firmware. A build whose own filters have no look-alike names
skips them, even though `noc caps` reports `fields=1E`. Schema-01 firmware is one. Node (`13`) rules work in every build, for ordinary
packets by the first byte of a node's key, and for adverts and anonymous requests by up to four.

**What is refused and what is left out**

- The whole part is refused, and nothing in it applies, when its bytes can't be told apart: field tag `00`,
  a field given twice, a length past the end, bytes left over, a rule ID that isn't allowed or is used twice, or
  a record that isn't a rule and isn't `E4` to `EF`. A spam setting (`E1`) with a new length or mode is refused
  this way too, because it isn't a rule. It's refused too if the rules that do apply don't fit.
- It's refused as well if a rule that would be left out has an action (`0C`) other than `00`. That may be a
  let-through, and a block beside it would then stop more than was signed. The rules from before stay until
  they run out. This includes a let-through by channel tag while `chanhash` is `off`. The check covers one part, so a
  publisher keeps a block and its let-throughs in the same part.
- It's refused too if a let-through names a channel this build can't read (see "Channels by name"): on
  schema-01 firmware, any channel you haven't added; on schema-02 and BBN Brew, a channel without `#` you
  haven't added.
- A let-through that is accepted can still do nothing while the block beside it acts. One on a built-in channel
  number (`01`) whose channel you delete during its lease matches nothing on schema-01 firmware (one by name
  ends its part instead), and one by channel tag
  matches nothing while `chanhash` is turned `off` during its lease. The block goes on stopping what it
  names. Both are shown in `noc rules`: `channel=not-added`, or the tag rule's count staying still.
- Anything else wrong or new inside one rule leaves out that whole rule: a length, flag, value, combination or
  field this build doesn't know. The other rules apply. The repeater never drops only the field, because the
  rest of the rule would then match more than was signed. A rule that is left out takes no place.
- An unused bit in the packet-type mask (`08`) isn't an error. It matches a packet type nobody sends yet.

A matching admin rule is final. A feed forward exempts the packet from later
rules by the same publisher and leaves the owner's controls in force. Feed
rules never edit the saved local rule table.

See the [schema reference](https://github.com/ElectroMW/meshcore-noc-protocol/blob/main/docs/filter-schemas-v1.md)
for the exact records.

During a forwarding pause (BBN Brew only), a fresh NOC part with a valid signature from a publisher
trusted by that repeater permits the packet to pass the pause, even if it targets another
node. Fresh means it passes the replay check: a revision and part this repeater already
holds, or an older revision, is a replay and gets no exemption, even though its signature
is good. A part refused as `tooold` or `toonew` gets none either. The pause also keeps its own
record of the parts it let through (the last 48, for 2 hours; when all 48 are in use a new part is refused and counted in `filter pause` as `held`), so a part the repeater can't apply,
such as one for another node or for a schema it doesn't run, passes once and not on every replay.
While the clock is unset
the repeater can't judge age, so it still relays signed parts, and applies them only under the feed time floor
(see "Clock check" above; `noc clockgate strict` applies none). Local filters, hop limits, and routing checks still apply. The proof is
confined to that received packet. Public channel access alone grants no exception.
Feed filters skip fresh verified NOC packets in both forwarding modes. They skip a repeat of the revision
the repeater holds as well, because a publisher sends its parts more than once.
An older revision, or a part that is too old or too new, can therefore be dropped by a feed rule.
Local filter rules remain in force.

Disable the firmware receiver with `-DWITH_NOC_RECEIVER=0`.


## Schema 02: the spam setting

Schema-02 firmware only.


Schema 02 has every schema 01 record, and `E1 02 <mode> <threshold>` for the repeater's own spam
scorer. Mode `01` asks for shadow and `02` for drop; the threshold is 1 to 100. `00` withdraws that
half and `FF` leaves it as it is. Each half lasts one hour. It's kept in RAM only, so it's gone after a restart.

**What you set always wins.**

- Nothing happens until you turn it on: `filter spam feed on`.
- If you have set the mode with `filter spam off`, `shadow` or `drop`, the feed changes nothing.
- If you have only set `filter spam threshold`, the feed can turn the scorer on, at your threshold.
- `filter spam default` takes your settings back, and the feed can then set both.
- `filter spam feed` shows what applies now, and says so when a setting of yours is in the way.

Settings saved by an older build count as set by you, "off" included, because those builds didn't note the
difference. So after an upgrade the feed changes nothing until you type `filter spam default`.

The feed can't change `filter flow`, `qos` or `req`.

## Relays of NOC parts

Schema-02 firmware only (relay protection). Spam9 reads only group text, so it never scores a NOC part.


Airtime control (`qos`), the flow guard (`filter flow`) and request limits (`req`) never delay, drop
or cancel the relay of an up-to-date part signed by a publisher you trust, whether or not the part is for this
repeater. Your own filter rules, the hop limits and the duty cycle still apply to it.

This isn't a way round those limits. Each signed part gets it once, and there's an allowance: 16 parts
at once, then one more every 2 minutes. A part beyond that is treated like any other packet.
`relay protection` shows how many were protected, how many were over the limit and how many are left.

Old recordings can't use up the allowance. The repeater remembers the newest part it has heard from each
publisher, and a part more than 10 minutes older gets no protection. It's still relayed, like any other packet.

- **After a restart there's a short gap.** Until the first new part from that publisher arrives, the repeater can't
  tell that a recording is old, unless its clock is set and the recording is more than 2 hours old. Someone who
  replays recordings in that time can use up the allowance, which then fills again at one every 2 minutes.
  The same gap opens when nothing new has come from the publisher for 2 hours and the clock isn't set or
  `noc clockgate` is off.
- **If the publisher's clock was once far ahead,** its later parts look old. With the repeater's clock set and the clock
  check on, that makes no difference. Otherwise the parts lose their protection for up to 2 hours, and are relayed
  as ordinary traffic meanwhile. Someone who replays such a recording can keep that going until the clock is set.

### Additive filter rules

Schema version `02` adds shadow-only unfamiliar sender names (`15`; schema-01 firmware leaves such a
rule out, because Jason's filter doesn't keep the names it needs),
literal text (`16`), exact display name lists (`17`), and bounded
self-renewal after a drop (`18`). Normal signed asserts and clears still
apply, and local filter rules still run first. Use `noc rules [n]` over
USB or as an authenticated admin. Its counters are held in RAM and renewals
of the same rule preserve the counters. Changing the rule's match or
renewal policy starts a fresh counter.

Fields `19` to `1D` aim rules at spam that the repeater can't read, and limit what they cost everyone else:

- **Repeated blocks (`19`).** Stops messages on one channel tag that hold a given piece of encrypted data. A channel
  encrypts the same words the same way, so a repeated advert has the same data each time. It needs no key.
- **Not readable here (`1A`).** Stops messages that no key held here can read, on one tag or from one first
  repeater. That means your stored channels, the up to four `#` channels the rule names to spare (64 bytes for
  the field at most), and every key a feature has saved: the bot's channel, the fleet's, and ham mode's `Public`
  and tags, whether that feature is on or off. Only the message's check is worked out for this: nothing is
  decrypted, and your own filters, the spam scorer and the counters don't see it. Core tries four keys for a
  message at most. A feature's channel that shares its tag with four of your stored ones isn't tried by core,
  so the feature never sees its messages, but the rule tries the saved key itself and leaves them alone.
- **Allowance (`1B`).** Lets a number of messages through before slowing starts, for everyone together or for each
  first repeater by itself. The count for each first repeater is kept for 16 at a time, over all rules. When
  those are in use, others share one allowance per rule.
- **Only names not heard before (`1B` with who = 1).** The repeater keeps its own memory of the names it hears on
  channels you have added, while `filter` is on. The spam scorer, on, off or in shadow, makes no difference. A
  name counts as heard once it's established, or after 2 minutes on probation:
  - A new name goes on probation. Heard again at least 3 minutes after the first time, it's established.
  - The memory has 112 places, about 1 KB of RAM. At most 96 are established, so at least 16 are always left
    for probation. A new name takes a free place or the oldest on probation, never an established one, so a
    flood of invented names can't push out the regulars.
  - When no place is free, a first repeater with 4 names on probation replaces its own oldest. So a flood
    through one repeater can't push out a new name that came by another. The path's first entry can be forged,
    though, and a flood with invented first repeaters can still use every place on probation.
  - With 96 established, a newly established name pushes out the one heard longest ago, 8 an hour at most.
  - Names are kept as 32-bit hashes, keyed with a random value chosen at each start, so nobody can work out a
    name that would be taken for a regular's. Neither is ever shown or saved.
  - The memory is in RAM only. After a restart every name is new, and for the first hour no name is treated as
    new, so the rule slows nobody.
  - The limit: a name whose first message arrives during a flood through the same repeater is treated as new for
    as long as the flood lasts. The allowance is all it gets.
  - Nothing is learned on a channel you haven't added, so there the rule matches nothing.
- **Routed packets (`1C`).** Lets a rule slow or count direct text messages and traces. It can't block them outright.
  A packet let through is remembered for 60 seconds, or until 16 more routed packets have been let through,
  whichever comes first. Sent again while remembered, it counts once.
- **Count only (`1D`).** Counts what the rule would have stopped, as `shadow` in `noc rules`, and stops nothing. Later
  rules still decide.
- **Ignore capitals (`1E`, no value).** Makes the rule's text conditions match in any capitals, so `FREE BTC`,
  `free btc` and `Free Btc` are one rule. Only the ASCII letters fold: `A` to `Z` equal `a` to `z`, and every other
  byte, UTF-8 included, must still match exactly (an accented capital doesn't equal its small letter). It always
  covers literal text (`16`) and exact names (`17`). It covers sender and text patterns (`02`, `03`) only where the
  build's filter can fold them (see `noc caps`); elsewhere such a rule is left out. Schema-02 firmware folds them in
full, classes and long patterns included, as the filter's own `case=any` does, and leaves a pattern with a capital
out (it could never match). Schema-01 firmware folds them in
  part: it rewrites each small letter `x` as `[xX]` for its filter, and leaves the rule out if the pattern has a
  class (`[`), a capital, an escaped letter other than `\s \S \w \W \d \D`, or is too long once rewritten.
  Each small letter becomes 4 bytes, so the rewritten pattern may be at most 63 bytes in a text pattern and 31 in a
  sender pattern, and no single `|` alternative may hold more than about 13 letters. A text pattern therefore
  takes about 15 letters in all and a sender pattern about 7, so `free offer|click here` (19 letters, none more
  than 13 in a row) is left out. `\\` is a backslash, so in `\\w` the `w`
  is a letter. Literal text (`16`) takes mode `01`
  contains, `02` starts with, or `03` the whole text exactly. A rule is left out if `1E` has a value, appears without
  `02`, `03`, `16` or `17`, appears beside exact sender (`12`), or is in a packet rule. A build that has no `1E`
  (`noc caps` shows `fields=1D` or lower) or no mode `03` leaves the whole rule out, so it never matches more than was
  signed.

Rules and all their counts are in RAM only. A restart clears them.

## In the code

All of it is in `examples/simple_repeater`, except the receiver itself
(`src/helpers/NocReceiver.*`).

| File | What it's for |
| --- | --- |
| `NocFeature.cpp` | Connects the NOC to the repeater's hooks |
| `NocRepeater.*` | The `noc` commands, the channel and the saved settings, `/noc_cfg` |
| `NocFilterSchema.*` | Joins the rules to the build's one host. Compiled only in a build with the packet filter |
| `NocSchema1Adapter.*` | The host for Jason's filter (`jh1`), schema 01 |
| `NocSchema2Adapter.*` | Schema-02 firmware: the host for ours with Dale's filtering (`jh2`), schema 01 and 02 |
| `NocSpamLeases.*` | Schema-02 firmware: the spam setting (`E1`) and its leases |
| `NocFilterLink.*` | The only code that calls the packet filter |
| `NocFeedRules.h` | What the `noc` commands ask of the rules |

`NocFilterLink.h` looks for the filter's `FilterFeature.h`. A branch that has both
needs no more code to join them. The tests that need the filter are in
`test/repeater/test_noc_filter` and `test/repeater/test_noc_targeting`. Without the filter each shows as one
skipped test, so on a branch with both, check that nothing in those suites was skipped.
