# NOC receiver and filter schemas

The repeater can receive signed NOC v1.1.0 Group Data on the public hashtag
channel `#noc` under pilot application ID `0xFFB7`. It trusts no publishers
by default. Configure it over USB or through the repeater CLI after logging
in as an admin over LoRa. Guest, read-only and read-write logins do not grant
NOC configuration access. NOC feed packets and fleet scripts cannot configure
the receiver.

| Command | Effect |
| --- | --- |
| `noc` | Show the channel, key and group counts, channel-tag opt-in and schema handler count. USB also lists the keys and groups |
| `noc rules [n]` | Show one active feed rule, with its schema, ID, publisher, seconds left and drop, forward or shadow count |
| `noc caps` | Report the supported filter schema IDs and current channel-tag and spam-feed opt-ins |
| `noc keys [n]` | Read one full public key with its index and total |
| `noc groups [n]` | Read one full group name with its index and total |
| `noc trust <public-key>` | Enroll a publisher by full 64-digit hexadecimal public key |
| `noc untrust <public-key>` | Revoke a publisher and clear its feed policy |
| `noc join <group name>` / `noc leave <group name>` | Change which named targets can apply rules |
| `noc channel #name` | Override the public hashtag channel |
| `noc chanhash on` / `noc chanhash off` | Allow feed rules that match a Group Data or group-text channel tag |
| `noc reset` | Clear all publisher and group enrollment, restore `#noc` and turn off channel-tag opt-in |

`noc caps` returns one line, for example
`NOC schemas=01,02 chanhash=off spamfeed=on fields=18 fw=0.7.0-dev.14 last=applied rev=7 ago=34s`.
`fields` is the highest rule field the build understands, as two hex digits. A rule that carries a
higher field is skipped whole, so a publisher can use it to decide whether to send a fallback rule.
`fw` is the BBN Brew version (builds without one omit it). `last` is the result of the most recent
feed part received on the NOC channel: `applied`, `replay`, `rejected`, `untrusted`, `unsupported`,
`notarget` (valid but addressed to someone else), `invalid`, or `none` since boot. `rev` is the signed
revision, present only for a fresh signed part (applied, rejected, unsupported or notarget); a replay and an untrusted or invalid frame carry none. `ago` is seconds since it arrived. The result is
kept in RAM only. Fields are appended, so parse by `key=value`.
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

Known schema IDs accept any nonzero schema version. A newer version may
add fields or records while keeping the existing encodings and meanings.
The receiver applies the rules it understands from that part and skips
unsupported rules. An incompatible format requires a new schema ID.
Firmware with the earlier exact-version check requires this update once
before it can accept newer versions.

Publish strictly increasing, nonzero revisions per publisher. Unix UTC seconds
work if the publisher keeps the sequence increasing. The repeater uses its
uptime for rule leases (one hour by default) and can apply policy with an unset clock. A part
can apply only once in the current revision. A newer refresh renews the rules
it carries, and a clear takes effect immediately.

The repeater saves each publisher's newest accepted revision before applying
policy. After a reboot the rules are empty and the receiver waits for a newer
revision. Existing enrollments retain their settings on upgrade and start with
no checkpoint. With no checkpoint at enrollment, an old signed part can apply
once for up to an hour. A newer revision can replace or clear it sooner. Expiry clears policy while
the revision checkpoint stays in place.

Schema 01 version 01 supports flooded request and advert profiles (`12` and
`13`), extended group text filters (`E0`) and publisher-scoped clears
(`E2 01 <id>`). It shares the local filter evaluator and keeps up to sixteen feed
rules across both schemas in a separate RAM table. Manual rules run first. Extended rules require a
locally configured alias channel and support sender and text patterns, throttle,
and hop bounds. A malformed or over-capacity part applies no rules. The
[protocol diagrams](https://github.com/ElectroMW/meshcore-noc-protocol/tree/main)
show the rule fields, aliases and target encodings.

Use `filter pause add <public-key>` to add up to five keys whose verified
adverts may pass a pause. `filter pause on` lasts one hour, and
`filter pause off` clears it immediately.

The channel alias bytes are `01` Public, `02` #test, `03` #wardriving,
`04` #ping, `05` #bot, `06` #testing and `07` #weather. Public is the built-in
channel, separate from the `#public` hashtag. Each alias requires a matching
local filter channel key.
Extended group text rules can instead select one exact local channel name or,
with local opt-in, one channel tag. An E3 rule selects flooded packet types
and can also set hop limits or a throttle. E3 advert rules can use a verified
origin key or independent throttle budgets for verified advert origins.
Rules for requests and transit direct messages use aggregate throttles.
Both E0 and E3 support first-relay and path-chain matches, payload length,
region and path width. Rules can set an order and a lease of 15 minutes to
24 hours. E0 still needs a channel selector and E3 still needs a payload-type
mask. Unsupported fields skip the rule and clear its previous version from
the same publisher and schema. Malformed fields reject the matching part.
This build supports exact sender names and node prefixes.

A matching admin rule is final. A feed forward exempts the packet from later
rules by the same publisher and leaves the owner's controls in force. Feed
rules never edit the saved local rule table.

See the [schema reference](https://github.com/ElectroMW/meshcore-noc-protocol/blob/main/docs/filter-schemas-v1.md)
for the exact records.

During a forwarding pause, a fresh NOC part with a valid signature from a publisher
trusted by that repeater permits the packet to pass the pause, even if it targets another
node. Fresh means it passes the replay check: a revision and part this repeater already
holds, or an older revision, is a replay and gets no exemption, even though its signature
is good. Local filters, hop limits, and routing checks still apply. The proof is
confined to that received packet. Public channel access alone grants no exception.
Feed filters skip fresh verified NOC packets in both forwarding modes.
A replayed part can therefore be dropped by a feed rule.
Local filter rules remain in force.

Schema 02 version 01 adds `E1 02 <mode> <threshold>` for the firmware's spam engine.
Enable the feed via `filter spam feed on`. Mode `01` requests shadow and `02`
requests drop. A threshold is one byte from 1 to 100. In either field `00`
clears the publisher's setting and `FF` leaves it alone. Each field expires
independently. Feed settings cannot weaken local drop policy and are not saved.
BBN Brew uses Dale's Spam9b scorer. A temporary threshold can change the
verdict on a packet. The scorer still uses the local threshold to decide
which senders to remember for reply filtering, so expired feed settings do
not leave feed-only reply holds behind.

Disable the firmware receiver with `-DWITH_NOC_RECEIVER=0`.


### Additive filter rules

Schema version `02` adds shadow-only unfamiliar sender names (`15`),
literal text (`16`), exact display name lists (`17`), and bounded
self-renewal after a drop (`18`). Normal signed asserts and clears still
apply, and local filter rules still run first. Use `noc rules [n]` over
USB or as an authenticated admin. Its counters are held in RAM and renewals
of the same rule preserve the counters. Changing the rule's match or
renewal policy starts a fresh counter.
