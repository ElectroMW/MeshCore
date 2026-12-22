# NOC receiver and filter schemas

The repeater can receive signed NOC v1.0.0 Group Data on the public hashtag
channel `#noc` under pilot application ID `0xFFB7`. It trusts no publishers
by default. To configure it, use the USB serial console.

| Command | Effect |
| --- | --- |
| `noc` | Show the channel, trusted keys and group names |
| `noc trust <public-key>` | Enroll a publisher by full 64-digit hexadecimal public key |
| `noc untrust <public-key>` | Revoke a publisher and clear its feed policy |
| `noc join <group name>` / `noc leave <group name>` | Change which named targets can apply rules |
| `noc channel #name` | Override the public hashtag channel |
| `noc chanhash on` / `noc chanhash off` | Allow feed rules that match a Group Data or group-text channel tag |
| `noc reset` | Save an empty enrollment and restore the default channel |

Publish strictly increasing, nonzero revisions per publisher. Unix UTC seconds
work if the publisher keeps the sequence increasing. The repeater uses its
uptime for the one-hour lease and can apply policy with an unset clock. A part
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
Both E0 and E3 accept `0B <length> <prefix>` to match the first relay in a
flood path. Use one to three bytes in on-air order. A path must have at least
one entry and its hash width must cover the full prefix. E0 still needs a
channel selector and E3 still needs a payload-type mask. Older receivers
reject a part if a target block that matches them contains this tag. Put
these rules in separate parts when publishing to a mixed fleet.
See the [schema reference](https://github.com/ElectroMW/meshcore-noc-protocol/blob/main/docs/filter-schemas-v1.md)
for the exact records.

During a forwarding pause, a valid NOC signature from a publisher trusted
by that repeater permits the packet to pass the pause, even if it targets another
node. Replay checks govern local application. Local filters, hop limits,
and routing checks still apply. The proof is
confined to that received packet. Public channel access alone grants no exception.
Feed filters skip verified NOC packets in both forwarding modes.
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
