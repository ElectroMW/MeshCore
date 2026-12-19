# NOC receiver and schema 01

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
| `noc reset` | Save an empty enrollment and restore the default channel |

Set the repeater clock before receiving policy. The signed revision is Unix UTC
seconds and rules expire one hour after issue. Up to 60 seconds of publisher
clock lead are tolerated. Policy and replay cursors live in RAM. A reboot clears
both. A part signed less than an hour ago can be accepted again after reboot.

Schema 01 version 01 supports flooded request and advert profiles (`12` and
`13`), extended group text filters (`E0`) and publisher-scoped clears
(`E2 01 <id>`). It shares the local filter evaluator and keeps up to eight feed
rules in a separate RAM table. Manual rules run first. Extended rules require a
locally configured alias channel and support sender and text patterns, throttle,
and hop bounds. A malformed or over-capacity part applies no rules. The
[protocol diagrams](https://github.com/ElectroMW/meshcore-noc-protocol/tree/main)
show the rule fields, aliases and target encodings.

The channel alias bytes are `01` Public, `02` #test, `03` #wardriving,
`04` #ping, `05` #bot, `06` #testing and `07` #weather. Public is the built-in
channel, separate from the `#public` hashtag. Each alias requires a matching
local filter channel key.

During a forwarding pause, a fresh, valid NOC signature from a publisher trusted
by that repeater permits the packet to pass the pause, even if it targets another
node. Local filters, hop limits, and routing checks still apply. The proof is
confined to that received packet. Public channel access alone grants no exception.

Disable the firmware receiver with `-DWITH_NOC_RECEIVER=0`.
