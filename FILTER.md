# Packet filter (NOC schema 02, Plus): owner guide

Plus is standard MeshCore v1.19.0 with jhuebert's packet filter, Dale Ruane's spam scorer, flow guard, airtime
control and request limits, relay protection, mesh clock sync and the NOC receiver. This guide is the start
point: it covers the filter's own commands and shows where the others are. Each of them has its own guide.

## What starts on and what starts off

| Part | At the start | Guide |
|---|---|---|
| Filter rules | **On, with no rules**, so it drops nothing until you add some | this page |
| Advert limiter | Off until you set it | this page |
| Spam scorer | **Off** | [SPAM.md](./SPAM.md) |
| Flow guard | **`flag`**: counts and flags, never holds | [FLOW.md](./FLOW.md) |
| Airtime control (`qos`) and request limits (`req`) | **Off** | below |
| Mesh clock sync | **Off** | [MESHCLOCK.md](./MESHCLOCK.md) |
| NOC feed (spam setting from a NOC) | **Off**: `filter spam feed on` | [NOC receiver guide](./docs/noc_receiver.md) |

You manage all of it from the repeater's command line, over USB or as an admin over the mesh. `filter` on its
own shows the status. A change is saved to flash a few seconds after the command.

## `filter off` turns off the rules only

`filter off` stops **rules**, yours and the feed's. These keep going on their own settings:

- the spam scorer (`filter spam`),
- the flow guard (`filter flow`),
- airtime control (`qos`) and request limits (`req`),
- the advert limiter (`filter ratelimit advert`).

To switch everything off, also send `filter spam off`, `filter flow off`, `qos off`, `req off` and
`filter ratelimit advert 0`. While the rules are off, your `forward` rules don't protect anyone from the spam
scorer. `filter off` also stops a spam setting sent by the NOC, while your own spam setting stays as it is; the NOC's setting acts again when you send `filter on`.

## Rules

Rules are checked in order, top to bottom. There are up to 32. Every condition on a rule must match for the
rule to act. A rule either drops the packet (`action=drop`) or lets it through (`action=forward`), and a
let-through stops later rules from dropping it.

| Command | What it does |
|---|---|
| `filter add <conditions> action=drop` | Add a rule at the end |
| `filter insert <n> <conditions>` | Add a rule at place `n` |
| `filter replace <n> <conditions>` | Replace rule `n` |
| `filter del <n>` / `filter move <from> <to>` | Remove or reorder |
| `filter enable <n>` / `filter disable <n>` | Turn one rule on or off |
| `filter enable all` | Turn every rule back on |
| `filter list [n]` / `filter get <n>` | Show rules |
| `filter clear` | Remove all rules. Channels are kept. |
| `filter on` / `filter off` | Rules on or off (see above) |
| `filter stats` / `filter stats reset` | Counters (hits per rule, limiter drops, airtime saved) |

### Conditions

| Condition | Matches |
|---|---|
| `type=advert,txt,...` | Packet kinds: `advert` `txt` `data` `req` `response` `msg` `ack` `anonreq` `path` `trace` `multipart` `control` `raw`; `any` for all |
| `route=flood` or `route=direct` | How it is routed |
| `hops=`, `len=`, `snr=` | A number, or a range: `hops=3`, `hops=[2,5]` (ends included), `hops=(2,*]` (more than 2; `*` leaves an end open) |
| `path=^a7>b2$` | The hashes on the path, in order; `^` and `$` pin the first and last |
| `hsize=1,2` | Path hash size in bytes (1 to 4) |
| `src=`, `dst=`, `peer=` | Node hashes (comma-separated, up to 8). A rule takes one of the three |
| `region=name,unscoped` | Region scope of a flood |
| `chan=#name,...` | Group messages on stored channels |
| `chanhash=` | Group messages by channel hash |
| `srcname=name` | Sender name, on channels you can read |
| `sender=`, `text=` | Patterns on the sender and the text, on channels you can read |
| `case=any` or `case=exact` | Whether `srcname`, `sender` and `text` ignore capitals |
| `prob=1..100` | Apply the rule to this percentage of matches |
| `throttle=1..65535` | The rule acts only on matches beyond one per that many seconds |

`rssi=` is not in this build: a saved `rssi` rule is kept but never matches, and `filter add rssi=...` is
refused with `Err - rssi is not supported in this build`.

## Channels

The filter, the spam scorer and the flow guard can only read messages on channels you have stored.

- `filter chan add <name>` stores a channel (a `#hashtag` needs no key), `filter chan del <name>` removes it,
  `filter chan list` shows them. Up to 32.
- A rule that names an unstored `#channel` adds it for you.
- A NOC's rules on the built-in channels (Public, `#test` and so on) work without storing them. Your own rules
  and the scorer still need the channel stored.

## Advert limiter

`filter ratelimit advert <hours>` lets each node's advert through once in that many hours (0 is off).
`filter ratelimit` shows it; `filter ratelimit clear` forgets the history.

## Spam scorer (Dale's)

Off at the start. Try it this way: `filter spam shadow`, read `filter spam last` for a few days, then
`filter spam drop`.

| Command | What it does |
|---|---|
| `filter spam` | Status |
| `filter spam off\|shadow\|drop` | Set the mode |
| `filter spam threshold <1-100>` | Set the level at which a message is flagged |
| `filter spam default` | Take your settings back |
| `filter spam feed [on\|off]` | Let a trusted NOC set the mode or level you haven't |
| `filter spam last [model] [skip]` | Recent flagged messages (never their text) |
| `filter spam reset` | Zero the counters. The name memory is kept. |

**What you set always wins.** If you set a mode, even `off`, the NOC's setting changes nothing. A NOC's setting
lasts an hour and is never saved. Settings saved by an older build count as yours, so after an upgrade send
`filter spam default` if you want a NOC to set it.

## Flow guard

Looks at how much traffic one source or channel is using, with no keys needed. Modes: `filter flow off`,
`flag` (default), `hold`. Other commands: `filter flow top`, `thr`, `busy`, `allow`, `reset`. It starts as a
new node: no flags for 6 hours and no holds for 24. See [FLOW.md](./FLOW.md).

## Airtime control and request limits

Both are off. Each has a `shadow` mode that only counts.

| Command | What it does |
|---|---|
| `qos [shadow\|active\|off]`, `qos feat`, `qos reset` | Airtime control: show, set, features, reset |
| `req [shadow\|drop\|off]` | Request limits |
| `req threshold <0-100>`, `req budget <0-1000>` | Level, and requests per hour for one sender |
| `req last`, `req reset` | Recent decisions, reset |
| `monitor` | One line for the spam scorer, `req` and `qos` |

If the repeater is short of memory when you switch one on, it stays off and says `Err - not enough memory`.

## Mesh clock

`clock mesh on` sets the repeater's clock from the adverts it hears, for a node with no clock of its own. The
NOC receiver applies feed rules only while the clock is right. With a NOC, use `clock mesh mode trusted` and
pin keys with `clock mesh trusted add`. See [MESHCLOCK.md](./MESHCLOCK.md).

## Relay protection

No command. Airtime control, the flow guard and request limits can't delay or drop a fresh message signed by
a NOC you trust. Each kind gets a limited allowance (at most 46 in an hour), and past it the message is
ordinary traffic. Your own rules still apply to it.

## What this build does not have

These are in BBN Brew only: the forwarding pause (`filter pause`), dead-pair backoff, `rssi` rules,
`set tx` limits, damage-proof settings and the `settings` command. A pause setting copied from a BBN Brew
repeater is ignored. See the [release notes](./RELEASE_NOTES.md).
