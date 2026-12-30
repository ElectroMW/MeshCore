# Repeater Flow Guard: User Guide

The flow guard watches what traffic does to the mesh, not what it says. It
tells the operator when one source is using an unusual share of the airtime
this repeater hears, and in `hold` mode it stops repeating that source's far
traffic while the mesh is busy. It needs no channel keys, so it also covers
channels the repeater cannot read.

It sits beside the [spam scorer](./SPAM.md), which judges how a single message
is sent. The scorer catches a campaign from its first messages; the flow guard
catches volume that the scorer cannot read or does not recognise. It is part
of the [packet filter](./FILTER.md): commands live under `filter flow`, and
the guard has its own switch: `filter off` turns off rules only, and the guard
goes on flagging or holding as `filter flow` is set. Send `filter flow off` to stop it.

---

## What it does

Every flood packet heard is counted against a **flow**:

| Flow | Key | Can be held |
|---|---|---|
| hub | first hop byte and channel hash (group packets that came through a repeater) | yes, unless it is established |
| channel | channel hash, whatever the first hop | holds only hubs that are not established, at a higher bar |
| type | first hop byte and packet type (adverts, requests and other non-group floods) | no, flag only |

A flow is keyed by where traffic enters the mesh, never by sender name, so
rotating names changes nothing. For each flow the guard keeps the bytes and
packets of the last hour and the flow's own average hour over about a week,
in bytes and in packets.

A flow is **flagged** when, over the last hour, all three hold:

- it carried at least 25% of all bytes this repeater heard,
- it carried at least 5 times its own usual hour (a hub flow: in bytes or in
  packets, whichever is more),
- it sent at least 30 packets.

A hub flow reaches the **hold** tier at 25%, 10 times and 60 packets. The
defaults were chosen on nine months of real traffic; see
[Choosing thresholds](#choosing-thresholds).

### Established hubs

A hub flow is **established** once it has been busy but unflagged (8 or more
packets in an hour, under an eighth of the airtime) on three separate days.
An established hub is flagged like any other but **never held**: the first hop
byte is not authenticated, and a flood that borrows a real hub's byte must not
take that hub's users off the air. `filter flow top` marks it with `*`.

### Floods spread over many first hops

A flood that claims a different first hop for every packet has no hub flow to
hold. Its channel flow sees it. When a channel reaches 30% of the airtime and
20 times its own usual hour (6/5 of the hold share, twice the hold ratio),
counted without its flagged hubs, the far packets of every hub on that channel
that is not established are held. Established hubs keep working.

### Channels the repeater cannot read

A channel this repeater has no key for may be telemetry or a private group it
knows nothing about, so it is treated with more care:

- it is flagged at the usual thresholds,
- it is held only when extreme: 40% of the airtime and 120 packets an hour
  (8/5 of the hold share, twice the hold packets),
- group data packets (not text) are never held, readable or not.

## Modes

| Mode | Effect |
|---|---|
| `off` | nothing is counted |
| `flag` | default. Flows are flagged and counted, forwarding never changes |
| `hold` | as `flag`, and far packets of a flow at the hold tier are not repeated |

The guard never holds by default. Run `flag` for a while, read `filter flow`
and `filter flow top`, and switch to `hold` once the flags match what you
would have stopped by hand.

## Who is protected

- **Local traffic.** A packet heard directly or after one hop is never held,
  and one heard directly never counts towards a hub flow. Your own neighbours
  keep working during a flood through their repeater.
- **A quiet mesh.** Nothing is held unless this repeater heard at least the
  busy threshold (16 KB in the last hour by default). Far traffic gives way
  only when there is something to give way to.
- **Busy regulars.** A hub that is busy every day has a high average of its
  own and is compared with that, not with a fixed number. Once established it
  is never held at all.
- **NOC messages.** A fresh, signed part from a NOC you trust is never held, up to
  a limit: see [docs/noc_receiver.md](./docs/noc_receiver.md#relays-of-noc-parts).
- **Allowlisted flows.** `filter flow allow add hop=a7` exempts everything
  entering through first hop `a7`, `chanhash=11` everything on that channel,
  and both together only that pair. An allowlisted flow is never flagged or
  held. Up to 8 entries.
- **Filter rules.** A rule that says `action=forward` or `action=drop` has
  already decided; the guard only holds what the rules allowed by default.
- **A new node.** No flags until 6 hours of traffic have been learned and no
  holds before 24 hours.
- **Text the scorer read.** A group text the [spam scorer](./SPAM.md) scored
  and did not flag is never held by the guard, whatever the volume: a crowd of
  visitors talking through one new hub looks like a flood by volume alone. It
  still counts towards the flow and its flag. Text the scorer flags, packets
  nobody here can read, and everything while the scorer is off are the guard's
  to hold as before.
- **After a restart.** The averages, the established hubs and the hours
  learned are saved (`/flow_base`, about 120 bytes, one file with no backup
  copy): every 6 hours during the first day, so a restart does not lose the
  warm-up, then at most once a day and only when an established hub or a
  busy channel's average has changed, with a refresh once a week. That is
  about one write every two days on a real mesh; every write erases flash
  pages, and a remote node's flash has to last years. A restart reads them back and only waits one hour for
  the last-hour counters to fill. If the file is missing or damaged the node
  starts as new. A save that fails is tried again after 12, 24, then every 48
  hours, and that includes the save `filter flow reset` asks for. The node cannot tell how long it was switched off: after months in a
  drawer, send `filter flow reset`.

## Reading the status

```
filter flow
flow flag; flags 3 (212 pkts); holds 1 (0 pkts); heard 22KB/h; flows 14/16; allow 1
```

`flags` and `holds` count how often a flow entered that tier since boot, with
the packets that arrived while it was there. In `flag` mode `holds` shows what
`hold` mode would have stopped and its packet count stays 0. A flood through
one new hub counts two holds, the hub flow and its channel. The packet count
under `holds` is what the flow guard itself stopped: packets the spam scorer
had already held are shown to the flow guard for counting only and are not in
it (on the reference history the guard alone would have held 2216 packets,
1522 of which the scorer held first, so the status showed 694). While warming up the line ends with
`; warming up 18h (no holds)`.

```
filter flow top
flow top 14: ch11 53% 1x 300/h h5 f1/22 46% 12x 180/h h6 HOLD 25m 21/e4* 4% 1x 11/h h9 a7/adv 3% 1x 20/h h4 next=4
```

Flows are listed busiest first: name, share of heard bytes, ratio to its own
usual hour, packets in the last hour, hop count of its latest packet (`h6`),
then the tier and how long it has been in it. `f1/22` is first hop `f1` on channel hash
`22`, `ch11` is the whole channel, `a7/adv` is adverts through `a7`. `*` marks
an established hub, ` ok` an allowlisted flow. For a hub flow the ratio is the
larger of bytes and packets. When the reply is full it ends with `next=N`; send
`filter flow top N` for the rest.

## Command reference

All commands work over serial and remote admin. Changes are written to flash
a few seconds later by the main loop, never by the command itself.

| Command | Effect |
|---|---|
| `filter flow` | status line |
| `filter flow off` \| `flag` \| `hold` | set the mode |
| `filter flow top [skip]` | busiest flows |
| `filter flow thr` | show thresholds |
| `filter flow thr flag 25 5 30` | flag at 25% share, 5 times usual, 30 packets an hour |
| `filter flow thr hold 25 10 60` | the same for the hold tier (never looser than flag) |
| `filter flow busy 16` | KB heard in the hour before anything is held; 0 turns the gate off |
| `filter flow allow` | list the allowlist |
| `filter flow allow add hop=a7 chanhash=11` | add an entry (either part or both) |
| `filter flow allow del 0` | delete an entry by index |
| `filter flow reset` | forget all flows, counters and saved averages and warm up again |

## Choosing thresholds

The defaults come from replaying 283 days of packets heard by one busy
repeater (about 22 KB an hour, 7,300 packets a day) through this code.

- **Flag at 25% / 5x / 30:** about 69 flagged packets a day from fewer than
  one flag a day. Of the flagged group texts that could be read, 83% were
  floods (99% for hub flows). The ratio is the setting that matters: 3x halves
  the precision, 8x halves what is found.
- **Hold at 25% / 10x / 60:** about 8 packets a day, 99.5% floods among those
  that could be read. About one in six is held by a channel flow (a flood
  spread over several hubs); at the plain hold thresholds that would have
  held ordinary chat too, which is why a channel needs 30% and 20 times.
- A 40% share for hold, a common first guess, only ever fired on channels that
  could not be read, so 25% was kept and the ratio does the separating.

On a quieter mesh the shares are reached sooner and the busy gate does more of
the work; lower `busy` if you want holds there, and watch `flag` mode first.

## Limits and good to know

- **Collateral.** A hold stops all far traffic of a hub that is not
  established for as long as the flood lasts, genuine users behind it
  included; a channel hold does the same for every hub on the channel that is
  not established. In the replay this happened on one day in nine months.
  Local delivery through other paths is not affected, and the flag clears
  within about an hour of the flood ending.
- **A forged first hop.** The first hop byte is not authenticated. A flood
  that uses an established hub's byte is flagged but not held: the guard
  cannot tell it from the hub's own users, and it protects them. Such a flood
  is left to the spam scorer and to you.
- **A patient sender.** A hub kept quietly busy for three days is established
  and is then never held, whoever runs it. Likewise a flood under 20 times a
  channel's usual hour, spread over many first hops, is flagged but not held.
- **A bought baseline.** An unflagged hour teaches a hub's average at most an
  eighth of the airtime, and past the warm-up an average grows by at most an
  eighth of itself an hour, so a week spent just under the flag does not make
  a later flood look normal.
- **Next to the repeater.** A sender one hop away is never held (local
  priority), only flagged.
- **Small campaigns.** A few dozen messages on a quiet mesh never reach the
  thresholds. That is the spam scorer's job.
- **Memory.** 16 flows are tracked, about 720 bytes of RAM in all. A flow is
  tracked after 8 packets in an hour and cannot take a slot from a flagged
  flow or from one with more history than it has traffic.
- **Uptime clock.** Windows use uptime, so a wrong or stepped wall clock has
  no effect.

## Credits

The flow guard is Dale Ruane's.
