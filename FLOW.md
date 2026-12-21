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
the filter must be on for the guard to run.

---

## What it does

Every flood packet heard is counted against a **flow**:

| Flow | Key | Can be held |
|---|---|---|
| hub | first hop byte and channel hash (group packets that came through a repeater) | yes |
| channel | channel hash, whatever the first hop | no, flag only |
| type | first hop byte and packet type (adverts, requests and other non-group floods) | no, flag only |

A flow is keyed by where traffic enters the mesh, never by sender name, so
rotating names changes nothing. For each flow the guard keeps the bytes and
packets of the last hour and the flow's own average hour over about a week.

A flow is **flagged** when, over the last hour, all three hold:

- it carried at least 25% of all bytes this repeater heard,
- it carried at least 5 times its own usual hour,
- it sent at least 30 packets.

A hub flow reaches the **hold** tier at 25%, 10 times and 60 packets. The
defaults were chosen on nine months of real traffic; see
[Choosing thresholds](#choosing-thresholds).

## Modes

| Mode | Effect |
|---|---|
| `off` | nothing is counted |
| `flag` | default. Flows are flagged and counted, forwarding never changes |
| `hold` | as `flag`, and packets of a hub flow at the hold tier are not repeated |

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
  own and is compared with that, not with a fixed number.
- **Allowlisted flows.** `filter flow allow add hop=a7` exempts everything
  entering through first hop `a7`, `chanhash=11` everything on that channel,
  and both together only that pair. An allowlisted flow is never flagged or
  held. Up to 8 entries.
- **Filter rules.** A rule that says `action=forward` or `action=drop` has
  already decided; the guard only holds what the rules allowed by default.
- **After a restart.** No flags for 6 hours and no holds for 24 hours while
  the averages are rebuilt. The averages are not saved to flash.

## Reading the status

```
filter flow
flow flag; flags 3 (212 pkts); holds 1 (0 pkts); heard 22KB/h; flows 14/16; allow 1
```

`flags` and `holds` count how often a flow entered that tier since boot, with
the packets that arrived while it was there. In `flag` mode `holds` shows what
`hold` mode would have stopped and its packet count stays 0. Fleet tooling can
poll this one line. While warming up the line ends with
`; warming up 18h (no holds)`.

```
filter flow top
flow top 14: ch11 53% 1x 255/h h5 f1/22 46% 12x 180/h h6 HOLD 25m a7/adv 3% 1x 20/h h4 next=3
```

Flows are listed busiest first: name, share of heard bytes, ratio to its own
usual hour, packets in the last hour, hop count of its latest packet (`h6`),
then the tier and how long it has been in it. `f1/22` is first hop `f1` on channel hash
`22`, `ch11` is the whole channel, `a7/adv` is adverts through `a7`. ` ok`
marks an allowlisted flow. When the reply is full it ends with `next=N`; send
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
| `filter flow reset` | forget all flows and counters and warm up again |

## Choosing thresholds

The defaults come from replaying 283 days of packets heard by one busy
repeater (about 22 KB an hour, 7,300 packets a day) through this code.

- **Flag at 25% / 5x / 30:** about 69 flagged packets a day from fewer than
  one flag a day. Of the flagged group texts that could be read, 83% were
  floods (99% for hub flows). The ratio is the setting that matters: 3x halves
  the precision, 8x halves what is found.
- **Hold at 25% / 10x / 60:** about 11 packets a day from one hold every ten
  days, 99% floods among those that could be read.
- A 40% share for hold, a common first guess, only ever fired on channels that
  could not be read, so 25% was kept and the ratio does the separating.

On a quieter mesh the shares are reached sooner and the busy gate does more of
the work; lower `busy` if you want holds there, and watch `flag` mode first.

## Limits and good to know

- **Collateral.** A hold stops all far traffic of that hub and channel for as
  long as the flood lasts, genuine users behind that hub included. In the
  replay this happened on one day in nine months. Local delivery through other
  paths is not affected, and the flag clears within about an hour of the flood
  ending.
- **A forged first hop.** The first hop byte is not authenticated. Someone can
  flood with a real hub's byte and get that hub's far traffic held on this
  repeater. Allowlist hubs you depend on.
- **Small campaigns.** A few dozen messages on a quiet mesh never reach the
  thresholds. That is the spam scorer's job.
- **Memory.** 16 flows are tracked, about 550 bytes in all. A flow is tracked
  after 8 packets in an hour and cannot take a slot from a flagged flow or
  from one with more history than it has traffic.
- **Uptime clock.** Windows use uptime, so a wrong or stepped wall clock has
  no effect.
