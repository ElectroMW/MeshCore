# Packet filter (NOC schema 01, Minimal): short guide

Schema 01 is standard MeshCore with jhuebert's packet filter and the NOC receiver, and nothing else added.
This guide covers what the filter does in this build. jhuebert's own repeater-filter documentation describes
the rule conditions in full. Each line below is backed by a test or a line of code, named in brackets.

## What it does

- The filter is **on from the start, with no rules**, so it drops nothing until you add some.
- You manage it from the repeater's command line, over USB or as an admin over the mesh. `filter` on its own
  shows the status.
- **Rules** are checked in order. A rule can drop a packet, or (with a let-through) forward it and stop later
  rules from dropping it. Conditions on one rule are all required.
- **Channels:** `filter chan add <name>` stores a channel so the filter can read its messages; `filter chan del`
  removes it; `filter chan list` shows them.
- **The spam scorer (SpamGuard-lite) is off by default.** `filter spam shadow` counts without dropping,
  `filter spam drop` drops, `filter spam off` stops it, `filter spam threshold <n>` sets the level, and
  `filter spam` shows the state, including `warming up` and `warmed up`. [SPAM_DEFAULT_MODE 0 in SpamScorer.h]
- **The advert limiter** is off until you set it: `filter ratelimit advert <hours>`; `filter ratelimit clear`
  forgets the history.

## Commands

| Command | What it does |
|---|---|
| `filter` | Status |
| `filter on` / `filter off` | Turn the **rules** on or off: yours and the feed's (NOC) together. The spam scorer and the advert limiter keep their own settings. |
| `filter enable all` | Turn every rule and the filter back on |
| `filter add`, `insert`, `replace`, `del`, `move`, `clear` | Change the rule list. `clear` keeps the channels. |
| `filter list`, `filter get <n>` | Show rules |
| `filter enable <n>` / `filter disable <n>` | Turn one rule on or off |
| `filter chan add`, `del`, `list` | Channels |
| `filter ratelimit advert <hours>`, `filter ratelimit clear`, `filter ratelimit` | The advert limiter |
| `filter spam [off\|shadow\|drop\|threshold <n>\|reset]` | The spam scorer |
| `filter stats`, `filter stats reset` | Counters |

## `filter off` changed (jhuebert's change #71)

`filter off` now turns off filter **rules** only: yours and the feed's (NOC). The spam scorer and the advert
limiter keep running on their own settings. To switch everything off, also run `filter spam off` and
`filter ratelimit advert 0`. While the rules are off, your forward rules don't protect anyone from the spam
scorer. [test_noc_targeting: NocTargeting.FilterOffStopsTheOwnersAndTheFeedsRulesButNotTheScorer;
test_rule_source: RuleSourceTest.FilterOffMeansSourceRulesDoNotRun]

## What this build does not have

These are in BBN Brew only, not here: the forwarding pause (`filter pause`), mesh clock sync (`clock mesh`),
dead-pair backoff and `rssi` rules. A saved `rssi` rule is kept and never matches; `filter add rssi=...`
is refused. Feed rules for a channel you haven't added do nothing until you add it; see the
[NOC receiver guide](./docs/noc_receiver.md) and the [release notes](./RELEASE_NOTES.md#what-changed-from-v110).
