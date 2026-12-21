// FlowGuard.h: outcome-based "mesh degradation" tier for the simple_repeater.
//
// The spam scorer judges how a decrypted message is being sent. FlowGuard never
// looks inside a packet: it judges traffic by what it does to the mesh. A flow
// that takes a large share of everything this repeater hears, far above that
// flow's own normal week, is degrading the mesh whatever it says and whoever
// claims to send it, so it also sees floods nobody has labelled, on channels
// the repeater cannot decrypt.
//
// A flow is keyed by where traffic enters the mesh, not by sender (names
// rotate; the first repeater on the path does not):
//   hub   first-hop byte + channel hash, flood group packets that arrived via
//         at least one repeater. Held as a flow, unless it is established.
//   chan  channel hash alone, every group packet. It shows a flood spread
//         over many (or forged) first hops: at the hold tier, and still over
//         a higher bar without its flagged hubs, it holds the far packets of
//         hubs that are not established, and no others.
//   type  first-hop byte + payload type, flood packets that are not group
//         traffic (adverts, requests, direct messages). Flag only.
//
// Per flow: messages and airtime bytes in a sliding hour (two clock-hour
// buckets), and the flow's own average hour over about a week, in bytes and
// in messages. Two tiers, each needing all three of: share of heard airtime,
// ratio to the flow's own week (for a hub flow in bytes or in messages, so a
// baseline bought with a few big packets does not cover many small ones),
// messages in the hour.
//   FLAG  reported to the operator, never changes forwarding.
//   HOLD  only in hold mode: far packets are not relayed while the mesh is busy.
//
// A flow is ESTABLISHED once it was busy but unflagged, at a modest share of
// the airtime, on FLOW_EST_DAYS separate days. An established hub flow is
// never held: its first-hop byte can be forged, and a flood that borrows the
// byte must not take the real hub's users off the air. It is still flagged.
//
// Protections, all enforced here:
//   - a zero-hop (local) packet is never held and never feeds a hub flow, so
//     no traffic from elsewhere can get a local user held;
//   - packets under FLOW_FAR_HOPS hops are never held (local priority), and
//     nothing is held unless the heard airtime is over the busy threshold;
//   - the ratio is to the flow's OWN week, so a hub that is always busy is
//     not flagged for being busy;
//   - an operator allowlist (first-hop byte and/or channel hash) is never
//     flagged or held;
//   - nothing is flagged until FLOW_WARMUP_FLAG_S of traffic has been learned
//     and nothing is held before FLOW_WARMUP_S: with no baseline every hub
//     looks new. Learned hours are saved with the baselines, so a restart
//     only waits FLOW_WARMUP_RESTART_S for the sliding hour to fill;
//   - a packet the caller marks FLOW_DATA (group data, likely telemetry) is
//     never held, and one marked FLOW_OPAQUE (a channel this repeater cannot
//     read) only when its flow is extreme: 8/5 of the hold share and twice
//     the hold messages. The filter knows both, this class is told;
//   - a flow is counted in a small sketch until it has FLOW_ADMIT packets in
//     the hour, and takes a slot in a full table only from a flow with less
//     history than it has traffic, never from a flagged one: spraying new
//     flows can neither hide a flood nor erase a busy hub's baseline.
// Known limit: the first-hop byte is written by whoever sends the packet. A
// flood that forges an established hub's byte is flagged but not held here;
// one that keeps a hub quietly busy for FLOW_EST_DAYS days first buys the same.
//
// Time is uptime seconds (32 bit). The configuration is saved on change
// (configEncode/configDecode) and the baselines when they changed, at most every FLOW_SAVE_S
// (stateEncode/stateDecode); the filter does the file I/O. No filesystem,
// crypto or Arduino dependency here.
#ifndef _FLOW_GUARD_H
#define _FLOW_GUARD_H

#include <stdint.h>
#include <stddef.h>

#ifndef FLOW_MAX
  #define FLOW_MAX 16                // tracked flows, 24 B each
#endif
#define FLOW_ALLOW_MAX      8
#define FLOW_ADMIT          8        // packets in the hour before a flow is tracked
#define FLOW_SKETCH         128      // counters per sketch row, two rows (a power of two)
#define FLOW_SLOT_S         3600     // bucket length; this one and part of the last make the sliding hour
#define FLOW_SETTLE_S       600      // how often a tier may drop
#define FLOW_WEEK_H         168      // own-baseline averaging window, hours
#define FLOW_BASE_FLOOR     80       // bytes/hour: a flow's week never counts as less than one message-hour
#define FLOW_LEARN_SLOW     4        // a flagged flow teaches its baseline this many times slower
#define FLOW_FAR_HOPS       2        // packets with fewer hops are local: never held
#ifndef FLOW_WARMUP_S
  #define FLOW_WARMUP_S     (24UL * 3600UL)   // no holds this long after a start
#endif
#ifndef FLOW_WARMUP_FLAG_S
  #define FLOW_WARMUP_FLAG_S (6UL * 3600UL)   // no flags this long after a start
#endif
#define FLOW_GAP_RESET_SLOTS 24      // nothing observed for a day: the history is stale, start again
#define FLOW_WARMUP_RESTART_S 3600   // after any start, restored baselines or not: the sliding hour must fill
#define FLOW_GROW_DIV       8        // past the warm-up an unflagged baseline grows by at most 1/8 of itself an hour
#define FLOW_SPREAD_SHARE   6        // a channel holds its newcomers at 6/5 of the hold share
#define FLOW_SPREAD_RATIO   2        // and twice the hold ratio
#define FLOW_OPAQUE_SHARE   8        // an unreadable channel is held at 8/5 of the hold share
#define FLOW_OPAQUE_MSGS    2        // and twice the hold messages
#define FLOW_EST_DAYS       3        // days with a normal busy hour before a flow is established (at most 3)
#define FLOW_EST_SHARE_DIV  8        // a normal hour is under 1/8 of the heard airtime, half the default flag share
#define FLOW_SAVE_S         (24UL * 3600UL)  // learned state is saved at most this often, and only when it changed
#define FLOW_SAVE_WARM_S    (6UL * 3600UL)   // ...but this often while still warming up, so restarts do not start it again
#define FLOW_STATE_MAX      (2 + 5 + 2 + 7 * FLOW_MAX)   // stateEncode() never needs more

// observe() flags
#define FLOW_MAY_HOLD   0x01         // nothing with priority (a filter rule, the fleet channel) decided this packet
#define FLOW_OPAQUE     0x02         // group packet on a channel this repeater cannot read
#define FLOW_DATA       0x04         // group data, not text: never held

#define FLOW_MODE_OFF   0
#define FLOW_MODE_FLAG  1            // flag only: forwarding is never changed
#define FLOW_MODE_HOLD  2
#ifndef FLOW_DEFAULT_MODE
  #define FLOW_DEFAULT_MODE FLOW_MODE_FLAG
#endif

#define FLOW_TIER_NONE  0
#define FLOW_TIER_FLAG  1
#define FLOW_TIER_HOLD  2

#define FLOW_KIND_HUB   0
#define FLOW_KIND_CHAN  1
#define FLOW_KIND_TYPE  2

// Default thresholds, tuned on a 283-day packet history from one vantage (see
// SPAM.md): share is of ALL heard airtime, every packet type.
#define FLOW_FLAG_SHARE  25
#define FLOW_FLAG_RATIO  5
#define FLOW_FLAG_MSGS   30
#define FLOW_HOLD_SHARE  25
#define FLOW_HOLD_RATIO  10
#define FLOW_HOLD_MSGS   60
#define FLOW_BUSY_KB     16          // heard KB in the hour before anything is held

#define FLOW_ALLOW_HOP   0x01        // allowlist entry names a first-hop byte
#define FLOW_ALLOW_CHAN  0x02        // allowlist entry names a channel hash

#define FLOW_CFG_MAX     64          // configEncode() never needs more

class FlowGuard {
public:
  struct Thresholds {
    uint8_t share;   // percent of heard airtime in the hour
    uint8_t ratio;   // times the flow's own average hour
    uint8_t msgs;    // messages in the hour
  };
  struct Allow { uint8_t flags, hop, chan; };

  FlowGuard();
  // Forget learned state and counters (configuration kept); warm-up starts again.
  void reset();

  // One packet this repeater received and would relay. `sel` is the channel
  // hash for group packets, the payload type otherwise. `air_bytes` is the
  // packet's length on air. `flags` are FLOW_MAY_HOLD, FLOW_OPAQUE, FLOW_DATA
  // (true and false still mean "may hold" and "may not"). Returns
  // FLOW_TIER_HOLD when this packet must not be relayed, FLOW_TIER_FLAG when
  // a flow it belongs to is flagged, else FLOW_TIER_NONE.
  uint8_t observe(uint32_t now_s, bool flood, bool group, uint8_t sel, uint8_t hops,
                  uint8_t first_hop, uint16_t air_bytes, uint8_t flags);
  // Roll the buckets with no packet: lets flags clear and baselines settle on a quiet mesh.
  void tick(uint32_t now_s) { if (mode != FLOW_MODE_OFF && started) advance(now_s); }

  uint8_t getMode() const { return mode; }
  void setMode(uint8_t m);
  const Thresholds& flagAt() const { return flag_thr; }
  const Thresholds& holdAt() const { return hold_thr; }
  // False (nothing changed) when a value is out of range or hold would be looser than flag.
  bool setThresholds(uint8_t tier, const Thresholds& t);
  uint8_t getBusyKb() const { return busy_kb; }
  void setBusyKb(uint8_t kb) { busy_kb = kb; dirty = true; }

  int allowCount() const { return n_allow; }
  const Allow& allowAt(int i) const { return allow[i]; }
  bool allowAdd(uint8_t flags, uint8_t hop, uint8_t chan);   // false: full, empty or already listed
  bool allowDel(int idx);
  bool isAllowed(uint8_t kind, uint16_t key) const;

  uint32_t flagEvents() const { return flag_events; }     // flows that entered a tier
  uint32_t holdEvents() const { return hold_events; }     // flows that reached the hold tier
  uint32_t flaggedPackets() const { return flagged_pkts; }
  uint32_t heldPackets() const { return held_pkts; }      // packets actually not relayed
  bool isWarming(uint32_t now_s) const { return warmLeftH(now_s) != 0; }
  bool isEstablished(uint8_t kind, uint16_t key) const;
  uint32_t heardHour(uint32_t now_s) const;               // bytes heard in the sliding hour
  int flowCount() const;
  // The stored tier of a flow, FLOW_TIER_NONE when it is not tracked (tests, replay).
  uint8_t tierOf(uint8_t kind, uint16_t key) const;
  uint16_t baselineOf(uint8_t kind, uint16_t key) const;

  // Replies, at most `len` bytes with the terminator.
  void formatStatus(char* out, size_t len, uint32_t now_s) const;
  // Busiest flows first, after `skip`: "<flow> <share>% <ratio>x <msgs>/h <tier>".
  void formatTop(char* out, size_t len, uint32_t now_s, int skip) const;
  // `filter flow ...` after the word "flow". Changes only RAM: a change sets
  // the dirty flag and the filter's loop saves it later.
  void command(char* args, char* reply, uint32_t now_s);

  // Configuration as append-only fields: 'F' 'G', then {id, length, bytes}.
  // A reader skips ids it does not know and keeps its default for ids that
  // are absent, so a field can be added without a version or a migration.
  size_t configEncode(uint8_t* out, size_t cap) const;
  bool configDecode(const uint8_t* in, size_t len);   // false: not a flow config (nothing changed)
  static bool configValid(const uint8_t* in, size_t len);
  bool takeDirty() { const bool d = dirty; dirty = false; return d; }

  // Learned state, same field format: the hours learned and each flow's key,
  // kind, established days and baselines, FLOW_STATE_MAX bytes at most. The
  // caller saves it when stateDue() and reports the result. Flash wears: it
  // is due at most once in FLOW_SAVE_S (FLOW_SAVE_WARM_S while warming up),
  // and only when a restart would miss something (stateMark() moved). After a
  // failed save, whatever asked for it, the next try waits 2, 4, then 8 times
  // FLOW_SAVE_WARM_S. stateDecode() replaces all learned state and is for a
  // fresh start, before the first packet.
  size_t stateEncode(uint8_t* out, size_t cap) const;
  bool stateDecode(const uint8_t* in, size_t len);    // false: not a saved state (nothing changed)
  bool stateDue(uint32_t now_s) const;
  void stateSaved(uint32_t now_s, bool ok) {
    saved_s = now_s;
    if (ok) { save_fails = 0; save_now = false; saved_mark = stateMark(); } else if (save_fails < 3) save_fails++;
  }

private:
  struct Flow {
    uint32_t air_cur, air_prev;   // bytes in this and the previous bucket
    uint16_t key;                 // hub: first hop << 8 | channel; chan: channel; type: first hop << 8 | payload type
    uint16_t base;                // own average bytes/hour over about a week (saturating)
    uint16_t nbase;               // own average messages/hour, in eighths (saturating)
    uint16_t n_cur, n_prev;       // messages in this and the previous bucket (saturating)
    uint16_t since;               // uptime minutes (low 16 bits) when the tier was entered
    uint8_t state;                // bit 7 used, bits 5..6 established days, bit 4 normal busy hour today, bits 2..3 tier, bits 0..1 kind
    uint8_t hops;                 // hop count of the latest packet
  };
  Flow flows[FLOW_MAX];
  // Packets this hour by flows that have no slot yet: two rows of saturating
  // counters, the smaller of a flow's two is its count.
  uint8_t sketch[2][FLOW_SKETCH];
  Allow allow[FLOW_ALLOW_MAX];
  uint32_t tot_cur, tot_prev;     // all heard bytes, same buckets
  uint32_t slot;                  // current bucket: uptime / FLOW_SLOT_S
  uint32_t settled;               // uptime / FLOW_SETTLE_S at the last tier review
  uint32_t start_s;               // uptime of the first packet since the last reset
  uint32_t saved_s;               // uptime of the last attempt to save the learned state
  uint16_t age_h;                 // hours learned, restarts included (saturating)
  uint8_t day_h;                  // hours into the current learning day
  uint16_t saved_mark;            // stateMark() of what is on flash
  uint8_t save_fails;             // failed saves in a row, at most 3
  bool save_now;                  // a reset: the saved state is stale
  uint32_t flag_events, hold_events, flagged_pkts, held_pkts;
  Thresholds flag_thr, hold_thr;
  uint8_t busy_kb;
  uint8_t mode;
  uint8_t n_allow;
  bool started;
  bool dirty;

  static bool used(const Flow& f) { return (f.state & 0x80) != 0; }
  static uint8_t kindOf(const Flow& f) { return f.state & 0x03; }
  static uint8_t tierIn(const Flow& f) { return (f.state >> 2) & 0x03; }
  static void setTier(Flow& f, uint8_t t) { f.state = (uint8_t)((f.state & ~0x0C) | (t << 2)); }
  static bool est(const Flow& f) { return (f.state & 0x60) == (FLOW_EST_DAYS << 5); }
  uint32_t warmLeftH(uint32_t now_s) const;
  uint16_t stateMark() const;
  void clearFlows();
  void defaults();
  void advance(uint32_t now_s);
  void rotate();
  Flow* find(uint8_t kind, uint16_t key);
  const Flow* find(uint8_t kind, uint16_t key) const;
  Flow* claim(uint8_t kind, uint16_t key, uint32_t worth);
  uint8_t countUntracked(uint8_t kind, uint16_t key);
  // Called from several places and kept out of line: inlined copies cost flash.
  __attribute__((noinline)) uint32_t hourOf(uint32_t cur, uint32_t prev, uint32_t now_s) const;
  __attribute__((noinline)) bool meets(const Flow& f, uint32_t now_s, uint32_t share, uint32_t ratio, uint32_t msgs) const;
  bool meetsHold(const Flow& f, uint32_t now_s, bool opaque) const;
  __attribute__((noinline)) uint8_t judge(const Flow& f, uint32_t now_s) const;
  uint8_t touch(uint8_t kind, uint16_t key, uint8_t hops, uint16_t air, uint32_t now_s, const Flow*& flow);
  void describe(const Flow& f, char* out, size_t len) const;
};

#endif
