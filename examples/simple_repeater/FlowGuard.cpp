// FlowGuard.cpp: see FlowGuard.h.
#include "FlowGuard.h"
#include "CliUtil.h"

// config field ids (append only: never reuse or renumber)
#define FLOW_FLD_MODE   1   // 1 byte
#define FLOW_FLD_FLAG   2   // share, ratio, msgs
#define FLOW_FLD_HOLD   3   // share, ratio, msgs
#define FLOW_FLD_BUSY   4   // 1 byte, KB heard in the hour
#define FLOW_FLD_ALLOW  5   // 3 bytes per entry: flags, hop, chan
// learned state fields (their own file, same format)
#define FLOW_FLD_AGE    16  // hours learned (2 bytes), hours into the learning day
#define FLOW_FLD_BASE   17  // 7 bytes per flow: key, kind and established days, bytes/hour, messages/hour in eighths
#define FLOW_KEEP_BITS  0x73   // the part of Flow::state that is saved: kind, established days, today's bit

FlowGuard::FlowGuard() {
  defaults();
  dirty = save_now = false;
  save_fails = 0;
  saved_s = 0;
  saved_mark = 0;
  flag_events = hold_events = flagged_pkts = held_pkts = 0;
  clearFlows();
}

void FlowGuard::defaults() {
  mode = FLOW_DEFAULT_MODE;
  flag_thr = { FLOW_FLAG_SHARE, FLOW_FLAG_RATIO, FLOW_FLAG_MSGS };
  hold_thr = { FLOW_HOLD_SHARE, FLOW_HOLD_RATIO, FLOW_HOLD_MSGS };
  busy_kb = FLOW_BUSY_KB;
  n_allow = 0;
  memset(allow, 0, sizeof(allow));
}

void FlowGuard::clearFlows() {
  memset(flows, 0, sizeof(flows));
  memset(sketch, 0, sizeof(sketch));
  tot_cur = tot_prev = 0;
  slot = 0;
  start_s = 0;
  settled = 0;
  age_h = 0;
  day_h = 0;
  started = false;
}

void FlowGuard::reset() {
  clearFlows();
  flag_events = hold_events = flagged_pkts = held_pkts = 0;
  save_now = true;   // or a restart would bring the old baselines back
}

void FlowGuard::setMode(uint8_t m) {
  if (m > FLOW_MODE_HOLD) m = FLOW_MODE_OFF;
  if (m == mode) return;
  // Nothing is observed while off, so what was learned before is stale.
  if (mode == FLOW_MODE_OFF) clearFlows();
  mode = m;
  dirty = true;
}

bool FlowGuard::setThresholds(uint8_t tier, const Thresholds& t) {
  if (t.share < 1 || t.share > 100 || t.ratio < 1 || t.msgs < 1) return false;
  const Thresholds& f = tier == FLOW_TIER_HOLD ? flag_thr : t;
  const Thresholds& h = tier == FLOW_TIER_HOLD ? t : hold_thr;
  if (h.share < f.share || h.ratio < f.ratio || h.msgs < f.msgs) return false;   // hold is never looser than flag
  if (tier == FLOW_TIER_HOLD) hold_thr = t;
  else if (tier == FLOW_TIER_FLAG) flag_thr = t;
  else return false;
  dirty = true;
  return true;
}

// ---------------------------------------------------------------- allowlist

bool FlowGuard::allowAdd(uint8_t flags, uint8_t hop, uint8_t chan) {
  flags &= FLOW_ALLOW_HOP | FLOW_ALLOW_CHAN;
  if (flags == 0 || n_allow >= FLOW_ALLOW_MAX) return false;
  if (!(flags & FLOW_ALLOW_HOP)) hop = 0;
  if (!(flags & FLOW_ALLOW_CHAN)) chan = 0;
  for (int i = 0; i < n_allow; i++) {
    if (allow[i].flags == flags && allow[i].hop == hop && allow[i].chan == chan) return false;
  }
  allow[n_allow++] = { flags, hop, chan };
  dirty = true;
  return true;
}

bool FlowGuard::allowDel(int idx) {
  if (idx < 0 || idx >= n_allow) return false;
  for (int i = idx; i + 1 < n_allow; i++) allow[i] = allow[i + 1];
  n_allow--;
  dirty = true;
  return true;
}

// An entry protects a flow when everything the entry names matches and the
// flow has that part: a hop-only entry covers the hub's flows on every channel
// and its non-group traffic; a channel-only entry covers the channel whatever
// the hub; an entry naming both covers exactly one hub flow.
bool FlowGuard::isAllowed(uint8_t kind, uint16_t key) const {
  const uint8_t hop = (uint8_t)(key >> 8), low = (uint8_t)key;
  for (int i = 0; i < n_allow; i++) {
    const Allow& a = allow[i];
    if (a.flags & FLOW_ALLOW_HOP) {
      if (kind == FLOW_KIND_CHAN || a.hop != hop) continue;
    }
    if (a.flags & FLOW_ALLOW_CHAN) {
      if (kind == FLOW_KIND_TYPE || a.chan != low) continue;
    }
    return true;
  }
  return false;
}

// ---------------------------------------------------------------- clock and buckets

// Sliding hour from two clock-hour buckets: all of the current one, plus the
// share of the previous one that is still inside the last 60 minutes.
uint32_t FlowGuard::hourOf(uint32_t cur, uint32_t prev, uint32_t now_s) const {
  const uint32_t into = now_s - slot * FLOW_SLOT_S;
  if (into >= FLOW_SLOT_S) return cur;
  const uint32_t left = FLOW_SLOT_S - into;   // split so 32 bits are enough for any byte count
  return cur + prev / FLOW_SLOT_S * left + prev % FLOW_SLOT_S * left / FLOW_SLOT_S;
}

uint32_t FlowGuard::heardHour(uint32_t now_s) const {
  return started ? hourOf(tot_cur, tot_prev, now_s) : 0;
}

// One hour of teaching for a baseline: towards `cur` by 1/div of the distance.
// Past the warm-up it may grow by at most 1/FLOW_GROW_DIV of itself an hour,
// so no burst of traffic that stays under the flag makes itself normal.
static uint16_t flowLearn(uint16_t base, uint32_t cur, uint32_t div, bool capped) {
  if (cur > 0xFFFF) cur = 0xFFFF;
  int32_t step = ((int32_t)cur - (int32_t)base) / (int32_t)div;
  if (step == 0 && cur != base) step = cur > base ? 1 : -1;   // always converge, never stick
  const int32_t most = 1 + base / FLOW_GROW_DIV;
  if (capped && step > most) step = most;
  return (uint16_t)(base + step);                             // stays between the two u16 values
}

// Close the current hour, which is what a baseline learns from: an average
// over the hours learned so far, then over about a week. A flagged flow
// teaches its baseline slowly, so a flood does not become "normal" within the
// day. An unflagged hour with real traffic at a modest share of the airtime
// (under 1/FLOW_EST_SHARE_DIV) is a normal busy hour; FLOW_EST_DAYS days
// with one establish the flow.
void FlowGuard::rotate() {
  uint32_t hours = age_h + 1u;
  if (hours > FLOW_WEEK_H) hours = FLOW_WEEK_H;
  const bool capped = age_h >= FLOW_WARMUP_S / 3600;
  for (int i = 0; i < FLOW_MAX; i++) {
    Flow& f = flows[i];
    if (!used(f)) continue;
    const bool quiet = tierIn(f) == FLOW_TIER_NONE;
    const uint32_t div = quiet ? hours : hours * FLOW_LEARN_SLOW;
    // An unflagged hour teaches a hub's baseline at most a modest share of
    // the airtime, messages in proportion: staying under the flag (with too
    // few messages, say) cannot make a large share of the mesh its normal.
    uint32_t air = f.air_cur, n8 = f.n_cur * 8u;
    const uint32_t modest = tot_cur / FLOW_EST_SHARE_DIV;
    if (air < modest) {
      if (quiet && f.n_cur >= FLOW_ADMIT) f.state |= 0x10;
    } else if (quiet && kindOf(f) == FLOW_KIND_HUB && air != 0) {   // a silent hour has no share
      n8 = n8 * (modest * 256 / air) / 256;
      air = modest;
    }
    f.base = flowLearn(f.base, air, div, capped && quiet);
    f.nbase = flowLearn(f.nbase, n8, div, capped && quiet);
    if (day_h == 23 && (f.state & 0x10)) {
      f.state &= ~0x10;
      if (!est(f)) f.state += 0x20;
    }
    f.air_prev = f.air_cur; f.air_cur = 0;
    f.n_prev = f.n_cur; f.n_cur = 0;
    if (f.air_prev == 0 && f.base == 0) f.state = 0;   // nothing left to remember
  }
  tot_prev = tot_cur; tot_cur = 0;
  memset(sketch, 0, sizeof(sketch));
  slot++;
  if (age_h < 0xFFFF) age_h++;
  if (++day_h >= 24) day_h = 0;
}

void FlowGuard::advance(uint32_t now_s) {
  const uint32_t s = now_s / FLOW_SLOT_S;
  // The first packet after a start, a clock that jumped, or a day of silence
  // (which also makes what was learned stale).
  if (!started || s < slot || s - slot > FLOW_GAP_RESET_SLOTS) {
    if (started) clearFlows();
    started = true; slot = s; start_s = saved_s = now_s; settled = now_s / FLOW_SETTLE_S;
    return;
  }
  while (slot < s) rotate();
  // Tiers only ever drop here, every FLOW_SETTLE_S, so a flow at the edge of
  // a threshold is one flag, not one per packet.
  if (now_s / FLOW_SETTLE_S == settled) return;
  settled = now_s / FLOW_SETTLE_S;
  const uint16_t now_min = (uint16_t)(now_s / 60);
  for (int i = 0; i < FLOW_MAX; i++) {
    Flow& f = flows[i];
    if (!used(f) || tierIn(f) == FLOW_TIER_NONE) continue;
    const uint8_t t = judge(f, now_s);
    if (t < tierIn(f)) setTier(f, t);
    if ((uint16_t)(now_min - f.since) > 60000) f.since = (uint16_t)(now_min - 60000);   // pin, do not wrap
  }
}

// ---------------------------------------------------------------- flow table

const FlowGuard::Flow* FlowGuard::find(uint8_t kind, uint16_t key) const {
  for (int i = 0; i < FLOW_MAX; i++) {
    const Flow& f = flows[i];
    if (used(f) && f.key == key && kindOf(f) == kind) return &f;
  }
  return NULL;
}

FlowGuard::Flow* FlowGuard::find(uint8_t kind, uint16_t key) {
  return const_cast<Flow*>(static_cast<const FlowGuard*>(this)->find(kind, key));
}

// A slot for a new flow that has sent `worth` bytes this hour: a free one,
// else the unflagged flow with the least history, if that is less than
// `worth`. The baseline counts double, so a hub that is busy every day keeps
// its slot overnight. A flow that cannot have a slot yet stays in the sketch.
FlowGuard::Flow* FlowGuard::claim(uint8_t kind, uint16_t key, uint32_t worth) {
  Flow* best = NULL;
  uint32_t best_v = worth;
  for (int i = 0; i < FLOW_MAX; i++) {
    Flow& f = flows[i];
    if (!used(f)) { best = &f; break; }
    if (tierIn(f) != FLOW_TIER_NONE) continue;
    const uint32_t v = f.air_cur + f.air_prev + 2u * f.base;
    if (v < best_v) { best_v = v; best = &f; }
  }
  if (best == NULL) return NULL;
  memset(best, 0, sizeof(*best));
  best->key = key;
  best->state = (uint8_t)(0x80 | kind);
  return best;
}

// Count one packet of a flow that has no slot and return its count this hour.
// Only the smaller of its two counters is raised, so the count can be too
// high only by other untracked (small) flows sharing both.
uint8_t FlowGuard::countUntracked(uint8_t kind, uint16_t key) {
  const uint32_t h = ((uint32_t)kind << 16 | key) * 2654435761u;
  uint8_t& a = sketch[0][(h >> 24) % FLOW_SKETCH];
  uint8_t& b = sketch[1][(h >> 12) % FLOW_SKETCH];
  const uint8_t low = a < b ? a : b;
  if (low == 0xFF) return low;
  if (a == low) a++;
  if (b == low) b++;
  return (uint8_t)(low + 1);
}

int FlowGuard::flowCount() const {
  int n = 0;
  for (int i = 0; i < FLOW_MAX; i++) if (used(flows[i])) n++;
  return n;
}

uint8_t FlowGuard::tierOf(uint8_t kind, uint16_t key) const {
  const Flow* f = find(kind, key);
  return f ? tierIn(*f) : FLOW_TIER_NONE;
}

uint16_t FlowGuard::baselineOf(uint8_t kind, uint16_t key) const {
  const Flow* f = find(kind, key);
  return f ? f->base : 0;
}

bool FlowGuard::isEstablished(uint8_t kind, uint16_t key) const {
  const Flow* f = find(kind, key);
  return f && est(*f);
}

// Whole hours until holds are possible: the learning that is still missing,
// or the hour after a start in which the sliding window fills.
uint32_t FlowGuard::warmLeftH(uint32_t now_s) const {
  if (age_h < FLOW_WARMUP_S / 3600) return FLOW_WARMUP_S / 3600 - age_h;
  return !started || now_s - start_s < FLOW_WARMUP_RESTART_S ? 1 : 0;
}

// ---------------------------------------------------------------- tiers

// Share of heard airtime, ratio to the flow's own week, messages in the hour.
// Each baseline has a floor of one message-hour. A hub flow meets the ratio
// in bytes or in messages, so a baseline bought with a few big packets does
// not cover many small ones; a channel is judged in bytes alone, because a
// burst of short messages on a channel is what lively chat looks like.
bool FlowGuard::meets(const Flow& f, uint32_t now_s, uint32_t share, uint32_t ratio, uint32_t msgs) const {
  const uint32_t n = hourOf(f.n_cur, f.n_prev, now_s);
  if (n < msgs) return false;
  const uint32_t air = hourOf(f.air_cur, f.air_prev, now_s);
  if ((uint64_t)air * 100 < (uint64_t)share * hourOf(tot_cur, tot_prev, now_s)) return false;
  if (air >= ratio * (f.base < FLOW_BASE_FLOOR ? FLOW_BASE_FLOOR : f.base)) return true;
  return kindOf(f) == FLOW_KIND_HUB && n * 8 >= ratio * (f.nbase < 8 ? 8u : f.nbase);
}

// The hold tier's bar for this flow. A channel flow holds every newcomer on
// the channel, so it needs more than a hub flow; a packet on a channel this
// repeater cannot read is held only by an extreme flow.
bool FlowGuard::meetsHold(const Flow& f, uint32_t now_s, bool opaque) const {
  uint32_t share = hold_thr.share, ratio = hold_thr.ratio, msgs = hold_thr.msgs;
  if (kindOf(f) == FLOW_KIND_CHAN) {
    share = share * FLOW_SPREAD_SHARE / 5;
    ratio *= FLOW_SPREAD_RATIO;
  }
  if (opaque) {
    share = hold_thr.share * FLOW_OPAQUE_SHARE / 5;
    msgs *= FLOW_OPAQUE_MSGS;
  }
  return meets(f, now_s, share, ratio, msgs);
}

// The tier a flow is in right now. HOLD means "would hold in hold mode":
// after the warm-up, with the mesh busy; a hub flow unless it is established,
// or a channel flow (which then holds only hubs that are not established).
uint8_t FlowGuard::judge(const Flow& f, uint32_t now_s) const {
  if (now_s - start_s < FLOW_WARMUP_RESTART_S || age_h < FLOW_WARMUP_FLAG_S / 3600) return FLOW_TIER_NONE;
  if (isAllowed(kindOf(f), f.key)) return FLOW_TIER_NONE;
  if (!meets(f, now_s, flag_thr.share, flag_thr.ratio, flag_thr.msgs)) return FLOW_TIER_NONE;
  if (kindOf(f) != FLOW_KIND_TYPE && !(kindOf(f) == FLOW_KIND_HUB && est(f)) && age_h >= FLOW_WARMUP_S / 3600
      && hourOf(tot_cur, tot_prev, now_s) >= (uint32_t)busy_kb * 1024u
      && meetsHold(f, now_s, false)) return FLOW_TIER_HOLD;
  return FLOW_TIER_FLAG;
}

uint8_t FlowGuard::touch(uint8_t kind, uint16_t key, uint8_t hops, uint16_t air, uint32_t now_s, const Flow*& flow) {
  Flow* f = find(kind, key);
  if (f == NULL) {
    // One-packet flows come and go by the hundred. A flow earns a slot with
    // FLOW_ADMIT packets in the hour, and starts with what the sketch counted.
    const uint8_t seen = countUntracked(kind, key);
    if (seen < FLOW_ADMIT || (f = claim(kind, key, (uint32_t)seen * air)) == NULL) return FLOW_TIER_NONE;
    f->n_cur = (uint16_t)(seen - 1);
    f->air_cur = (uint32_t)(seen - 1) * air;
  }
  flow = f;
  f->air_cur += air;
  if (f->n_cur < 0xFFFF) f->n_cur++;
  f->hops = hops;
  const uint8_t t = judge(*f, now_s);
  const uint8_t was = tierIn(*f);
  if (t > was) {
    if (was == FLOW_TIER_NONE) { flag_events++; f->since = (uint16_t)(now_s / 60); }
    if (t == FLOW_TIER_HOLD) hold_events++;
    setTier(*f, t);
  }
  return t;
}

uint8_t FlowGuard::observe(uint32_t now_s, bool flood, bool group, uint8_t sel, uint8_t hops,
                           uint8_t first_hop, uint16_t air_bytes, uint8_t flags) {
  if (mode == FLOW_MODE_OFF) return FLOW_TIER_NONE;
  advance(now_s);
  tot_cur += air_bytes;
  const bool via_hub = flood && hops > 0;
  uint8_t hub = FLOW_TIER_NONE, other = FLOW_TIER_NONE;
  const Flow *hf = NULL, *of = NULL;
  if (group) {
    other = touch(FLOW_KIND_CHAN, sel, hops, air_bytes, now_s, of);
    // A zero-hop packet has no first hop: it never feeds, and is never judged by, a hub flow.
    if (via_hub) hub = touch(FLOW_KIND_HUB, (uint16_t)(first_hop << 8 | sel), hops, air_bytes, now_s, hf);
  } else if (via_hub) {
    other = touch(FLOW_KIND_TYPE, (uint16_t)(first_hop << 8 | (sel & 0x0F)), hops, air_bytes, now_s, of);
  }
  if (hub == FLOW_TIER_NONE && other == FLOW_TIER_NONE) return FLOW_TIER_NONE;
  flagged_pkts++;
  if (mode == FLOW_MODE_HOLD && (flags & (FLOW_MAY_HOLD | FLOW_DATA)) == FLOW_MAY_HOLD && via_hub && hops >= FLOW_FAR_HOPS) {
    // Held by its own hub flow, or by its channel when this is not an
    // established or allowlisted hub. The channel is then judged again
    // without its flagged hubs: those are flows of their own, each held or
    // protected on its own account, and what is left has to be a flood by
    // itself.
    Flow rest;
    const Flow* by = NULL;
    if (hub == FLOW_TIER_HOLD) {
      by = hf;
    } else if (other == FLOW_TIER_HOLD && !(hf && est(*hf)) && !isAllowed(FLOW_KIND_HUB, (uint16_t)(first_hop << 8 | sel))) {
      rest = *of;
      for (int i = 0; i < FLOW_MAX; i++) {
        const Flow& f = flows[i];
        if (!used(f) || kindOf(f) != FLOW_KIND_HUB || tierIn(f) == FLOW_TIER_NONE || (uint8_t)f.key != sel) continue;
        rest.air_cur -= f.air_cur < rest.air_cur ? f.air_cur : rest.air_cur;
        rest.air_prev -= f.air_prev < rest.air_prev ? f.air_prev : rest.air_prev;
        rest.n_cur -= f.n_cur < rest.n_cur ? f.n_cur : rest.n_cur;
        rest.n_prev -= f.n_prev < rest.n_prev ? f.n_prev : rest.n_prev;
      }
      by = &rest;
    }
    if (by != NULL && meetsHold(*by, now_s, (flags & FLOW_OPAQUE) != 0)) {
      held_pkts++;
      return FLOW_TIER_HOLD;
    }
  }
  return FLOW_TIER_FLAG;
}

// ---------------------------------------------------------------- replies

static const char* const FLOW_MODE_NAMES[] = { "off", "flag", "hold" };
// payload types 0..11 by name, three letters each
static const char FLOW_TYPE_NAMES[] = "reqrsptxtackadvgrpdatanopthtrcmulctl";

void FlowGuard::describe(const Flow& f, char* out, size_t len) const {
  const uint8_t hi = (uint8_t)(f.key >> 8), lo = (uint8_t)f.key;
  if (kindOf(f) == FLOW_KIND_CHAN) snprintf(out, len, "ch%02x", lo);
  else if (kindOf(f) == FLOW_KIND_HUB) snprintf(out, len, "%02x/%02x%s", hi, lo, est(f) ? "*" : "");
  else if (lo < 12) snprintf(out, len, "%02x/%.3s", hi, FLOW_TYPE_NAMES + 3 * lo);
  else snprintf(out, len, "%02x/t%u", hi, lo);
}

void FlowGuard::formatStatus(char* out, size_t len, uint32_t now_s) const {
  CliBuf buf(out, len);
  buf.add("flow %s; flags %lu (%lu pkts); holds %lu (%lu pkts); heard %luKB/h; flows %d/%d; allow %d",
          FLOW_MODE_NAMES[mode], (unsigned long)flag_events, (unsigned long)flagged_pkts,
          (unsigned long)hold_events, (unsigned long)held_pkts,
          (unsigned long)(heardHour(now_s) / 1024), flowCount(), FLOW_MAX, (int)n_allow);
  if (mode != FLOW_MODE_OFF && isWarming(now_s)) {
    buf.add("; warming up %luh (no holds)", (unsigned long)warmLeftH(now_s));
  }
}

void FlowGuard::formatTop(char* out, size_t len, uint32_t now_s, int skip) const {
  CliBuf buf(out, len);
  if (mode == FLOW_MODE_OFF || !started) { buf.add("flow top: none"); return; }
  // Busiest first without sorting the table: each pass takes the largest hour
  // below the last one shown (ties broken by slot order).
  const uint32_t total = hourOf(tot_cur, tot_prev, now_s);
  uint32_t last_air = 0xFFFFFFFFu;
  int last_idx = -1, shown = 0, rank = 0;
  const int n = flowCount();
  buf.add("flow top %d:", n);
  for (;;) {
    int best = -1;
    uint32_t best_air = 0;
    for (int i = 0; i < FLOW_MAX; i++) {
      if (!used(flows[i])) continue;
      const uint32_t a = hourOf(flows[i].air_cur, flows[i].air_prev, now_s);
      if (a > last_air || (a == last_air && i <= last_idx)) continue;
      if (best < 0 || a > best_air) { best = i; best_air = a; }
    }
    if (best < 0) break;
    last_air = best_air; last_idx = best;
    if (rank++ < skip) continue;
    const Flow& f = flows[best];
    char name[10], item[48];
    describe(f, name, sizeof(name));
    const uint32_t base = f.base < FLOW_BASE_FLOOR ? FLOW_BASE_FLOOR : f.base;
    const uint32_t msgs = hourOf(f.n_cur, f.n_prev, now_s);
    uint32_t ratio = best_air / base;
    // a hub flow is judged on the larger of its two ratios (see meets())
    if (kindOf(f) == FLOW_KIND_HUB && msgs * 8 / (f.nbase < 8 ? 8u : f.nbase) > ratio) ratio = msgs * 8 / (f.nbase < 8 ? 8u : f.nbase);
    if (ratio > 999) ratio = 999;
    int w = snprintf(item, sizeof(item), " %s %lu%% %lux %lu/h h%u", name,
                     (unsigned long)(total ? (uint64_t)best_air * 100 / total : 0), (unsigned long)ratio,
                     (unsigned long)msgs, (unsigned)f.hops);
    if (isAllowed(kindOf(f), f.key)) {
      snprintf(item + w, sizeof(item) - w, " ok");
    } else if (tierIn(f) != FLOW_TIER_NONE) {
      snprintf(item + w, sizeof(item) - w, " %s %um", tierIn(f) == FLOW_TIER_HOLD ? "HOLD" : "FLAG",
               (unsigned)(uint16_t)((uint16_t)(now_s / 60) - f.since));
    }
    // whole entries only: one that does not fit is named by next=
    if (buf.remain() < (int)strlen(item) + 10) { buf.add(" next=%d", rank - 1); return; }
    buf.addStr(item);
    shown++;
  }
  if (shown == 0) buf.add(" none");
}

// ---------------------------------------------------------------- CLI

#define FLOW_USAGE "Err - usage: flow [off|flag|hold|top [<skip>]|thr [flag|hold <share%> <ratio> <msgs/h>]|busy <KB/h>|allow [add|del]|reset]"
#define FLOW_ALLOW_USAGE "Err - usage: flow allow [add [hop=<xx>] [chanhash=<xx>]|del <idx>]"

static bool flowHexByte(const char* s, uint8_t* out) {
  if (s == NULL || strlen(s) != 2) return false;
  const int hi = hexNibble(s[0]), lo = hexNibble(s[1]);
  if (hi < 0 || lo < 0) return false;
  *out = (uint8_t)(hi << 4 | lo);
  return true;
}

void FlowGuard::command(char* p, char* reply, uint32_t now_s) {
  char* sub = nextToken(&p);
  if (sub == NULL) {
    formatStatus(reply, CLI_REPLY_MAX, now_s);
  } else if (strcmp(sub, "top") == 0) {
    long skip = 0;
    const char* tok = nextToken(&p);
    if (tok != NULL && !parseIntRange(tok, 0, FLOW_MAX - 1, &skip)) { strcpy(reply, FLOW_USAGE); return; }
    if (!cliNoExtra(p, reply, FLOW_USAGE)) return;
    formatTop(reply, CLI_REPLY_MAX, now_s, (int)skip);
  } else if (strcmp(sub, "thr") == 0) {
    const char* which = nextToken(&p);
    if (which == NULL) {
      snprintf(reply, CLI_REPLY_MAX, "flag %u%% %ux %u/h; hold %u%% %ux %u/h; busy %uKB/h",
               flag_thr.share, flag_thr.ratio, flag_thr.msgs, hold_thr.share, hold_thr.ratio, hold_thr.msgs, busy_kb);
      return;
    }
    const uint8_t tier = strcmp(which, "flag") == 0 ? FLOW_TIER_FLAG : strcmp(which, "hold") == 0 ? FLOW_TIER_HOLD : FLOW_TIER_NONE;
    long share, ratio, msgs;
    if (tier == FLOW_TIER_NONE || !parseIntRange(nextToken(&p), 1, 100, &share)
        || !parseIntRange(nextToken(&p), 1, 255, &ratio) || !parseIntRange(nextToken(&p), 1, 255, &msgs)) {
      strcpy(reply, "Err - usage: flow thr flag|hold <share 1-100> <ratio 1-255> <msgs/h 1-255>");
    } else if (!cliNoExtra(p, reply, FLOW_USAGE)) {
      return;
    } else if (!setThresholds(tier, { (uint8_t)share, (uint8_t)ratio, (uint8_t)msgs })) {
      strcpy(reply, "Err - hold must not be looser than flag");
    } else {
      snprintf(reply, CLI_REPLY_MAX, "OK - flow %s at %ld%% %ldx %ld/h", which, share, ratio, msgs);
    }
  } else if (strcmp(sub, "busy") == 0) {
    long kb;
    if (!parseIntRange(nextToken(&p), 0, 255, &kb)) {
      strcpy(reply, "Err - busy must be 0..255 (KB heard per hour)");
    } else if (cliNoExtra(p, reply, FLOW_USAGE)) {
      setBusyKb((uint8_t)kb);
      snprintf(reply, CLI_REPLY_MAX, "OK - flow busy %ldKB/h", kb);
    }
  } else if (strcmp(sub, "allow") == 0) {
    const char* act = nextToken(&p);
    if (act == NULL) {
      CliBuf buf(reply, CLI_REPLY_MAX);
      buf.add("allow %d/%d:", (int)n_allow, FLOW_ALLOW_MAX);
      for (int i = 0; i < n_allow; i++) {
        buf.add(" %d:", i);
        if (allow[i].flags & FLOW_ALLOW_HOP) buf.add("hop=%02x", allow[i].hop);
        if (allow[i].flags == (FLOW_ALLOW_HOP | FLOW_ALLOW_CHAN)) buf.add(",");
        if (allow[i].flags & FLOW_ALLOW_CHAN) buf.add("chanhash=%02x", allow[i].chan);
      }
    } else if (strcmp(act, "add") == 0) {
      uint8_t flags = 0, hop = 0, chan = 0;
      for (const char* tok = nextToken(&p); tok != NULL; tok = nextToken(&p)) {
        if (strncmp(tok, "hop=", 4) == 0 && !(flags & FLOW_ALLOW_HOP) && flowHexByte(tok + 4, &hop)) flags |= FLOW_ALLOW_HOP;
        else if (strncmp(tok, "chanhash=", 9) == 0 && !(flags & FLOW_ALLOW_CHAN) && flowHexByte(tok + 9, &chan)) flags |= FLOW_ALLOW_CHAN;
        else { strcpy(reply, FLOW_ALLOW_USAGE); return; }
      }
      if (flags == 0) strcpy(reply, FLOW_ALLOW_USAGE);
      else if (n_allow >= FLOW_ALLOW_MAX) strcpy(reply, "Err - allowlist full");
      else if (!allowAdd(flags, hop, chan)) strcpy(reply, "Err - already allowed");
      else snprintf(reply, CLI_REPLY_MAX, "OK - flow allow %d added", n_allow - 1);
    } else if (strcmp(act, "del") == 0) {
      long idx;
      if (!parseIntRange(nextToken(&p), 0, FLOW_ALLOW_MAX - 1, &idx) || idx >= n_allow) {
        strcpy(reply, "Err - no such allow entry");
      } else if (cliNoExtra(p, reply, FLOW_ALLOW_USAGE)) {
        allowDel((int)idx);
        snprintf(reply, CLI_REPLY_MAX, "OK - flow allow %ld deleted", idx);
      }
    } else {
      strcpy(reply, FLOW_ALLOW_USAGE);
    }
  } else if (strcmp(sub, "reset") == 0) {
    if (!cliNoExtra(p, reply, FLOW_USAGE)) return;
    reset();
    strcpy(reply, "OK - flow reset (warming up)");
  } else {
    int m = -1;
    for (int i = 0; i <= FLOW_MODE_HOLD; i++) if (strcmp(sub, FLOW_MODE_NAMES[i]) == 0) m = i;
    if (m < 0) {
      strcpy(reply, FLOW_USAGE);
    } else if (cliNoExtra(p, reply, FLOW_USAGE)) {
      setMode((uint8_t)m);
      snprintf(reply, CLI_REPLY_MAX, "OK - flow %s", FLOW_MODE_NAMES[m]);
    }
  }
}

// ---------------------------------------------------------------- configuration

size_t FlowGuard::configEncode(uint8_t* out, size_t cap) const {
  const size_t need = 2 + 3 + 5 + 5 + 3 + 2 + 3 * (size_t)n_allow;
  if (cap < need) return 0;
  size_t i = 0;
  out[i++] = 'F'; out[i++] = 'G';
  out[i++] = FLOW_FLD_MODE; out[i++] = 1; out[i++] = mode;
  out[i++] = FLOW_FLD_FLAG; out[i++] = 3; out[i++] = flag_thr.share; out[i++] = flag_thr.ratio; out[i++] = flag_thr.msgs;
  out[i++] = FLOW_FLD_HOLD; out[i++] = 3; out[i++] = hold_thr.share; out[i++] = hold_thr.ratio; out[i++] = hold_thr.msgs;
  out[i++] = FLOW_FLD_BUSY; out[i++] = 1; out[i++] = busy_kb;
  out[i++] = FLOW_FLD_ALLOW; out[i++] = (uint8_t)(3 * n_allow);
  for (int k = 0; k < n_allow; k++) { out[i++] = allow[k].flags; out[i++] = allow[k].hop; out[i++] = allow[k].chan; }
  return i;
}

// Well formed: the magic, then whole fields to the last byte.
bool FlowGuard::configValid(const uint8_t* in, size_t len) {
  if (len < 2 || in[0] != 'F' || in[1] != 'G') return false;
  size_t i = 2;
  while (i < len) {
    if (i + 2 > len || i + 2 + in[i + 1] > len) return false;
    i += 2 + in[i + 1];
  }
  return true;
}

// Start from the defaults, then apply every field this firmware knows. A field
// with a value it cannot use is skipped, so one bad field costs one setting.
bool FlowGuard::configDecode(const uint8_t* in, size_t len) {
  if (!configValid(in, len)) return false;
  const uint8_t old_mode = mode;
  defaults();
  Thresholds ft = flag_thr, ht = hold_thr;
  for (size_t i = 2; i < len; i += 2 + in[i + 1]) {
    const uint8_t id = in[i], n = in[i + 1];
    const uint8_t* v = in + i + 2;
    if (id == FLOW_FLD_MODE && n >= 1 && v[0] <= FLOW_MODE_HOLD) mode = v[0];
    else if (id == FLOW_FLD_FLAG && n >= 3) ft = { v[0], v[1], v[2] };
    else if (id == FLOW_FLD_HOLD && n >= 3) ht = { v[0], v[1], v[2] };
    else if (id == FLOW_FLD_BUSY && n >= 1) busy_kb = v[0];
    else if (id == FLOW_FLD_ALLOW) {
      for (uint8_t k = 0; k + 3 <= n; k += 3) allowAdd(v[k], v[k + 1], v[k + 2]);
    }
  }
  // Thresholds are taken as a pair or not at all: hold is never looser than flag.
  const Thresholds df = flag_thr, dh = hold_thr;
  hold_thr = { 100, 255, 255 };
  if (!setThresholds(FLOW_TIER_FLAG, ft) || !setThresholds(FLOW_TIER_HOLD, ht)) { flag_thr = df; hold_thr = dh; }
  if (old_mode == FLOW_MODE_OFF && mode != FLOW_MODE_OFF) clearFlows();
  dirty = false;
  return true;
}

// ---------------------------------------------------------------- learned state

size_t FlowGuard::stateEncode(uint8_t* out, size_t cap) const {
  if (cap < FLOW_STATE_MAX) return 0;
  size_t i = 0;
  out[i++] = 'F'; out[i++] = 'G';
  out[i++] = FLOW_FLD_AGE; out[i++] = 3; out[i++] = (uint8_t)age_h; out[i++] = (uint8_t)(age_h >> 8); out[i++] = day_h;
  out[i++] = FLOW_FLD_BASE;
  uint8_t& n = out[i++];
  n = 0;
  for (int k = 0; k < FLOW_MAX; k++) {
    const Flow& f = flows[k];
    if (!used(f)) continue;
    out[i++] = (uint8_t)f.key; out[i++] = (uint8_t)(f.key >> 8); out[i++] = f.state & FLOW_KEEP_BITS;
    out[i++] = (uint8_t)f.base; out[i++] = (uint8_t)(f.base >> 8);
    out[i++] = (uint8_t)f.nbase; out[i++] = (uint8_t)(f.nbase >> 8);
    n += 7;
  }
  return i;
}

// A digest of what a restart must not lose: the warm-up stage, which hubs are
// established, and each channel with a real baseline, to a factor of four.
// The rest (hubs that come and go from the table by the day) is saved along
// with it. A sum, so the slot a flow sits in does not matter.
uint16_t FlowGuard::stateMark() const {
  uint32_t sum = (age_h < FLOW_WARMUP_S / 3600 ? age_h / (FLOW_SAVE_WARM_S / 3600) : 4u) << 16;
  for (int i = 0; i < FLOW_MAX; i++) {
    const Flow& f = flows[i];
    if (!used(f) || !(est(f) || (kindOf(f) == FLOW_KIND_CHAN && f.base >= 16 * FLOW_BASE_FLOOR))) continue;
    sum += ((uint32_t)f.key << 8 | (f.state & 0x03) << 4 | (__builtin_clz(f.base | 1u) & 14) >> 1) * 2654435761u;
  }
  return (uint16_t)(sum >> 16);
}

bool FlowGuard::stateDue(uint32_t now_s) const {
  const uint32_t waited = now_s - saved_s;
  if (save_fails) return waited >= (FLOW_SAVE_WARM_S << save_fails);   // a reset's save too: never at loop speed
  if (save_now) return true;
  if (!started || mode == FLOW_MODE_OFF) return false;
  if (waited < (age_h < FLOW_WARMUP_S / 3600 ? FLOW_SAVE_WARM_S : FLOW_SAVE_S)) return false;
  return stateMark() != saved_mark || waited >= 7 * FLOW_SAVE_S;
}

bool FlowGuard::stateDecode(const uint8_t* in, size_t len) {
  if (!configValid(in, len)) return false;
  clearFlows();
  for (size_t i = 2; i < len; i += 2 + in[i + 1]) {
    const uint8_t id = in[i], n = in[i + 1];
    const uint8_t* v = in + i + 2;
    if (id == FLOW_FLD_AGE && n >= 3) {
      age_h = (uint16_t)(v[0] | v[1] << 8);
      day_h = v[2] % 24;
    } else if (id == FLOW_FLD_BASE) {
      for (uint8_t k = 0; k + 7 <= n && k < 7 * FLOW_MAX; k += 7) {
        Flow& f = flows[k / 7];
        f.key = (uint16_t)(v[k] | v[k + 1] << 8);
        f.state = (uint8_t)(0x80 | (v[k + 2] & FLOW_KEEP_BITS));
        f.base = (uint16_t)(v[k + 3] | v[k + 4] << 8);
        f.nbase = (uint16_t)(v[k + 5] | v[k + 6] << 8);
      }
    }
  }
  saved_mark = stateMark();
  return true;
}
