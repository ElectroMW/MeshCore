// RequestScorer.cpp: see RequestScorer.h. Feature code mirrors ml/req/reqref.py line for line.
#include "RequestScorer.h"
#include "RequestModel.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

RequestScorer::RequestScorer()
    : mode(REQ_DEFAULT_MODE <= REQ_MODE_DROP ? REQ_DEFAULT_MODE : REQ_MODE_OFF), threshold(90),
      budget_per_hour(REQ_BUDGET_PER_HOUR) {
  reset();
}

void RequestScorer::reset() {
  memset(ring, 0, sizeof(ring));
  head = used = 0;
  memset(replies, 0, sizeof(replies));
  rhead = rused = 0;
  memset(budget, 0, sizeof(budget));
  memset(last, 0, sizeof(last));
  last_head = last_used = 0;
  scored = flagged = over_budget = dropped = 0;
}

uint16_t RequestScorer::srcHash(const uint8_t* src, size_t len) {
  // FNV-1a 32-bit folded to 16 bits, as spamref.fnv1a16
  uint32_t h = 0x811C9DC5UL;
  for (size_t i = 0; i < len; i++) {
    h ^= src[i];
    h *= 0x01000193UL;
  }
  return (uint16_t)((h >> 16) ^ h);
}

static inline uint32_t ageS(uint16_t now_tick, uint16_t t) {
  return (uint32_t)(uint16_t)(now_tick - t) * REQ_TICK_S;
}

void RequestScorer::reply(uint32_t now_s, uint8_t requester, uint8_t responder) {
  if (mode == REQ_MODE_OFF) return;
  replies[rhead].t = (uint16_t)(now_s / REQ_TICK_S);
  replies[rhead].key = (uint16_t)((requester << 8) | responder);
  rhead = (rhead + 1) % REQ_REPLIES;
  if (rused < REQ_REPLIES) rused++;
}

void RequestScorer::observe(uint32_t now_s, const uint8_t* src, size_t src_len, uint8_t dst, uint8_t hops,
                            uint16_t plen, bool anon, float out[REQ_NUM_FEATURES]) {
  const uint16_t now_tick = (uint16_t)(now_s / REQ_TICK_S);
  const uint16_t sh = srcHash(src, src_len);
  uint32_t n1 = 0, n6 = 0, ns10 = 0, ns1 = 0;
  uint8_t hours = 0;
  uint8_t dsts[REQ_DSTS_CAP];
  int nd = 0;
  uint32_t gaps[2];
  int ng = 0;
  for (uint16_t k = 0; k < used; k++) {
    const Req& r = ring[(head + REQ_RING - 1 - k) % REQ_RING];
    const uint32_t age = ageS(now_tick, r.t);
    if (age > REQ_W_LONG_S) break;
    if (r.src != sh) continue;
    if (age <= REQ_W_SHORT_S) {
      ns10++;
      if (nd < REQ_DSTS_CAP) {
        bool seen = false;
        for (int j = 0; j < nd; j++) if (dsts[j] == r.dst) { seen = true; break; }
        if (!seen) dsts[nd++] = r.dst;
      }
    }
    if (age <= REQ_W_HOUR_S) ns1++;
    if (r.dst == dst) {
      n6++;
      const uint32_t slot = age / 3600;
      hours |= (uint8_t)(1 << (slot > 5 ? 5 : slot));
      if (age <= REQ_W_HOUR_S) n1++;
      if (ng < 2) gaps[ng++] = age;
    }
  }
  if (nd < REQ_DSTS_CAP) {
    bool seen = false;
    for (int j = 0; j < nd; j++) if (dsts[j] == dst) { seen = true; break; }
    if (!seen) dsts[nd++] = dst;
  }
  const uint32_t gap = ng ? (gaps[0] < REQ_GAP_CAP_S ? gaps[0] : REQ_GAP_CAP_S) : REQ_GAP_CAP_S;
  float reg = 1.0f;
  if (ng == 2) {
    const uint32_t g2 = gaps[1] - gaps[0];
    uint32_t m = gap > g2 ? gap : g2;
    if (m < 1) m = 1;
    reg = (float)(gap > g2 ? gap - g2 : g2 - gap) / (float)m;
  }
  const uint16_t key = (uint16_t)((src[0] << 8) | dst);
  uint32_t rep1 = 0, rage = REQ_W_LONG_S;
  for (uint16_t k = 0; k < rused; k++) {
    const Reply& r = replies[(rhead + REQ_REPLIES - 1 - k) % REQ_REPLIES];
    const uint32_t age = ageS(now_tick, r.t);
    if (age > REQ_W_LONG_S) break;
    if (r.key == key) {
      if (age <= REQ_W_HOUR_S) rep1++;
      if (age < rage) rage = age;
    }
  }
  int nh = 0;
  for (int b = 0; b < 6; b++) nh += (hours >> b) & 1;

  out[0] = (float)n1;   out[1] = (float)n6;   out[2] = (float)gap;  out[3] = reg;
  out[4] = (float)nh;   out[5] = (float)rep1; out[6] = (float)rage; out[7] = (float)ns10;
  out[8] = (float)nd;   out[9] = (float)ns1;  out[10] = (float)hops; out[11] = anon ? 1.0f : 0.0f;
  out[12] = (float)plen;

  Req& w = ring[head];
  w.t = now_tick;
  w.src = sh;
  w.dst = dst;
  w.pad = 0;
  head = (head + 1) % REQ_RING;
  if (used < REQ_RING) used++;
}

uint8_t RequestScorer::scoreFeatures(const float raw[REQ_NUM_FEATURES]) {
  float x[REQ_NUM_FEATURES];
  memcpy(x, raw, sizeof(x));
  for (size_t i = 0; i < sizeof(REQ_LOG_FEATURES); i++) x[REQ_LOG_FEATURES[i]] = log1pf(x[REQ_LOG_FEATURES[i]]);
  float z = REQ_B2;
  for (int h = 0; h < REQ_HIDDEN; h++) {
    float a = REQ_B1[h];
    for (int f = 0; f < REQ_NUM_FEATURES; f++) a += REQ_W1[h][f] * x[f];
    if (a > 0) z += REQ_W2[h] * a;
  }
  const float p = 1.0f / (1.0f + expf(-z));
  return (uint8_t)(p * 100.0f + 0.5f);
}

bool RequestScorer::budgetTake(uint32_t now_s, uint16_t src, uint8_t level) {
  if (budget_per_hour == 0) return true;
  const uint16_t cut = budget_per_hour >> (level > 2 ? 2 : level);
  const float cap = cut ? (float)cut : 1.0f;   // only a budget of 0 is special, and that means no limit
  int slot = -1, oldest = 0;
  for (int i = 0; i < REQ_BUDGET_SLOTS; i++) {
    if (budget[i].t_last != 0 && budget[i].src == src) { slot = i; break; }
    if (budget[i].t_last < budget[oldest].t_last) oldest = i;
  }
  Budget& b = budget[slot >= 0 ? slot : oldest];
  if (slot < 0) {
    b.src = src;
    b.tokens = cap;
  } else {
    b.tokens += (float)(now_s - (b.t_last - 1)) * cap / 3600.0f;
  }
  if (b.tokens > cap) b.tokens = cap;
  b.t_last = now_s + 1;   // 0 = empty slot
  if (b.tokens >= 1.0f) {
    b.tokens -= 1.0f;
    return true;
  }
  return false;
}

bool RequestScorer::check(uint32_t now_s, const uint8_t* src, size_t src_len, uint8_t dst, uint8_t hops,
                          uint16_t plen, bool anon, uint8_t qos_level, uint8_t* score_out) {
  if (mode == REQ_MODE_OFF || src_len == 0) return false;
  float f[REQ_NUM_FEATURES];
  observe(now_s, src, src_len, dst, hops, plen, anon, f);
  const uint8_t s = scoreFeatures(f);
  if (score_out) *score_out = s;
  scored++;
  const bool flag = s >= threshold;
  const bool over = !budgetTake(now_s, srcHash(src, src_len), qos_level);
  if (flag) flagged++;
  if (over) over_budget++;
  if (flag || over) {
    Flag& l = last[last_head];
    l.t = now_s; l.score = s; l.src = src[0]; l.dst = dst; l.hops = hops; l.budget = over;
    last_head = (last_head + 1) % REQ_LAST_N;
    if (last_used < REQ_LAST_N) last_used++;
  }
  if (mode == REQ_MODE_DROP && (flag || over)) {
    dropped++;
    return true;
  }
  return false;
}

void RequestScorer::formatStatus(char* out, size_t len) const {
  static const char* const names[] = { "off", "shadow", "drop" };
  snprintf(out, len, "req %s; threshold %u; budget %u/h; scored %lu; flagged %lu (%u%%); over budget %lu; dropped %lu",
           names[mode], threshold, budget_per_hour, (unsigned long)scored, (unsigned long)flagged,
           (unsigned)(scored ? flagged * 100UL / scored : 0), (unsigned long)over_budget, (unsigned long)dropped);
}

void RequestScorer::formatBrief(char* out, size_t len) const {
  static const char* const names[] = { "off", "shadow", "drop" };
  if (mode == REQ_MODE_OFF) {
    snprintf(out, len, "req off");
    return;
  }
  snprintf(out, len, "req %s %lu/%lu/%lu/%lu", names[mode], (unsigned long)scored, (unsigned long)flagged,
           (unsigned long)over_budget, (unsigned long)dropped);
}

void RequestScorer::formatLast(char* out, size_t len, uint32_t now_s) const {
  if (last_used == 0) {
    snprintf(out, len, "req last: none flagged");
    return;
  }
  size_t o = 0;
  out[0] = 0;
  for (uint8_t k = 0; k < last_used && o < len; k++) {
    const Flag& l = last[(last_head + REQ_LAST_N - 1 - k) % REQ_LAST_N];
    const uint32_t age = now_s - l.t;
    const int n = snprintf(out + o, len - o, "%s%lu%s %02x>%02x h%u s%u%s", k ? "; " : "",
                           (unsigned long)(age < 3600 ? age / 60 : age / 3600), age < 3600 ? "m" : "h",
                           l.src, l.dst, l.hops, l.score, l.budget ? " B" : "");
    if (n < 0) break;
    o += (size_t)n;
  }
}
