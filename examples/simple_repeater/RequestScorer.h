// RequestScorer.h: behaviour-based scoring of flooded requests (REQ, ANON_REQ).
//
// Requests are encrypted, so like SpamScorer this only looks at how they are
// sent: the sender and target hashes, timing, hop count, and whether replies
// (RESPONSE / PATH) come back. A small MLP scores each flooded request 0..100
// for the abuse patterns the operator chose: retry loops nobody answers, fast
// pollers (same target every few minutes, around the clock), wide sweeps, and
// requests still flooded after a reply showed that a path exists. A one-off
// request, or an admin session (login, reply, a few requests), scores low.
//
// A per-sender budget sits beside the model: a token bucket per sender hash
// (REQ_BUDGET_PER_HOUR flooded requests an hour at QoS level 0, half at level
// 1, a quarter at level 2, never less than 1). Direct-routed requests are never scored or counted.
//
// State is fixed-size and RAM-only. Feature extraction is bit-exact with
// ml/req/reqref.py, which produced the training features. No mesh
// dependencies, so it tests natively.
#pragma once

#include <stddef.h>
#include <stdint.h>

#define REQ_RING          512        // flooded requests seen, 6 B each
#define REQ_REPLIES       256        // replies seen, 4 B each
#define REQ_TICK_S        4          // u16 ticks wrap every ~72 h
#define REQ_W_SHORT_S     600
#define REQ_W_HOUR_S      3600
#define REQ_W_LONG_S      (6UL * 3600UL)
#define REQ_GAP_CAP_S     (3UL * 3600UL)
#define REQ_DSTS_CAP      16
#define REQ_NUM_FEATURES  13

#define REQ_BUDGET_SLOTS     64
#ifndef REQ_BUDGET_PER_HOUR
  #define REQ_BUDGET_PER_HOUR 30     // about the 99th percentile of a sender's busiest hour (UK, 2026)
#endif
#define REQ_LAST_N        5

#define REQ_MODE_OFF      0
#define REQ_MODE_SHADOW   1          // score and count, never drop
#define REQ_MODE_DROP     2
#ifndef REQ_DEFAULT_MODE
  #define REQ_DEFAULT_MODE REQ_MODE_OFF
#endif

class RequestScorer {
  struct Req { uint16_t t; uint16_t src; uint8_t dst; uint8_t pad; };
  struct Reply { uint16_t t; uint16_t key; };   // requester byte << 8 | responder byte
  struct Budget { uint16_t src; float tokens; uint32_t t_last; };
  struct Flag { uint32_t t; uint8_t score, src, dst, hops; bool budget; };

  Req ring[REQ_RING];
  uint16_t head, used;
  Reply replies[REQ_REPLIES];
  uint16_t rhead, rused;
  Budget budget[REQ_BUDGET_SLOTS];
  Flag last[REQ_LAST_N];
  uint8_t last_head, last_used;

  uint8_t mode, threshold;
  uint16_t budget_per_hour;

  bool budgetTake(uint32_t now_s, uint16_t src, uint8_t level);

public:
  uint32_t scored, flagged, over_budget, dropped;

  RequestScorer();
  void reset();   // history and counters

  static uint16_t srcHash(const uint8_t* src, size_t len);

  // A reply heard: RESPONSE or PATH, dest = requester byte, src = responder byte.
  void reply(uint32_t now_s, uint8_t requester, uint8_t responder);
  // Features for one flooded request, then records it (call once per request).
  // src: 1 byte for REQ, the first 8 bytes of the sender key for ANON_REQ.
  void observe(uint32_t now_s, const uint8_t* src, size_t src_len, uint8_t dst, uint8_t hops,
               uint16_t plen, bool anon, float out[REQ_NUM_FEATURES]);
  // Observe and score; also charges the sender's budget. Returns true if the
  // request should be dropped (drop mode only); counters move in shadow too.
  bool check(uint32_t now_s, const uint8_t* src, size_t src_len, uint8_t dst, uint8_t hops,
             uint16_t plen, bool anon, uint8_t qos_level, uint8_t* score_out = NULL);
  static uint8_t scoreFeatures(const float raw[REQ_NUM_FEATURES]);

  uint8_t getMode() const { return mode; }
  void setMode(uint8_t m) { mode = m <= REQ_MODE_DROP ? m : REQ_MODE_OFF; }
  uint8_t getThreshold() const { return threshold; }
  void setThreshold(uint8_t t) { threshold = t > 100 ? 100 : t; }
  uint16_t getBudget() const { return budget_per_hour; }
  void setBudget(uint16_t b) { budget_per_hour = b; }   // 0 = no budget

  void formatStatus(char* out, size_t len) const;
  void formatBrief(char* out, size_t len) const;
  void formatLast(char* out, size_t len, uint32_t now_s) const;
};
