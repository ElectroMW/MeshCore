// QosShadow.h: airtime controller for flood relays: shadow (observe only) or active.
//
// Two parts, both from the meshcore-qos simulation study:
//  - a learned relay policy: just before a queued flood relay goes out, 11
//    things the repeater knows (copies heard, their SNR, wait, its neighbour
//    count, how busy the channel is...) give the odds that this relay is the
//    first copy anyone gets. Low odds = redundant. Only consulted when busy.
//  - an escalation ladder on the repeater's own busy fraction (decoded rx + tx
//    airtime over 2 minutes), with hysteresis:
//      level 1 (busy >= 30% for 1 min): automated requests, flood adverts and
//                far traffic (12+ hops) would wait longer
//      level 2 (busy >= 45% for 5 min): flood adverts from 3+ hops and requests
//                from 10+ hops would be dropped
//      down one level after busy < 25% for 5 min
//    Local human traffic is never delayed or dropped at any level.
//
// Shadow mode never changes what is sent: it counts what it would have done.
// Active mode does it, through three hooks the repeater calls: forwardDrop()
// when deciding to forward (level 2 drops), delayMult() for the relay delay
// (level 1 waits), and onRelay() just before a relay is sent (policy cancel).
// At level 0 and below the policy's busy gate, active behaves as stock.
// State is fixed-size and RAM-only. No mesh dependencies, so it tests natively.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include "QosModel.h"

#define QOS_MODE_OFF    0
#define QOS_MODE_SHADOW 1
#define QOS_MODE_ACTIVE 2
#ifndef QOS_DEFAULT_MODE
  #define QOS_DEFAULT_MODE QOS_MODE_OFF
#endif

#define QOS_COPIES       48       // flood copies table (recent floods)
#define QOS_BUCKETS      12       // busy window: 12 x 10 s
#define QOS_BUCKET_MS    10000
#define QOS_COPY_TTL_MS  60000    // forget a flood after this long
#define QOS_NBR_WINDOW_S 1800     // neighbour = a relay heard directly in the last 30 min

// Ladder and policy settings (soft ladder, as simulated in "ctlsoft")
#define QOS_BUSY1        0.30f
#define QOS_BUSY2        0.45f
#define QOS_BUSY_DOWN    0.25f
#define QOS_HOLD1_MS     60000
#define QOS_HOLD2_MS     300000
#define QOS_DOWN_MS      300000
#define QOS_POLICY_BUSY  0.45f    // the learned policy acts only at or above this
#define QOS_FAR_HOPS     12
#define QOS_ADVERT_DROP_HOPS 3
#define QOS_REQ_DROP_HOPS    10
#define QOS_DELAY_MULT       4      // level 1: relay delay multiplier for the classes that give way

enum QosClass : uint8_t { QOS_CLASS_HUMAN = 0, QOS_CLASS_REQUEST = 1, QOS_CLASS_ADVERT = 2 };

class QosShadow {
  struct Copies {
    uint32_t key;        // first 4 bytes of the packet hash; 0 = empty
    uint32_t t_first;    // ms
    float snr_first, snr_max, snr_min, snr_sum;
    uint8_t n, hops_first, closer;
  };
  Copies copies[QOS_COPIES];
  uint8_t copies_head;

  uint32_t bucket_ms[QOS_BUCKETS];
  uint16_t relay_seen[256];   // per 1-byte relay hash: (uptime s & 0xFFFF) + 1 when last heard; 0 = never
  uint32_t t_sweep;           // last stale-entry sweep (keeps the 16-bit stamps from wrapping into matches)
  uint32_t bucket_epoch[QOS_BUCKETS];

  uint8_t mode, level;
  bool hi1_set, hi2_set, low_set, tick_set;
  uint32_t t_hi1, t_hi2, t_low, t_tick;

  Copies* find(uint32_t key, uint32_t now_ms);
  void addAir(uint32_t now_ms, uint32_t air_ms);

public:
  // counters since reset
  uint32_t level_ms[3];
  uint32_t relays, nofeat;
  uint32_t would_cancel, would_cancel_any;     // gated on busy / if always on
  uint32_t would_delay, drop_advert, drop_request;   // in active mode these were done, not just counted
  uint32_t tx_air_ms, saved_air_ms;            // all tx / tx the actions would have saved
  float feat_sum[QOS_NUM_FEATURES];            // for feature averages (calibration check)

  QosShadow();
  void reset();   // counters and history

  uint8_t getMode() const { return mode; }
  void setMode(uint8_t m) { mode = m <= QOS_MODE_ACTIVE ? m : QOS_MODE_OFF; }
  uint8_t getLevel() const { return level; }

  // Every decoded packet (before dedup), and every transmit.
  // last_hop: first byte of the last path hash (the repeater we heard it from),
  // valid when flood and hops > 0.
  void onRx(uint32_t now_ms, uint32_t key, bool flood, uint8_t hops, uint8_t last_hop, float snr, uint32_t air_ms);
  void onTx(uint32_t now_ms, uint32_t air_ms);
  // Level 2: should this flood (someone else's, about to be forwarded) be
  // dropped? Counts in shadow and active; returns true only when active.
  bool forwardDrop(uint32_t now_ms, QosClass cls, uint8_t hops_before, uint32_t air_ms);
  // Level 1: relay delay multiplier for this flood. Counts in shadow and
  // active; returns QOS_DELAY_MULT only when active, else 1.
  uint8_t delayMult(uint32_t now_ms, QosClass cls, uint8_t hops_before);
  // A flood relay of someone else's packet is about to go out. hops_before is
  // the path length it arrived with. Returns true if the policy cancels it:
  // only in active mode, and only at or above QOS_POLICY_BUSY.
  bool onRelay(uint32_t now_ms, uint32_t key, uint8_t hops_before, QosClass cls, uint16_t len,
               uint32_t air_ms);
  // Distinct repeaters heard relaying directly in the last 30 min: the on-device
  // stand-in for the simulator's radio-neighbour count (the model's "degree").
  uint8_t degree(uint32_t now_ms) const;
  void tick(uint32_t now_ms);   // ladder state; call often (cheap)

  float busy(uint32_t now_ms) const;
  static float logit(const float x[QOS_NUM_FEATURES]);

  void formatStatus(char* out, size_t len, uint32_t now_ms) const;
  void formatFeatures(char* out, size_t len) const;
  // One short segment for the combined `monitor` line.
  void formatBrief(char* out, size_t len, uint32_t now_ms) const;
};
