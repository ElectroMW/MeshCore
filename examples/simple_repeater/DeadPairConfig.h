// DeadPairConfig.h: build-time limits of the dead-pair backoff and the rssi= readings.
#pragma once

// Per-packet receive RSSI cache slots (RAM-only). The simple_repeater pool has
// 32 packets, so 32 slots can hold every packet waiting in the inbound queue.
#ifndef FILTER_RSSI_SLOTS
  #define FILTER_RSSI_SLOTS 32
#endif
static_assert(FILTER_RSSI_SLOTS >= 1, "RSSI cache needs at least one slot");

// Dead-pair backoff: unanswered flood REQ / ANON_REQ pair tracking. All state
// is RAM-only and the thresholds are fixed constants, matching ZephCore's
// dead-pair filter. Tunables live here so they can become config fields later
// without touching call sites.
#ifndef DEADPAIR_SLOTS
  #define DEADPAIR_SLOTS 128
#endif
#ifndef DEADPAIR_DEAD_AFTER
  #define DEADPAIR_DEAD_AFTER 8        // unanswered requests before a pair is dead
#endif
#ifndef DEADPAIR_SPAN_MIN
  #define DEADPAIR_SPAN_MIN 120        // ... spread over at least this many minutes
#endif
#ifndef DEADPAIR_HOLD_MIN
  #define DEADPAIR_HOLD_MIN 60         // a dead pair: one forwarded probe per hold
#endif
#ifndef DEADPAIR_TIMEOUT_MIN
  #define DEADPAIR_TIMEOUT_MIN (7 * 24 * 60)  // forgotten when unheard this long
#endif
#ifndef DEADPAIR_KEEP_DEAD_MIN
  #define DEADPAIR_KEEP_DEAD_MIN (6 * 60)     // recently dead pairs outrank live ones this long
#endif
#ifndef DEADPAIR_STREAK_MAX
  #define DEADPAIR_STREAK_MAX 31
#endif

static_assert(DEADPAIR_SLOTS >= 1, "dead-pair table needs at least one slot");
static_assert(DEADPAIR_DEAD_AFTER >= 1 && DEADPAIR_DEAD_AFTER <= 255,
              "dead-pair streak threshold must fit a byte");
static_assert(DEADPAIR_SPAN_MIN >= 1 && DEADPAIR_SPAN_MIN <= 65535,
              "dead-pair span must fit the minute clock");
static_assert(DEADPAIR_HOLD_MIN >= 1 && DEADPAIR_HOLD_MIN <= 65535,
              "dead-pair probe hold must fit the minute clock");
static_assert(DEADPAIR_TIMEOUT_MIN >= 1 && DEADPAIR_TIMEOUT_MIN <= 65535,
              "dead-pair timeout must fit the minute clock");
static_assert(DEADPAIR_KEEP_DEAD_MIN <= 65535,
              "dead-pair dead retention must fit the minute clock");
static_assert(DEADPAIR_STREAK_MAX >= DEADPAIR_DEAD_AFTER && DEADPAIR_STREAK_MAX <= 255,
              "dead-pair streak cap must be at least the dead threshold");
