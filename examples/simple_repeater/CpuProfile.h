// CpuProfile.h: timing for the V4 CPU hunt (card 10a-7d). A throwaway debugging aid.
// Everything here exists only when CPU_PROFILE is defined. Without it the macros
// below expand to the original code (ITEM) or to nothing (CPUPROF_PROBE).
//
// Buckets are microseconds and call counts, summed over a 60 s window. When the
// window ends the running one becomes "last" (what `sys prof` prints) and a new one
// starts. Timing is micros() plus adds: nothing allocates or logs.
// Nested timers overlap: a feature's time includes the probes inside it.

#pragma once

#ifdef CPU_PROFILE
#include <Arduino.h>
#include <stdint.h>
#include <string.h>

namespace cpuprof {

struct Bucket { uint32_t us, n, max; };

enum Kind : uint8_t { K_LOOP, K_PKT, K_CMD, K_COUNT };

// Probes inside FilterRules and the NOC rules.
enum Probe : uint8_t {
  P_FL_LOOP,      // FilterRules::loop(), learned included
  P_FL_LEARNED,   // FilterRules::loopLearned()
  P_FL_CHECKPKT,  // checkPacket(): the per-packet check in the forward decision
  P_FL_MANUAL,    //   its owner-rule scan
  P_FL_SOURCE,    //   its feed-rule (source) block, unstored-channel read included
  P_FL_UNSTORED,  //   decideUnstoredChannel() inside it
  P_FL_CONTENT,   // checkContent(): the per-message check
  P_NOC_READ,     // NocRules::packetRead
  P_NOC_GTEXT,    // NocRules::groupText
  P_NOC_PARTCHK,  // NocRules::partChecked
  P_NOC_ADVERT,   // NocRules::advertVerified
  P_NOC_CHECK,    // NocRules::check (the rule decision, one call per rule)
  P_NOC_MAY,      // NocRules::mayMatch
  P_COUNT
};

static const int MAXF = 24;   // RepeaterFeatures::MAX_FEATURES
static const uint32_t WINDOW_US = 60000000UL;

struct Window {
  Bucket f[K_COUNT][MAXF];
  Bucket p[P_COUNT];
};

struct State {
  Window cur, last;
  uint32_t start = 0, last_us = 0;
  bool started = false, have_last = false;
};

inline State& state() { static State s; return s; }

// Call between passes, never inside a timer. Rolls the window when 60 s are up.
inline void roll() {
  State& s = state();
  const uint32_t now = micros();
  if (!s.started) { s.start = now; s.started = true; return; }
  const uint32_t elapsed = now - s.start;
  if (elapsed < WINDOW_US) return;
  s.last = s.cur;
  memset(&s.cur, 0, sizeof(s.cur));
  s.last_us = elapsed;
  s.have_last = true;
  s.start = now;
}

inline void add(Bucket& b, uint32_t d) {
  b.us += d;
  b.n++;
  if (d > b.max) b.max = d;
}

struct Scope {
  Bucket& b;
  uint32_t t0;
  explicit Scope(Bucket& bucket) : b(bucket), t0(micros()) {}
  ~Scope() {
    const uint32_t d = micros() - t0;
    b.us += d;
    b.n++;
    if (d > b.max) b.max = d;
  }
};

// `ITEM(i, K)->hook(...)`: the temporary lives to the end of the full expression, so
// the timer covers the call and stops after it, whatever the call is part of.
template <class T> struct Timed {
  T* p;
  Scope s;
  Timed(T* item, Bucket& b) : p(item), s(b) {}
  T* operator->() const { return p; }
};
inline Bucket& featureBucket(int i, Kind k) { return state().cur.f[k][i < MAXF ? i : MAXF - 1]; }

}  // namespace cpuprof

#ifndef CPU_RATE_ONLY   // rate-only: `sys rate` alone, no timers (their own cost hides small differences)
#define CPUPROF_CAT2(a, b) a##b
#define CPUPROF_CAT(a, b) CPUPROF_CAT2(a, b)
#define CPUPROF_PROBE(id) cpuprof::Scope CPUPROF_CAT(cpuprof_scope_, __LINE__)(cpuprof::state().cur.p[cpuprof::id])
#define CPUPROF_ROLL() cpuprof::roll()
// For a span inside a function: T0 starts a timer named v, END adds the span to a probe.
#define CPUPROF_T0(v) const uint32_t v = micros()
#define CPUPROF_END(v, id) cpuprof::add(cpuprof::state().cur.p[cpuprof::id], micros() - (v))
#define ITEM(i, kind) cpuprof::Timed<RepeaterFeature>(_items[i], cpuprof::featureBucket(i, cpuprof::kind))
#else
#define CPUPROF_PROBE(id)
#define CPUPROF_ROLL()
#define CPUPROF_T0(v)
#define CPUPROF_END(v, id)
#define ITEM(i, kind) _items[i]
#endif   // CPU_RATE_ONLY

#else

#define CPUPROF_PROBE(id)
#define CPUPROF_ROLL()
#define CPUPROF_T0(v)
#define CPUPROF_END(v, id)
#define ITEM(i, kind) _items[i]

#endif
