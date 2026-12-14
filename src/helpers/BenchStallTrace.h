#pragma once

// The timing hooks compile away outside the XIAO benchmark.
#ifdef XIAO_REPEATER_BENCH
#include <stdint.h>

namespace bench_stall {

void begin(uint32_t startUs);
void report();
void recordGap(const char* stage, uint32_t startUs, uint32_t durationUs);

class Scope {
public:
  explicit Scope(const char* stage);
  ~Scope();

private:
  const char* stage;
  uint32_t startedUs;
  uint32_t startedMs;
};

} // namespace bench_stall

#define BENCH_STALL_SCOPE(stage) bench_stall::Scope benchStallScope(stage)
#define BENCH_STALL_CALL(stage, statement) do { BENCH_STALL_SCOPE(stage); statement; } while (false)
#else
#define BENCH_STALL_SCOPE(stage) do {} while (false)
#define BENCH_STALL_CALL(stage, statement) do { statement; } while (false)
#endif
