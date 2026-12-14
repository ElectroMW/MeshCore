#ifdef XIAO_REPEATER_BENCH

#include <helpers/BenchStallTrace.h>
#include <target.h>

namespace bench_stall {
namespace {

constexpr uint32_t MinStallUs = 50000;
constexpr unsigned EventCapacity = 16;

struct Event {
  const char* stage;
  uint32_t offsetUs;
  uint32_t durationUs;
  uint32_t elapsedMs;
};

Event events[EventCapacity];
unsigned retained = 0;
unsigned observed = 0;
uint32_t runStartUs = 0;
bool enabled = false;

void record(const char* stage, uint32_t startUs, uint32_t durationUs, uint32_t elapsedMs) {
  if (durationUs < MinStallUs) return;
  ++observed;

  // Keep the longest spans. Nested spans may describe the same stall.
  unsigned i = 0;
  while (i < retained && events[i].durationUs >= durationUs) ++i;
  if (i == EventCapacity) return;
  if (retained < EventCapacity) ++retained;
  for (unsigned j = retained - 1; j > i; --j) events[j] = events[j - 1];
  events[i] = {stage, startUs - runStartUs, durationUs, elapsedMs};
}

} // namespace

void begin(uint32_t startUs) {
  runStartUs = startUs;
  retained = observed = 0;
  enabled = true;
}

void recordGap(const char* stage, uint32_t startUs, uint32_t durationUs) {
  if (enabled) record(stage, startUs, durationUs, UINT32_MAX);
}

void report() {
  enabled = false;
  Serial.printf("stall_trace threshold_us=%lu observed=%u retained=%u\n",
                (unsigned long)MinStallUs, observed, retained);
  for (unsigned i = 0; i < retained; ++i) {
    const auto& event = events[i];
    Serial.printf("stall stage=%s at_us=%lu elapsed_us=%lu",
                  event.stage, (unsigned long)event.offsetUs, (unsigned long)event.durationUs);
    if (event.elapsedMs != UINT32_MAX) Serial.printf(" millis_delta=%lu", (unsigned long)event.elapsedMs);
    Serial.println();
  }
}

Scope::Scope(const char* label) : stage(enabled ? label : nullptr) {
  if (!stage) return;
  startedUs = radio_driver.nowUs();
  startedMs = millis();
}

Scope::~Scope() {
  if (!stage) return;
  const uint32_t elapsedUs = radio_driver.nowUs() - startedUs;
  if (elapsedUs >= MinStallUs) record(stage, startedUs, elapsedUs, millis() - startedMs);
}

} // namespace bench_stall

#endif
