#pragma once

#include <Packet.h>

namespace bench_workload {

// Ten identical time windows each contain a burst and a quiet interval.
// All timings, path lengths and payload sizes are constructed for this test.
constexpr unsigned WindowCount = 10;
constexpr uint32_t WindowMs = 30000;
constexpr uint32_t OffsetsMs[] = {0, 4200, 4500, 17800, 28500};
constexpr unsigned FramesPerWindow = sizeof(OffsetsMs) / sizeof(OffsetsMs[0]);
constexpr unsigned BackgroundCount = WindowCount * FramesPerWindow;
constexpr unsigned DecodeFailures = (BackgroundCount + 1) / 3;
constexpr uint32_t DurationMs = WindowCount * WindowMs;

struct Shape {
  uint32_t offsetMs;
  uint8_t type, pathLength, payloadLength;
};

inline Shape background(unsigned index) {
  constexpr uint8_t types[] = {PAYLOAD_TYPE_GRP_TXT, PAYLOAD_TYPE_REQ,
                               PAYLOAD_TYPE_ANON_REQ, PAYLOAD_TYPE_TXT_MSG, PAYLOAD_TYPE_PATH};
  const auto type = types[(index + index / FramesPerWindow) % FramesPerWindow];
  const auto size = type == PAYLOAD_TYPE_GRP_TXT
      ? 1 + CIPHER_MAC_SIZE + 16 * (1 + index % 3) : 36 + 4 * (index % 8);
  return {WindowMs * (index / FramesPerWindow) + OffsetsMs[index % FramesPerWindow], type,
          static_cast<uint8_t>(1 + index % 24), static_cast<uint8_t>(size)};
}

constexpr uint32_t failureOffsetMs(unsigned index) {
  // Spread failed receptions evenly between the connection setup and run end.
  return 5000 + (index * (DurationMs - 10000)) / DecodeFailures;
}

} // namespace bench_workload
