#pragma once

#include <helpers/radiolib/RadioLibWrappers.h>
#include <algorithm>

class BenchPhysicalLayer final : public PhysicalLayer {
  Module* getMod() override { return nullptr; }

public:
  uint8_t randomByte() override { return ::random(0, 256); }
  int16_t standby() override { return RADIOLIB_ERR_NONE; }
  int16_t startReceive() override { return RADIOLIB_ERR_NONE; }
  int16_t setOutputPower(int8_t) override { return RADIOLIB_ERR_NONE; }
};

class BenchRadio final : public RadioLibWrapper {
  static constexpr unsigned FRAME_SIZE = MAX_TRANS_UNIT;
  struct Frame {
    uint8_t bytes[FRAME_SIZE];
    uint32_t offset;
    uint8_t len, probeTag;
    bool corrupt;
  };
  Frame frames[128];
  unsigned count = 0, next = 0, remainingDecodes = 0;
  uint32_t decodeRng = 1;
  bool replay = false, replayAirtime = true;
  unsigned cadPercent = 0;
  uint32_t cadRng = 1, replayEpoch = 0, decodedProbes = 0;
  uint32_t interval = 0, airtime = 0, due = 0, txEnd = 0, rxEnd = 0;
  uint32_t lastCycle = 0, cycleWraps = 0;
  const Frame* pending = nullptr;
  bool receiving = false, decoded = false, transmitting = false;

  static bool reached(uint32_t now, uint32_t deadline) {
    return static_cast<int32_t>(now - deadline) >= 0;
  }
  bool isReceivingPacket() override { return receiving; }
  float getCurrentRSSI() override { return -115; }

public:
  static constexpr unsigned MAX_FRAMES = 128;
  unsigned missed = 0, overruns = 0;
  uint32_t worstLate = 0, cadScans = 0;

  BenchRadio(PhysicalLayer& radio, mesh::MainBoard& board) : RadioLibWrapper(radio, board) {}
  void begin() override {
    if (!dwt_enabled()) dwt_enable();
  }

  uint32_t nowUs() {
    // The core's micros() divides CYCCNT before returning it. Extend the
    // 64 MHz counter here so a run can span its roughly 67-second rollover.
    const uint32_t cycles = DWT->CYCCNT;
    if (cycles < lastCycle) ++cycleWraps;
    lastCycle = cycles;
    return (cycleWraps << 26) | (cycles >> 6);
  }
  void setParams(float, float, uint8_t, uint8_t) override {}
  void triggerNoiseFloorCalibrate(int) override {}
  void resetAGC() override {}
  bool isInRecvMode() const override { return !transmitting; }
  bool isReceiving() override {
    if (!replay) return receiving;
    if (receiving && decoded) return true;
    if (!_cad_enabled) return false;
    ++cadScans;
    cadRng = cadRng * 1664525u + 1013904223u;
    const bool busy = receiving || (cadRng >> 8) % 100 < cadPercent;
    if (busy) ++_cad_busy_count;
    return busy;
  }
  float getLastRSSI() const override { return -85; }
  float getLastSNR() const override { return 12; }
  float packetScore(float, int) override { return 1.0f; }
  uint32_t getEstAirtimeFor(int len) override {
    const uint32_t time = frameAirtime(len);
    return time ? (time + 999) / 1000 : 1;
  }

  uint32_t frameAirtime(int len) const {
    if (!replay) return airtime;
    // Fixed simulation preset: SF8, 62.5 kHz, CR 4/5, 32-symbol preamble,
    // explicit header and CRC. Each symbol takes 4096 microseconds.
    const int blocks = (8 * len + 12 + 31) / 32;
    return 181248 + 4096 * 5 * blocks;
  }

  bool receivedProbe(unsigned index) const { return (decodedProbes & (1u << index)) != 0; }

  void setReplayFrame(unsigned index, uint32_t offsetUs, bool corrupt, uint8_t probeTag) {
    frames[index].offset = offsetUs;
    frames[index].corrupt = corrupt;
    frames[index].probeTag = probeTag;
  }

  void startReplay(unsigned total, unsigned busyPercent, bool simulateAirtime = true,
                   uint32_t packedIntervalUs = 0) {
    std::sort(frames, frames + total, [](const Frame& a, const Frame& b) {
      return a.offset < b.offset;
    });
    if (packedIntervalUs) {
      // Keep login and path setup first, then feed the same ordered workload at a steady rate.
      for (unsigned i = 2; i < total; ++i) {
        frames[i].offset = 2500000 + (i - 2) * packedIntervalUs;
      }
    }
    start(total, 0, 100, 0);
    replay = true;
    replayAirtime = simulateAirtime;
    cadPercent = busyPercent;
    cadRng = 1;
    cadScans = decodedProbes = 0;
    replayEpoch = due;
    due += frames[0].offset;
  }

  bool prepare(unsigned index, const mesh::Packet& packet) {
    if (index >= MAX_FRAMES || packet.getRawLength() > FRAME_SIZE) return false;
    frames[index].len = packet.writeTo(frames[index].bytes);
    return true;
  }

  void start(unsigned total, uint32_t period, unsigned percent, uint32_t frameAirtime) {
    resetStats();
    replay = false;
    missed = overruns = worstLate = next = 0;
    decodeRng = 1;
    remainingDecodes = (total * percent + 50) / 100;
    pending = nullptr;
    receiving = decoded = false;
    interval = period;
    airtime = frameAirtime;
    count = total;
    due = nowUs();
  }

  bool inputFinished() const { return next == count && !receiving && !pending; }

  void loop() override {
    const uint32_t now = nowUs();
    if (receiving && reached(now, rxEnd)) {
      receiving = false;
      if (!decoded) ++n_recv_errors;
    }
    if (next == count || !reached(now, due)) return;
    const uint32_t late = now - due;
    if (late > worstLate) worstLate = late;
    // Distribute the requested number of successful decodes without coupling
    // them to the alternating advert/group order in a mixed run.
    decodeRng = decodeRng * 1664525u + 1013904223u;
    const Frame* frame = &frames[next];
    const bool decodes = replay ? !frame->corrupt :
        (decodeRng >> 8) % (count - next) < remainingDecodes;
    if (!replay && decodes) --remainingDecodes;
    ++next;
    if (replay) {
      if (next < count) due = replayEpoch + frames[next].offset;
    } else {
      due += interval;
    }
    if (transmitting && !reached(now, txEnd)) {
      ++missed;
    } else if (receiving || pending) {
      ++overruns;
    } else {
      decoded = decodes;
      if (decoded) pending = frame;
      const uint32_t time = replay && !replayAirtime ? 0 : frameAirtime(frame->len);
      receiving = time != 0;
      rxEnd = now + time;
      if (!receiving && !decoded) ++n_recv_errors;
    }
  }

  int recvRaw(uint8_t* bytes, int size) override {
    if (receiving || !pending) return 0;
    const auto* frame = pending;
    pending = nullptr;
    if (frame->len > size) return 0;
    memcpy(bytes, frame->bytes, frame->len);
    if (replay && frame->probeTag) decodedProbes |= 1u << (frame->probeTag - 1);
    ++n_recv;
    return frame->len;
  }

  bool startSendRaw(const uint8_t*, int len) override {
    if (receiving) {
      receiving = false;
      pending = nullptr;
      ++missed;
    }
    txEnd = nowUs() + (replay && !replayAirtime ? 0 : frameAirtime(len));
    transmitting = true;
    return true;
  }

  bool isSendComplete() override { return reached(nowUs(), txEnd); }
  void onSendFinished() override {
    transmitting = false;
    ++n_sent;
  }
};
