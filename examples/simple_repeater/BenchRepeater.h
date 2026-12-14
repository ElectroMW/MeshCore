#pragma once

#include "MyMesh.h"
#include "KeyedChannel.h"
#include "BenchWorkload.h"
#include "BenchFilterProfile.h"
#include <helpers/TxtDataHelpers.h>
#include <helpers/BenchStallTrace.h>

class BenchRepeater final : public MyMesh {
  struct Timing {
    uint32_t count = 0, max = 0;
    uint64_t total = 0;
    uint32_t buckets[32]{};

    void record(uint32_t us) {
      ++count;
      total += us;
      if (us > max) max = us;
      unsigned bucket = us ? 31 - __builtin_clz(us) : 0;
      ++buckets[bucket];
    }

    uint32_t p99UpperBound() const {
      if (!count) return 0;
      const uint32_t target = count - count / 100;
      uint32_t seen = 0;
      for (unsigned i = 0; i < 32; ++i) {
        seen += buckets[i];
        if (seen >= target) return i == 31 ? UINT32_MAX : (1u << (i + 1)) - 1;
      }
      return max;
    }
  };

  Timing loopTime, loopGap, advertTime, groupTime;
  bool running = false, stress = false, packed = false, loaded = false;
  uint32_t nextService = 0, previousLoopEnd = 0;
  static constexpr uint32_t ServicePeriodUs = 1000;
  static constexpr unsigned PackedDecodeRate = 6;
  static constexpr unsigned StressExtra = 28;
  static constexpr unsigned StressMultiplier = 3;
  static constexpr uint32_t StressDurationUs = bench_workload::DurationMs * 1000 / StressMultiplier;
  static constexpr uint32_t BenchEpoch = 1735772400; // Synthetic 23:00 UTC, within the profile's test window.
  static const char* fleetKey() { return "000102030405060708090a0b0c0d0e0f"; }
  uint32_t started = 0, previousLoop = 0, inputEnded = 0;
  bool drainedInput = false;
  unsigned offered = 0, forwardActions = 0, queuePeak = 0, minFree = 0;
  unsigned runNumber = 0;

  static constexpr unsigned ReplaysPerCommand = 5;
  // An authenticated Get Status request is the ping control.
  const char* const commands[5] = {"clock mesh", "clock", "get tx", "get cad", "ping"};
  const char* commandFor(unsigned kind) const {
    if (stress && kind == 2) return "cli.probe.send 42";
    if (stress && kind == 3) return "admin prepare get tx";
    return commands[kind];
  }

  static constexpr unsigned CommandCount = 5;
  static constexpr unsigned ProbeCount = CommandCount * ReplaysPerCommand;
  static_assert(ProbeCount <= 32, "Probe tags must fit the radio receive mask");
  static constexpr unsigned BackgroundCount = bench_workload::BackgroundCount;
  static constexpr unsigned DecodeFailures = bench_workload::DecodeFailures;
  static_assert(BackgroundCount + DecodeFailures + ProbeCount + 2 + StressExtra <= BenchRadio::MAX_FRAMES,
                "Replay schedule must fit the bench radio buffer");

  struct ProbeResult {
    const mesh::Packet* reply = nullptr;
    uint8_t hash[MAX_HASH_SIZE];
    bool received = false, queued = false, sent = false, failed = false;
    uint32_t acceptedAt = 0, replyUs = 0;
  };
  ProbeResult probes[ProbeCount];
  mesh::LocalIdentity benchClient;
  uint8_t benchSecret[PUB_KEY_SIZE]{};
  uint32_t firstProbeStamp = BenchEpoch;
  uint32_t savedClock = 0;
  bool replayRunning = false, setClockAside = false, savedCad = false, haveClient = false;
  bool loginHandled = false;
  uint32_t meshClockReplyStamp = 0;
  char meshClockReply[150]{};

  bool storeReplayFrame(unsigned index, const mesh::Packet& packet, uint32_t offsetMs,
                        bool corrupt = false, uint8_t probeTag = 0) {
    if (!radio_driver.prepare(index, packet)) return false;
    // Preserve the login/path exchange interval while compressing the traffic.
    const uint32_t offsetUs = stress && offsetMs >= 2500
        ? 2500000 + (offsetMs - 2500) * 1000 / StressMultiplier : offsetMs * 1000;
    radio_driver.setReplayFrame(index, offsetUs, corrupt, probeTag);
    return true;
  }

  bool benchSetting(const char* setting, bool show = false) {
    char command[160]{}, reply[169]{};
    snprintf(command, sizeof(command), "%s", setting);
    handleCommand(0, command, reply);
    const bool existingBenchChannel = strncmp(setting, "filter chan add #bench", 22) == 0 &&
                                      strcmp(reply, "Err - channel exists") == 0;
    const bool ok = existingBenchChannel ||
                    (strncmp(reply, "Err", 3) != 0 && strncmp(reply, "Unknown", 7) != 0 &&
                     strncmp(reply, "unknown", 7) != 0 && strncmp(reply, "ERROR", 5) != 0);
    if (!ok || show) Serial.printf("bench %s -> %s\n", setting, reply);
    return ok;
  }

  bool loadProfile() {
    char command[100];
    snprintf(command, sizeof(command), "fleet chan set %s", fleetKey());
    char secondary[80];
    const auto* prefs = getNodePrefs();
    snprintf(secondary, sizeof(secondary), "radio2 %.3f,%.2f,%u,%u",
             static_cast<double>(prefs->freq + 0.5f), static_cast<double>(prefs->bw),
             static_cast<unsigned>(prefs->sf), static_cast<unsigned>(prefs->cr));
    const char* const settings[] = {
        "req shadow", "qos active", "model sync on",
        "battery 3300 3500", "clock mesh on", "clock mesh slots 8 5",
        "region allowf any", "set out_of_hours.begin 22", "set out_of_hours.end 5",
        "set advert.interval 60", "radio2 off", secondary, "radio2 policy same",
        "set name BENCH Repeater", "ham callsign BENCH", "ham on", command, "fleet on",
        "bot chan #bench-bot", "bot on"
    };
    for (const auto* setting : settings) {
      if (!benchSetting(setting)) return false;
    }

    if (!loadBenchFilters([this](const char* arg) {
          char setting[112];
          snprintf(setting, sizeof(setting), "filter %s", arg);
          return benchSetting(setting);
        })) return false;

    for (const auto* status : {"filter", "monitor", "battery", "radio2", "model", "ham", "fleet", "bot"}) {
      benchSetting(status, true);
    }
    return true;
  }

  bool appendStressFrames(unsigned index, const mesh::GroupChannel& publicChannel, uint32_t clock) {
    // Extra traffic deliberately exercises features outside the baseline mix.
    mesh::LocalIdentity advertIdentity;
    for (unsigned i = 0; i < 10; ++i) {
      // A pair of distinct signed adverts per identity hits the rate limiter.
      if (i % 2 == 0) {
        do {
          advertIdentity = radio_new_identity();
        } while (advertIdentity.pub_key[0] == self_id.pub_key[0]);
      }
      char name[24];
      snprintf(name, sizeof(name), "Bench-%u-%u", runNumber, i);
      AdvertDataBuilder builder(ADV_TYPE_REPEATER, name);
      uint8_t app[MAX_ADVERT_DATA_SIZE];
      auto* packet = createAdvert(advertIdentity, app, builder.encodeTo(app));
      if (!packet) return false;
      packet->header |= ROUTE_TYPE_FLOOD;
      const bool ok = storeReplayFrame(index++, *packet, 12000 + i * 23000);
      releasePacket(packet);
      if (!ok) return false;
    }

    mesh::GroupChannel botChannel{}, fleetChannel{}, taggedChannel{};
    deriveChannelKey("#bench7", taggedChannel.secret, taggedChannel.hash);
    deriveChannelKey("#bench-bot", botChannel.secret, botChannel.hash);
    uint8_t keyLength;
    if (!parseChannelSpec(fleetKey(), fleetChannel.secret, &keyLength, fleetChannel.hash)) return false;
    for (unsigned i = 0; i < 18; ++i) {
      uint8_t data[80]{};
      const uint32_t stamp = clock + i;
      memcpy(data, &stamp, sizeof(stamp));
      char* text = reinterpret_cast<char*>(data + 5);
      const mesh::GroupChannel* channel = &publicChannel;
      switch (i) {
        case 0: strcpy(text, "DropName: hello"); break;
        case 1: strcpy(text, "Bench: BLOCK example"); break;
        case 2: strcpy(text, "Bench: PASS example"); break;
        case 3:
          channel = &taggedChannel;
          strcpy(text, "Bench: hello from a regular sender");
          break;
        case 16:
          channel = &botChannel;
          strcpy(text, "Bench: ping");
          break;
        case 17:
          channel = &fleetChannel;
          snprintf(text, sizeof(data) - 5, "Bench: !id bench%u\n!ack\nget tx", runNumber);
          break;
        default:
          // Different packet timestamps with a repeated sender, text and first hop.
          strcpy(text, "Bench: the same message sent again");
          break;
      }
      auto* packet = createGroupDatagram(PAYLOAD_TYPE_GRP_TXT, *channel, data, 6 + strlen(text));
      if (!packet) return false;
      packet->header |= ROUTE_TYPE_FLOOD;
      if (i == 3) {
        // Unknown transport scope, handled by the any-region fallback.
        packet->header = (PAYLOAD_TYPE_GRP_TXT << PH_TYPE_SHIFT) | ROUTE_TYPE_TRANSPORT_FLOOD;
        packet->transport_codes[0] = 0xB123;
        packet->transport_codes[1] = 0xC234;
      }
      if (i >= 4 && i < 16) {
        packet->path_len = 1;
        packet->path[0] = self_id.pub_key[0] + 1;
      }
      const bool ok = storeReplayFrame(index++, *packet, 36000 + i * 2100);
      releasePacket(packet);
      if (!ok) return false;
    }
    return true;
  }

  bool prepareReplay() {
    const auto clock = getRTCClock()->getCurrentTime();
    mesh::GroupChannel channel{};
    mesh::Utils::fromHex(channel.secret, 16, MESHCORE_PUBLIC_PSK_HEX);
    mesh::Utils::sha256(channel.hash, sizeof(channel.hash), channel.secret, 16);
    firstProbeStamp += 100;
    if (!haveClient) {
      benchClient = radio_new_identity();
      while (benchClient.pub_key[0] == self_id.pub_key[0]) benchClient = radio_new_identity();
      haveClient = true;
    }
    benchClient.calcSharedSecret(benchSecret, self_id.pub_key);
    for (auto& probe : probes) probe = ProbeResult{};
    meshClockReply[0] = 0;
    loginHandled = false;

    // Build the synthetic background schedule.
    // Public messages have valid application crypto. Opaque traffic is addressed
    // elsewhere and exercises the repeater's forwarding path.
    for (unsigned i = 0; i < BackgroundCount; ++i) {
      const auto shape = bench_workload::background(i);
      mesh::Packet packet;
      packet.header = (shape.type << PH_TYPE_SHIFT) | ROUTE_TYPE_FLOOD;
      packet.path_len = shape.pathLength;
      packet.payload_len = shape.payloadLength;
      for (unsigned j = 0; j < packet.path_len; ++j) {
        packet.path[j] = self_id.pub_key[0] + j + 1;
      }
      memset(packet.payload, 0xa5, packet.payload_len);
      if (shape.type == PAYLOAD_TYPE_GRP_TXT) {
        uint8_t data[MAX_PACKET_PAYLOAD]{};
        memcpy(data, &clock, sizeof(clock));
        const unsigned plain = packet.payload_len - 1 - CIPHER_MAC_SIZE;
        snprintf(reinterpret_cast<char*>(data + 5), plain - 5,
                 "Bench: %x-%x", runNumber, i);
        packet.payload[0] = channel.hash[0];
        if (mesh::Utils::encryptThenMAC(channel.secret, packet.payload + 1, data, plain) + 1
              != packet.payload_len) return false;
      } else {
        packet.payload[0] = self_id.pub_key[0] + 1;
        packet.payload[1] = benchClient.pub_key[0] + 1;
        packet.payload[2] = static_cast<uint8_t>(i);
        memcpy(packet.payload + 3, &runNumber, sizeof(runNumber));
      }
      if (!storeReplayFrame(i, packet, shape.offsetMs + 2500)) return false;
    }

    // Add roughly one failed attempt per three background frames.
    for (unsigned i = 0; i < DecodeFailures; ++i) {
      mesh::Packet packet;
      packet.header = (PAYLOAD_TYPE_GRP_TXT << PH_TYPE_SHIFT) | ROUTE_TYPE_FLOOD;
      packet.path_len = 0;
      packet.payload_len = bench_workload::background(i * 3).payloadLength;
      memset(packet.payload, 0, packet.payload_len);
      if (!storeReplayFrame(BackgroundCount + i, packet, bench_workload::failureOffsetMs(i), true)) return false;
    }

    const auto* prefs = getNodePrefs();
    uint8_t login[4 + sizeof(prefs->password)]{};
    const uint32_t loginStamp = firstProbeStamp - 1;
    memcpy(login, &loginStamp, sizeof(loginStamp));
    memcpy(login + 4, prefs->password, strlen(prefs->password));
    auto* packet = createAnonDatagram(PAYLOAD_TYPE_ANON_REQ, benchClient, self_id,
                                      benchSecret, login, sizeof(login));
    if (!packet) return false;
    packet->header |= ROUTE_TYPE_DIRECT;
    const unsigned loginIndex = BackgroundCount + DecodeFailures;
    bool ok = storeReplayFrame(loginIndex, *packet, 0);
    releasePacket(packet);
    if (!ok) return false;

    // Teach the repeater that its return path has zero intermediate hops.
    packet = createPathReturn(self_id, benchSecret, benchClient.pub_key, 0, 0, nullptr, 0);
    if (!packet) return false;
    packet->payload[1] = benchClient.pub_key[0];
    packet->header |= ROUTE_TYPE_DIRECT;
    ok = storeReplayFrame(loginIndex + 1, *packet, 1800);
    releasePacket(packet);
    if (!ok) return false;

    for (unsigned i = 0; i < ProbeCount; ++i) {
      uint8_t data[40]{};
      const uint32_t stamp = firstProbeStamp + i;
      memcpy(data, &stamp, sizeof(stamp));
      const unsigned kind = i % CommandCount;
      const bool ping = kind == CommandCount - 1;
      const char* command = commandFor(kind);
      if (ping) {
        data[4] = 1;   // Get Status request
      } else {
        data[4] = TXT_TYPE_CLI_COMMAND << 2;
        strcpy(reinterpret_cast<char*>(data + 5), command);
      }
      packet = createDatagram(ping ? PAYLOAD_TYPE_REQ : PAYLOAD_TYPE_TXT_MSG,
                              self_id, benchSecret, data,
                              ping ? 5 : 6 + strlen(command));
      if (!packet) return false;
      packet->payload[1] = benchClient.pub_key[0];
      packet->header |= ROUTE_TYPE_DIRECT;
      ok = storeReplayFrame(loginIndex + 2 + i, *packet, 9000 + i * 11867, false, i + 1);
      releasePacket(packet);
      if (!ok) return false;
    }
    return !stress || appendStressFrames(loginIndex + 2 + ProbeCount, channel, clock);
  }

  void recordProbeTx(const mesh::Packet* packet, bool sent) {
    if (!replayRunning) return;
    for (auto& probe : probes) {
      if (probe.reply != packet) continue;
      uint8_t hash[MAX_HASH_SIZE];
      packet->calculatePacketHash(hash);
      if (memcmp(probe.hash, hash, sizeof(hash)) != 0) continue;
      probe.sent = sent;
      probe.failed = !sent;
      probe.replyUs = radio_driver.nowUs() - probe.acceptedAt;
      probe.reply = nullptr;
      if (sent && (&probe - probes) % CommandCount == 0) {
        uint8_t plain[MAX_PACKET_PAYLOAD + 1];
        const int length = mesh::Utils::MACThenDecrypt(benchSecret, plain, packet->payload + 2,
                                                       packet->payload_len - 2);
        if (length > 5) {
          memcpy(&meshClockReplyStamp, plain, sizeof(meshClockReplyStamp));
          plain[length] = 0;
          snprintf(meshClockReply, sizeof(meshClockReply), "%s",
                   reinterpret_cast<const char*>(plain + 5));
        }
      }
      return;
    }
  }

  void printReplay() {
    Serial.printf("replay background=%u injected_failures=%u login_decrypted=%u cad_scans=%lu cad_busy=%lu\n",
                  BackgroundCount, DecodeFailures, static_cast<unsigned>(loginHandled),
                  (unsigned long)radio_driver.cadScans, (unsigned long)radio_driver.getCADBusyCount());
    for (unsigned kind = 0; kind < CommandCount; ++kind) {
      unsigned radioRx = 0, received = 0, queued = 0, sent = 0, failed = 0;
      uint32_t maxUs = 0;
      for (unsigned index = kind; index < ProbeCount; index += CommandCount) {
        const auto& probe = probes[index];
        radioRx += radio_driver.receivedProbe(index);
        received += probe.received;
        queued += probe.queued;
        sent += probe.sent;
        failed += probe.failed;
        if (probe.sent && probe.replyUs > maxUs) maxUs = probe.replyUs;
      }
      Serial.printf("probe [%s] offered=%u radio_rx=%u decrypted=%u queued=%u sent=%u failed=%u max_reply_us=%lu\n",
                    commandFor(kind), ReplaysPerCommand, radioRx, received, queued, sent, failed,
                    (unsigned long)maxUs);
    }
    if (meshClockReply[0]) Serial.printf("clock mesh reply stamp=%lu: %s\n",
                                        (unsigned long)meshClockReplyStamp, meshClockReply);
    getNodePrefs()->cad_enabled = savedCad;
    radio_driver.setCADEnabled(savedCad);
    if (setClockAside) getRTCClock()->setCurrentTime(savedClock + (radio_driver.nowUs() - started) / 1000000);
    replayRunning = false;
  }

  void resetMeasurements(unsigned count) {
    loopTime = loopGap = advertTime = groupTime = Timing{};
    queuePeak = forwardActions = 0;
    minFree = _mgr->getFreeCount();
    offered = count;
    drainedInput = false;
    previousLoop = nextService = started = radio_driver.nowUs();
    previousLoopEnd = started;
    bench_stall::begin(started);
    running = true;
  }

  bool prepare(const char* kind, unsigned count) {
    auto* clock = getRTCClock();
    mesh::LocalIdentity origin = radio_new_identity();
    mesh::GroupChannel channel{};
    mesh::Utils::fromHex(channel.secret, 16, MESHCORE_PUBLIC_PSK_HEX);
    mesh::Utils::sha256(channel.hash, sizeof(channel.hash), channel.secret, 16);

    for (unsigned i = 0; i < count; ++i) {
      const bool advert = strcmp(kind, "advert") == 0 ||
                          (strcmp(kind, "mixed") == 0 && i % 2 == 0);
      mesh::Packet* packet;
      if (advert) {
        char name[24];
        snprintf(name, sizeof(name), "Bench-%x-%x", runNumber, i);
        AdvertDataBuilder builder(ADV_TYPE_REPEATER, name);
        uint8_t app[MAX_ADVERT_DATA_SIZE];
        const auto length = builder.encodeTo(app);
        packet = createAdvert(origin, app, length);
      } else {
        uint8_t data[40]{};
        const uint32_t timestamp = clock->getCurrentTime();
        memcpy(data, &timestamp, sizeof(timestamp));
        snprintf(reinterpret_cast<char*>(data + 5), sizeof(data) - 5,
                 "Bench: Sample %x-%x", runNumber, i);
        packet = createGroupDatagram(PAYLOAD_TYPE_GRP_TXT, channel, data, sizeof(data));
      }

      if (!packet) return false;
      packet->header |= ROUTE_TYPE_FLOOD;
      const bool prepared = radio_driver.prepare(i, *packet);
      releasePacket(packet);
      if (!prepared) return false;
    }
    return true;
  }

  static void printTiming(const char* label, const Timing& timing) {
    Serial.printf("%s count=%lu mean_us=%lu p99_upper_us=%lu max_us=%lu\n", label,
                  (unsigned long)timing.count,
                  (unsigned long)(timing.count ? timing.total / timing.count : 0),
                  (unsigned long)timing.p99UpperBound(), (unsigned long)timing.max);
  }

protected:
  void onAnonDataRecv(mesh::Packet* packet, const uint8_t* secret, const mesh::Identity& sender,
                      uint8_t* data, size_t len) override {
    if (replayRunning && sender.matches(benchClient.pub_key)) loginHandled = true;
    MyMesh::onAnonDataRecv(packet, secret, sender, data, len);
  }

  void onPeerDataRecv(mesh::Packet* packet, uint8_t type, int sender, const uint8_t* secret,
                      uint8_t* data, size_t len) override {
    uint32_t stamp = 0;
    if (replayRunning && len >= 4 && memcmp(secret, benchSecret, PUB_KEY_SIZE) == 0) {
      memcpy(&stamp, data, 4);
    }
    const auto before = _mgr->getOutboundTotal();
    MyMesh::onPeerDataRecv(packet, type, sender, secret, data, len);
    if (stamp < firstProbeStamp || stamp - firstProbeStamp >= ProbeCount) return;
    auto& probe = probes[stamp - firstProbeStamp];
    probe.received = true;
    probe.acceptedAt = radio_driver.nowUs();
    for (int i = before; i < _mgr->getOutboundTotal(); ++i) {
      const auto* reply = _mgr->getOutboundByIdx(i);
      if (reply->getPayloadType() != PAYLOAD_TYPE_TXT_MSG &&
          reply->getPayloadType() != PAYLOAD_TYPE_RESPONSE) continue;
      probe.reply = reply;
      probe.queued = true;
      reply->calculatePacketHash(probe.hash);
      break;
    }
  }

  void logTx(mesh::Packet* packet, int length) override {
    MyMesh::logTx(packet, length);
    recordProbeTx(packet, true);
  }

  void logTxFail(mesh::Packet* packet, int length) override {
    MyMesh::logTxFail(packet, length);
    recordProbeTx(packet, false);
  }

  mesh::DispatcherAction onRecvPacket(mesh::Packet* packet) override {
    if (!running) return MyMesh::onRecvPacket(packet);
    const bool advert = packet->getPayloadType() == PAYLOAD_TYPE_ADVERT;
    const uint32_t start = radio_driver.nowUs();
    const auto action = MyMesh::onRecvPacket(packet);
    (advert ? advertTime : groupTime).record(radio_driver.nowUs() - start);
    if (action != ACTION_RELEASE && action != ACTION_MANUAL_HOLD) ++forwardActions;
    return action;
  }

public:
  using MyMesh::MyMesh;

  bool benchCommand(const char* command, char* reply) {
    if (strcmp(command, "bench") == 0) {
      Serial.println("MeshCore XIAO repeater benchmark");
      Serial.println("bench profile <loaded|reset> | bench stress <cpu|rf|peak>");
      strcpy(reply, "bench run <mixed|advert|group> <interval_us> <count> <decode_pct> <airtime_us>\nbench replay <off|on> <cad_busy_pct> <valid|unset>");
      return true;
    }
    const bool replayCommand = strncmp(command, "bench replay ", 13) == 0;
    const bool profileCommand = strcmp(command, "bench profile loaded") == 0;
    const bool resetProfile = strcmp(command, "bench profile reset") == 0;
    const bool peakCommand = strcmp(command, "bench stress peak") == 0;
    const bool stressCommand = peakCommand || strcmp(command, "bench stress cpu") == 0 ||
                               strcmp(command, "bench stress rf") == 0;
    if (!profileCommand && !resetProfile && !stressCommand && !replayCommand &&
        strncmp(command, "bench run ", 10) != 0) return false;
    if (running || _mgr->getOutboundTotal() != 0 || !radio_driver.isInRecvMode()) {
      strcpy(reply, "Error: wait for the current run and TX queue to finish");
      return true;
    }

    if (profileCommand) {
      loaded = loadProfile();
      strcpy(reply, loaded ? "OK - loaded bench profile" : "Error: profile setup failed");
      return true;
    }
    if (resetProfile) {
      if (!benchFS.formatRegion()) {
        strcpy(reply, "Error: could not reset benchmark settings");
        return true;
      }
      Serial.println("OK - rebooting with fresh benchmark settings");
      Serial.flush();
      board.reboot();
      return true;
    }

    stress = stressCommand;
    packed = peakCommand;
    if (stressCommand) {
      const bool rf = strcmp(command, "bench stress rf") == 0;
      if (getRTCClock()->getCurrentTime() < BenchEpoch) getRTCClock()->setCurrentTime(BenchEpoch);
      if (loaded) {
        for (const auto* setting : {"filter stats reset", "filter ratelimit clear", "filter spam reset", "qos reset", "req reset"}) {
          if (!benchSetting(setting)) {
            strcpy(reply, "Error: unable to reset profiling counters");
            return true;
          }
        }
      }
      ++runNumber;
      if (!prepareReplay()) {
        strcpy(reply, "Error: unable to prepare stress replay");
        return true;
      }
      savedCad = getNodePrefs()->cad_enabled;
      getNodePrefs()->cad_enabled = rf;
      radio_driver.setCADEnabled(rf);
      setClockAside = false;
      replayRunning = true;
      Serial.printf("stress profile=%s mode=%s replay_multiplier=%u extra=%u service_period_us=%lu\n",
                    loaded ? "loaded" : "current", packed ? "peak" : rf ? "rf" : "cpu", StressMultiplier, StressExtra,
                    (unsigned long)ServicePeriodUs);
      const auto total = BackgroundCount + DecodeFailures + ProbeCount + 2 + StressExtra;
      const auto traffic = total - 2;
      const uint32_t packedIntervalUs = packed
          ? 1000000u * (traffic - DecodeFailures) / (traffic * PackedDecodeRate) : 0;
      if (packed) Serial.printf("stress packed_interval_us=%lu target_decoded_per_s=%u\n",
                                (unsigned long)packedIntervalUs, PackedDecodeRate);
      resetMeasurements(total);
      radio_driver.startReplay(total, rf ? 50 : 0, rf, packedIntervalUs);
      strcpy(reply, "OK - stress replay started");
      return true;
    }

    if (replayCommand) {
      char cad[4], clock[6], extra;
      unsigned long busy;
      if (sscanf(command + 13, "%3s %lu %5s %c", cad, &busy, clock, &extra) != 3 ||
          (strcmp(cad, "on") && strcmp(cad, "off")) || busy > 100 ||
          (strcmp(clock, "valid") && strcmp(clock, "unset"))) {
        strcpy(reply, "Usage: bench replay <off|on> <cad_busy_pct> <valid|unset>");
        return true;
      }
      if (!strcmp(clock, "valid") && getRTCClock()->getCurrentTime() < BenchEpoch) {
        getRTCClock()->setCurrentTime(BenchEpoch);
      }
      ++runNumber;
      if (!prepareReplay()) {
        strcpy(reply, "Error: unable to prepare replay");
        return true;
      }
      savedCad = getNodePrefs()->cad_enabled;
      getNodePrefs()->cad_enabled = strcmp(cad, "on") == 0;
      radio_driver.setCADEnabled(getNodePrefs()->cad_enabled);
      savedClock = getRTCClock()->getCurrentTime();
      setClockAside = strcmp(clock, "unset") == 0;
      if (setClockAside) getRTCClock()->setCurrentTime(1);
      replayRunning = true;
      const auto total = BackgroundCount + DecodeFailures + ProbeCount + 2;
      resetMeasurements(total);
      radio_driver.startReplay(total, busy);
      strcpy(reply, "OK - five-minute replay started");
      return true;
    }

    char kind[8], extra;
    unsigned long period, count, percent, airtime;
    if (sscanf(command + 10, "%7s %lu %lu %lu %lu %c", kind, &period, &count,
               &percent, &airtime, &extra) != 5 ||
        (strcmp(kind, "mixed") && strcmp(kind, "advert") && strcmp(kind, "group")) ||
        period == 0 || period > 10000000 || count == 0 || count > BenchRadio::MAX_FRAMES ||
        percent > 100 || airtime > 1000000) {
      strcpy(reply, "Error: use bench for syntax. count=1..128 decode_pct=0..100");
      return true;
    }

    ++runNumber;
    if (!prepare(kind, count)) {
      strcpy(reply, "Error: unable to prepare input frames");
      return true;
    }
    resetMeasurements(count);
    radio_driver.start(count, period, percent, airtime);
    strcpy(reply, "OK - benchmark started");
    return true;
  }

  void benchLoop() {
    if (!running) {
      MyMesh::loop();
      return;
    }
    const uint32_t now = radio_driver.nowUs();
    if (stress) {
      if (static_cast<int32_t>(now - nextService) < 0) return;
      nextService = now + ServicePeriodUs;
    }
    if (loopTime.count) {
      loopGap.record(now - previousLoop);
      bench_stall::recordGap("between_loop_calls", previousLoopEnd, now - previousLoopEnd);
    }
    previousLoop = now;
    BENCH_STALL_CALL("mesh.loop", MyMesh::loop());
    previousLoopEnd = radio_driver.nowUs();
    loopTime.record(previousLoopEnd - now);

    const auto queued = static_cast<unsigned>(_mgr->getOutboundTotal());
    const auto free = static_cast<unsigned>(_mgr->getFreeCount());
    if (queued > queuePeak) queuePeak = queued;
    if (free < minFree) minFree = free;
    if (!radio_driver.inputFinished()) return;
    if (stress && !packed && now - started < StressDurationUs) return;

    if (!drainedInput) {
      drainedInput = true;
      inputEnded = now;
    }
    const bool drained = queued == 0 && radio_driver.isInRecvMode();
    if (!drained && now - inputEnded < 5000000) return;

    running = false;
    bench_stall::report();
    Serial.printf("bench offered=%u decoded=%lu errors=%lu tx_busy=%u rx_busy=%u tx=%lu "
                  "forward_actions=%u queue_peak=%u pool_min_free=%u remaining=%u "
                  "elapsed_us=%lu input_late_max_us=%lu drained=%u\n",
                  offered, (unsigned long)radio_driver.getPacketsRecv(),
                  (unsigned long)radio_driver.getPacketsRecvErrors(), radio_driver.missed,
                  radio_driver.overruns, (unsigned long)radio_driver.getPacketsSent(),
                  forwardActions, queuePeak, minFree, queued, (unsigned long)(now - started),
                  (unsigned long)radio_driver.worstLate, static_cast<unsigned>(drained));
    printTiming("mesh_loop", loopTime);
    printTiming("service_gap", loopGap);
    printTiming("advert_rx", advertTime);
    printTiming("non_advert_rx", groupTime);
    if (stress) {
      const uint32_t elapsed = now - started;
      const uint64_t rxWork = advertTime.total + groupTime.total;
      const auto meshPercent = static_cast<unsigned>(loopTime.total * 10000 / elapsed);
      const auto rxPercent = static_cast<unsigned>(rxWork * 10000 / elapsed);
      Serial.printf("cpu mesh_work_us=%lu mesh_busy_pct=%u.%02u rx_handler_us=%lu rx_handler_pct=%u.%02u\n",
                    (unsigned long)loopTime.total, meshPercent / 100, meshPercent % 100,
                    (unsigned long)rxWork, rxPercent / 100, rxPercent % 100);
      if (loaded) {
        for (const auto* status : {"filter get 20", "filter get 21", "filter get 22", "filter get 23"}) {
          benchSetting(status, true);
        }
      }
      for (const auto* status : {"filter stats", "monitor", "radio2", "bot", "fleet"}) {
        benchSetting(status, true);
      }
    }
    if (replayRunning) printReplay();
  }
};
