// Stands in for MyMesh.h: it hands the feature a clock and a name, runs its
// commands and keeps what it sends.
#pragma once

#include <Arduino.h>
#include <string>
#include <vector>
#include "RepeaterFeatures.h"
#include "ReplyScope.h"

struct FakeSerial { void printf(const char*, ...) { } };
inline FakeSerial Serial;

struct FakeClock {
  uint32_t now = 1900000000UL;   // after any date this could be built on for now
  uint32_t getCurrentTime() const { return now; }
};
struct FakeRng { uint32_t nextInt(uint32_t lo, uint32_t) { return lo; } };
struct FakePrefs { uint8_t path_hash_mode = 0; };

class MyMesh {
public:
  FakeClock rtc;
  FakeRng rng;
  FakePrefs prefs;
  CliReplyScope scope = defaultReplyScope();
  std::vector<std::string> ran, sent;
  std::vector<CliReplyScope> sent_on;
  mesh::Packet pool;

  FakeClock* getRTCClock() { return &rtc; }
  FakeRng* getRNG() { return &rng; }
  FakePrefs* getNodePrefs() { return &prefs; }
  const char* getNodeName() { return "hill"; }
  CliReplyScope replyScopeForRecv() { return scope; }
  void handleCommand(uint32_t sender_timestamp, char* line, char* reply) {
    ran.push_back(line);
    strcpy(reply, sender_timestamp == 0 ? "OK" : "Err - not the console");
  }
  mesh::Packet* createGroupDatagram(uint8_t type, const mesh::GroupChannel&, const uint8_t* data, size_t len) {
    pool.header = type << PH_TYPE_SHIFT;
    pool.payload_len = (uint16_t)len;
    memcpy(pool.payload, data, len);
    sent.push_back(std::string((const char*)data + 5, len - 5));
    return &pool;
  }
  void sendFloodReplyOn(const CliReplyScope& on, mesh::Packet*, unsigned long, uint8_t) { sent_on.push_back(on); }
};
