// Stands in for MyMesh.h: a clock, a name, and a record of what was sent.
#pragma once

#include <Arduino.h>
#include <string>
#include <vector>
#include "RepeaterFeatures.h"
#include "ReplyScope.h"

struct FakeClock { uint32_t getCurrentTime() const { return 1800000000UL; } };
struct FakeRng { uint32_t nextInt(uint32_t lo, uint32_t) { return lo; } };
struct FakePrefs { uint8_t path_hash_mode = 1; };

class MyMesh {
public:
  FakeClock rtc;
  FakeRng rng;
  FakePrefs prefs;
  CliReplyScope scope = defaultReplyScope();
  std::vector<std::string> sent;
  mesh::ReplyScope sent_on = mesh::REPLY_SCOPE_NONE;
  unsigned long sent_delay = 0;
  uint8_t sent_hash_size = 0;
  mesh::Packet pool;

  FakeClock* getRTCClock() { return &rtc; }
  FakeRng* getRNG() { return &rng; }
  FakePrefs* getNodePrefs() { return &prefs; }
  const char* getNodeName() { return "hill"; }
  CliReplyScope replyScopeForRecv() { return scope; }
  mesh::Packet* createGroupDatagram(uint8_t, const mesh::GroupChannel&, const uint8_t* data, size_t len) {
    sent.push_back(std::string((const char*)data + 5, len - 5));
    return &pool;
  }
  void sendFloodReplyOn(const CliReplyScope& on, mesh::Packet*, unsigned long delay, uint8_t hash_size) {
    sent_on = on.scope;
    sent_delay = delay;
    sent_hash_size = hash_size;
  }
};
