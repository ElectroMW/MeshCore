// Stands in for MyMesh.h: a board whose battery the test sets.
#pragma once

#include <Arduino.h>
#include "RepeaterFeatures.h"

class MyMesh { };

struct FakeBoard : public mesh::MainBoard {
  uint16_t mV = 4200;
  uint16_t getBattMilliVolts() override { return mV; }
  const char* getManufacturerName() const override { return "fake-board"; }
  void reboot() override {}
  uint8_t getStartupReason() const override { return 0; }
};
extern FakeBoard board;
