#pragma once
#include "FileBase.h"
struct FakeRadio { void setTxPower(int8_t) {} bool lastTxPowerOk() const { return true; } bool txPowerBusy() const { return false; } bool setRxBoostedGainMode(bool) { return true; } };
extern FakeRadio radio_driver;
