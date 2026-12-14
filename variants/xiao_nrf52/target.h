#pragma once

#define RADIOLIB_STATIC_ONLY 1
#include <RadioLib.h>
#include <helpers/radiolib/RadioLibWrappers.h>
#include <XiaoNrf52Board.h>
#include <helpers/radiolib/CustomSX1262Wrapper.h>
#include <helpers/AutoDiscoverRTCClock.h>
#include <helpers/ArduinoHelpers.h>
#include <helpers/sensors/EnvironmentSensorManager.h>

#ifdef DISPLAY_CLASS
  #include <helpers/ui/NullDisplayDriver.h>
  #include <helpers/ui/MomentaryButton.h>
  #include <UITask.h>

  extern DISPLAY_CLASS display;
  extern MomentaryButton user_btn;
  extern UITask ui_task;
#endif

#ifdef XIAO_REPEATER_BENCH
#include <CustomLFS.h>
class BenchXiaoBoard final : public XiaoNrf52Board {
public:
  BenchXiaoBoard() : NRF52Board("XIAO_BENCH") {}
  uint16_t getBattMilliVolts() override { return 3900; }
  bool startOTAUpdate(const char*, char[]) override { return false; }
};
extern BenchXiaoBoard board;
extern CustomLFS benchFS;
#include "BenchRadio.h"
extern BenchRadio radio_driver;
#else
extern XiaoNrf52Board board;
extern WRAPPER_CLASS radio_driver;
#endif
extern AutoDiscoverRTCClock rtc_clock;
extern EnvironmentSensorManager sensors;

bool radio_init();
mesh::LocalIdentity radio_new_identity();

