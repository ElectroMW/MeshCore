#include <Arduino.h>
#include "target.h"
#include <helpers/ArduinoHelpers.h>

#ifdef DISPLAY_CLASS
  DISPLAY_CLASS display;
  MomentaryButton user_btn(PIN_USER_BTN, 1000, true, true);
  UITask ui_task(&board, &display);
#endif

#ifdef XIAO_REPEATER_BENCH
extern uint8_t __bench_fs_start, __bench_fs_size;
CustomLFS benchFS(reinterpret_cast<uintptr_t>(&__bench_fs_start),
                  reinterpret_cast<uintptr_t>(&__bench_fs_size), 128);
BenchXiaoBoard board;
static BenchPhysicalLayer radio;
BenchRadio radio_driver(radio, board);
#else
XiaoNrf52Board board;
RADIO_CLASS radio = new Module(P_LORA_NSS, P_LORA_DIO_1, P_LORA_RESET, P_LORA_BUSY, SPI);

WRAPPER_CLASS radio_driver(radio, board);
#endif

VolatileRTCClock fallback_clock;
AutoDiscoverRTCClock rtc_clock(fallback_clock);

EnvironmentSensorManager sensors;

bool radio_init() {
#ifdef XIAO_REPEATER_BENCH
  return true;
#else
  rtc_clock.begin(Wire);
  return radio.std_init(&SPI);
#endif
}

mesh::LocalIdentity radio_new_identity() {
  RadioNoiseListener rng(radio);
  return mesh::LocalIdentity(&rng); // create new random identity
}
