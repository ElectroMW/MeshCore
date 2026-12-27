// Stands in for RadioLib: an SX1262 that takes -9 to 22 dBm and remembers what it was set to.
#pragma once

#include <Arduino.h>
#include <stdint.h>

typedef int16_t RadioLibStatus;
typedef uint32_t RadioLibIrqFlags_t;
typedef uint32_t RadioLibTime_t;
struct FakeHal { int digitalRead(uint32_t) { return 0; } };
class Module {
public:
  enum { MODE_RX = 1 };
  FakeHal* hal = nullptr;
  void setRfSwitchState(int) { }
  uint32_t getGpio() { return (uint32_t)-1; }
  int16_t SPIwriteStream(uint8_t, const uint8_t*, size_t) { return 0; }
};
struct DataRate_t { struct { float bandwidth; uint8_t spreadingFactor, codingRate; } lora; };
struct PacketConfig_t { struct { uint16_t preambleLength; bool crcEnabled, implicitHeader, ldrOptimize; } lora; };
enum { RADIOLIB_MODEM_LORA };
#define RADIOLIB_ASSERT(state) { if ((state) != RADIOLIB_ERR_NONE) return state; }
class SPIClass { public: void begin(int, int, int) { } };

enum {
  RADIOLIB_NC = -1,
  RADIOLIB_ERR_NONE = 0,
  RADIOLIB_ERR_INVALID_OUTPUT_POWER = -13,
  RADIOLIB_ERR_SPI_CMD_INVALID = -706,
  RADIOLIB_ERR_SPI_CMD_FAILED = -707,
  RADIOLIB_IRQ_PREAMBLE_DETECTED = 2,
  RADIOLIB_IRQ_RX_DEFAULT_FLAGS = 0,
  RADIOLIB_IRQ_RX_DEFAULT_MASK = 0,
  RADIOLIB_SX126X_SYNC_WORD_PRIVATE = 0x12,
  RADIOLIB_SX126X_REG_RX_GAIN = 0,
  RADIOLIB_SX126X_RX_GAIN_BOOSTED = 0x96,
  RADIOLIB_SX126X_LORA_HEADER_IMPLICIT = 1,
  RADIOLIB_SX126X_CALIBRATE_ALL = 0x7F,
  RADIOLIB_SX126X_REG_RTC_CTRL = 0,
  RADIOLIB_SX126X_REG_EVENT_MASK = 0,
  RADIOLIB_SX126X_CMD_SET_LORA_SYMB_NUM_TIMEOUT = 0xA0,
  RADIOLIB_SX126X_REG_LORA_SYNC_TIMEOUT = 0,
  RADIOLIB_SX126X_IRQ_PREAMBLE_DETECTED = 1 << 2,
  RADIOLIB_SX126X_IRQ_SYNC_WORD_VALID = 1 << 3,
  RADIOLIB_SX126X_IRQ_HEADER_VALID = 1 << 4,
  RADIOLIB_SX126X_IRQ_HEADER_ERR = 1 << 5,
};
#define RADIOLIB_SX126X_RX_TIMEOUT_INF 0xFFFFFF

struct FakeSerial { void print(const char*) { } void println(int) { } };
static FakeSerial Serial;

class SX1262 {
public:
  int chip_dbm = -99;
protected:
  Module* mod = nullptr;
  uint32_t tcxoDelay = 0;
  float tcxoVoltage = 0, bandwidthKhz = 62.5f;
  uint8_t spreadingFactor = 8, codingRate = 1, crcTypeLoRa = 1, headerType = 0, ldrOptimize = 0;
  uint16_t preambleLengthLoRa = 16;
public:
  explicit SX1262(Module*) { }
  virtual ~SX1262() = default;
  virtual int16_t begin(float, float, uint8_t, uint8_t, uint8_t, int8_t power, uint16_t, float, bool) {
    return setOutputPower(power);   // RadioLib's begin() does this too
  }
  virtual int16_t setOutputPower(int8_t power) {
    if (power < -9 || power > 22) return RADIOLIB_ERR_INVALID_OUTPUT_POWER;
    chip_dbm = power;
    return RADIOLIB_ERR_NONE;
  }
  virtual int16_t startReceive() { return 0; }
  RadioLibTime_t calculateTimeOnAir(int, DataRate_t, PacketConfig_t, size_t) { return 0; }
  int16_t setTCXO(float, uint32_t) { return 0; }
  int16_t calibrate(uint8_t) { return 0; }
  int16_t standby() { return 0; }
  int16_t startReceiveDutyCycle(uint32_t, uint32_t, RadioLibIrqFlags_t, RadioLibIrqFlags_t) { return 0; }
  int16_t startReceive(uint32_t, uint32_t, uint32_t, size_t) { return 0; }
  int16_t setCRC(int) { return 0; }
  uint8_t getStatus() { return 0; }
  uint16_t getDeviceErrors() { return 0; }
  uint32_t getIrqFlags() { return 0; }
  int16_t clearIrqFlags(uint32_t) { return 0; }
  int16_t readRegister(uint16_t, uint8_t*, uint8_t) { return 0; }
  int16_t writeRegister(uint16_t, const uint8_t*, uint8_t) { return 0; }
};
