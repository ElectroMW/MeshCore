// PowerFeature.cpp: the power settings that need more than a saved number.
//
//   cpu.freq     how fast the processor runs while awake. 0 is the board's own.
//   radio.rxps   the radio's receive duty cycle. The commands, the timing and
//                the driver are in src/helpers/radiolib/RXPowerSaving*; this
//                file only hands the saved setting to the radio.
//
// Both are off until the owner turns them on, and both live in prefs.json.
//
// By Jason Huebert, from his MeshCore fork. The duty cycle is from EasySkyMesh
// (IoTThinks/MeshCore, by Kevin Le), with fixes by Dom4n and Kernel-Error.

#ifndef POWER_FEATURE_HOST_HEADER
  #define POWER_FEATURE_HOST_HEADER "MyMesh.h"
#endif
#include POWER_FEATURE_HOST_HEADER
#include "CliUtil.h"

#if defined(ESP32) || defined(POWER_FEATURE_TEST)
  #define POWER_HAS_CPU_FREQ 1
#endif

class PowerFeature : public RepeaterFeature {
  MyMesh* _mesh = NULL;
  uint16_t _boot_mhz = 0;

  static bool isCpuFreq(long mhz) {
    return mhz == 0 || mhz == 40 || mhz == 80 || mhz == 160 || mhz == 240;
  }

  void applyCpuFreq() {
#if POWER_HAS_CPU_FREQ
    uint16_t mhz = _mesh->getNodePrefs()->cpu_freq_mhz;
    // Only from a damaged or hand-edited file: the command refuses the rest.
    if (mhz == 0 || !isCpuFreq(mhz)) mhz = _boot_mhz;
    if (mhz == getCpuFrequencyMhz()) return;   // leaves the serial port alone too
    if (!setCpuFrequencyMhz(mhz)) {
      MESH_DEBUG_PRINTLN("CPU frequency %u MHz was not applied", (unsigned)mhz);
    }
  #if !defined(ARDUINO_USB_CDC_ON_BOOT) || !ARDUINO_USB_CDC_ON_BOOT
    Serial.begin(115200);   // a UART's speed follows the clock that just changed
  #endif
#endif
  }

  void setCpuFreq(const char* value, char* reply) {
#if POWER_HAS_CPU_FREQ
    long mhz;
    if (!parseIntRange(value, 0, 240, &mhz) || !isCpuFreq(mhz)) {
      strcpy(reply, "Err - cpu.freq must be 0, 40, 80, 160 or 240");
      return;
    }
    _mesh->getNodePrefs()->cpu_freq_mhz = (uint16_t)mhz;
    applyCpuFreq();
    _mesh->savePrefs();
    if (mhz) snprintf(reply, CLI_REPLY_MAX, "OK - %u MHz", (unsigned)mhz);
    else strcpy(reply, "OK - default");
#else
    strcpy(reply, "Board not supported");
#endif
  }

public:
  void setup(MyMesh& mesh, ForkConfig&) override {
    _mesh = &mesh;
#if POWER_HAS_CPU_FREQ
    _boot_mhz = getCpuFrequencyMhz();   // before anything changes it
#endif
  }

  void begin(FILESYSTEM*) override { applyCpuFreq(); }

  // The duty cycle's timing depends on the spreading factor and bandwidth.
  void onRadioParams(uint8_t sf, float bw) override {
    _mesh->getNodePrefs()->getRadioPrefs()->applyRxPowerSaving(sf, bw);
  }

  bool handleCommand(uint32_t, char* command, char* reply, const ClientInfo*, Stream*) override {
    if (cliCommandValue(command, "get cpu.freq")) {
      const uint16_t mhz = _mesh->getNodePrefs()->cpu_freq_mhz;
      if (mhz && isCpuFreq(mhz)) snprintf(reply, CLI_REPLY_MAX, "> %u", (unsigned)mhz);
      else strcpy(reply, "> default");
      return true;
    }
    if (cliStartsWith(command, "set cpu.freq ")) {
      setCpuFreq(command + 13, reply);
      return true;
    }
    return false;
  }
};

RepeaterFeature& powerFeature() { static PowerFeature f; return f; }
