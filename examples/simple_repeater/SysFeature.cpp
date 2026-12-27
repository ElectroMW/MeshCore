// SysFeature.cpp: `sys` tells an admin how much memory is free and how busy the
// main loop is. It only reads counters: it writes nothing, and it shows numbers
// only, never a setting or a key. By Dale Ruane, from his spam-integration.

#ifndef SYS_FEATURE_HOST_HEADER
  #define SYS_FEATURE_HOST_HEADER "MyMesh.h"
#endif
#include SYS_FEATURE_HOST_HEADER
#include "CliUtil.h"
#include "SysStats.h"

#if defined(NRF52_PLATFORM)
  #include <malloc.h>
extern "C" unsigned char __HeapBase[], __HeapLimit[];   // the linker script's
#else
extern unsigned long POWERSAVING_FIRSTSLEEP_SECS;   // main.cpp: no sleep before this
#endif

class SysFeature : public RepeaterFeature {
  MyMesh* _mesh = NULL;
  SysStats _stats;
  bool _in_pass = false;

  // Will main.cpp sleep when this pass ends? The same test as there.
  bool willSleep() const {
    if (!_mesh->getNodePrefs()->powersaving_enabled || _mesh->hasPendingWork()) return false;
#if defined(NRF52_PLATFORM)
    return true;
#else
    return _mesh->millisHasNowPassed(POWERSAVING_FIRSTSLEEP_SECS * 1000);
#endif
  }

  void reply(char* out) const {
    CliBuf b(out, CLI_REPLY_MAX);
#if defined(NRF52_PLATFORM)
    // Not dbgHeapTotal(): its file has a HardFault_Handler too, and ResetGuard has its own.
    const int total = (int)(__HeapLimit - __HeapBase);
    b.add("heap %d free of %d; stack %u free; ", total - (int)mallinfo().uordblks, total,
          (unsigned)(uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t)));
#elif defined(ESP32) || defined(SYS_TEST_ESP32)
    b.add("heap %u free (min %u) of %u; stack %u free; ", (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMinFreeHeap(),
          (unsigned)ESP.getHeapSize(), (unsigned)uxTaskGetStackHighWaterMark(NULL));   // bytes on ESP32
#endif
    const uint32_t now = micros();
    const unsigned m = _stats.minutePerMille(now), t = _stats.bootPerMille(now);
    b.add("cpu %u.%u%% 1m, %u.%u%% boot; loop max %lums", m / 10, m % 10, t / 10, t % 10,
          (unsigned long)((_stats.maxPassUs() + 500) / 1000));
  }

public:
  void setup(MyMesh& mesh, ForkConfig& store) override { _mesh = &mesh; }

  // A pass that ends in sleep is measured to the end of the mesh's work. Any
  // other runs until the next one starts, which counts the console, sensors and
  // display too.
  void beforeLoop(FILESYSTEM* fs) override {
    const uint32_t now = micros();
    if (_in_pass) _stats.end(now, false);
    _stats.begin(now);
    _in_pass = true;
  }
  void loop(FILESYSTEM* fs) override {
    if (!willSleep()) return;
    _stats.end(micros(), true);
    _in_pass = false;
  }

  bool handleCommand(uint32_t sender_timestamp, char* command, char* out,
                     const ClientInfo* client, Stream* usb) override {
    if (strcmp(command, "sys") != 0) return false;
    reply(out);
    return true;
  }
};

RepeaterFeature& sysFeature() {
  static SysFeature feature;
  return feature;
}
