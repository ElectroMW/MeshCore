// ResetGuardFeature.cpp: runs the watchdog in ResetGuard.h, and adds `resets`.
// NOT FOR RELEASE: see ResetGuard.h.

#include <Arduino.h>
#include "ResetGuard.h"
#include "CliUtil.h"
#include "RepeaterFeature.h"

class ResetGuardFeature : public RepeaterFeature {
  ResetLog _log;

public:
  void begin(FILESYSTEM* fs) override {
    _log.begin(fs, resetGuardCause());
    resetGuardStart();
  }
  void beforeLoop(FILESYSTEM* fs) override { resetGuardFeed(); }
  void loop(FILESYSTEM* fs) override {
    resetGuardFeed();
    _log.loop(fs);
  }
  bool handleCommand(uint32_t sender_timestamp, char* command, char* reply,
                     const ClientInfo* client, Stream* usb) override {
    if (strncmp(command, "start ota", 9) == 0) {
      resetGuardUpdateStarting();
      return false;   // the stock command does the rest
    }
    const char* rest = cliCommandValue(command, "resets");
    if (rest == NULL) return false;
    resetLogCLI(_log, rest, reply);
    return true;
  }
};

RepeaterFeature& resetGuardFeature() {
  static ResetGuardFeature feature;
  return feature;
}
