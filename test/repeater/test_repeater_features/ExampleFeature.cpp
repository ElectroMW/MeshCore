// The worked example from docs/repeater_features.md: a feature in one file of
// its own. It adds `greet` and `greet <text>`, and saves the text.
//
// In a real branch this file goes in examples/simple_repeater, and one line
// under the right heading in RepeaterFeatureList.cpp switches it on:
//   RepeaterFeature& greetFeature(); features.add(greetFeature());

#include <stdio.h>
#include "CliUtil.h"
#include "ForkConfig.h"
#include "RepeaterFeature.h"

namespace {

const uint16_t GREET_GROUP = 0x8100;   // 0x8000 and up: ids for downstream forks
const uint16_t GREET_TEXT = 1;

class GreetFeature : public RepeaterFeature, public ForkNoLegacy {
  char _text[32] = "hello";
  LazySave _save;

public:
  void setup(MyMesh& mesh, ForkConfig& store) override { store.addFeature(GREET_GROUP, *this); }

  bool handleCommand(uint32_t sender_timestamp, char* command, char* reply,
                     const ClientInfo* client, Stream* usb) override {
    const char* text = cliCommandValue(command, "greet");
    if (text == NULL) return false;   // not our command
    if (*text == 0) {
      snprintf(reply, CLI_REPLY_MAX, "> %s", _text);
    } else if (strlen(text) >= sizeof(_text)) {
      strcpy(reply, cliErrValue);
    } else {
      strcpy(_text, text);
      _save.markDirty();   // the store writes it a few seconds later
      strcpy(reply, "OK");
    }
    return true;
  }

  // What the settings store asks of a feature.
  bool forkWrite(ForkWriter& out) { return out.strf(GREET_TEXT, _text, sizeof(_text)); }
  bool forkRead(ForkReader& in, uint32_t end, bool apply) {
    char text[sizeof(_text)] = "hello";
    bool invalid = false;
    uint16_t id, len;
    while (in.nextField(end, id, len)) {
      if (id == GREET_TEXT) {
        if (!in.stringValue(len, text, sizeof(text), invalid)) return false;
      } else if (!in.skip(len)) {   // a field from a newer version
        return false;
      }
    }
    if (in.failed() || invalid) return false;
    if (apply) strcpy(_text, text);
    return true;
  }
  void forkReset() { strcpy(_text, "hello"); _save.reset(); }
  bool forkDirty() const { return _save.isDirty(); }
  void forkClearDirty() { _save.reset(); }
  void setForkManaged(bool managed) { }
};

}  // namespace

RepeaterFeature& greetFeature() {
  static GreetFeature feature;
  return feature;
}
