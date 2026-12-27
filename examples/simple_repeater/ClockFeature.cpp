#include "MyMesh.h"
#include "CliUtil.h"
#include "MeshClockSync.h"

class ClockFeature : public RepeaterFeature {
  MyMesh* _mesh = NULL;
  MeshClockSync _clock;
public:
  void setup(MyMesh& mesh, ForkConfig& store) override {
    _mesh = &mesh;
    _clock.setClockFn([](void* m, uint32_t t) { ((MyMesh*)m)->getRTCClock()->setCurrentTime(t); }, &mesh);
    store.addFeature(FORK_FIELD_CLOCK, _clock);
  }
  void loop(FILESYSTEM* fs) override { _clock.loop(fs, millis()); }
  void onAdvert(mesh::Packet*, const mesh::Identity& id, uint32_t ts) override {
    if (_clock.isEnabled()) _clock.onAdvert(ts, id.pub_key, _mesh->getRTCClock()->getCurrentTime(), millis());
  }
  bool handleCommand(uint32_t, char* command, char* reply, const ClientInfo*, Stream*) override {
    const char* sub = cliCommandValue(command, "clock mesh");
    if (!sub) return false;
    DateTime dt(_mesh->getRTCClock()->getCurrentTime());
    char now[32];
    snprintf(now, sizeof(now), "%04d-%02d-%02dT%02d:%02d:%02dZ", dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), dt.second());
    meshClockCLI(_clock, now, sub, reply);
    return true;
  }
};
RepeaterFeature& clockFeature() { static ClockFeature f; return f; }
