// The filter's wiring into the repeater: which hook calls which filter function.
// The host header is MyMesh.h in the firmware; the unit tests name a small fake
// with -DFILTER_FEATURE_HOST_HEADER so that this very file is built and run.
#ifndef FILTER_FEATURE_HOST_HEADER
  #define FILTER_FEATURE_HOST_HEADER "MyMesh.h"
#endif
#include FILTER_FEATURE_HOST_HEADER
#include "CliUtil.h"
#include "FilterFeature.h"
#include "LearnedFiles.h"

class FilterFeature : public RepeaterFeature {
public:
  FilterRules _filter;
private:
  MyMesh* _mesh = NULL;
#if FORK_HAS_SAVE_REPORT
  ForkConfig* _store = NULL;
  int _failed_saves = 0;
#endif
  // Whatever can bill airtime: with the rules off the scorer and the flow guard may still act.
  uint32_t airtime(const mesh::Packet* p) { return _filter.needsAirtime() ? _mesh->getEstAirtimeFor(p) : 0; }
public:
  void setup(MyMesh& mesh, ForkConfig& store) override {
    _mesh = &mesh;
#if FORK_HAS_SAVE_REPORT
    _store = &store;
#endif
    store.addFeature(FORK_FIELD_FILTER, _filter);
  }
  void begin(FILESYSTEM* fs) override {
    _filter.setStorageProbe([](void* ctx, const char* file, uint32_t bytes) { return learnedFileFits((FILESYSTEM*)ctx, file, bytes); }, fs);
    _filter.loadLearned(fs);
  }
  void loop(FILESYSTEM* fs) override {
    _filter.loop(fs);
#if FORK_HAS_SAVE_REPORT
    // Settings come before what the scorer has learned: if they can't be saved, make room.
    // Only a build whose settings store reports failed saves (fix/settings-damage) can tell.
    const int failed = _store->failedSaves();
    if (failed > _failed_saves) _filter.dropLearned(fs);
    _failed_saves = failed;
#endif
  }
  bool handleCommand(uint32_t, char* command, char* reply, const ClientInfo*, Stream*) override {
    const char* sub = cliCommandValue(command, "filter");
    if (!sub) return false;
    filterCLI(_filter, sub, reply, &_mesh->getRegionMap());
    return true;
  }
  int addChannels(const uint8_t* hash, mesh::GroupChannel channels[], int max, int count) override {
    return count + _filter.searchChannelsByHash(hash, channels + count, max - count);
  }
  bool onGroupData(mesh::Packet* p, uint8_t type, const mesh::GroupChannel& ch, uint8_t* data, size_t len) override {
    _filter.setAdminPacket(_mesh->relayProtected(p));
    if (_filter.checkContent(p, type, ch, data, len, _mesh->getRecvRegion(), airtime(p)) != FILTER_ACT_DROP) return true;
    p->markDoNotRetransmit();
    return _filter.droppedForOverlayOnly();   // true: the features after this one still see it
  }
  void onAdvert(mesh::Packet* p, const mesh::Identity& id, uint32_t) override { _filter.recordAuthenticatedForwardingSource(p, id.pub_key); }
  void beforeReceive(mesh::Packet*) override { _filter.endReceive(); }
  void afterReceive(mesh::Packet*) override { _filter.endReceive(); }
  bool allowForward(const mesh::Packet* p) override {
    _filter.setAdminPacket(_mesh->relayProtected(p));
    return _filter.allowsForwardingDuringPause(p, millis()) &&
           _filter.checkPacket(p, millis(), _mesh->getRecvRegion(), airtime(p)) != FILTER_ACT_DROP;
  }
  bool confirmForward(const mesh::Packet* p) override { _filter.onForwardAllowed(p, millis()); return true; }
};
static FilterFeature& theFilterFeature() { static FilterFeature f; return f; }
RepeaterFeature& filterFeature() { return theFilterFeature(); }
FilterRules& filterRules() { return theFilterFeature()._filter; }
