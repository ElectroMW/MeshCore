#include "MyMesh.h"
#include "CliUtil.h"
#include "PacketFilter.h"

class FilterFeature : public RepeaterFeature {
  MyMesh* _mesh = NULL;
  FilterRules _filter;
  uint32_t airtime(const mesh::Packet* p) { return _filter.isEnabled() ? _mesh->getEstAirtimeFor(p) : 0; }
public:
  void setup(MyMesh& mesh, ForkConfig& store) override { _mesh = &mesh; store.addFeature(FORK_FIELD_FILTER, _filter); }
  void loop(FILESYSTEM* fs) override { _filter.loop(fs); }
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
    if (_filter.checkContent(p, type, ch, data, len, _mesh->getRecvRegion(), airtime(p)) != FILTER_ACT_DROP) return true;
    p->markDoNotRetransmit();
    return false;
  }
  void onAdvert(mesh::Packet* p, const mesh::Identity& id, uint32_t) override { _filter.recordAuthenticatedForwardingSource(p, id.pub_key); }
  void beforeReceive(mesh::Packet*) override { _filter.clearContentVerdict(); _filter.clearAuthenticatedForwardingSource(); }
  void afterReceive(mesh::Packet*) override { _filter.clearContentVerdict(); _filter.clearAuthenticatedForwardingSource(); }
  bool allowForward(const mesh::Packet* p) override {
    return _filter.allowsForwardingDuringPause(p, millis()) &&
           _filter.checkPacket(p, millis(), _mesh->getRecvRegion(), airtime(p)) != FILTER_ACT_DROP;
  }
  bool confirmForward(const mesh::Packet* p) override { _filter.onForwardAllowed(p, millis()); return true; }
};
RepeaterFeature& filterFeature() { static FilterFeature f; return f; }
