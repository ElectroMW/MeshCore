// The NOC receiver's wiring into the repeater: which hook calls which NOC function.
// The host header is MyMesh.h in the firmware; the unit tests name a small fake
// with -DNOC_FEATURE_HOST_HEADER so that this very file is built and run.
#ifndef NOC_FEATURE_HOST_HEADER
  #define NOC_FEATURE_HOST_HEADER "MyMesh.h"
#endif
#include NOC_FEATURE_HOST_HEADER
#include "NocFilterLink.h"
#include "RepeaterFeatures.h"
#include "NocRepeater.h"
#include "RelayProtection.h"
#include "CpuProfile.h"

#if WITH_NOC_RECEIVER
class NocFeature : public RepeaterFeature {
  MyMesh* _mesh = nullptr;
  NocRepeater _noc;
  NocFeedRules* _rules = nullptr;
  const RepeaterFeatures* _features = nullptr;

  static uint32_t readClock(void* mesh) { return static_cast<MyMesh*>(mesh)->getRTCClock()->getCurrentTime(); }

  static int savedKeys(const void* features, uint8_t tag, mesh::GroupChannel channels[], int max) {
    return static_cast<const RepeaterFeatures*>(features)->savedKeys(tag, channels, max);
  }

public:
  void setup(MyMesh& mesh, ForkConfig&) override { _mesh = &mesh; }
  void joined(const RepeaterFeatures& features) override { _features = &features; }

  // The NOC keeps its settings in a file of its own, /noc_cfg. Each command writes it
  // before it replies and says if that failed, so nothing waits for beforeReboot().
  void begin(FILESYSTEM* fs) override {
    _rules = nocFilterAttach();
    if (_rules) {
      _noc.addHandler(*_rules);
      _rules->startNames(_mesh->getRNG());
      if (_features) _rules->savedKeysFrom(savedKeys, _features);
    }
    _noc.setClock(readClock, _mesh);
    _noc.begin(fs, _mesh->self_id.pub_key);
    nocFilterSetChannelHash(_noc.channelHashEnabled());
  }

  bool handleCommand(uint32_t, char* command, char* reply, const ClientInfo* client, Stream* usb) override {
    if (!_noc.handleCommand(command, reply, client, usb, nocFilterSpamFeed(), _rules)) return false;
    nocFilterSetChannelHash(_noc.channelHashEnabled());
    return true;
  }

  int addChannels(const uint8_t* hash, mesh::GroupChannel channels[], int max, int count) override {
    return _noc.appendChannels(hash, channels, max, count);
  }

  // Always lets the features below see the packet: the filter's own rules still apply to it.
  bool onGroupData(mesh::Packet* packet, uint8_t type, const mesh::GroupChannel& channel,
                   uint8_t* data, size_t len) override {
    if (type == PAYLOAD_TYPE_GRP_DATA && packet->isRouteFlood()) {
      if (_noc.onGroupData(channel, data, len)) nocFilterAllowPart(packet);
      // Checked: application id (2), length (1), then the signed bytes and their signature.
      // An old recording isn't protected, or someone could use up the allowance with them.
      if (_noc.lastWasCurrent()) protectRelay(packet, RELAY_NOC, data, 3 + data[2] - mesh::noc::SignatureSize);
    }
    CPUPROF_T0(prof_read0);
    if (_rules) _rules->packetRead(packet);
    CPUPROF_END(prof_read0, P_NOC_READ);
    return true;
  }
  void beforeReceive(mesh::Packet*) override { if (_rules) _rules->receiving(true); }
  void afterReceive(mesh::Packet*) override { if (_rules) _rules->receiving(false); }
};
#else
class NocFeature : public RepeaterFeature {};
#endif

RepeaterFeature& nocFeature() { static NocFeature f; return f; }
