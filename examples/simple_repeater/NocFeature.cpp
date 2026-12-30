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
#include "CpuProfile.h"

#if WITH_NOC_RECEIVER
// Directly above the filter in the list (see nocNamesFeature() in NocFilterLink.h): every group
// message that reaches the filter reaches this first, and nothing between them can stop it.
class NocNamesFeature : public RepeaterFeature {
public:
  NocFeedRules* rules = nullptr;
  bool onGroupData(mesh::Packet* packet, uint8_t type, const mesh::GroupChannel& channel,
                   uint8_t* data, size_t len) override {
    if (rules && type == PAYLOAD_TYPE_GRP_TXT) rules->groupText(*packet, channel, data, len);
    return true;
  }
};
static NocNamesFeature& theNames() { static NocNamesFeature f; return f; }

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
    theNames().rules = _rules;
    _noc.setClock(readClock, _mesh);
    _noc.begin(fs, _mesh->self_id.pub_key);
    nocFilterSetChannelHash(_noc.channelHashEnabled());
  }

  bool handleCommand(uint32_t, char* command, char* reply, const ClientInfo* client, Stream* usb) override {
    // `noc caps` says whether the owner lets the feed set the spam scorer; only a host can say.
    const NocHost* host = nocHost();
    if (!_noc.handleCommand(command, reply, client, usb, host && host->spamFeedAllowed(), _rules)) return false;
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
      const bool fresh = _noc.onGroupData(channel, data, len) != 0;
      // Current: up to date, a repeat of the latest included. A host may protect its relay (an old
      // recording isn't current, or someone could use up such an allowance with them).
      const bool current = _noc.lastWasCurrent();
      // Fresh: the core lets it through every feed rule, and the host's own rules too.
      // Signed: application id (2), length (1), then the signed bytes and their signature.
      if ((fresh || current) && _rules) {
        _rules->partChecked(packet, {data, size_t(3 + data[2] - mesh::noc::SignatureSize), fresh, current});
      }
    }
    CPUPROF_T0(prof_read0);
    if (_rules) _rules->packetRead(packet);
    CPUPROF_END(prof_read0, P_NOC_READ);
    return true;
  }
  // The mesh has checked the advert's signature: rules on its origin (09, 0A) may use it.
  void onAdvert(mesh::Packet* packet, const mesh::Identity&, uint32_t) override {
    if (_rules) _rules->advertVerified(packet);
  }
  void beforeReceive(mesh::Packet*) override { if (_rules) _rules->receiving(true); }
  void afterReceive(mesh::Packet*) override { if (_rules) _rules->receiving(false); }
};
#else
class NocFeature : public RepeaterFeature {};
static RepeaterFeature& theNames() { static RepeaterFeature f; return f; }
#endif

RepeaterFeature& nocFeature() { static NocFeature f; return f; }
RepeaterFeature& nocNamesFeature() { return theNames(); }
