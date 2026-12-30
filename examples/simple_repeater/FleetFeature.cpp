// FleetFeature.cpp: connects fleet management (FleetManager.h) to the repeater.

#include "FleetFeature.h"
#include "BuildEpoch.h"
#include "CliUtil.h"
#include "FleetManager.h"

#ifndef FLEET_FEATURE_HOST_HEADER
  #define FLEET_FEATURE_HOST_HEADER "MyMesh.h"
#endif
#include FLEET_FEATURE_HOST_HEADER

FleetManager& fleetManager() { static FleetManager f; return f; }

class FleetFeature : public RepeaterFeature {
  MyMesh* _mesh = NULL;
  FleetManager& _fleet = fleetManager();

  static uint32_t clock(void* ctx) { return ((MyMesh*)ctx)->getRTCClock()->getCurrentTime(); }
  static uint32_t jitter(void* ctx, uint32_t window) { return ((MyMesh*)ctx)->getRNG()->nextInt(0, window); }
  static const char* nodeName(void* ctx) { return ((MyMesh*)ctx)->getNodeName(); }

  // Send one acknowledgement as a plain group text on the channel the job came
  // in on, so companions and other fleet members see an ordinary
  // "<name>: <text>" message. The text starts with the job key, which can't
  // contain '!', so no fleet member can take a reply for a script. `ts` and
  // `sender_name` come from the caller, so a retry makes the very same packet.
  static bool send(void* ctx, const uint8_t* chan_secret, uint8_t chan_hash, uint32_t ts,
                   const char* sender_name, const char* body, const CliReplyScope& reply_scope,
                   uint8_t* out_pkt_hash) {
    MyMesh* mesh = (MyMesh*)ctx;
    mesh::GroupChannel chan;
    memset(&chan, 0, sizeof(chan));
    chan.hash[0] = chan_hash;
    memcpy(chan.secret, chan_secret, sizeof(chan.secret));
    // The fleet cuts the body to the room this node's name leaves
    // (FleetManager::replyRoom), so this always fits.
    uint8_t msg[FLEET_REPLY_DATA_MAX + 1];
    memcpy(msg, &ts, 4);
    msg[4] = 0;   // TXT_TYPE_PLAIN
    snprintf((char*)&msg[5], sizeof(msg) - 5, "%s: %s", sender_name, body);
    mesh::Packet* pkt = mesh->createGroupDatagram(PAYLOAD_TYPE_GRP_TXT, chan, msg, 5 + strlen((char*)&msg[5]));
    if (!pkt) return false;   // no free packets: FleetManager tries again
    if (out_pkt_hash) pkt->calculatePacketHash(out_pkt_hash);
    mesh->sendFloodReplyOn(reply_scope, pkt, 0, mesh->getNodePrefs()->path_hash_mode + 1);
    return true;
  }

  // Runs one script line as the serial console would, and prints it there.
  static void exec(void* ctx, const char* key, char* line, char* reply) {
    Serial.printf("cli[%s] %s\n", key, line);   // first: the handlers cut the line up
    ((MyMesh*)ctx)->handleCommand(0, line, reply);
    if (reply[0]) Serial.printf("  -> %s\n", reply);
  }

public:
  void setup(MyMesh& mesh, ForkConfig& store) override {
    _mesh = &mesh;
    _fleet.setClock(clock, &mesh);
    _fleet.setClockMin(meshclock::buildEpoch());
    _fleet.setJitter(jitter, &mesh);
    _fleet.setNameProvider(nodeName, &mesh);
    _fleet.setSender(send, &mesh);
    store.addFeature(FORK_FIELD_FLEET, _fleet);
  }

  void begin(FILESYSTEM* fs) override { _fleet.begin(fs); }

  void loop(FILESYSTEM* fs) override {
    _fleet.loop(fs);
    // No job runs before its date is saved, or one that reboots the node could
    // be recorded off the air and sent again. The save waits a few seconds for
    // other jobs to share it, but not once there's no room for another.
    if (_fleet.floorWaiting() && _fleet.getScripts().getPendingCount() >= FLEET_CLI_QUEUE_DEPTH) {
      _fleet.flushFloor(fs);
    }
    if (!_fleet.floorWaiting()) _fleet.runScripts(exec, _mesh);
  }

  void beforeReboot(FILESYSTEM* fs) override { _fleet.flushFloor(fs); }

  // A job or a reply in hand is not for a sleeping board.
  bool needsAwake() const override { return _fleet.hasWork(); }

  int addChannels(const uint8_t* hash, mesh::GroupChannel channels[], int max_matches, int count) override {
    return count + _fleet.appendChannelByHash(hash, channels, max_matches, count);
  }
  int savedKeys(uint8_t tag, mesh::GroupChannel channels[], int max, int count) const override {
    return count + _fleet.savedKeys(tag, channels, max, count);
  }

  bool onGroupData(mesh::Packet* packet, uint8_t type, const mesh::GroupChannel& channel,
                   uint8_t* data, size_t len) override {
    if (_fleet.isEnabled() && _fleet.hasChannel()) {
      _fleet.onGroupData(packet, type, channel, data, len, _mesh->replyScopeForRecv());
    }
    return true;
  }

  // Hears a neighbour relay one of our acknowledgements.
  void onHeard(const mesh::Packet* packet, int) override { _fleet.onHeardPacket(packet); }

  // The owner's commands to the fleet must get through.
  bool protectsRelay(const mesh::Packet* packet) override { return !_fleet.checkForward(packet); }

  bool handleCommand(uint32_t, char* command, char* reply, const ClientInfo*, Stream*) override {
    const char* sub = cliCommandValue(command, "fleet");
    if (!sub) return false;
    fleetCLI(_fleet, sub, reply);
    return true;
  }
};

RepeaterFeature& fleetFeature() { static FleetFeature f; return f; }
