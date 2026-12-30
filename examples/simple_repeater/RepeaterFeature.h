// RepeaterFeature.h: the one interface an added repeater feature implements.
// See docs/repeater_features.md for a worked example.
//
// MyMesh calls each hook at one fixed place, for every feature, in the order
// of the list in RepeaterFeatureList.cpp. Every hook has a default that does
// nothing, so a feature overrides only what it needs, and a build with no
// features behaves like the stock repeater.

#pragma once

#include <Arduino.h>
#include <Mesh.h>
#include <helpers/IdentityStore.h>   // FILESYSTEM

class ForkConfig;
class MyMesh;
class RepeaterFeatures;
struct ClientInfo;

class RepeaterFeature {
public:
  // Start-up, in two passes. setup() runs for every feature before any saved
  // settings are loaded: keep `mesh`, connect callbacks, and call
  // store.addFeature() for settings. begin() runs after they are loaded.
  virtual void setup(MyMesh& mesh, ForkConfig& store) { }
  virtual void begin(FILESYSTEM* fs) { }

  // Once per main loop pass, before the mesh handles any packets.
  virtual void beforeLoop(FILESYSTEM* fs) { }

  // Once per main loop pass, after the mesh has handled its packets.
  virtual void loop(FILESYSTEM* fs) { }

  // A CLI command, before the stock commands see it. Return true when handled,
  // with the answer in `reply` (at most CLI_REPLY_MAX bytes, see CliUtil.h).
  // sender_timestamp is 0 for a local console. `client` is the remote admin,
  // or NULL. `usb` is the USB serial port when the command came from there,
  // or NULL.
  virtual bool handleCommand(uint32_t sender_timestamp, char* command, char* reply,
                             const ClientInfo* client, Stream* usb) { return false; }

  // Offer channel keys for a group packet with this hash. `count` entries are
  // already filled in; return the new count, never more than `max`
  // (appendKeyedChannel() in KeyedChannel.h does this).
  virtual int addChannels(const uint8_t* hash, mesh::GroupChannel channels[], int max, int count) {
    return count;
  }

  // Keys the feature has saved for group channels with this on-air tag, whether it is turned
  // on or off. Only to tell whether the owner could read a message: nothing is decrypted with
  // them. `count` and `max` as for addChannels().
  virtual int savedKeys(uint8_t tag, mesh::GroupChannel channels[], int max, int count) const {
    return count;
  }

  // The list the feature has just been added to, for a feature that asks the others something.
  virtual void joined(const RepeaterFeatures& features) { }

  // A group packet decrypted with one of those keys. Return false to keep it
  // from the features after this one. That alone doesn't stop it being relayed:
  // call packet->markDoNotRetransmit() for that.
  virtual bool onGroupData(mesh::Packet* packet, uint8_t type, const mesh::GroupChannel& channel,
                           uint8_t* data, size_t len) { return true; }

  // An advert whose signature has been checked.
  virtual void onAdvert(mesh::Packet* packet, const mesh::Identity& id, uint32_t timestamp) { }

  // The bytes of everything the radio received, just before onHeard() below.
  virtual void onHeardRaw(float snr, float rssi, const uint8_t* raw, int len) { }

  // The owner's transmit power has just been written to the radio: at start-up,
  // and whenever it's set. The radio driver knows whether that worked.
  virtual void onTxPower(int8_t dbm) { }

  // This node has just queued an advert of its own.
  virtual void onSelfAdvert() { }

  // Around the handling of one received packet.
  virtual void beforeReceive(mesh::Packet* packet) { }
  virtual void afterReceive(mesh::Packet* packet) { }

  // Relaying. allowForward() runs before the stock checks. confirmForward()
  // runs only for a packet that passed them. The first feature to return false
  // stops the relay, and later features are not asked.
  virtual bool allowForward(const mesh::Packet* packet) { return true; }
  virtual bool confirmForward(const mesh::Packet* packet) { return true; }

  // The radio has just been given these settings: at start-up, and when
  // temporary ones begin and end.
  virtual void onRadioParams(uint8_t sf, float bw) { }

  // Asked before the board sleeps to save power. Return true to keep it awake.
  virtual bool needsAwake() const { return false; }

  // Is this relay one that must get through? A feature that knows, such as one that
  // checks signatures, answers true. A feature that would delay, drop or cancel a
  // relay to save airtime asks MyMesh::relayProtected() first and leaves it alone.
  // The owner's own filter rules don't ask: they apply to everything.
  virtual bool protectsRelay(const mesh::Packet* packet) { return false; }

  // The random wait before a relay is multiplied by the largest answer. 1 leaves it as it is.
  virtual uint8_t relayDelayFactor(const mesh::Packet* packet) { return 1; }

  // A packet, ours or a relay, is about to be sent. Return false to drop it instead.
  // The first feature to return false stops it, and later features are not asked.
  virtual bool beforeTransmit(mesh::Packet* packet) { return true; }

  // Every packet the radio decoded, copies of one already seen included, before it's
  // handled; and every packet sent. `len` is the bytes on air.
  virtual void onHeard(const mesh::Packet* packet, int len) { }
  virtual void onSent(const mesh::Packet* packet, int len) { }

  // Just before an admin's reboot or power-off command is carried out. A
  // feature with a file of its own writes it here if a save is waiting. The
  // shared settings store does this by itself.
  virtual void beforeReboot(FILESYSTEM* fs) { }
};
