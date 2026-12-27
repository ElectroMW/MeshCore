// ObserverFeature.cpp: connects the MQTT observer (MQTTObserver.h) to the
// repeater. Only the *_repeater_observer builds have it.
//
// By Jason Huebert, from his MeshCore fork.

#ifdef WITH_MQTT_OBSERVER

#include "../simple_repeater/MyMesh.h"
#include "MQTTObserver.h"

class ObserverFeature : public RepeaterFeature {
  MyMesh* _mesh = NULL;
  MQTTObserver _observer;
  uint32_t _last_ms = 0, _part_ms = 0;
  volatile uint32_t _uptime_secs = 0;

  // For the status message. Called from the observer's own task.
  static void stats(void* ctx, MQTTObserverFormat::StatusStats& stats) {
    ObserverFeature* self = (ObserverFeature*)ctx;
    stats.battery_mv = board.getBattMilliVolts();
    stats.uptime_secs = self->_uptime_secs;
    stats.noise_floor = (int16_t)radio_driver.getNoiseFloor();
    stats.can_relay = !self->_mesh->getNodePrefs()->disable_fwd;
  }

public:
  void setup(MyMesh& mesh, ForkConfig&) override { _mesh = &mesh; }

  // Its settings stay in a file of its own, /mqtt_prefs: the observer's task
  // reads them while the repeater runs.
  void begin(FILESYSTEM* fs) override {
    const NodePrefs* prefs = _mesh->getNodePrefs();
    _observer.setStatusStatsFn(stats, this);
    _observer.begin(fs, &_mesh->getSelfId(), prefs->node_name, board.getManufacturerName(),
                    _mesh->getFirmwareVer(), prefs->freq, prefs->bw, prefs->sf, prefs->cr);
  }

  void loop(FILESYSTEM*) override {
    const uint32_t now = millis();   // wraps after 49 days, so count the seconds
    _part_ms += now - _last_ms;
    _last_ms = now;
    if (_part_ms >= 1000) {
      _uptime_secs = _uptime_secs + _part_ms / 1000;
      _part_ms %= 1000;
    }
    const NodePrefs* prefs = _mesh->getNodePrefs();
    _observer.setRadio(prefs->freq, prefs->bw, prefs->sf, prefs->cr);
    _observer.loop();
  }

  void onHeardRaw(float snr, float rssi, const uint8_t* raw, int len) override {
    _observer.stageRaw(snr, rssi, raw, len);
  }
  void onHeard(const mesh::Packet* packet, int len) override {
    _observer.capture(packet, radio_driver.packetScore(radio_driver.getLastSNR(), len));
  }
  void onSent(const mesh::Packet* packet, int) override { _observer.captureTx(packet); }

  bool needsAwake() const override { return _observer.needsAwake(); }

  void beforeReboot(FILESYSTEM*) override { _observer.flush(); }

  bool handleCommand(uint32_t, char* command, char* reply, const ClientInfo*, Stream*) override {
    return _observer.handleCommand(command, reply);
  }
};

RepeaterFeature& observerFeature() { static ObserverFeature f; return f; }

#endif
