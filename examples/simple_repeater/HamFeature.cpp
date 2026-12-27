// HamFeature.cpp: connects ham mode (HamMode.h) to the repeater and its radio.

#include "CliUtil.h"
#include "HamMode.h"

#ifndef HAM_FEATURE_HOST_HEADER
  #define HAM_FEATURE_HOST_HEADER "MyMesh.h"
#endif
#include HAM_FEATURE_HOST_HEADER

class HamFeature : public RepeaterFeature {
  MyMesh* _mesh = NULL;
  HamMode _ham;

  HamAdvertName advertName() const {
    const NodePrefs* prefs = _mesh->getNodePrefs();
    return HamAdvertName(prefs->node_name, prefs->advert_loc_policy != ADVERT_LOC_NONE);
  }

  static bool probeRadio(void*, int8_t dbm) {
    radio_driver.setTxPower(dbm);
    return radio_driver.lastTxPowerOk();
  }

public:
  void setup(MyMesh& mesh, ForkConfig& store) override {
    _mesh = &mesh;
    store.addFeature(FORK_FIELD_HAM, _ham);
    _ham.setPowerProbe(probeRadio, NULL);
  }

  void loop(FILESYSTEM* fs) override {
    _ham.loop(millis(), fs, advertName());
    // A station ID is an ordinary zero-hop advert. The normal advert times are
    // left alone, and any advert at all counts as an ID.
    if (_ham.idDue(millis())) _mesh->sendSelfAdvertisement(HAM_ID_SEND_DELAY_MS, false);
  }

  void onSelfAdvert() override { _ham.noteAdvertOnAir(millis()); }
  void onTxPower(int8_t dbm) override { _ham.noteRadioPower(dbm, radio_driver.lastTxPowerOk()); }

  bool beforeTransmit(mesh::Packet* packet) override {
    return _ham.prepareTransmit(radio_driver, packet, advertName(), _mesh->getNodePrefs()->tx_power_dbm);
  }

  bool handleCommand(uint32_t, char* command, char* reply, const ClientInfo*, Stream*) override {
    const char* sub = cliCommandValue(command, "ham");
    if (!sub) return false;
    hamCLI(_ham, advertName(), sub, reply);
    return true;
  }
};

RepeaterFeature& hamFeature() { static HamFeature f; return f; }
