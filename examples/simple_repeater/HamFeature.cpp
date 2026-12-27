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

  static const char* whyNotPower(void* ctx, int8_t dbm) {
    static const char unusable[] = "not a power this node can use";
    if (dbm > TX_POWER_MAX_DBM) return unusable;   // not even tried: the amplifier may be on
    HamFeature& f = *(HamFeature*)ctx;
    const char* why = NULL;
    radio_driver.setTxPower(dbm);
    if (radio_driver.txPowerBusy()) why = "sending a packet, try again";
    else if (!radio_driver.lastTxPowerOk()) why = unusable;
    // Back to the normal power. Ham power is set again before the next public packet.
    const int8_t normal = f._mesh->getNodePrefs()->tx_power_dbm;
    radio_driver.setTxPower(normal);
    f._ham.noteRadioPower(normal, radio_driver.lastTxPowerOk());
    return why;
  }

public:
  void setup(MyMesh& mesh, ForkConfig& store) override {
    _mesh = &mesh;
    store.addFeature(FORK_FIELD_HAM, _ham);
    _ham.setPowerCheck(whyNotPower, this);
  }

  void loop(FILESYSTEM* fs) override {
    _ham.loop(millis(), fs, advertName());
    // A station ID is an ordinary zero-hop advert. The normal advert times are
    // left alone, and any advert at all counts as an ID.
    if (_ham.idDue(millis())) _mesh->sendSelfAdvertisement(HAM_ID_SEND_DELAY_MS, false);
  }

  int savedKeys(uint8_t tag, mesh::GroupChannel channels[], int max, int count) const override {
    return count + _ham.savedKeys(tag, channels, max, count);
  }
  void onSelfAdvert() override { _ham.noteAdvertOnAir(millis()); }
  void onTxPower(int8_t dbm) override {
    _ham.noteRadioPower(dbm, radio_driver.lastTxPowerOk());
    _ham.checkSavedPower(radio_driver, dbm);
  }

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
