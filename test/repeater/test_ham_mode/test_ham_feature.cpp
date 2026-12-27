// Ham mode as the repeater sees it, and settings from older firmware.

#include <gtest/gtest.h>
#include "FakeMesh.h"
#include "ForkConfig.h"
#include "HamMode.h"
#include "helpers/TxPower.h"
#include <algorithm>

FakeRadio radio_driver;
RepeaterFeature& hamFeature();

struct HamFeatureTest : public ::testing::Test {
  NativeFS fs;
  ForkConfig store;
  MyMesh mesh;
  RepeaterFeature& ham = hamFeature();
  mesh::Packet advert, message;
  char reply[160];

  void SetUp() override {
    g_mock_millis = 1000;
    radio_driver = FakeRadio();
    mesh.feature = &ham;
    advert.header = PAYLOAD_TYPE_ADVERT << PH_TYPE_SHIFT;
    message.header = PAYLOAD_TYPE_TXT_MSG << PH_TYPE_SHIFT;
    ham.setup(mesh, store);
  }
  void start(NativeFS& from) {
    store.begin(&from);
    ham.onTxPower(10);
    ham.loop(&from);
  }
  const char* run(const char* command) {
    char buf[160];
    strcpy(buf, command);
    strcpy(reply, "(not ours)");
    ham.handleCommand(0, buf, reply, nullptr, nullptr);
    return reply;
  }
  void turnOn() {
    run("ham callsign n0call");
    run("ham tx 27");
    run("ham on");
  }
};

TEST_F(HamFeatureTest, OffUntilTheOwnerTurnsItOn) {
  start(fs);
  EXPECT_STREQ(run("ham"), "off - all packets use normal tx power");
  EXPECT_STREQ(run("hammer"), "(not ours)");
  EXPECT_TRUE(ham.beforeTransmit(&advert));
  EXPECT_EQ(radio_driver.dbm, 10);
  EXPECT_EQ(mesh.adverts, 0);
}

TEST_F(HamFeatureTest, OnlyPublicPacketsGetHamPower) {
  start(fs);
  turnOn();
  EXPECT_TRUE(ham.beforeTransmit(&advert));
  EXPECT_EQ(radio_driver.dbm, 27);
  EXPECT_TRUE(ham.beforeTransmit(&message));
  EXPECT_EQ(radio_driver.dbm, 10);
}

TEST_F(HamFeatureTest, APrivatePacketIsHeldIfPowerCannotGoBack) {
  start(fs);
  turnOn();
  ham.beforeTransmit(&advert);
  radio_driver.ok = false;
  EXPECT_FALSE(ham.beforeTransmit(&message));
  run("ham off");
  EXPECT_FALSE(ham.beforeTransmit(&message));
  radio_driver.ok = true;
  EXPECT_TRUE(ham.beforeTransmit(&message));
  EXPECT_EQ(radio_driver.dbm, 10);
}

TEST_F(HamFeatureTest, HamTxRefusesWhatTheRadioCannotDo) {
  radio_driver.refuse_above = 22;
  start(fs);
  run("ham callsign n0call");
  run("ham on");
  EXPECT_STREQ(run("ham tx 20"), "OK - ham tx set to 20 dBm");
  EXPECT_STREQ(run("ham tx 30"), "Err - not a power this node can use");
  EXPECT_STREQ(run("ham tx"), "ham tx is 20 dBm");
  EXPECT_EQ(radio_driver.dbm, 10);   // the check put the radio back
}

#ifdef MAX_LORA_TX_POWER
TEST_F(HamFeatureTest, HamPowerStaysWithinTheBoardsLimit) {
  start(fs);
  EXPECT_STREQ(run("ham tx 28"), "OK - ham tx set to 28 dBm");
  const int writes = radio_driver.writes;
  EXPECT_STREQ(run("ham tx 29"), "Err - not a power this node can use");
  EXPECT_EQ(radio_driver.writes, writes);   // not even tried
  NativeFS old;
  HamMode writer;
  writer.setCallsign("N0CALL");
  writer.setHamDbm(30);
  writer.setEnabled(true);
  ASSERT_TRUE(writer.save(&old));
  start(old);
  EXPECT_STREQ(run("ham tx"), "ham tx is 28 dBm");
  EXPECT_TRUE(ham.beforeTransmit(&advert));
  EXPECT_EQ(radio_driver.dbm, 28);
  run("ham off");
  ham.loop(&fs);
}
#endif

// While an SX1276 sends a public packet, neither `ham tx` nor `set tx` can touch
// its power. The private packet after it must still not go out at ham power.
TEST_F(HamFeatureTest, APowerCommandWhileSendingLeavesHamPowerNowhere) {
  start(fs);
  turnOn();
  EXPECT_TRUE(ham.beforeTransmit(&advert));
  radio_driver.sending = true;
  EXPECT_STREQ(run("ham tx 5"), "Err - sending a packet, try again");
  EXPECT_STREQ(run("ham tx"), "ham tx is 27 dBm");
  radio_driver.setTxPower(5);   // `set tx 5`, refused
  ham.onTxPower(10);
  EXPECT_EQ(radio_driver.dbm, 27);
  radio_driver.sending = false;
  EXPECT_TRUE(ham.beforeTransmit(&message));
  EXPECT_EQ(radio_driver.dbm, 10);
}

// Every saved normal power with every saved ham power, on two radios: after a
// restart a private packet and an advert always go out, whichever is first, and
// never above what was set.
TEST_F(HamFeatureTest, NoSavedPowersStopPackets) {
  FakeRadio sx1262, sx1276;
  sx1262.refuse_below = -9;
  sx1262.refuse_above = 22;
  sx1276.refuse_below = -4;
  sx1276.refuse_above = 20;
  sx1276.gap = true;
  for (const FakeRadio& radio : {sx1262, sx1276}) {
    for (int ham_dbm = -9; ham_dbm <= 30; ham_dbm++) {
      NativeFS saved;
      HamMode writer;
      writer.setCallsign("N0CALL");
      writer.setHamDbm(ham_dbm);
      writer.setEnabled(true);
      ASSERT_TRUE(writer.save(&saved));
      for (int normal = -128; normal <= 127; normal++) {
        SCOPED_TRACE(testing::Message() << "tx " << normal << ", ham tx " << ham_dbm);
        NativeFS disk = saved;
        store.begin(&disk);
        radio_driver = radio;
        // As MyMesh::begin() does it.
        mesh.prefs.tx_power_dbm = usableTxPower(radio_driver, (int8_t)normal, 10);
        const int used = mesh.prefs.tx_power_dbm;
        ham.onTxPower(used);
        ASSERT_EQ(radio_driver.dbm, used);

        const bool advert_first = normal & 1;
        if (advert_first) ASSERT_TRUE(ham.beforeTransmit(&advert));
        ASSERT_TRUE(ham.beforeTransmit(&message));
        ASSERT_EQ(radio_driver.dbm, used);
        ASSERT_TRUE(ham.beforeTransmit(&advert));
        if (radio.accepts(ham_dbm) && ham_dbm <= TX_POWER_MAX_DBM) ASSERT_EQ(radio_driver.dbm, ham_dbm);
        else ASSERT_LE(radio_driver.dbm, std::max(ham_dbm, used));
        if (normal >= radio.refuse_below) ASSERT_LE(used, normal);
        ASSERT_TRUE(ham.beforeTransmit(&message));
        ASSERT_EQ(radio_driver.dbm, used);
        run("ham off");
        ASSERT_TRUE(ham.beforeTransmit(&message));
        ASSERT_TRUE(ham.beforeTransmit(&advert));
        ASSERT_EQ(radio_driver.dbm, used);
      }
    }
  }
}

TEST_F(HamFeatureTest, ANewNormalPowerIsUsedAtOnce) {
  start(fs);
  turnOn();
  ham.beforeTransmit(&advert);
  mesh.prefs.tx_power_dbm = 5;   // `set tx 5` writes the radio itself
  radio_driver.dbm = 5;
  ham.onTxPower(5);
  ham.beforeTransmit(&message);
  EXPECT_EQ(radio_driver.dbm, 5);
  ham.beforeTransmit(&advert);
  EXPECT_EQ(radio_driver.dbm, 27);
}

TEST_F(HamFeatureTest, IdentifiesEveryTenMinutes) {
  start(fs);
  turnOn();
  ham.loop(&fs);
  EXPECT_EQ(mesh.adverts, 1);   // on turning it on
  g_mock_millis += 9 * 60000;
  ham.loop(&fs);
  EXPECT_EQ(mesh.adverts, 1);
  ham.onSelfAdvert();           // an ordinary advert counts
  g_mock_millis += 9 * 60000;
  ham.loop(&fs);
  EXPECT_EQ(mesh.adverts, 1);
  g_mock_millis += 60000;
  ham.loop(&fs);
  EXPECT_EQ(mesh.adverts, 2);
}

TEST_F(HamFeatureTest, ReadsTheOldSettingsFileOnce) {
  NativeFS old;
  HamMode writer;
  writer.setCallsign("N0CALL");
  writer.setHamDbm(27);
  writer.addTag("#test");
  writer.setEnabled(true);
  ASSERT_TRUE(writer.save(&old));
  ASSERT_EQ(old.files["/ham_cfg"].size(), 154u);

  start(old);
  EXPECT_FALSE(old.exists("/ham_cfg"));
  start(old);   // from the shared file from then on
  EXPECT_STREQ(run("ham tx"), "ham tx is 27 dBm");
  EXPECT_STREQ(run("ham channels"), "Public, #test");
  EXPECT_STREQ(run("ham callsign"), "callsign is N0CALL");
  ham.beforeTransmit(&advert);
  EXPECT_EQ(radio_driver.dbm, 27);
}
