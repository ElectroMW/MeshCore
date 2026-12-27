// Ham mode as the repeater sees it, and settings from older firmware.

#include <gtest/gtest.h>
#include "FakeMesh.h"
#include "ForkConfig.h"
#include "HamMode.h"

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
