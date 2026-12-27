// `set tx`, and a saved power the radio or the board does not allow. The suite
// is built for a board with a limit of its own: MAX_LORA_TX_POWER is 19.

#include <gtest/gtest.h>
#include "target.h"
#include "helpers/CommonRadioPrefs.h"
#include "helpers/TxPower.h"

FakeTxRadio radio_driver;

struct Prefs : public CommonRadioPrefs {
  int8_t tx = 14;
  void structure() override {}
  float getFreq() const override { return 869.618f; }
  void setFreq(float) override {}
  float getBandwidth() const override { return 62.5f; }
  void setBandwidth(float) override {}
  uint8_t getSpreadFactor() const override { return 8; }
  void setSpreadFactor(uint8_t) override {}
  uint8_t getCodingRate() const override { return 5; }
  void setCodingRate(uint8_t) override {}
  float getAirtimeFactor() const override { return 1; }
  void setAirtimeFactor(float) override {}
  bool isCadEnabled() const override { return false; }
  void setCadEnabled(bool) override {}
  uint8_t getIntThresh() const override { return 0; }
  void setIntThresh(uint8_t) override {}
  uint8_t getRxGain() const override { return 0; }
  void setRxGain(uint8_t) override {}
  int8_t getTxPower() const override { return tx; }
  void setTxPower(int8_t dbm) override { tx = dbm; markDirty(); }
  float getRxDelay() const override { return 0; }
  void setRxDelay(float) override {}
  uint16_t getAgcResetInt() const override { return 0; }
  void setAgcResetInt(uint16_t) override {}
  uint8_t getHashMode() const override { return 0; }
  void setHashMode(uint8_t) override {}
  uint8_t getMultiAcks() const override { return 0; }
  void setMultiAcks(uint8_t) override {}
  float getFloodTxDelay() const override { return 0; }
  void setFloodTxDelay(float) override {}
  float getDirectTxDelay() const override { return 0; }
  void setDirectTxDelay(float) override {}
  uint8_t getFEMRxGain() const override { return 0; }
  void setFEMRxGain(uint8_t) override {}
  uint8_t getFEMTxGain() const override { return 0; }
  void setFEMTxGain(uint8_t) override {}
};

struct TxPowerTest : public ::testing::Test {
  Prefs prefs;
  char reply[160];
  void SetUp() override {
    radio_driver = FakeTxRadio();
    radio_driver.setTxPower(prefs.tx);
  }
  std::string run(const char* command) {
    reply[0] = 0;
    EXPECT_TRUE(prefs.handleCommand(command, 0, reply));
    return reply;
  }
};

TEST_F(TxPowerTest, SetsAPowerTheRadioDoes) {
  EXPECT_EQ(run("set tx 10"), "OK");
  EXPECT_EQ(prefs.tx, 10);
  EXPECT_EQ(radio_driver.dbm, 10);
  EXPECT_TRUE(prefs.isDirty());
  EXPECT_EQ(run("set tx -9"), "OK");
  EXPECT_EQ(run("set tx 19"), "OK");   // the board's limit
  EXPECT_EQ(radio_driver.dbm, 19);
}

TEST_F(TxPowerTest, RefusesWhatTheRadioOrTheBoardDoesNotAllow) {
  // 200 used to be stored as -56, and 270 as 14; 20 is over the board's limit.
  for (const char* bad : {"-20", "200", "270", "30", "20", "22", "-10", "99999999999", "abc", "", "nan"}) {
    const std::string answer = run((std::string("set tx ") + bad).c_str());
    EXPECT_EQ(answer.substr(0, 5), "Error") << bad << ": " << answer;
    EXPECT_NE(answer.find("still 14"), std::string::npos) << answer;
    EXPECT_EQ(prefs.tx, 14) << bad;
    EXPECT_EQ(radio_driver.dbm, 14) << bad;
    EXPECT_FALSE(prefs.isDirty()) << bad;
  }
}

// On an SX1276 the change would cut the packet off.
TEST_F(TxPowerTest, RefusesWhileThatWouldCutAPacketOff) {
  radio_driver.sending = true;
  EXPECT_EQ(run("set tx 10"), "Error: sending a packet, try again");
  EXPECT_EQ(prefs.tx, 14);
  EXPECT_EQ(radio_driver.dbm, 14);
  EXPECT_FALSE(radio_driver.lastTxPowerOk());   // so ham mode writes the power again
}

// ------------------------------------------------------- a power already saved

static int start(int saved, int board_default, FakeTxRadio radio = FakeTxRadio()) {
  radio.dbm = board_default;   // begin() leaves the radio on it
  const int8_t used = usableTxPower(radio, (int8_t)saved, (int8_t)board_default);
  if (!radio.broken) {
    EXPECT_EQ(radio.dbm, used) << saved;   // the setting says what is sent
    EXPECT_TRUE(radio.lastTxPowerOk()) << saved;
  }
  return used;
}

TEST(SavedTxPower, AGoodOneIsKept) {
  for (int p = -9; p <= 19; p++) EXPECT_EQ(start(p, 10), p);
}

// With an amplifier the number is not the power at the antenna. A Heltec V4
// saved at 30 sends at the board's 10 today; the chip's own 22 would be about
// 12 dB more than it has ever sent.
TEST(SavedTxPower, ARefusedOneStaysAtThePowerUsedToday) {
  EXPECT_EQ(start(30, 10), 10);
  EXPECT_EQ(start(-20, 10), 10);
  EXPECT_EQ(start(-56, 10), 10);   // `set tx 200` in older firmware
}

TEST(SavedTxPower, NeverOverTheBoardsLimit) {
  EXPECT_EQ(start(20, 7), 19);
  EXPECT_EQ(start(22, 7), 19);
  EXPECT_EQ(start(23, 7), 7);
}

// Today's power is not used when it is above the setting and a lower one works.
TEST(SavedTxPower, NeverRaisedOverTheSetting) {
  FakeTxRadio sx1276;
  sx1276.lowest = -4;
  sx1276.highest = 20;
  sx1276.gap = true;
  EXPECT_EQ(start(18, 20, sx1276), 17);
  EXPECT_EQ(start(19, 20, sx1276), 17);
}

TEST(SavedTxPower, EveryValueEndsOnOneTheRadioAndTheBoardAllow) {
  FakeTxRadio sx1262, sx1276;
  sx1276.lowest = -4;
  sx1276.highest = 20;
  sx1276.gap = true;
  for (const FakeTxRadio& radio : {sx1262, sx1276}) {
    for (int saved = -128; saved <= 127; saved++) {
      const int used = start(saved, 10, radio);
      EXPECT_TRUE(radio.accepts(used)) << saved;
      EXPECT_LE(used, 19) << saved;
      if (saved >= radio.lowest) EXPECT_LE(used, saved);
    }
  }
}

TEST(SavedTxPower, ARadioThatAlwaysReportsAFailureKeepsTheSetting) {
  FakeTxRadio radio;
  radio.broken = true;
  EXPECT_EQ(start(14, 19, radio), 14);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
