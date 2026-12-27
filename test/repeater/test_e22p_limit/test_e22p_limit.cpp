// The E22P boards (an SX1262 driving an external 30 dBm amplifier) may be driven at 20 dBm
// at most; more distorts the output. Their builds set MAX_LORA_TX_POWER=20, the one limit
// every way of setting a power goes through, and this suite is built with it. The chip itself
// takes up to 22, so only the limit stops 21 and 22.

#include <gtest/gtest.h>
#include <fstream>
#include <sstream>
#include "target.h"
#include "helpers/CommonRadioPrefs.h"
#include "helpers/TxPower.h"
#include "helpers/radiolib/CustomSX1262.h"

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

struct E22pLimit : public ::testing::Test {
  Prefs prefs;
  char reply[160];
  void SetUp() override {
    radio_driver = FakeTxRadio();   // the chip itself does -9 to 22
    prefs.tx = 20;                  // the E22P build's own start power
    radio_driver.setTxPower(prefs.tx);
  }
  std::string run(const char* command) {
    reply[0] = 0;
    EXPECT_TRUE(prefs.handleCommand(command, 0, reply));
    return reply;
  }
};

TEST_F(E22pLimit, TheLimitIsTwentyAndTheChipIsNotWhatStopsIt) {
  EXPECT_EQ(TX_POWER_MAX_DBM, 20);
  radio_driver.setTxPower(22);
  EXPECT_TRUE(radio_driver.lastTxPowerOk());   // the chip would do 22
}

// Command, NOC and fleet: a NOC feed never sets a power, and a fleet job runs the same
// `set tx` command as an admin does, so this is the one place both go through.
TEST_F(E22pLimit, SetTxStopsAtTwenty) {
  for (int p = -9; p <= 20; p++) {
    EXPECT_EQ(run((std::string("set tx ") + std::to_string(p)).c_str()), "OK") << p;
    EXPECT_EQ(radio_driver.dbm, p);
  }
  EXPECT_EQ(run("set tx 14"), "OK");
  for (const char* bad : {"21", "22", "23", "30", "127", "200"}) {
    const std::string answer = run((std::string("set tx ") + bad).c_str());
    EXPECT_EQ(answer.substr(0, 5), "Error") << bad << ": " << answer;
    EXPECT_EQ(prefs.tx, 14) << bad;
    EXPECT_EQ(radio_driver.dbm, 14) << bad;
  }
}

// Ham mode (in jhubert_extras) asks `dbm > TX_POWER_MAX_DBM` before it tries a power and brings a saved
// ham power through usableTxPower(): the same limit and function as here. Its own test belongs to the join.
//
// Start-up: a power saved before the limit (22 was the stock default) is brought down to 20,
// whatever else the file holds, and is never raised.
TEST(E22pStartUp, ASavedPowerOverTwentyBecomesTwenty) {
  for (int saved : {21, 22, 23, 30, 127}) {
    FakeTxRadio radio;
    radio.dbm = 20;
    const int8_t used = usableTxPower(radio, (int8_t)saved, 20);
    EXPECT_EQ(used, 20) << saved;
    EXPECT_EQ(radio.dbm, 20) << saved;
  }
  for (int saved = -9; saved <= 20; saved++) {
    FakeTxRadio radio;
    EXPECT_EQ(usableTxPower(radio, (int8_t)saved, 20), saved);
  }
}

// The driver itself refuses more, so code that goes straight to the radio can't pass the limit either.
TEST(E22pDriver, RefusesMoreThanTheBoardsLimit) {
  CustomSX1262 radio(nullptr);
  SX1262& chip = radio;   // as RadioLibWrapper sees it: the base class
  ASSERT_TRUE(radio.std_init());
  EXPECT_EQ(radio.chip_dbm, 20);   // LORA_TX_POWER, through begin()
  for (int p = -9; p <= 20; p++) {
    EXPECT_EQ(chip.setOutputPower(p), RADIOLIB_ERR_NONE) << p;
    EXPECT_EQ(radio.chip_dbm, p);
  }
  EXPECT_EQ(radio.setOutputPower(14), RADIOLIB_ERR_NONE);
  for (int p : {21, 22, 23, 127, -10}) {
    EXPECT_EQ(chip.setOutputPower(p), RADIOLIB_ERR_INVALID_OUTPUT_POWER) << p;
    EXPECT_EQ(radio.chip_dbm, 14) << p;
  }
}

// The driver refuses more than the limit too, and a board may start far below it (the XIAO
// E22P at 5, a Station G2 at 7 with a limit of 19). A saved 21 or 22 becomes the limit, not
// that low start power. A saved 23 or more never worked, so it doesn't raise the power.
TEST(E22pStartUp, ASavedPowerOverTheLimitBecomesTheLimitWhereTheDriverRefusesItToo) {
  for (int saved : {21, 22}) {
    FakeTxRadio radio;
    radio.highest = 20;
    radio.dbm = 5;
    EXPECT_EQ(usableTxPower(radio, (int8_t)saved, 5), 20) << saved;
    EXPECT_EQ(radio.dbm, 20) << saved;
  }
  for (int saved : {23, 30, 127}) {
    FakeTxRadio radio;
    radio.highest = 20;
    radio.dbm = 5;
    EXPECT_EQ(usableTxPower(radio, (int8_t)saved, 5), 5) << saved;
    EXPECT_EQ(radio.dbm, 5) << saved;
  }
}

// The builds that carry the limit.
static std::string readFile(const char* path) {
  std::ifstream in(path);
  std::stringstream text;
  text << in.rdbuf();
  return text.str();
}

static std::string section(const std::string& file, const std::string& name) {
  const size_t at = file.find("\n" + name + "\n");
  if (at == std::string::npos) return "";
  const size_t from = at + 1;
  const size_t next = file.find("\n[", from);
  return file.substr(from, next == std::string::npos ? std::string::npos : next - from);
}

TEST(E22pBuilds, EveryE22pThirtyDbmBoardSetsTheLimitAndStartsAtIt) {
  const std::string ini = readFile("variants/ikoka_nano_nrf/platformio.ini");
  ASSERT_FALSE(ini.empty()) << "run from the project folder";
  const std::string board = section(ini, "[ikoka_nano_nrf_e22p_30dbm]");
  ASSERT_FALSE(board.empty());
  EXPECT_NE(board.find("-D MAX_LORA_TX_POWER=20"), std::string::npos);
  EXPECT_NE(board.find("-D LORA_TX_POWER=20"), std::string::npos);
  // No second limit beside the shared one.
  EXPECT_EQ(ini.find("SX1262_PA_MAX_DRIVE_DBM"), std::string::npos);
  for (const char* role : {"repeater", "room_server", "companion_radio_usb", "companion_radio_ble"}) {
    const std::string env = std::string("[env:ikoka_nano_nrf_e22p_30dbm_") + role + "]";
    const std::string text = section(ini, env);
    ASSERT_FALSE(text.empty()) << env;
    EXPECT_NE(text.find("${ikoka_nano_nrf_e22p_30dbm.build_flags}"), std::string::npos) << env;
  }
}

TEST(E22pBuilds, TheXiaoE22pRepeaterStartsAtFiveAndSetsTheLimit) {
  const std::string ini = readFile("variants/xiao_nrf52/platformio.ini");
  ASSERT_FALSE(ini.empty()) << "run from the project folder";
  const std::string env = section(ini, "[env:Xiao_nrf52_E22P_repeater]");
  ASSERT_FALSE(env.empty());
  EXPECT_NE(env.find("build_unflags = -D LORA_TX_POWER=22"), std::string::npos);
  EXPECT_NE(env.find("-D LORA_TX_POWER=5"), std::string::npos);
  EXPECT_NE(env.find("-D MAX_LORA_TX_POWER=20"), std::string::npos);
  EXPECT_NE(env.find("extends = env:Xiao_nrf52_repeater"), std::string::npos);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
