// Native tests for the power settings.

#include <gtest/gtest.h>
#include <string>
#include "FakeMesh.h"
#include "ForkConfig.h"

RepeaterFeature& powerFeature();

static uint8_t g_applied_sf;
static float g_applied_bw;

// The driver side of CommonRadioPrefs needs a radio; the test only checks it's asked.
bool CommonRadioPrefs::applyRxPowerSaving(uint8_t sf, float bw) {
  g_applied_sf = sf;
  g_applied_bw = bw;
  return true;
}
bool CommonRadioPrefs::getByKey(const char*, char*, size_t) { return false; }
bool CommonRadioPrefs::setByKey(const char*, const char*) { return false; }

class TextStream : public Stream {
  std::string _text;
  size_t _pos = 0;
public:
  explicit TextStream(const std::string& t = "") : _text(t) { }
  int available() override { return (int)(_text.size() - _pos); }
  int read() override { return _pos < _text.size() ? (uint8_t)_text[_pos++] : -1; }
  int peek() override { return _pos < _text.size() ? (uint8_t)_text[_pos] : -1; }
  size_t write(uint8_t c) override { _text += (char)c; return 1; }
};

struct PowerTest : public ::testing::Test {
  NativeFS fs;
  ForkConfig store;
  MyMesh mesh;
  RepeaterFeature& power = powerFeature();
  char reply[160];

  void SetUp() override {
    g_cpu_mhz = 160;
    g_cpu_refuses = false;
    g_power_build_needs_80 = false;
    g_applied_sf = 0;
    power.setup(mesh, store);
  }
  const char* run(const char* command) {
    char buf[160];
    strcpy(buf, command);
    strcpy(reply, "(not ours)");
    power.handleCommand(0, buf, reply, nullptr, nullptr);
    return reply;
  }
};

TEST_F(PowerTest, EverythingIsOffOnANewNode) {
  power.begin(&fs);
  EXPECT_EQ(g_cpu_mhz, 160u);
  EXPECT_STREQ(run("get cpu.freq"), "> default");
  EXPECT_EQ(mesh.prefs.rxps.enabled, 0);
  EXPECT_EQ(mesh.prefs.rxps.level, 6);
  EXPECT_EQ(mesh.prefs.rxps.preamble, 16);
  EXPECT_EQ(mesh.prefs.powersaving_enabled, 0);
}

TEST_F(PowerTest, SlowsTheProcessorAndPutsItBack) {
  EXPECT_STREQ(run("set cpu.freq 80"), "OK - 80 MHz");
  EXPECT_EQ(g_cpu_mhz, 80u);
  EXPECT_EQ(mesh.saves, 1);
  EXPECT_STREQ(run("get cpu.freq"), "> 80");
  EXPECT_STREQ(run("set cpu.freq 0"), "OK - default");
  EXPECT_EQ(g_cpu_mhz, 160u);   // the board's own, not an assumed 240
}

// Wi-Fi and ESP-NOW stop working under 80 MHz.
TEST_F(PowerTest, ObserverAndBridgeBuildsCountAnythingUnder80As80) {
  g_power_build_needs_80 = true;
  EXPECT_STREQ(run("set cpu.freq 40"), "OK - 80 MHz (this build needs at least 80)");
  EXPECT_EQ(g_cpu_mhz, 80u);
  EXPECT_STREQ(run("set cpu.freq 160"), "OK - 160 MHz");
  mesh.prefs.cpu_freq_mhz = 40;   // saved by an earlier build
  power.begin(&fs);
  EXPECT_EQ(g_cpu_mhz, 80u);
  g_cpu_mhz = 40;                 // a board that starts slow
  power.setup(mesh, store);
  EXPECT_STREQ(run("set cpu.freq 0"), "OK - default");
  EXPECT_EQ(g_cpu_mhz, 80u);
}

// The clock is in use, but a restart would bring the old one back: say so.
TEST_F(PowerTest, AFailedSaveIsReported) {
  mesh.save_fails = true;
  EXPECT_STREQ(run("set cpu.freq 80"), CLI_ERR_NOT_SAVED);
  EXPECT_EQ(g_cpu_mhz, 80u);
  g_power_build_needs_80 = true;
  EXPECT_STREQ(run("set cpu.freq 40"), CLI_ERR_NOT_SAVED);
  EXPECT_STREQ(run("set cpu.freq 0"), CLI_ERR_NOT_SAVED);
  mesh.save_fails = false;
  EXPECT_STREQ(run("set cpu.freq 160"), "OK - 160 MHz");
}

TEST_F(PowerTest, PlainBuildsStillAllow40) {
  EXPECT_STREQ(run("set cpu.freq 40"), "OK - 40 MHz");
  EXPECT_EQ(g_cpu_mhz, 40u);
}

TEST_F(PowerTest, NoSlowClockWhileTheUpdatePageIsOpen) {
  run("start ota");   // the board's command: not answered here
  EXPECT_STREQ(run("start ota"), "(not ours)");
  g_cpu_mhz = 80;     // as the board left it
  mesh.saves = 0;
  EXPECT_STREQ(run("set cpu.freq 40"), "Err - cpu.freq must be 80 or more while the update page is open");
  EXPECT_EQ(g_cpu_mhz, 80u);
  EXPECT_EQ(mesh.saves, 0);
  EXPECT_NE(mesh.prefs.cpu_freq_mhz, 40);
  EXPECT_STREQ(run("set cpu.freq 160"), "OK - 160 MHz");
  EXPECT_STREQ(run("set cpu.freq 80"), "OK - 80 MHz");
}

TEST_F(PowerTest, SavedClockIsUsedAtStartUp) {
  mesh.prefs.cpu_freq_mhz = 80;
  power.begin(&fs);
  EXPECT_EQ(g_cpu_mhz, 80u);
}

TEST_F(PowerTest, RefusesAnyOtherClock) {
  for (const char* c : {"set cpu.freq 20", "set cpu.freq 79", "set cpu.freq 320", "set cpu.freq -80",
                        "set cpu.freq 80x", "set cpu.freq ", "set cpu.freq fast", "set cpu.freq 65616"}) {
    EXPECT_STREQ(run(c), "Err - cpu.freq must be 0, 40, 80, 160 or 240") << c;
  }
  EXPECT_EQ(g_cpu_mhz, 160u);
  EXPECT_EQ(mesh.saves, 0);
}

TEST_F(PowerTest, ADamagedSavedClockIsIgnored) {
  mesh.prefs.cpu_freq_mhz = 13;
  power.begin(&fs);
  EXPECT_EQ(g_cpu_mhz, 160u);
  EXPECT_STREQ(run("get cpu.freq"), "> default");
}

TEST_F(PowerTest, HandsTheDutyCycleToTheRadioWithItsNewSettings) {
  power.onRadioParams(8, 62.5f);
  EXPECT_EQ(g_applied_sf, 8);
  EXPECT_EQ(g_applied_bw, 62.5f);
}

TEST_F(PowerTest, LeavesOtherCommandsAlone) {
  EXPECT_STREQ(run("get cpu.freqs"), "(not ours)");
  EXPECT_STREQ(run("get radio.rxps"), "(not ours)");
  EXPECT_STREQ(run("powersaving"), "(not ours)");
}

// The keys BBN Brew 0.3.2 and 0.3.3 write to prefs.json.
TEST_F(PowerTest, ReadsWhatBbnBrewSaved) {
  TextStream in("{name:\"n\",radio:{sf:8,rxps_en:1,rxps_rx_us:25313,rxps_sleep_us:11882,"
                "rxps_level:7,rxps_preamble:32},power:{adc_mult:0,pwr_sav_en:1,cpu_mhz:80}}");
  ASSERT_TRUE(mesh.prefs.loadSerial(in));
  EXPECT_EQ(mesh.prefs.rxps.enabled, 1);
  EXPECT_EQ(mesh.prefs.rxps.rx_us, 25313u);
  EXPECT_EQ(mesh.prefs.rxps.sleep_us, 11882u);
  EXPECT_EQ(mesh.prefs.rxps.level, 7);
  EXPECT_EQ(mesh.prefs.rxps.preamble, 32);
  EXPECT_EQ(mesh.prefs.powersaving_enabled, 1);
  EXPECT_EQ(mesh.prefs.cpu_freq_mhz, 80);
}

// Amplifier power saving is off unless the owner's saved setting says otherwise.
TEST_F(PowerTest, AmplifierSavingIsOffUnlessSavedOn) {
  EXPECT_EQ(mesh.prefs.getRadioPrefs()->getFEMRxps(), 0);
  TextStream without("{radio:{sf:8,rxps_en:1}}");
  ASSERT_TRUE(mesh.prefs.loadSerial(without));
  EXPECT_EQ(mesh.prefs.getRadioPrefs()->getFEMRxps(), 0);
  TextStream with("{radio:{sf:8,fem_rxps:1}}");
  ASSERT_TRUE(mesh.prefs.loadSerial(with));
  EXPECT_EQ(mesh.prefs.getRadioPrefs()->getFEMRxps(), 1);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
