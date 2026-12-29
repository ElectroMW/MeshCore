// Native tests for RepeaterFeatures: hook order, early stops, and the example.

#include <gtest/gtest.h>
#include <string>
#include "RepeaterFeatures.h"

class MyMesh { };   // the hooks only pass it on

static std::string calls;

struct Probe : public RepeaterFeature {
  char name;
  bool answer = true;     // from the hooks that can stop the rest
  explicit Probe(char n) : name(n) { }
  void note(const char* what) { calls += name; calls += what; calls += ' '; }
  void setup(MyMesh&, ForkConfig&) override { note("setup"); }
  void begin(FILESYSTEM*) override { note("begin"); }
  void loop(FILESYSTEM*) override { note("loop"); }
  bool handleCommand(uint32_t, char*, char*, const ClientInfo*, Stream*) override { note("cmd"); return !answer; }
  int addChannels(const uint8_t*, mesh::GroupChannel[], int max, int count) override { note("chan"); return count + 1; }
  bool onGroupData(mesh::Packet*, uint8_t, const mesh::GroupChannel&, uint8_t*, size_t) override { note("group"); return answer; }
  void onHeardRaw(float, float, const uint8_t*, int) override { note("raw"); }
  void onTxPower(int8_t) override { note("power"); }
  void onSelfAdvert() override { note("advert"); }
  void beforeLoop(FILESYSTEM*) override { note("early"); }
  void onRadioParams(uint8_t, float) override { note("radio"); }
  bool needsAwake() const override { return !answer; }
  void beforeReceive(mesh::Packet*) override { note("before"); }
  void afterReceive(mesh::Packet*) override { note("after"); }
  bool allowForward(const mesh::Packet*) override { note("allow"); return answer; }
  bool confirmForward(const mesh::Packet*) override { note("confirm"); return answer; }
  bool protects = false;
  uint8_t delay = 1;
  bool protectsRelay(const mesh::Packet*) override { return protects; }
  uint8_t relayDelayFactor(const mesh::Packet*) override { return delay; }
  bool beforeTransmit(mesh::Packet*) override { note("tx"); return answer; }
  void onHeard(const mesh::Packet*, int) override { note("heard"); }
  void onSent(const mesh::Packet*, int) override { note("sent"); }
};

RepeaterFeature& greetFeature();
static RepeaterFeature* installed[2];

// Stands in for RepeaterFeatureList.cpp.
void addRepeaterFeatures(RepeaterFeatures& features) {
  for (RepeaterFeature* f : installed) if (f) features.add(*f);
}

struct RepeaterFeaturesTest : public ::testing::Test {
  NativeFS fs;
  MyMesh mesh;
  mesh::Packet packet;
  mesh::GroupChannel channels[4];
  char reply[160];
  void SetUp() override { calls.clear(); installed[0] = installed[1] = NULL; reply[0] = 0; }
  std::string take() { std::string c = calls; calls.clear(); return c; }
};

TEST_F(RepeaterFeaturesTest, NoFeaturesChangesNothing) {
  RepeaterFeatures f;
  f.begin(mesh, &fs);
  f.loop(&fs);
  uint8_t hash = 1;
  char cmd[] = "get name";
  EXPECT_FALSE(f.handleCommand(0, cmd, reply, NULL, NULL));
  EXPECT_STREQ(cmd, "get name");
  EXPECT_EQ(f.addChannels(&hash, channels, 4), 0);
  EXPECT_TRUE(f.allowForward(&packet));
  EXPECT_TRUE(f.confirmForward(&packet));
  EXPECT_TRUE(fs.files.empty());
}

TEST_F(RepeaterFeaturesTest, HooksRunInListOrder) {
  Probe a('a'), b('b');
  installed[0] = &a; installed[1] = &b;
  RepeaterFeatures f;
  f.begin(mesh, &fs);
  EXPECT_EQ(take(), "asetup bsetup abegin bbegin ");
  f.loop(&fs);
  EXPECT_EQ(take(), "aloop bloop ");
  f.beforeReceive(&packet);
  f.afterReceive(&packet);
  EXPECT_EQ(take(), "abefore bbefore aafter bafter ");
  EXPECT_TRUE(f.allowForward(&packet));
  EXPECT_TRUE(f.confirmForward(&packet));
  EXPECT_EQ(take(), "aallow ballow aconfirm bconfirm ");
}

TEST_F(RepeaterFeaturesTest, FirstRefusalStopsTheRest) {
  Probe a('a'), b('b');
  a.answer = false;
  installed[0] = &a; installed[1] = &b;
  RepeaterFeatures f;
  f.begin(mesh, &fs);
  take();
  char cmd[] = "x";
  EXPECT_FALSE(f.allowForward(&packet));
  EXPECT_FALSE(f.confirmForward(&packet));
  f.onGroupData(&packet, 0, channels[0], NULL, 0);
  EXPECT_TRUE(f.handleCommand(0, cmd, reply, NULL, NULL));
  EXPECT_EQ(take(), "aallow aconfirm agroup acmd ");
}

TEST_F(RepeaterFeaturesTest, SendingHooks) {
  RepeaterFeatures none;
  none.begin(mesh, &fs);
  EXPECT_FALSE(none.relayProtected(&packet));
  EXPECT_EQ(none.relayDelayFactor(&packet), 1);
  EXPECT_TRUE(none.beforeTransmit(&packet));

  Probe a('a'), b('b');
  installed[0] = &a; installed[1] = &b;
  RepeaterFeatures f;
  f.begin(mesh, &fs);
  take();
  f.onHeard(&packet, 10);
  EXPECT_TRUE(f.beforeTransmit(&packet));
  f.onSent(&packet, 10);
  EXPECT_EQ(take(), "aheard bheard atx btx asent bsent ");
  EXPECT_FALSE(f.relayProtected(&packet));
  b.protects = true;
  EXPECT_TRUE(f.relayProtected(&packet));
  a.delay = 4; b.delay = 2;
  EXPECT_EQ(f.relayDelayFactor(&packet), 4);   // the largest, not the product
  a.answer = false;
  EXPECT_FALSE(f.beforeTransmit(&packet));
  EXPECT_EQ(take(), "atx ");
}

TEST_F(RepeaterFeaturesTest, ChannelsStopWhenFull) {
  Probe a('a'), b('b');
  installed[0] = &a; installed[1] = &b;
  RepeaterFeatures f;
  f.begin(mesh, &fs);
  uint8_t hash = 1;
  EXPECT_EQ(f.addChannels(&hash, channels, 4), 2);
  take();
  EXPECT_EQ(f.addChannels(&hash, channels, 1), 1);
  EXPECT_EQ(take(), "achan ");
}

// Keys a feature has saved, asked of every feature whether it is on or off. Never by addChannels().
TEST_F(RepeaterFeaturesTest, SavedKeysAreAskedOfEveryFeatureUntilFull) {
  struct Keeper : Probe {
    const RepeaterFeatures* list = nullptr;
    explicit Keeper(char n) : Probe(n) { }
    int savedKeys(uint8_t tag, mesh::GroupChannel channels[], int max, int count) const override {
      calls += name;
      calls += "saved ";
      if (count >= max) return count;
      channels[count] = mesh::GroupChannel{};
      channels[count].hash[0] = tag;
      return count + 1;
    }
    void joined(const RepeaterFeatures& features) override { list = &features; }
  } a('a'), b('b');
  Probe plain('p');
  installed[0] = &a; installed[1] = &plain;
  RepeaterFeatures f;
  f.begin(mesh, &fs);
  EXPECT_EQ(a.list, &f);
  take();
  const RepeaterFeatures& asked = f;
  EXPECT_EQ(asked.savedKeys(7, channels, 4), 1);   // the plain feature has none
  EXPECT_EQ(take(), "asaved ");
  EXPECT_EQ(channels[0].hash[0], 7);
  uint8_t hash = 7;
  f.addChannels(&hash, channels, 4);
  EXPECT_EQ(take(), "achan pchan ");                 // not asked for saved keys
  RepeaterFeatures two;
  two.add(a);
  two.add(b);
  EXPECT_EQ(two.savedKeys(7, channels, 1), 1);
  EXPECT_EQ(take(), "asaved ");                      // full after the first
  EXPECT_EQ(two.savedKeys(7, channels, 0), 0);
}

TEST_F(RepeaterFeaturesTest, EveryFeatureSeesRawPacketsAndTransmitPower) {
  Probe a('a'), b('b');
  installed[0] = &a; installed[1] = &b;
  RepeaterFeatures f;
  f.begin(mesh, &fs);
  take();
  const uint8_t raw[1] = { 0 };
  f.onHeardRaw(1.0f, -90.0f, raw, 1);
  f.onTxPower(10);
  EXPECT_EQ(take(), "araw braw apower bpower ");
}

TEST_F(RepeaterFeaturesTest, EveryFeatureSeesOwnAdverts) {
  Probe a('a'), b('b');
  installed[0] = &a; installed[1] = &b;
  RepeaterFeatures f;
  f.begin(mesh, &fs);
  take();
  f.onSelfAdvert();
  EXPECT_EQ(take(), "aadvert badvert ");
}

TEST_F(RepeaterFeaturesTest, RadioSettingsAndStayingAwake) {
  Probe a('a'), b('b');
  installed[0] = &a; installed[1] = &b;
  RepeaterFeatures f;
  EXPECT_FALSE(f.needsAwake());   // nothing added yet
  f.begin(mesh, &fs);
  take();
  f.beforeLoop(&fs);
  f.onRadioParams(8, 62.5f);
  EXPECT_EQ(take(), "aearly bearly aradio bradio ");
  EXPECT_FALSE(f.needsAwake());
  b.answer = false;   // any one of them is enough
  EXPECT_TRUE(f.needsAwake());
}

TEST_F(RepeaterFeaturesTest, ExampleFeatureSavesItsSetting) {
  installed[0] = &greetFeature();
  {
    RepeaterFeatures f;
    f.begin(mesh, &fs);
    char other[] = "greeting", ask[] = "greet", set[] = "greet good morning";
    EXPECT_FALSE(f.handleCommand(0, other, reply, NULL, NULL));
    EXPECT_TRUE(f.handleCommand(0, ask, reply, NULL, NULL));
    EXPECT_STREQ(reply, "> hello");
    EXPECT_TRUE(f.handleCommand(0, set, reply, NULL, NULL));
    EXPECT_STREQ(reply, "OK");
    f.loop(&fs);
    g_mock_millis += LAZY_SAVE_DELAY_MS + 1;
    f.loop(&fs);
    char change[] = "greet lost";   // never saved
    f.handleCommand(0, change, reply, NULL, NULL);
  }
  RepeaterFeatures restarted;
  restarted.begin(mesh, &fs);
  char ask[] = "greet";
  restarted.handleCommand(0, ask, reply, NULL, NULL);
  EXPECT_STREQ(reply, "> good morning");
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
