// A node that's low on battery still answers to its fleet.

#include <gtest/gtest.h>
#include "FakeMesh.h"
#include "FleetFeature.h"
#include "FleetManager.h"
#include "RepeaterFeatures.h"

FakeBoard board;
RepeaterFeature& fleetFeature();
RepeaterFeature& fleetBattery();
RepeaterFeature& batteryFeature();

void addRepeaterFeatures(RepeaterFeatures& features) {   // in RepeaterFeatureList.cpp's order
  features.add(fleetFeature());
  features.add(fleetBattery());
  features.add(batteryFeature());
}

struct FleetBatteryTest : public ::testing::Test {
  NativeFS fs;
  MyMesh mesh;
  RepeaterFeatures features;
  mesh::GroupChannel chan;
  char reply[160];

  void SetUp() override {
    g_mock_millis = 1000;
    board.mV = 4200;
    features.begin(mesh, &fs);
    run("fleet chan set 00112233445566778899aabbccddeeff");
    run("fleet on");
    run("battery 3400");
    memset(&chan, 0, sizeof(chan));
    chan.hash[0] = fleetManager().getChanHash();
    memcpy(chan.secret, fleetManager().getChanSecret(), 32);
  }
  void run(const char* command) {
    char buf[160];
    strcpy(buf, command);
    ASSERT_TRUE(features.handleCommand(0, buf, reply, nullptr, nullptr));
  }
  void readings(int n) {
    for (int i = 0; i < n; i++) {
      features.beforeLoop(&fs);
      features.loop(&fs);
      g_mock_millis += 30000;
    }
  }
  void deliver(mesh::Packet& packet, const char* text) {
    uint8_t data[MAX_PACKET_PAYLOAD] = { 0 };
    memcpy(data, &mesh.rtc.now, 4);
    strcpy((char*)data + 5, text);
    packet.header = PAYLOAD_TYPE_GRP_TXT << PH_TYPE_SHIFT;
    packet.payload_len = 30;
    packet.payload[0] = chan.hash[0];
    memcpy(packet.payload + 1, data, 29);
    features.onGroupData(&packet, PAYLOAD_TYPE_GRP_TXT, chan, data, 5 + strlen(text));
  }
};

TEST_F(FleetBatteryTest, ALowNodeStillRunsAndRelaysFleetJobs) {
  board.mV = 3300;
  readings(3);
  EXPECT_EQ(mesh.sent, (std::vector<std::string>{"hill: BATT SUSPEND 3300mV"}));

  mesh::Packet job, other;
  deliver(job, "sam: !id j1\nset a");
  EXPECT_TRUE(features.allowForward(&job));
  other.header = PAYLOAD_TYPE_GRP_TXT << PH_TYPE_SHIFT;
  other.payload_len = 30;
  EXPECT_FALSE(features.allowForward(&other));
  readings(2);   // the first saves the job's date, the next runs it
  EXPECT_EQ(mesh.ran, (std::vector<std::string>{"set a"}));
  run("battery");
  EXPECT_NE(strstr(reply, "SUSPENDED"), nullptr);
  EXPECT_NE(strstr(reply, "drops 1"), nullptr) << reply;   // the fleet's isn't counted

  board.mV = 3700;
  readings(3);
  EXPECT_EQ(mesh.sent.back(), "hill: BATT RESUME 3700mV");
  EXPECT_TRUE(features.allowForward(&other));
}

TEST_F(FleetBatteryTest, NoAlertWithFleetOff) {
  run("fleet off");
  board.mV = 3300;
  readings(3);
  EXPECT_TRUE(mesh.sent.empty());
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
