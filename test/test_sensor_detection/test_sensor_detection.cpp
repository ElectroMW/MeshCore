#include <gtest/gtest.h>
#include <helpers/sensors/SensorDetection.h>

namespace {
struct FakeWire {
  uint8_t transfer_status = 0;
  uint8_t length = 2;
  int manufacturer[2] = {0x54, 0x49};
  uint8_t offset = 0;

  void beginTransmission(uint8_t addr) { EXPECT_EQ(addr, 0x41); }
  void write(uint8_t reg) { EXPECT_EQ(reg, 0xFE); }
  uint8_t endTransmission() { return transfer_status; }
  uint8_t requestFrom(uint8_t addr, uint8_t count) {
    EXPECT_EQ(addr, 0x41);
    EXPECT_EQ(count, 2);
    offset = 0;
    return length;
  }
  int read() { return manufacturer[offset++]; }
};
}

TEST(SensorDetection, DistinguishesTIManufacturerIdFromAnINA219OrFailedRead) {
  FakeWire wire;
  EXPECT_TRUE(hasTIManufacturerID(wire, 0x41));
  wire.manufacturer[1] = 0;
  EXPECT_FALSE(hasTIManufacturerID(wire, 0x41));
  wire.manufacturer[1] = -1;
  EXPECT_FALSE(hasTIManufacturerID(wire, 0x41));
  wire.manufacturer[1] = 0x49;
  wire.length = 1;
  EXPECT_FALSE(hasTIManufacturerID(wire, 0x41));
  wire.length = 2;
  wire.transfer_status = 2;
  EXPECT_FALSE(hasTIManufacturerID(wire, 0x41));
}

TEST(SensorDetection, BsecClaimsAddressOnlyWhenChipAndLibrarySucceed) {
  EXPECT_TRUE(bsecProbeSucceeded(0, 0));
  EXPECT_FALSE(bsecProbeSucceeded(-3, 0));
  EXPECT_FALSE(bsecProbeSucceeded(0, -1));
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
