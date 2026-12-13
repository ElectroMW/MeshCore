#include <gtest/gtest.h>
#include <helpers/radiolib/SX1262AgcPatch.h>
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

TEST(BbnSensorDetection, DistinguishesTIManufacturerIdFromAnINA219OrFailedRead) {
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

TEST(BbnSensorDetection, BsecClaimsAddressOnlyWhenChipAndLibrarySucceed) {
  EXPECT_TRUE(bsecProbeSucceeded(0, 0));
  EXPECT_FALSE(bsecProbeSucceeded(-3, 0));
  EXPECT_FALSE(bsecProbeSucceeded(0, -1));
}

TEST(SX1262AgcPatch, PreservesOtherRegisterBitsAndSkipsWritesAfterFailedReads) {
  auto read = [](uint16_t reg, uint8_t* value, uint8_t length) {
    EXPECT_EQ(reg, 0x08B5);
    EXPECT_EQ(length, 1);
    *value = 0xA4;
    return 0;
  };
  unsigned writes = 0;
  auto write = [&](uint16_t reg, const uint8_t* value, uint8_t length) {
    EXPECT_EQ(reg, 0x08B5);
    EXPECT_EQ(length, 1);
    EXPECT_EQ(*value, 0xA5);
    ++writes;
  };

  applySX1262AgcPatch(read, write);
  EXPECT_EQ(writes, 1u);
  applySX1262AgcPatch([](uint16_t, uint8_t*, uint8_t) { return -1; }, write);
  EXPECT_EQ(writes, 1u);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
