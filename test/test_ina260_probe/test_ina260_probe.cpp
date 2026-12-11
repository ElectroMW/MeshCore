#include <gtest/gtest.h>
#include <helpers/sensors/INA260Probe.h>

namespace {
class FakeWire {
  uint8_t reg = 0;
  uint8_t bytesRead = 0;

public:
  uint16_t manufacturer = 0x5449;
  uint16_t die = 0x2273;
  uint8_t readLength = 2;
  uint8_t transmitStatus = 0;

  void beginTransmission(uint8_t address) { EXPECT_EQ(address, 0x41); }
  void write(uint8_t value) { reg = value; }
  uint8_t endTransmission(bool stop) {
    EXPECT_FALSE(stop);
    return transmitStatus;
  }
  uint8_t requestFrom(uint8_t address, uint8_t count) {
    EXPECT_EQ(address, 0x41);
    EXPECT_EQ(count, 2);
    bytesRead = 0;
    return readLength;
  }
  int read() {
    EXPECT_TRUE(reg == 0xfe || reg == 0xff);
    const uint16_t value = reg == 0xfe ? manufacturer : die;
    return bytesRead++ == 0 ? value >> 8 : value & 0xff;
  }
};

TEST(INA260Probe, RecognizesINA260AtTheSharedAddress) {
  FakeWire wire;
  EXPECT_TRUE(isINA260(wire, 0x41));
}

TEST(INA260Probe, LeavesAnINA219WithNoIdentityRegistersOnTheOriginalPath) {
  FakeWire wire;
  wire.manufacturer = 0;
  EXPECT_FALSE(isINA260(wire, 0x41));
}

TEST(INA260Probe, RejectsADifferentTexasInstrumentsDevice) {
  FakeWire wire;
  wire.die = 0x2260;
  EXPECT_FALSE(isINA260(wire, 0x41));
}

TEST(INA260Probe, RejectsFailedAndPartialI2cReads) {
  FakeWire wire;
  wire.readLength = 1;
  EXPECT_FALSE(isINA260(wire, 0x41));
  wire.transmitStatus = 2;
  EXPECT_FALSE(isINA260(wire, 0x41));
}
}  // namespace

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
