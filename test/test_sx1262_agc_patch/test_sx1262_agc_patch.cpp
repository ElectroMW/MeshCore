#include <gtest/gtest.h>
#include <helpers/radiolib/SX1262AgcPatch.h>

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
