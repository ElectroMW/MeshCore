#include <gtest/gtest.h>
#include <helpers/TxPowerLimit.h>

TEST(TxPowerLimit, AcceptsValuesWithinTheBoardRange) {
  int8_t power = 0;
  ASSERT_TRUE(parseTxPower("20", 20, power));
  EXPECT_EQ(power, 20);
  ASSERT_TRUE(parseTxPower("-9 ", 20, power));
  EXPECT_EQ(power, -9);
}

TEST(TxPowerLimit, RejectsOutOfRangeValuesBeforeNarrowing) {
  int8_t power = 10;
  for (const char* text : {"21", "22", "30", "276", "-10", "99999999999999999999"}) {
    EXPECT_FALSE(parseTxPower(text, 20, power)) << text;
    EXPECT_EQ(power, 10);
  }
}

TEST(TxPowerLimit, RequiresAnInteger) {
  int8_t power = 10;
  for (const char* text : {"", "abc", "20.5", "20dBm"}) {
    EXPECT_FALSE(parseTxPower(text, 20, power)) << text;
    EXPECT_EQ(power, 10);
  }
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
