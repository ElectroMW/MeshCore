// Native tests for the staged-save space arithmetic (FsSpace.h). The block
// counts come from the LittleFS v1 budget measurements: 224 blocks of 128 B.

#include <gtest/gtest.h>

#include "FsSpace.h"

TEST(FsSpace, BlocksForMatchTheMeasuredFiles) {
  EXPECT_EQ(fsSpaceBlocksFor(0), 0u);
  EXPECT_EQ(fsSpaceBlocksFor(1), 1u);
  EXPECT_EQ(fsSpaceBlocksFor(96), 1u);
  EXPECT_EQ(fsSpaceBlocksFor(182), 2u);
  EXPECT_EQ(fsSpaceBlocksFor(296), 3u);
  EXPECT_EQ(fsSpaceBlocksFor(684), 6u);
  EXPECT_EQ(fsSpaceBlocksFor(1028), 9u);
  EXPECT_EQ(fsSpaceBlocksFor(1100), 10u);
  EXPECT_EQ(fsSpaceBlocksFor(4352), 37u);
  // never under the measurement for the large files
  EXPECT_GE(fsSpaceBlocksFor(7687), 64u);
  EXPECT_GE(fsSpaceBlocksFor(8208), 69u);
}

TEST(FsSpace, StagedSetNeedsThreeCopiesPlusMargin) {
  // a 182 B config: 2 blocks a copy, 6 for the set, 3 spare
  EXPECT_TRUE(fsStagedSetFits(9, 0, 182));
  EXPECT_FALSE(fsStagedSetFits(8, 0, 182));
  // blocks its own files already hold count towards the set
  EXPECT_TRUE(fsStagedSetFits(5, 4, 182));
  EXPECT_FALSE(fsStagedSetFits(4, 4, 182));
}

TEST(FsSpace, FilterLimitOnATypicalNode) {
  // 224 blocks, 86 held by everything else (base configs and the two spam
  // model files, each with its backup): the budget run saved 26 rules + 8
  // channels at most. The check must not accept more than that.
  const uint32_t available = 224 - 86;
  auto bytes = [](int rules, int chans) { return (uint32_t)(7 + 190 * rules + 50 * chans); };
  EXPECT_TRUE(fsStagedSetFits(available, 0, bytes(20, 8)));
  EXPECT_FALSE(fsStagedSetFits(available, 0, bytes(27, 8)));
  EXPECT_FALSE(fsStagedSetFits(available, 0, bytes(32, 32)));
}

TEST(FsSpace, OtherPlatformsReportFits) {
  NativeFS fs;
  EXPECT_TRUE(fsStagedSaveFits(&fs, "/filter_cfg", 1u << 20));
}

// A single-copy file (the spam name memory) needs its size once: 8200 B is 70 blocks.
TEST(FsSpace, SingleCopyNeedsItsSizeOncePlusTheMargin) {
  EXPECT_EQ(fsSpaceBlocksFor(8200), (uint32_t)70);
  EXPECT_TRUE(fsSingleFits(73, 0, 8200));
  EXPECT_FALSE(fsSingleFits(72, 0, 8200));
  EXPECT_TRUE(fsSingleFits(3, 70, 8200));    // its own blocks are freed first
  EXPECT_FALSE(fsSingleFits(2, 70, 8200));
}
