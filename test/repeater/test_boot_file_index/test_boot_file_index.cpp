#include <gtest/gtest.h>
#include "BootFileIndex.h"

TEST(BootFileIndex, OnlyCompleteListingsCanRuleOutAPath) {
  BootFileIndex names;
  ASSERT_TRUE(names.add("filter_cfg"));
  ASSERT_TRUE(names.add("/radio2_cfg.bak"));
  EXPECT_FALSE(names.definitelyMissing("/missing"));

  names.complete();
  EXPECT_FALSE(names.definitelyMissing("/filter_cfg"));
  EXPECT_FALSE(names.definitelyMissing("/radio2_cfg.bak"));
  EXPECT_TRUE(names.definitelyMissing("/radio2_cfg"));
  EXPECT_FALSE(names.definitelyMissing("/"));
  EXPECT_FALSE(names.definitelyMissing("relative"));

  names.invalidate();
  EXPECT_FALSE(names.definitelyMissing("/missing"));
}

TEST(BootFileIndex, OversizedDirectoriesCanFallBackToOrdinaryLookups) {
  BootFileIndex names;
  for (unsigned i = 0; i < 96; ++i) ASSERT_TRUE(names.add("entry"));
  EXPECT_FALSE(names.add("overflow"));
  EXPECT_FALSE(names.definitelyMissing("/overflow"));
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
