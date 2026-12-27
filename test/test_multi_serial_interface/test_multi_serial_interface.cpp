// Mesh Solar's board code defines NONE as a logger level (a macro). The companion's
// interface list used NONE as an enum name, so that build failed. Nothing here may
// use the name NONE.

#define NONE 0   // what the Mesh Solar logger does, before the companion's headers are read

#include <gtest/gtest.h>
#include <helpers/MultiSerialInterface.h>

namespace {

TEST(MultiSerialInterface, BuildsWhereTheBoardDefinesNone) {
  MultiSerialInterface list;
  EXPECT_FALSE(list.isConnected());
  EXPECT_EQ(static_cast<int>(InterfaceType::Unregistered), 0);
  EXPECT_NE(static_cast<int>(InterfaceType::Bluetooth), 0);
}

}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
