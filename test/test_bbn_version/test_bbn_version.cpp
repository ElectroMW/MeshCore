// `ver` ends with the BBN Brew version, as it does in BBN Brew 0.3.x: "<firmware> (Build: <date>) [BBN Brew <version>]".

#include <gtest/gtest.h>
#include <fstream>
#include <sstream>
#include <string>
#include <helpers/BbnBrewVersion.h>

namespace {

std::string readFile(const char* path) {
  std::ifstream in(path);
  std::stringstream text;
  text << in.rdbuf();
  return text.str();
}

TEST(BbnVersion, TheSuffixNamesTheVersion) {
  const std::string version = BBN_BREW_VERSION;
  EXPECT_FALSE(version.empty());
  EXPECT_EQ(std::string(BBN_BREW_VERSION_SUFFIX), " [BBN Brew " + version + "]");
  EXPECT_NE(std::string(BBN_BREW_VERSION_SUFFIX).find("BBN Brew"), std::string::npos);
}

// The reply of `ver` on a repeater, room server or sensor (CommonCLI) and on a companion.
TEST(BbnVersion, VerAddsTheSuffixOnEveryRole) {
  const std::string cli = readFile("src/helpers/CommonCLI.cpp");
  ASSERT_FALSE(cli.empty()) << "run from the project folder";
  EXPECT_NE(cli.find("\"%s (Build: %s)\" BBN_BREW_VERSION_SUFFIX, _callbacks->getFirmwareVer()"), std::string::npos);
  const std::string companion = readFile("examples/companion_radio/MyMesh.cpp");
  ASSERT_FALSE(companion.empty());
  EXPECT_NE(companion.find("\"%s (Build: %s)\" BBN_BREW_VERSION_SUFFIX, FIRMWARE_VERSION"), std::string::npos);
}

}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
