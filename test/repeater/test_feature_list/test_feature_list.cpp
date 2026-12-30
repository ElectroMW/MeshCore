// BBN Brew's own feature list. RepeaterFeatureList.cpp is compiled as it is in the
// firmware; each feature it names is replaced by a probe that notes when it is called.
// If a merge drops a line from the list, a feature is silently missing from the
// firmware and `noc caps` can still say rules are applied. This catches it.
#include <gtest/gtest.h>
#include <string>
#include <vector>
#include "RepeaterFeatures.h"

class MyMesh { };

static std::vector<std::string> order;

namespace {
struct Probe : public RepeaterFeature {
  const char* name;
  explicit Probe(const char* n) : name(n) { }
  bool allowForward(const mesh::Packet*) override { order.push_back(name); return true; }
};
}

// In the order they must have. A probe that no line names, or a line that names no
// probe, fails here: that is a feature silently missing from the firmware.
#define FEATURES(X) \
  X(nocFeature)        /* first: network control gets through whatever follows */ \
  X(fleetFeature)      /* checks a fleet message before anything below asks */ \
  X(fleetBattery) \
  X(fleetRelay)        /* after fleetFeature, before the battery gate can stop it */ \
  X(batteryFeature) \
  X(powerFeature) \
  X(deadPairFeature) \
  X(relayProtection)   /* before anything that saves airtime */ \
  X(nocNamesFeature)   /* the NOC's: directly above the filter, hears every group text it reads */ \
  X(filterFeature)     /* decides before airtime control counts */ \
  X(trafficFeature) \
  X(clockFeature) \
  X(botFeature)        /* sees nothing that the filter dropped */ \
  X(sysFeature) \
  X(oldCopiesFeature) \
  X(oldBbnSettings)    /* below the filter and airtime control, which it sets */ \
  X(hamFeature) \
  X(identitySignFeature)

#define PROBE(f) RepeaterFeature& f() { static Probe p(#f); return p; }
FEATURES(PROBE)
#define NAME(f) #f,
static const std::vector<std::string> kWanted = { FEATURES(NAME) };

TEST(FeatureList, EveryFeatureIsInTheListAndInTheRightOrder) {
  RepeaterFeatures features;
  addRepeaterFeatures(features);
  mesh::Packet packet;
  order.clear();
  EXPECT_TRUE(features.allowForward(&packet));
  EXPECT_EQ(order, kWanted);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
