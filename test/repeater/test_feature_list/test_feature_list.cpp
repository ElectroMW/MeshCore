// schema-02's own feature list. RepeaterFeatureList.cpp is compiled as it is in the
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

RepeaterFeature& nocFeature() { static Probe p("noc"); return p; }
RepeaterFeature& nocNamesFeature() { static Probe p("nocNames"); return p; }
RepeaterFeature& filterFeature() { static Probe p("filter"); return p; }
RepeaterFeature& relayProtection() { static Probe p("relay"); return p; }
RepeaterFeature& trafficFeature() { static Probe p("traffic"); return p; }
RepeaterFeature& clockFeature() { static Probe p("clock"); return p; }

TEST(FeatureList, EveryFeatureIsInTheListAndInTheRightOrder) {
  RepeaterFeatures features;
  addRepeaterFeatures(features);
  mesh::Packet packet;
  order.clear();
  EXPECT_TRUE(features.allowForward(&packet));
  ASSERT_GE(order.size(), 6u);
  EXPECT_EQ(order[0], "noc");
  EXPECT_EQ(order[1], "relay");   // before anything that saves airtime
  EXPECT_EQ(order[2], "nocNames"); // directly above the filter: hears every group text it reads
  EXPECT_EQ(order[3], "filter");  // decides before airtime control counts
  for (const char* want : {"noc", "relay", "nocNames", "filter", "traffic", "clock"}) {
    int count = 0;
    for (const std::string& n : order) count += (n == want);
    EXPECT_EQ(count, 1) << want << " must be in the list exactly once";
  }
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
