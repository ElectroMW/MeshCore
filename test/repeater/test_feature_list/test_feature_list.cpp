// schema-01's own feature list. RepeaterFeatureList.cpp is compiled as it is in the
// firmware; each feature it names is replaced by a probe that notes when it is called.
// If a merge drops a line from the list, a feature is silently missing from the
// firmware and `noc caps` can still say rules are applied. This catches it.
#include <gtest/gtest.h>
#include <string>
#include <vector>
#include <algorithm>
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

// Schema 1 (Minimal) has these three and nothing else: no clock (card 10a-9 decides it).
TEST(FeatureList, NocAndTheFilterAreInTheListAndNocIsFirst) {
  RepeaterFeatures features;
  addRepeaterFeatures(features);
  mesh::Packet packet;
  order.clear();
  EXPECT_TRUE(features.allowForward(&packet));
  ASSERT_EQ(order.size(), 3u);
  EXPECT_EQ(order[0], "noc");
  // The NOC's names feature hears every group text the filter reads: directly above it.
  const auto at = [&](const char* n) { return std::find(order.begin(), order.end(), n) - order.begin(); };
  EXPECT_EQ(at("nocNames") + 1, at("filter"));
  for (const char* want : {"noc", "nocNames", "filter"}) {
    int count = 0;
    for (const std::string& n : order) count += (n == want);
    EXPECT_EQ(count, 1) << want << " must be in the list exactly once";
  }
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
