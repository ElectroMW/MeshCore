#include <gtest/gtest.h>
#include <helpers/RegionMap.h>
#include <helpers/TxtDataHelpers.h>

mesh::Packet::Packet() = default;

// Assign a deterministic transport code to each public region for these tests.
uint16_t TransportKey::calcTransportCode(const mesh::Packet*) const { return key[0]; }
void TransportKeyStore::getAutoKeyFor(uint16_t id, const char*, TransportKey& dest) {
  dest.key[0] = id;
}
int TransportKeyStore::loadKeysFor(uint16_t, TransportKey*, int) { return 0; }
bool TransportKeyStore::removeKeys(uint16_t) { return true; }
bool TransportKeyStore::clear() { return true; }
void StrHelper::strncpy(char* dest, const char* src, size_t size) {
  std::snprintf(dest, size, "%s", src);
}

TEST(RegionScope, FallbackAppliesOnlyToUnknownScopes) {
  TransportKeyStore store;
  RegionMap map(store);
  auto* fallback = map.findByNamePrefix("#any");
  ASSERT_NE(fallback, nullptr);
  EXPECT_EQ(fallback->id, ANY_REGION_ID);
  EXPECT_EQ(map.findByNamePrefix("an"), nullptr);
  auto* known = map.putRegion("known", 0, 7);
  ASSERT_NE(known, nullptr);

  mesh::Packet packet;
  packet.transport_codes[0] = 7;
  EXPECT_EQ(map.findMatch(&packet, REGION_DENY_FLOOD), nullptr);
  known->flags = 0;
  EXPECT_EQ(map.findMatch(&packet, REGION_DENY_FLOOD), known);

  packet.transport_codes[0] = 8;
  fallback->flags = REGION_DENY_DIRECT;
  EXPECT_EQ(map.findMatch(&packet, REGION_DENY_FLOOD), fallback);
  fallback->flags = REGION_DENY_FLOOD;
  EXPECT_EQ(map.findMatch(&packet, REGION_DENY_FLOOD), nullptr);
  TransportKey key;
  EXPECT_EQ(map.getTransportKeysFor(*fallback, &key, 1), 0);

  char names[4];
  EXPECT_EQ(map.exportNamesTo(names, sizeof(names), REGION_DENY_FLOOD, true), 3);
  EXPECT_STREQ(names, "any");
}

TEST(RegionScope, PersistsFallbackAlongsideDefaultAndHome) {
  TransportKeyStore store;
  RegionMap map(store);
  auto* known = map.putRegion("known", 0, 7);
  ASSERT_NE(known, nullptr);
  map.setDefaultRegion(known);
  map.setHomeRegion(known);
  map.findById(ANY_REGION_ID)->flags = REGION_DENY_FLOOD;

  NativeFS fs;
  ASSERT_TRUE(map.save(&fs));
  RegionMap reloaded(store);
  ASSERT_TRUE(reloaded.load(&fs));
  ASSERT_NE(reloaded.getDefaultRegion(), nullptr);
  ASSERT_NE(reloaded.getHomeRegion(), nullptr);
  EXPECT_EQ(reloaded.getDefaultRegion()->id, 7);
  EXPECT_EQ(reloaded.getHomeRegion()->id, 7);
  EXPECT_EQ(reloaded.findById(ANY_REGION_ID)->flags, REGION_DENY_FLOOD);

  fs.files["/regions2"][2] = 0; // An upstream file leaves this byte reserved.
  RegionMap upstreamFile(store);
  ASSERT_TRUE(upstreamFile.load(&fs));
  ASSERT_NE(upstreamFile.getDefaultRegion(), nullptr);
  EXPECT_EQ(upstreamFile.getDefaultRegion()->id, 7);
  EXPECT_EQ(upstreamFile.findById(ANY_REGION_ID)->flags, 0);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
