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
}

TEST(RegionScope, UnscopedTrafficUsesTheWildcardPolicy) {
  TransportKeyStore store;
  RegionMap map(store);
  auto* fallback = map.findById(ANY_REGION_ID);
  ASSERT_NE(fallback, nullptr);
  auto& wildcard = map.getWildcard();
  mesh::Packet packet;

  wildcard.flags = REGION_DENY_FLOOD;
  packet.transport_codes[0] = 0;
  EXPECT_EQ(map.findMatch(&packet, REGION_DENY_FLOOD), nullptr);
  packet.transport_codes[0] = 8;
  EXPECT_EQ(map.findMatch(&packet, REGION_DENY_FLOOD), fallback);

  wildcard.flags = 0;
  fallback->flags = REGION_DENY_FLOOD;
  packet.transport_codes[0] = 0;
  EXPECT_EQ(map.findMatch(&packet, REGION_DENY_FLOOD), &wildcard);
  packet.transport_codes[0] = 8;
  EXPECT_EQ(map.findMatch(&packet, REGION_DENY_FLOOD), nullptr);
}

TEST(RegionScope, RegionListFitsExactlyAndLeavesShortBuffersTerminated) {
  TransportKeyStore store;
  RegionMap map(store);
  char names[6];

  EXPECT_EQ(map.exportNamesTo(names, sizeof(names), REGION_DENY_FLOOD), 5);
  EXPECT_STREQ(names, "*,any");

  char shortNames[5];
  EXPECT_EQ(map.exportNamesTo(shortNames, sizeof(shortNames), REGION_DENY_FLOOD), 1);
  EXPECT_STREQ(shortNames, "*");

  char empty[1] = {'x'};
  EXPECT_EQ(map.exportNamesTo(empty, sizeof(empty), REGION_DENY_FLOOD), 0);
  EXPECT_STREQ(empty, "");
  EXPECT_EQ(map.exportNamesTo(nullptr, 0, REGION_DENY_FLOOD), 0);

  map.findById(ANY_REGION_ID)->flags = REGION_DENY_FLOOD;
  char denied[4];
  EXPECT_EQ(map.exportNamesTo(denied, sizeof(denied), REGION_DENY_FLOOD, true), 3);
  EXPECT_STREQ(denied, "any");
}

// `region load` builds the new list in a second map, which the room server and the sensor fill
// without an `any` line.
TEST(RegionScope, ARegionLoadKeepsADeniedFallback) {
  TransportKeyStore store;
  RegionMap map(store), loading(store);
  for (uint8_t flags : {REGION_DENY_FLOOD, 0, REGION_DENY_FLOOD | REGION_DENY_DIRECT}) {
    map.findById(ANY_REGION_ID)->flags = flags;
    loading.resetFrom(map);
    loading.putRegion("new", 0);
    RegionMap loaded = loading;
    EXPECT_EQ(loaded.findById(ANY_REGION_ID)->flags, flags);
  }
}

// A sensor's subscription keeps the region to send updates in. `any` has no key, so nothing could go out in it.
TEST(RegionScope, LaterMessagesNeverUseTheFallbackAsTheirScope) {
  TransportKeyStore store;
  RegionMap map(store);
  auto* known = map.putRegion("known", 0);
  auto* fallback = map.findById(ANY_REGION_ID);
  EXPECT_EQ(map.getScopeFor(known), known);
  for (RegionEntry* heard : {fallback, &map.getWildcard(), (RegionEntry*)nullptr}) {
    EXPECT_EQ(map.getScopeFor(heard), nullptr);   // no default: the subscription is refused
  }
  auto* home = map.putRegion("home", 0);
  map.setDefaultRegion(home);
  for (RegionEntry* heard : {fallback, &map.getWildcard(), (RegionEntry*)nullptr}) {
    EXPECT_EQ(map.getScopeFor(heard), home);
  }
  EXPECT_EQ(map.getScopeFor(known), known);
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

  // Simulate an upstream writer reusing this reserved byte.
  ASSERT_EQ(fs.files["/regions2"][2], 0);
  fs.files["/regions2"][2] = 0xff;
  RegionMap afterStockSave(store);
  ASSERT_TRUE(afterStockSave.load(&fs));
  EXPECT_EQ(afterStockSave.findById(ANY_REGION_ID)->flags, REGION_DENY_FLOOD);

  fs.files.erase("/bbn-any-region.json");
  RegionMap upstreamFile(store);
  ASSERT_TRUE(upstreamFile.load(&fs));
  ASSERT_NE(upstreamFile.getDefaultRegion(), nullptr);
  EXPECT_EQ(upstreamFile.getDefaultRegion()->id, 7);
  EXPECT_EQ(upstreamFile.findById(ANY_REGION_ID)->flags, 0);
}

TEST(RegionScope, UnknownPolicyVersionDeniesUnknownScopes) {
  TransportKeyStore store;
  RegionMap map(store);
  NativeFS fs;
  ASSERT_TRUE(map.save(&fs));

  const std::string unsupported = "{\"version\":2,\"flags\":0}";
  fs.files["/bbn-any-region.json"].assign(unsupported.begin(), unsupported.end());
  ASSERT_TRUE(map.load(&fs));
  EXPECT_EQ(map.findById(ANY_REGION_ID)->flags, REGION_DENY_FLOOD);
}

// The fallback setting as BBN Brew 0.3.2 and 0.3.3 saved it. These are the exact
// bytes RegionMap::save() of those tags wrote (their RegionMap.cpp is the same
// file as this one), taken by running that code, with the fallback allowed and denied.
TEST(RegionScope, LoadsTheSettingFilesWrittenByBbn032And033) {
  struct { const char* file; uint8_t flags; } cases[] = {
    {"{\"version\":1,\"flags\":0}", 0},
    {"{\"version\":1,\"flags\":1}", REGION_DENY_FLOOD},
  };
  for (const auto& c : cases) {
    TransportKeyStore store;
    RegionMap map(store);
    NativeFS fs;
    ASSERT_TRUE(map.save(&fs));
    fs.files["/bbn-any-region.json"].assign(c.file, c.file + strlen(c.file));
    RegionMap reloaded(store);
    ASSERT_TRUE(reloaded.load(&fs)) << c.file;
    EXPECT_EQ(reloaded.findById(ANY_REGION_ID)->flags, c.flags) << c.file;
    // and saving again writes the same bytes, so nothing about it changes for the owner
    NativeFS again;
    ASSERT_TRUE(reloaded.save(&again));
    const auto& out = again.files["/bbn-any-region.json"];
    EXPECT_EQ(std::string(out.begin(), out.end()), std::string(c.file));
  }
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
