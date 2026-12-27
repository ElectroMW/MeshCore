// FilterFeature.cpp itself: which repeater hook calls which filter function.
// The file is built unchanged, with a fake MyMesh (FakeMyMesh.h).

#include <gtest/gtest.h>
#include "FilterTestHelpers.h"
#include "FakeMyMesh.h"
#include "FilterFeature.h"

namespace {
struct Rig {
  NativeFS fs;
  MyMesh mesh;
  ForkConfig store;
  RepeaterFeature& feature = filterFeature();
  FilterRules& filter = filterRules();
  Rig() {
    g_mock_millis = 1000;
    filter.clearRules();
    filter.setEnabled(true);
    filter.setForwardingPaused(false, 1000);
    filter.setAdvertRatelimit(0);
    while (filter.forwardingKeyCount()) filter.removeForwardingKey(filter.forwardingKey(0));
    feature.setup(mesh, store);
    store.begin(&fs);
    feature.begin(&fs);
  }
  std::string cmd(const char* c) {
    char buf[CLI_REPLY_MAX + 8] = {0};
    char in[200];
    snprintf(in, sizeof in, "%s", c);
    return feature.handleCommand(0, in, buf, nullptr, nullptr) ? std::string(buf) : std::string("<not handled>");
  }
};
}

TEST(FilterFeatureWiring, OnlyFilterCommandsAreHandled) {
  Rig r;
  EXPECT_EQ(r.cmd("filter list"), "no rules");
  EXPECT_EQ(r.cmd("filter"), "on; rules 0/32; chans 1/32; ratelimit advert 0h; cache 0; limiter 0; aborted 0");
  EXPECT_EQ(r.cmd("filtering"), "<not handled>");
  EXPECT_EQ(r.cmd("clock mesh"), "<not handled>");
  EXPECT_EQ(r.cmd("ver"), "<not handled>");
}

TEST(FilterFeatureWiring, OneFilterForEveryone) {
  Rig r;
  EXPECT_EQ(&filterRules(), &r.filter);
  EXPECT_EQ(r.cmd("filter add type=txt").substr(0, 2), "OK");
  EXPECT_EQ(filterRules().getNumRules(), 1);   // the command and the accessor see the same filter
}

TEST(FilterFeatureWiring, ChannelsAreOfferedByHash) {
  Rig r;
  uint8_t hash[1] = { r.filter.getChannel(0)->hash };
  mesh::GroupChannel found[4];
  EXPECT_EQ(r.feature.addChannels(hash, found, 4, 0), 1);
  uint8_t other[1] = { (uint8_t)(hash[0] ^ 0xFF) };
  EXPECT_EQ(r.feature.addChannels(other, found, 4, 0), 0);
  EXPECT_EQ(r.feature.addChannels(hash, found, 4, 3), 3 + 1);   // appends after the entries already there
}

TEST(FilterFeatureWiring, AllowForwardAsksThePacketRules) {
  Rig r;
  auto txt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  auto req = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ);
  EXPECT_TRUE(r.feature.allowForward(&txt));
  r.cmd("filter add type=txt");
  EXPECT_FALSE(r.feature.allowForward(&txt));
  EXPECT_TRUE(r.feature.allowForward(&req));
  r.cmd("filter off");
  EXPECT_TRUE(r.feature.allowForward(&txt));
}

TEST(FilterFeatureWiring, PauseStopsRelayingUnlessTheAdvertIsFromAKey) {
  Rig r;
  const std::string key(64, '1');
  ASSERT_EQ(r.cmd(("filter pause add " + key).c_str()), "OK");
  ASSERT_EQ(r.cmd("filter pause on"), "OK - forwarding pause on");
  auto advert = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64);
  auto other = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
  EXPECT_FALSE(r.feature.allowForward(&other));
  EXPECT_FALSE(r.feature.allowForward(&advert));
  // the advert's signature checked out, from the kept key: it passes, for this packet only
  uint8_t pub[PUB_KEY_SIZE];
  memset(pub, 0x11, sizeof pub);
  mesh::Identity id(pub);
  r.feature.beforeReceive(&advert);
  r.feature.onAdvert(&advert, id, 0);
  EXPECT_TRUE(r.feature.allowForward(&advert));
  EXPECT_FALSE(r.feature.allowForward(&other));
  r.feature.afterReceive(&advert);
  EXPECT_FALSE(r.feature.allowForward(&advert));   // the receive is over, so is the exception
}

TEST(FilterFeatureWiring, ContentDropStopsTheFeaturesBelowAndTheRelay) {
  Rig r;
  r.cmd("filter add action=drop text=hello");
  auto payload = makeGroupText("Alice", "hello world");
  auto pkt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, payload.len);
  auto chan = channelFromStore(r.filter, 0);
  r.feature.beforeReceive(&pkt);
  EXPECT_FALSE(r.feature.onGroupData(&pkt, PAYLOAD_TYPE_GRP_TXT, chan, payload.data, payload.len));
  EXPECT_TRUE(pkt.isMarkedDoNotRetransmit());
  r.feature.afterReceive(&pkt);

  auto fine = makeGroupText("Alice", "something else");
  auto pkt2 = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, fine.len);
  r.feature.beforeReceive(&pkt2);
  EXPECT_TRUE(r.feature.onGroupData(&pkt2, PAYLOAD_TYPE_GRP_TXT, chan, fine.data, fine.len));
  EXPECT_FALSE(pkt2.isMarkedDoNotRetransmit());
  EXPECT_TRUE(r.feature.allowForward(&pkt2));
  r.feature.afterReceive(&pkt2);
}

TEST(FilterFeatureWiring, AnAdvertsWindowStartsOnlyWhenItWasReallyRelayed) {
  Rig r;
  r.cmd("filter ratelimit advert 1");
  const uint8_t key[4] = { 1, 2, 3, 4 };
  auto a = makeAdvert(key);
  EXPECT_TRUE(r.feature.allowForward(&a));   // checking alone costs the node nothing
  EXPECT_TRUE(r.feature.allowForward(&a));
  EXPECT_TRUE(r.feature.confirmForward(&a)); // the stock checks passed: the window starts
  EXPECT_FALSE(r.feature.allowForward(&a));
}

TEST(FilterFeatureWiring, TheFilterIsSavedThroughTheStore) {
  Rig r;
  r.cmd("filter add type=txt");
  r.store.loop(&r.fs);
  g_mock_millis += LAZY_SAVE_DELAY_MS + 1;
  r.store.loop(&r.fs);
  EXPECT_TRUE(r.fs.exists(FORK_CFG_FILE));
}

TEST(FilterFeatureWiring, LoopSavesNothingByItselfWhenTheStoreOwnsTheSave) {
  Rig r;
  r.cmd("filter add type=txt");
  g_mock_millis += LAZY_SAVE_DELAY_MS + 1;
  r.feature.loop(&r.fs);   // the filter's own save path must stay off
  EXPECT_FALSE(r.fs.exists("/filter_cfg"));
}
