// Tests for ModelSync: a small simulated mesh of repeaters, real Ed25519
// signatures, and the built-in model's own bytes as the package.
#include <gtest/gtest.h>
#include <stdio.h>
#include <math.h>
#include <string.h>
#include <vector>
#include "ModelSync.h"
#include "SpamScorer.h"
#include "ed_25519.h"
#include "../test_spam_scorer/vectors.h"

struct Key {
  uint8_t pub[32], prv[64];
  explicit Key(uint8_t seed_byte) {
    uint8_t seed[32];
    memset(seed, seed_byte, sizeof(seed));
    ed25519_create_keypair(pub, prv, seed);
  }
};

struct Msg { int from; std::vector<uint8_t> data; uint32_t at_ms; };

struct Net;
struct Node {
  Net* net;
  int idx;
  Key key;
  ModelSync ms;
  SpamScorer scorer;
  float busy = 0.0f;
  std::vector<int> nbrs;
  int installs = 0;
  Node(Net* n, int i) : net(n), idx(i), key((uint8_t)(0x40 + i)) {}
};

struct Net {
  std::vector<Node*> nodes;
  std::vector<Msg> air;
  uint32_t now_ms = 1000000;
  ~Net() { for (auto* n : nodes) delete n; }
};

static bool ioSend(void* ctx, const uint8_t* p, size_t len, uint32_t delay_ms) {
  Node* n = (Node*)ctx;
  n->net->air.push_back({ n->idx, std::vector<uint8_t>(p, p + len), n->net->now_ms + delay_ms + 200 });
  return true;
}
static void ioSign(void* ctx, uint8_t sig[64], const uint8_t* m, size_t len) {
  Node* n = (Node*)ctx;
  ed25519_sign(sig, m, len, n->key.pub, n->key.prv);
}
static bool ioVerify(const uint8_t sig[64], const uint8_t pub[32], const uint8_t* m, size_t len) {
  return ed25519_verify(sig, m, len, pub) == 1;
}
static bool ioInstall(void* ctx, const uint8_t* sp, size_t len) {
  Node* n = (Node*)ctx;
  if (!n->scorer.useModelPackage(sp, len - MS_SIG)) return false;
  n->installs++;
  return true;
}
static float ioBusy(void* ctx) { return ((Node*)ctx)->busy; }
static uint32_t ioRand(void* ctx, uint32_t lo, uint32_t hi) { (void)ctx; return (lo + hi) / 2; }

static const Key OWNER(0x11), STRANGER(0x22);

// The built-in model's package with a new version, signed by `k`.
static std::vector<uint8_t> signedPkg(uint32_t version, const Key& k = OWNER, uint8_t featset_delta = 0) {
  std::vector<uint8_t> p(SPAM_TEST_PKG, SPAM_TEST_PKG + sizeof(SPAM_TEST_PKG));
  p[4] += featset_delta;
  p[8] = (uint8_t)version; p[9] = (uint8_t)(version >> 8); p[10] = (uint8_t)(version >> 16); p[11] = (uint8_t)(version >> 24);
  uint8_t sig[64];
  ed25519_sign(sig, p.data(), p.size(), k.pub, k.prv);
  p.insert(p.end(), sig, sig + 64);
  return p;
}

static Node* addNode(Net& net) {
  Node* n = new Node(&net, (int)net.nodes.size());
  net.nodes.push_back(n);
  ModelSyncIO io = { n, ioSend, ioSign, ioVerify, ioInstall, ioBusy, ioRand, {0} };
  memcpy(io.self_pub, n->key.pub, 32);
  n->ms.setOwner(OWNER.pub);
  n->ms.begin(io, net.now_ms / 1000, n->scorer.modelVersion());
  return n;
}

static void link(Node* a, Node* b) { a->nbrs.push_back(b->idx); b->nbrs.push_back(a->idx); }

// Run the mesh for `secs`, delivering zero-hop packets to direct neighbours.
static void run(Net& net, uint32_t secs) {
  const uint32_t end = net.now_ms + secs * 1000;
  for (; net.now_ms < end; net.now_ms += 500) {
    std::vector<Msg> due;
    for (size_t i = 0; i < net.air.size();) {
      if (net.air[i].at_ms <= net.now_ms) { due.push_back(net.air[i]); net.air.erase(net.air.begin() + i); }
      else i++;
    }
    for (auto& m : due)
      for (int to : net.nodes[m.from]->nbrs) net.nodes[to]->ms.onRaw(net.now_ms / 1000, m.data.data(), m.data.size());
    for (auto* n : net.nodes) n->ms.loop(net.now_ms / 1000);
  }
}

static const uint32_t V0 = SpamScorer::packageVersion(SPAM_TEST_PKG);

TEST(ModelSync, LocalPackageNeedsTheOwnerSignature) {
  Net net;
  Node* a = addNode(net);
  auto good = signedPkg(V0 + 1);
  auto forged = signedPkg(V0 + 1, STRANGER);
  EXPECT_EQ(a->ms.offer(forged.data(), forged.size(), 1000), MS_ERR_SIGNATURE);
  auto tampered = good;
  tampered[40] ^= 1;   // one weight changed after signing
  EXPECT_EQ(a->ms.offer(tampered.data(), tampered.size(), 1000), MS_ERR_SIGNATURE);
  EXPECT_TRUE(a->scorer.modelBuiltin());
  EXPECT_EQ(a->ms.offer(good.data(), good.size(), 1000), MS_OK);
  EXPECT_FALSE(a->scorer.modelBuiltin());
  EXPECT_EQ(a->scorer.modelVersion(), V0 + 1);
}

TEST(ModelSync, SecondRollbackGoesToTheBuiltInModel) {
  Net net;
  Node* a = addNode(net);
  auto v4 = signedPkg(V0 + 4), v5 = signedPkg(V0 + 5);
  ASSERT_EQ(a->ms.offer(v4.data(), v4.size(), 1000), MS_OK);
  ASSERT_EQ(a->ms.offer(v5.data(), v5.size(), 1100), MS_OK);
  EXPECT_TRUE(a->ms.rollback(v4.data(), v4.size(), V0));    // back to the previous package
  EXPECT_EQ(a->ms.active_version, V0 + 4);
  EXPECT_FALSE(a->ms.rollback(v4.data(), v4.size(), V0));   // the same "previous" again: not reinstalled
  EXPECT_EQ(a->ms.active_version, V0);
  EXPECT_EQ(a->ms.offer(v4.data(), v4.size(), 1200), MS_ERR_OLD);   // and neither comes back
  EXPECT_EQ(a->ms.offer(v5.data(), v5.size(), 1200), MS_ERR_OLD);
}

TEST(ModelSync, OlderFormatAndBadValuesAreRefusedEvenWhenSigned) {
  Net net;
  Node* a = addNode(net);
  // A package from the older exporter: format 1, and shorter (fewer inputs).
  std::vector<uint8_t> old(SPAM_TEST_PKG, SPAM_TEST_PKG + sizeof(SPAM_TEST_PKG) - 80);
  old[2] = 1;
  uint8_t sig[64];
  ed25519_sign(sig, old.data(), old.size(), OWNER.pub, OWNER.prv);
  old.insert(old.end(), sig, sig + 64);
  EXPECT_EQ(a->ms.offer(old.data(), old.size(), 1000), MS_ERR_FORMAT);
  // The same format byte on a package of today's size.
  std::vector<uint8_t> f1(SPAM_TEST_PKG, SPAM_TEST_PKG + sizeof(SPAM_TEST_PKG));
  f1[2] = 1;
  ed25519_sign(sig, f1.data(), f1.size(), OWNER.pub, OWNER.prv);
  f1.insert(f1.end(), sig, sig + 64);
  EXPECT_EQ(a->ms.offer(f1.data(), f1.size(), 1000), MS_ERR_FORMAT);
  // Properly signed by the owner, newer, right shape, and one bias is NaN.
  for (float v : { NAN, INFINITY, -3.0e6f }) {
    std::vector<uint8_t> p(SPAM_TEST_PKG, SPAM_TEST_PKG + sizeof(SPAM_TEST_PKG));
    const uint32_t ver = V0 + 9;
    p[8] = (uint8_t)ver; p[9] = (uint8_t)(ver >> 8); p[10] = (uint8_t)(ver >> 16); p[11] = (uint8_t)(ver >> 24);
    memcpy(p.data() + p.size() - 4, &v, 4);
    ed25519_sign(sig, p.data(), p.size(), OWNER.pub, OWNER.prv);
    p.insert(p.end(), sig, sig + 64);
    EXPECT_EQ(a->ms.offer(p.data(), p.size(), 1000), MS_ERR_VALUES);
  }
  EXPECT_EQ(a->scorer.modelVersion(), V0);
  EXPECT_TRUE(a->scorer.modelBuiltin());
  auto good = signedPkg(V0 + 1);
  EXPECT_EQ(a->ms.offer(good.data(), good.size(), 1000), MS_OK);   // and a good one still installs
}

TEST(ModelSync, OnlyNewerModelsForThisFeatureSet) {
  Net net;
  Node* a = addNode(net);
  auto same = signedPkg(V0);
  EXPECT_EQ(a->ms.offer(same.data(), same.size(), 1000), MS_ERR_OLD);
  auto other = signedPkg(V0 + 5, OWNER, 1);
  EXPECT_EQ(a->ms.offer(other.data(), other.size(), 1000), MS_ERR_FEATSET);
  auto v2 = signedPkg(V0 + 2), v1 = signedPkg(V0 + 1);
  EXPECT_EQ(a->ms.offer(v2.data(), v2.size(), 1000), MS_OK);
  EXPECT_EQ(a->ms.offer(v1.data(), v1.size(), 1000), MS_ERR_OLD);   // no downgrades over the air
  a->ms.blocked_upto = V0 + 3;   // rolled back: never again
  auto v3 = signedPkg(V0 + 3);
  EXPECT_EQ(a->ms.offer(v3.data(), v3.size(), 1000), MS_ERR_OLD);
}

TEST(ModelSync, NoOwnerKeyNoInstall) {
  Net net;
  Node* a = addNode(net);
  a->ms.owner_set = false;
  auto p = signedPkg(V0 + 1);
  EXPECT_EQ(a->ms.offer(p.data(), p.size(), 1000), MS_ERR_NO_OWNER);
}

TEST(ModelSync, SpreadsHopByHopAlongTrustedRepeaters) {
  // A - B - C in a line: B trusts A, C trusts B. Seed A only.
  Net net;
  Node *a = addNode(net), *b = addNode(net), *c = addNode(net);
  link(a, b);
  link(b, c);
  b->ms.addTrust(a->key.pub);
  c->ms.addTrust(b->key.pub);
  auto p = signedPkg(V0 + 1);
  ASSERT_EQ(a->ms.offer(p.data(), p.size(), net.now_ms / 1000), MS_OK);
  run(net, 1800);
  EXPECT_EQ(b->scorer.modelVersion(), V0 + 1);
  EXPECT_EQ(c->scorer.modelVersion(), V0 + 1);
  EXPECT_EQ(b->installs, 1);
  EXPECT_EQ(c->installs, 1);
}

TEST(ModelSync, UntrustedRepeaterCannotPushAModel) {
  // B does not trust A: A's owner-signed model still never reaches B.
  Net net;
  Node *a = addNode(net), *b = addNode(net);
  link(a, b);
  auto p = signedPkg(V0 + 1);
  ASSERT_EQ(a->ms.offer(p.data(), p.size(), net.now_ms / 1000), MS_OK);
  run(net, 1800);
  EXPECT_TRUE(b->scorer.modelBuiltin());
  EXPECT_GT(b->ms.untrusted, 0u);
  EXPECT_EQ(b->ms.gets_sent, 0u);
}

TEST(ModelSync, TrustedRepeaterCannotPushAnUnsignedModel) {
  // A is trusted, but its model was not signed by the owner: B refuses it.
  Net net;
  Node *a = addNode(net), *b = addNode(net);
  link(a, b);
  b->ms.addTrust(a->key.pub);
  a->ms.setOwner(STRANGER.pub);   // A was tricked into accepting a stranger's model
  auto p = signedPkg(V0 + 1, STRANGER);
  ASSERT_EQ(a->ms.offer(p.data(), p.size(), net.now_ms / 1000), MS_OK);
  run(net, 1800);
  EXPECT_TRUE(b->scorer.modelBuiltin());
  EXPECT_GT(b->ms.refused, 0u);
}

TEST(ModelSync, ForgedBeaconIsIgnored) {
  // M impersonates trusted A: claims A's key in its beacon, but signs with its own.
  Net net;
  Node *a = addNode(net), *m = addNode(net), *b = addNode(net);
  link(m, b);
  b->ms.addTrust(a->key.pub);
  auto p = signedPkg(V0 + 1);
  ASSERT_EQ(m->ms.offer(p.data(), p.size(), net.now_ms / 1000), MS_OK);
  // a beacon claiming A's key, signed with M's own
  uint8_t beacon[MS_BEACON_LEN] = { 'M', 'D', MS_MSG_BEACON, MS_KIND_SPAM, SpamScorer::featureSet() };
  const uint32_t v = V0 + 1;
  memcpy(beacon + 5, &v, 4);
  beacon[9] = (uint8_t)MS_PKG_MAX; beacon[10] = (uint8_t)(MS_PKG_MAX >> 8);
  memcpy(beacon + 15, a->key.pub, 32);
  ed25519_sign(beacon + MS_BEACON_SIGNED, beacon, MS_BEACON_SIGNED, m->key.pub, m->key.prv);
  b->ms.onRaw(net.now_ms / 1000, beacon, sizeof(beacon));
  EXPECT_FALSE(b->ms.offering());
  run(net, 1800);
  EXPECT_TRUE(b->scorer.modelBuiltin());
}

TEST(ModelSync, WaitsForAQuietChannel) {
  Net net;
  Node *a = addNode(net), *b = addNode(net);
  link(a, b);
  b->ms.addTrust(a->key.pub);
  b->busy = 0.40f;
  auto p = signedPkg(V0 + 1);
  ASSERT_EQ(a->ms.offer(p.data(), p.size(), net.now_ms / 1000), MS_OK);
  run(net, 1800);
  EXPECT_TRUE(b->ms.offering());
  EXPECT_EQ(b->ms.gets_sent, 0u);
  b->busy = 0.05f;
  run(net, 300);
  EXPECT_EQ(b->scorer.modelVersion(), V0 + 1);
}

TEST(ModelSync, CorruptChunkIsRefused) {
  Net net;
  Node *a = addNode(net), *b = addNode(net);
  link(a, b);
  b->ms.addTrust(a->key.pub);
  auto p = signedPkg(V0 + 1);
  ASSERT_EQ(a->ms.offer(p.data(), p.size(), net.now_ms / 1000), MS_OK);
  // corrupt every chunk in flight
  const uint32_t end = net.now_ms + 1800 * 1000;
  while (net.now_ms < end) {
    for (auto& m : net.air) if (m.data.size() > MS_CHUNK_HDR && m.data[2] == MS_MSG_CHUNK) m.data[MS_CHUNK_HDR + 5] ^= 0x80;
    run(net, 1);
  }
  // each one fails the hash its place has in the signed beacon and is never kept
  EXPECT_TRUE(b->scorer.modelBuiltin());
  EXPECT_GT(b->ms.gets_sent, 1u);
  EXPECT_EQ(b->ms.refused, 0u);
  EXPECT_TRUE(b->ms.offering());
  run(net, 4 * 3600);              // undamaged, the next fetch goes through
  EXPECT_EQ(b->scorer.modelVersion(), V0 + 1);
}

// What anyone in range can build from a beacon: chunks with the right version, id and count.
static void forgeChunks(Net& net, Node* from, const std::vector<uint8_t>& p, uint32_t delay_ms) {
  const uint8_t n = (uint8_t)((p.size() + MS_CHUNK_DATA - 1) / MS_CHUNK_DATA);
  const uint32_t v = SpamScorer::packageVersion(p.data()), id = ModelSync::fnv1a32(p.data(), p.size());
  for (uint8_t i = 0; i < n; i++) {
    const size_t dl = i + 1 < n ? MS_CHUNK_DATA : p.size() - (size_t)i * MS_CHUNK_DATA;
    std::vector<uint8_t> c(MS_CHUNK_HDR + dl, 0xEE);
    c[0] = 'M'; c[1] = 'D'; c[2] = MS_MSG_CHUNK; c[3] = MS_KIND_SPAM;
    memcpy(&c[4], &v, 4);
    memcpy(&c[8], &id, 4);
    c[12] = i; c[13] = n;
    net.air.push_back({ from->idx, c, net.now_ms + delay_ms });
  }
}

TEST(ModelSync, ForgedChunksBeforeAFetchAreIgnored) {
  // M hears A's beacon and sends B a full set of junk chunks before B has
  // asked for anything. B keeps none of them and fetches as usual.
  Net net;
  Node *a = addNode(net), *b = addNode(net), *m = addNode(net);
  link(a, b);
  m->nbrs.push_back(b->idx);
  b->ms.addTrust(a->key.pub);
  auto p = signedPkg(V0 + 1);
  ASSERT_EQ(a->ms.offer(p.data(), p.size(), net.now_ms / 1000), MS_OK);
  for (int i = 0; i < 600 && !b->ms.offering(); i++) run(net, 1);
  ASSERT_TRUE(b->ms.offering());
  ASSERT_EQ(b->ms.gets_sent, 0u);
  forgeChunks(net, m, p, 0);
  run(net, 5);
  EXPECT_EQ(b->ms.refused, 0u);
  EXPECT_TRUE(b->ms.offering());
  run(net, 600);
  EXPECT_EQ(b->scorer.modelVersion(), V0 + 1);
  EXPECT_EQ(b->ms.refused, 0u);
}

TEST(ModelSync, ForgedChunksDuringAFetchAreDroppedAndCostNothing) {
  // M answers B's first GET faster than A does. No forged chunk matches the
  // hash the signed beacon gives for its place, so none takes the place of
  // A's: the same GET completes, with no second request.
  Net net;
  Node *a = addNode(net), *b = addNode(net), *m = addNode(net);
  link(a, b);
  m->nbrs.push_back(b->idx);
  b->ms.addTrust(a->key.pub);
  auto p = signedPkg(V0 + 1);
  ASSERT_EQ(a->ms.offer(p.data(), p.size(), net.now_ms / 1000), MS_OK);
  while (b->ms.gets_sent == 0) run(net, 1);
  forgeChunks(net, m, p, 0);
  run(net, 60);
  EXPECT_EQ(b->ms.refused, 0u);
  EXPECT_EQ(b->scorer.modelVersion(), V0 + 1);
  EXPECT_EQ(b->installs, 1);
  EXPECT_EQ(b->ms.gets_sent, 1u);
}

TEST(ModelSync, OneForgedChunkCannotSpoilADownload) {
  // The round 2 attack: a single forged chunk 0 for every GET. With "the
  // first copy stands" that denied every update for as long as it was kept up.
  Net net;
  Node *a = addNode(net), *b = addNode(net), *m = addNode(net);
  link(a, b);
  m->nbrs.push_back(b->idx);
  b->ms.addTrust(a->key.pub);
  auto p = signedPkg(V0 + 1);
  ASSERT_EQ(a->ms.offer(p.data(), p.size(), net.now_ms / 1000), MS_OK);
  uint32_t seen = 0;
  for (int i = 0; i < 3600 && b->installs == 0; i++) {
    if (b->ms.gets_sent != seen) {
      seen = b->ms.gets_sent;
      const uint32_t v = V0 + 1, id = ModelSync::fnv1a32(p.data(), p.size());
      std::vector<uint8_t> c(MS_CHUNK_HDR + MS_CHUNK_DATA, 0xEE);
      c[0] = 'M'; c[1] = 'D'; c[2] = MS_MSG_CHUNK; c[3] = MS_KIND_SPAM;
      memcpy(&c[4], &v, 4);
      memcpy(&c[8], &id, 4);
      c[12] = 0; c[13] = (uint8_t)((p.size() + MS_CHUNK_DATA - 1) / MS_CHUNK_DATA);
      net.air.push_back({ m->idx, c, net.now_ms });
    }
    run(net, 1);
  }
  EXPECT_EQ(b->installs, 1);
  EXPECT_EQ(b->ms.gets_sent, 1u);
  EXPECT_EQ(b->ms.refused, 0u);
}

TEST(ModelSync, BeaconWithoutChunkHashesIsIgnored) {
  // The retired beacon (message type 1, 51 signed bytes), correctly signed by
  // a trusted holder running older firmware: not an offer, never fetched.
  Net net;
  Node *a = addNode(net), *b = addNode(net);
  link(a, b);
  b->ms.addTrust(a->key.pub);
  auto p = signedPkg(V0 + 1);
  uint8_t old[51 + 64] = { 'M', 'D', 1, MS_KIND_SPAM, SpamScorer::featureSet() };
  const uint32_t v = V0 + 1, id = ModelSync::fnv1a32(p.data(), p.size());
  memcpy(old + 5, &v, 4);
  old[9] = (uint8_t)p.size(); old[10] = (uint8_t)(p.size() >> 8);
  memcpy(old + 11, &id, 4);
  memcpy(old + 15, a->key.pub, 32);
  ed25519_sign(old + 51, old, 51, a->key.pub, a->key.prv);
  b->ms.onRaw(net.now_ms / 1000, old, sizeof(old));
  EXPECT_FALSE(b->ms.offering());
  // nor the old layout under the new type: the length is part of the format
  old[2] = MS_MSG_BEACON;
  ed25519_sign(old + 51, old, 51, a->key.pub, a->key.prv);
  b->ms.onRaw(net.now_ms / 1000, old, sizeof(old));
  EXPECT_FALSE(b->ms.offering());
  run(net, 1800);
  EXPECT_TRUE(b->scorer.modelBuiltin());
  EXPECT_EQ(b->ms.gets_sent, 0u);
}

TEST(ModelSync, RepeatedGetsDoNotStarveAFetcher) {
  // M asks A for one chunk every 5 s, so every burst A sends starts with M's
  // request. B's request is answered in the same or the next burst.
  Net net;
  Node *a = addNode(net), *b = addNode(net), *m = addNode(net);
  link(a, b);
  m->nbrs.push_back(a->idx);
  b->ms.addTrust(a->key.pub);
  auto p = signedPkg(V0 + 1);
  ASSERT_EQ(a->ms.offer(p.data(), p.size(), net.now_ms / 1000), MS_OK);
  uint8_t g[MS_GET_LEN] = { 'M', 'D', MS_MSG_GET, MS_KIND_SPAM };
  const uint32_t v = V0 + 1;
  memcpy(g + 4, &v, 4);
  memcpy(g + 8, a->key.pub, 4);
  g[12] = 1;
  for (int i = 0; i < 180; i++) {
    net.air.push_back({ m->idx, std::vector<uint8_t>(g, g + sizeof(g)), net.now_ms });
    run(net, 5);
  }
  EXPECT_EQ(b->scorer.modelVersion(), V0 + 1);
  // and A still sent at most one burst a minute: 15 min, six chunks each
  EXPECT_LE(a->ms.served, 16u * 6u);
}

TEST(ModelSync, RollbackBlocksTheBadVersionFromComingBack) {
  Net net;
  Node *a = addNode(net), *b = addNode(net);
  link(a, b);
  b->ms.addTrust(a->key.pub);
  auto v1 = signedPkg(V0 + 1), v2 = signedPkg(V0 + 2);
  ASSERT_EQ(b->ms.offer(v1.data(), v1.size(), 1000), MS_OK);
  ASSERT_EQ(b->ms.offer(v2.data(), v2.size(), 1000), MS_OK);
  EXPECT_TRUE(b->ms.rollback(v1.data(), v1.size(), V0));   // back to v1
  EXPECT_EQ(b->ms.active_version, V0 + 1);
  ASSERT_EQ(a->ms.offer(v2.data(), v2.size(), net.now_ms / 1000), MS_OK);
  run(net, 1800);                                          // A keeps offering v2
  EXPECT_EQ(b->ms.active_version, V0 + 1);
  EXPECT_FALSE(b->ms.rollback(NULL, 0, V0));               // and on to built-in
  EXPECT_EQ(b->ms.active_version, V0);
  EXPECT_EQ(b->ms.heldLen(), 0);
}

TEST(ModelSync, LaptopSignaturesVerify) {
  // Produced by tools/model_tool.py's library (Python cryptography) from the
  // same seed as OWNER: same public key, and its signature verifies here.
  static const char* PUB = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";
  static const char* SIG = "150cb06be72ad41cd9d5ae7ff5de586a915bc0369734baffb9e9c8d25271b422"
                           "e56543637ff3859143bdd084f27b4072b5167d6d09bf2e7dcfaedd52a8cbe80a";
  uint8_t pub[32], sig[64];
  for (int i = 0; i < 32; i++) sscanf(PUB + 2 * i, "%2hhx", &pub[i]);
  for (int i = 0; i < 64; i++) sscanf(SIG + 2 * i, "%2hhx", &sig[i]);
  EXPECT_EQ(memcmp(pub, OWNER.pub, 32), 0);
  const char* msg = "model sync interop";
  EXPECT_TRUE(ioVerify(sig, pub, (const uint8_t*)msg, strlen(msg)));
}

TEST(ModelSync, ConfigRoundTrip) {
  ModelSync a, b;
  a.enabled = false;
  a.setOwner(OWNER.pub);
  a.addTrust(STRANGER.pub);
  a.blocked_upto = 1234;
  uint8_t cfg[MS_CFG_BYTES];
  a.cfgBytes(cfg);
  ASSERT_TRUE(b.loadCfg(cfg, sizeof(cfg)));
  EXPECT_FALSE(b.enabled);
  EXPECT_TRUE(b.owner_set);
  EXPECT_EQ(b.n_trust, 1);
  EXPECT_EQ(b.blocked_upto, 1234u);
  EXPECT_EQ(memcmp(b.owner, OWNER.pub, 32), 0);
  cfg[0] = 9;
  EXPECT_FALSE(b.loadCfg(cfg, sizeof(cfg)));
  EXPECT_TRUE(b.delTrust(STRANGER.pub, 4));
  EXPECT_FALSE(b.delTrust(STRANGER.pub, 4));
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
