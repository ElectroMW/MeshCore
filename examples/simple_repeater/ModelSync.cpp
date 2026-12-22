// ModelSync.cpp: see ModelSync.h.
#include "ModelSync.h"
#include <stdio.h>
#include <string.h>
extern "C" {
#include <sha512.h>   // lib/ed25519: already linked for the signatures
}

static void put32(uint8_t* p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static uint32_t get32(const uint8_t* p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }

static_assert(MS_BEACON_LEN <= 184, "a beacon must fit one packet payload (MAX_PACKET_PAYLOAD)");

// What the beacon carries for one chunk, and what an arriving chunk must match.
static void chunkHash(const uint8_t* d, size_t n, uint8_t out[MS_HASH]) {
  uint8_t h[64];
  sha512(d, n, h);
  memcpy(out, h, MS_HASH);
}

uint32_t ModelSync::fnv1a32(const uint8_t* d, size_t n) {
  uint32_t h = 0x811C9DC5u;
  for (size_t i = 0; i < n; i++) { h ^= d[i]; h *= 0x01000193u; }
  return h;
}

ModelSync::ModelSync() : io_set(false), pkg_len(0), pkg_id(0), offer_set(false), have_mask(0), stage_ready(false), next_get(0),
                         get_backoff(MS_GET_BACKOFF_S), last_get(0), get_set(false), next_beacon(0), last_serve(0),
                         beacon_set(false), serve_set(false), serve_want(0), enabled(true), owner_set(false), n_trust(0), blocked_upto(0),
                         active_version(0), beacons_sent(0), beacons_heard(0), untrusted(0), installs(0),
                         refused(0), served(0), gets_sent(0), last_result(MS_OK) {
  memset(&io, 0, sizeof(io));
  memset(owner, 0, sizeof(owner));
  memset(trust, 0, sizeof(trust));
}

void ModelSync::begin(const ModelSyncIO& io_, uint32_t now_s, uint32_t active) {
  io = io_;
  io_set = true;
  active_version = active;
  next_beacon = now_s + io.rand(io.ctx, 120, 600);   // first beacon a few minutes after boot
  beacon_set = true;
}

bool ModelSync::trusted(const uint8_t pub[MS_KEY]) const {
  for (int i = 0; i < n_trust; i++) if (memcmp(trust[i], pub, MS_KEY) == 0) return true;
  return false;
}

bool ModelSync::addTrust(const uint8_t pub[MS_KEY]) {
  if (trusted(pub)) return true;
  if (n_trust >= MS_TRUST_MAX) return false;
  memcpy(trust[n_trust++], pub, MS_KEY);
  return true;
}

bool ModelSync::delTrust(const uint8_t* prefix, size_t n) {
  if (n == 0 || n > MS_KEY) return false;
  for (int i = 0; i < n_trust; i++) {
    if (memcmp(trust[i], prefix, n) == 0) {
      memmove(trust[i], trust[i + 1], (size_t)(n_trust - 1 - i) * MS_KEY);
      n_trust--;
      return true;
    }
  }
  return false;
}

void ModelSync::setOwner(const uint8_t pub[MS_KEY]) {
  memcpy(owner, pub, MS_KEY);
  owner_set = true;
}

ModelSyncResult ModelSync::check(const uint8_t* sp, size_t len) const {
  if (len >= MS_SIG + 3 && sp[0] == 'S' && sp[1] == 'M' && sp[2] != SPAM_PKG_FMT) return MS_ERR_FORMAT;
  if (len != MS_PKG_MAX || len < MS_SIG) return MS_ERR_SIZE;
  if (!owner_set) return MS_ERR_NO_OWNER;
  const size_t body = len - MS_SIG;
  if (!SpamScorer::packageFits(sp, body)) {
    return (body >= 5 && sp[0] == 'S' && sp[1] == 'M' && sp[4] != SpamScorer::featureSet()) ? MS_ERR_FEATSET : MS_ERR_SIZE;
  }
  if (!io_set || !io.verify(sp + body, owner, sp, body)) return MS_ERR_SIGNATURE;
  if (!SpamScorer::packageValues(sp, body)) return MS_ERR_VALUES;   // never reaches the scorer or the flash
  return MS_OK;
}

ModelSyncResult ModelSync::offer(const uint8_t* sp, size_t len, uint32_t now_s, bool from_flash) {
  ModelSyncResult r = check(sp, len);
  if (r == MS_OK) {
    const uint32_t v = SpamScorer::packageVersion(sp);
    if (v <= active_version || v <= blocked_upto) r = MS_ERR_OLD;   // also at boot: never below a newer built-in
    else if (!io.install(io.ctx, sp, len)) r = MS_ERR_INSTALL;
    else {
      memcpy(pkg, sp, len);
      pkg_len = (uint16_t)len;
      pkg_id = fnv1a32(pkg, pkg_len);
      active_version = v;
      if (!from_flash) {
        installs++;
        next_beacon = now_s + io.rand(io.ctx, 30, 300);   // pass it on soon
        beacon_set = true;
      }
      if (offer_set && offer_version <= v) offer_set = false;
    }
  }
  if (r != MS_OK && !from_flash) refused++;
  last_result = r;
  return r;
}

bool ModelSync::rollback(const uint8_t* prev, size_t len, uint32_t builtin_version) {
  // The previous package is the one in use after a first rollback: a second
  // rollback must not install it again, it goes on to the built-in model.
  const bool same = prev && len >= SPAM_PKG_HDR && SpamScorer::packageVersion(prev) == active_version;
  if (active_version > blocked_upto) blocked_upto = active_version;   // the current model never comes back
  offer_set = false;
  if (prev && !same && check(prev, len) == MS_OK && SpamScorer::packageVersion(prev) < blocked_upto
      && SpamScorer::packageVersion(prev) > builtin_version && io.install(io.ctx, prev, len)) {
    memcpy(pkg, prev, len);
    pkg_len = (uint16_t)len;
    pkg_id = fnv1a32(pkg, pkg_len);
    active_version = SpamScorer::packageVersion(prev);
    return true;
  }
  forget();
  active_version = builtin_version;
  return false;
}

void ModelSync::beaconNow(uint32_t now_s) {
  next_beacon = now_s;
  beacon_set = true;
}

void ModelSync::forget() {
  pkg_len = 0;
  pkg_id = 0;
  offer_set = false;
  stage_ready = false;
}

void ModelSync::onRaw(uint32_t now_s, const uint8_t* p, size_t len) {
  if (!enabled || !io_set || len < 4 || p[0] != 'M' || p[1] != 'D' || p[3] != MS_KIND_SPAM) return;
  switch (p[2]) {
    case MS_MSG_BEACON: onBeacon(now_s, p, len); break;
    case MS_MSG_GET:    onGet(now_s, p, len); break;
    case MS_MSG_CHUNK:  onChunk(now_s, p, len); break;
    default: break;
  }
}

void ModelSync::onBeacon(uint32_t now_s, const uint8_t* p, size_t len) {
  if (len != MS_BEACON_LEN) return;
  const uint8_t* from = p + 15;
  if (memcmp(from, io.self_pub, MS_KEY) == 0) return;   // our own, echoed back
  beacons_heard++;
  if (!trusted(from)) { untrusted++; return; }
  if (!io.verify(p + MS_BEACON_SIGNED, from, p, MS_BEACON_SIGNED)) { untrusted++; return; }
  const uint32_t v = get32(p + 5), id = get32(p + 11);
  const uint16_t plen = (uint16_t)(p[9] | p[10] << 8);
  if (p[4] != SpamScorer::featureSet() || plen != MS_PKG_MAX) return;   // built for other firmware
  if (v <= active_version || v <= blocked_upto) return;          // nothing new
  if (offer_set && v < offer_version) return;                    // already after something newer
  if (!offer_set || v != offer_version || id != offer_id) {
    offer_set = true;
    offer_version = v;
    offer_id = id;
    offer_len = plen;
    memcpy(offer_hash, p + MS_BEACON_HASHES, sizeof(offer_hash));
    have_mask = 0;
    get_set = false;
    get_backoff = MS_GET_BACKOFF_S;
    next_get = now_s + io.rand(io.ctx, 5, 60);   // neighbours hearing one beacon do not all ask at once
  }
  memcpy(offer_from, from, MS_KEY);   // fetch from whichever trusted holder spoke last
  offer_t = now_s;
}

void ModelSync::onGet(uint32_t now_s, const uint8_t* p, size_t len) {
  if (len != MS_GET_LEN || pkg_len == 0) return;
  if (memcmp(p + 8, io.self_pub, 4) != 0) return;                 // asking someone else
  if (get32(p + 4) != active_version) return;
  serve_want |= p[12] ? p[12] : 0xFF;
  serve(now_s);
}

// One burst a minute, with every chunk asked for since the last one: a GET
// that arrives just after someone else's is answered in the next burst, not
// dropped, so repeated GETs from one sender cannot keep another from the model.
void ModelSync::serve(uint32_t now_s) {
  if (!serve_want || pkg_len == 0) return;
  if (serve_set && now_s - last_serve < MS_SERVE_GAP_S) return;
  last_serve = now_s;
  serve_set = true;
  const uint8_t n = chunksFor(pkg_len);
  const uint8_t want = serve_want;
  serve_want = 0;
  uint8_t buf[MS_CHUNK_HDR + MS_CHUNK_DATA];
  uint32_t delay = 0;
  for (uint8_t i = 0; i < n; i++) {
    if (!(want >> i & 1)) continue;
    const uint16_t off = (uint16_t)i * MS_CHUNK_DATA;
    const uint16_t dl = (uint16_t)((pkg_len - off) < MS_CHUNK_DATA ? (pkg_len - off) : MS_CHUNK_DATA);
    buf[0] = 'M'; buf[1] = 'D'; buf[2] = MS_MSG_CHUNK; buf[3] = MS_KIND_SPAM;
    put32(buf + 4, active_version);
    put32(buf + 8, pkg_id);
    buf[12] = i;
    buf[13] = n;
    memcpy(buf + MS_CHUNK_HDR, pkg + off, dl);
    if (io.send(io.ctx, buf, MS_CHUNK_HDR + dl, delay)) served++;
    delay += 1500 + io.rand(io.ctx, 0, 500);
  }
}

void ModelSync::onChunk(uint32_t now_s, const uint8_t* p, size_t len) {
  if (!offer_set || stage_ready || len < MS_CHUNK_HDR) return;
  if (!get_set || now_s - last_get > MS_FETCH_S) return;   // not asked for: nothing sent earlier can sit in the stage
  if (get32(p + 4) != offer_version || get32(p + 8) != offer_id) return;
  const uint8_t n = chunksFor(offer_len), i = p[12];
  if (p[13] != n || i >= n || (have_mask >> i & 1)) return;
  const uint16_t off = (uint16_t)i * MS_CHUNK_DATA;
  const uint16_t dl = (uint16_t)((offer_len - off) < MS_CHUNK_DATA ? (offer_len - off) : MS_CHUNK_DATA);
  if (len != (size_t)(MS_CHUNK_HDR + dl)) return;
  uint8_t h[MS_HASH];
  chunkHash(p + MS_CHUNK_HDR, dl, h);
  if (memcmp(h, offer_hash + i * MS_HASH, MS_HASH) != 0) return;   // not the holder's chunk: the real one is still wanted
  memcpy(stage + off, p + MS_CHUNK_HDR, dl);
  have_mask |= (uint8_t)(1u << i);
  if (have_mask != (uint8_t)((1u << n) - 1)) return;
  stage_ready = true;   // loop() checks the signature and installs
}

void ModelSync::sendBeacon(uint32_t now_s) {
  uint8_t b[MS_BEACON_LEN];
  b[0] = 'M'; b[1] = 'D'; b[2] = MS_MSG_BEACON; b[3] = MS_KIND_SPAM; b[4] = SpamScorer::featureSet();
  put32(b + 5, active_version);
  b[9] = (uint8_t)pkg_len; b[10] = (uint8_t)(pkg_len >> 8);
  put32(b + 11, pkg_id);
  memcpy(b + 15, io.self_pub, MS_KEY);
  put32(b + 47, now_s);   // makes each beacon distinct, so the mesh's seen table never swallows it
  for (uint16_t off = 0; off < pkg_len; off += MS_CHUNK_DATA) {
    chunkHash(pkg + off, (size_t)(pkg_len - off) < MS_CHUNK_DATA ? (size_t)(pkg_len - off) : MS_CHUNK_DATA, b + MS_BEACON_HASHES + off / MS_CHUNK_DATA * MS_HASH);
  }
  io.sign(io.ctx, b + MS_BEACON_SIGNED, b, MS_BEACON_SIGNED);
  if (io.send(io.ctx, b, MS_BEACON_LEN, 0)) beacons_sent++;
}

void ModelSync::loop(uint32_t now_s) {
  if (!enabled || !io_set) return;
  if (stage_ready) {
    stage_ready = false;
    const bool same = fnv1a32(stage, offer_len) == offer_id;   // chunks from one package, intact
    have_mask = 0;
    if (same) {
      offer_set = false;
      offer(stage, offer_len, now_s);
    } else {   // cannot happen with hashed chunks short of a holder's own fault: keep the offer and ask again
      refused++;
      last_result = MS_ERR_SIGNATURE;
    }
  }
  serve(now_s);
  if (offer_set) {
    if (now_s - offer_t > MS_OFFER_TTL_S) {
      offer_set = false;   // the holder went quiet: wait for the next beacon
    } else if ((int32_t)(now_s - next_get) >= 0 && io.busy(io.ctx) < MS_QUIET_BUSY) {
      uint8_t g[MS_GET_LEN];
      g[0] = 'M'; g[1] = 'D'; g[2] = MS_MSG_GET; g[3] = MS_KIND_SPAM;
      put32(g + 4, offer_version);
      memcpy(g + 8, offer_from, 4);
      const uint8_t all = (uint8_t)((1u << chunksFor(offer_len)) - 1);
      g[12] = (uint8_t)(all & ~have_mask);
      if (io.send(io.ctx, g, MS_GET_LEN, 0)) gets_sent++;
      last_get = now_s;
      get_set = true;
      next_get = now_s + get_backoff;
      get_backoff = get_backoff * 2 > MS_GET_BACKOFF_MAX_S ? MS_GET_BACKOFF_MAX_S : get_backoff * 2;
    }
  }
  if (pkg_len && beacon_set && (int32_t)(now_s - next_beacon) >= 0) {
    sendBeacon(now_s);
    next_beacon = now_s + MS_BEACON_EVERY_S + io.rand(io.ctx, 0, 1800);
  }
}

void ModelSync::cfgBytes(uint8_t out[MS_CFG_BYTES]) const {
  memset(out, 0, MS_CFG_BYTES);
  out[0] = MS_CFG_VERSION;
  out[1] = enabled;
  out[2] = owner_set;
  out[3] = n_trust;
  put32(out + 4, blocked_upto);
  memcpy(out + 8, owner, MS_KEY);
  memcpy(out + 8 + MS_KEY, trust, sizeof(trust));
}

bool ModelSync::cfgValid(const uint8_t* in, size_t len) {
  return len == MS_CFG_BYTES && in[0] == MS_CFG_VERSION && in[1] <= 1 && in[2] <= 1 && in[3] <= MS_TRUST_MAX;
}

bool ModelSync::loadCfg(const uint8_t* in, size_t len) {
  if (!cfgValid(in, len)) return false;
  enabled = in[1];
  owner_set = in[2];
  n_trust = in[3];
  blocked_upto = get32(in + 4);
  memcpy(owner, in + 8, MS_KEY);
  memcpy(trust, in + 8 + MS_KEY, sizeof(trust));
  return true;
}

const char* ModelSync::resultText(uint8_t r) {
  static const char* const t[] = { "installed", "wrong size", "no owner key set", "bad signature",
                                   "built for another feature set", "not newer than the model in use", "install failed",
                                   "old package format", "unusable values" };
  return r < sizeof(t) / sizeof(t[0]) ? t[r] : "?";
}

void ModelSync::formatStatus(char* out, size_t len, bool builtin) const {
  int w = snprintf(out, len, "model spam v%lu (%s); sync %s; owner ", (unsigned long)active_version,
                   builtin ? "built-in" : "lora", enabled ? "on" : "off");
  if (w < 0 || (size_t)w >= len) return;
  if (owner_set) w += snprintf(out + w, len - w, "%02x%02x%02x%02x", owner[0], owner[1], owner[2], owner[3]);
  else w += snprintf(out + w, len - w, "unset");
  if (w < 0 || (size_t)w >= len) return;
  w += snprintf(out + w, len - w, "; trusted %u", n_trust);
  if (w < 0 || (size_t)w >= len) return;
  if (offer_set) {
    uint8_t have = 0;
    for (uint8_t m = have_mask; m; m >>= 1) have += m & 1;
    w += snprintf(out + w, len - w, "; fetching v%lu %u/%u from %02x%02x", (unsigned long)offer_version, have,
                  chunksFor(offer_len), offer_from[0], offer_from[1]);
    if (w < 0 || (size_t)w >= len) return;
  }
  w += snprintf(out + w, len - w, "; in %lu out %lu refused %lu served %lu",
                (unsigned long)installs, (unsigned long)beacons_sent, (unsigned long)refused, (unsigned long)served);
  if (last_result != MS_OK && w > 0 && (size_t)w < len) snprintf(out + w, len - w, "; last: %s", resultText(last_result));
}
