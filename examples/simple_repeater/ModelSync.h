// ModelSync.h: spread a new spam model from repeater to repeater over LoRa.
//
// The operator signs a model package with their own Ed25519 key (the "owner"
// key) and loads it into a nearby repeater over serial or remote admin. From
// there it moves one hop at a time, and nothing is ever flooded:
//
//   - A repeater holding a signed package sends a BEACON to its direct
//     neighbours (zero-hop) every ~6 h: kind, feature set, version, length,
//     package id, its own public key, a timestamp and a hash of every chunk,
//     signed by its identity.
//   - A neighbour whose model is older checks two things before it acts: the
//     beacon's signer is on its trusted-repeater list, and the beacon's
//     signature is valid. It then waits for a quiet channel (busy < 15%) and
//     sends a GET naming the holder.
//   - The holder answers with the package in CHUNKs (zero-hop), at most once
//     a minute: GETs heard in between are answered together in the next
//     burst, so nobody's request is lost to another's. A chunk is only kept
//     if it arrives within MS_FETCH_S of this repeater's own GET, matches the
//     trusted beacon's version, length and id, and its bytes hash to what
//     that signed beacon says for its place (SHA-512, first MS_HASH bytes).
//     GETs and CHUNKs are not signed, but a forged or damaged chunk fails
//     its hash and is dropped as it arrives: it cannot take the place of the
//     real one, so junk sent into the window no longer spoils a download.
//   - Beacons are versioned by their message type. MS_MSG_BEACON 1 (no chunk
//     hashes) is retired: firmware that speaks it and this firmware ignore
//     each other's beacons and never fetch from each other.
//   - The complete package must carry the owner's signature, be built for the
//     feature set this firmware computes, and be newer than the model in use
//     (and newer than any version rolled back). Only then is it installed,
//     kept for serving, and beaconed onwards.
//
// So a model needs both: the owner's signature (what may be installed) and a
// trusted repeater (where it may be fetched from). An untrusted repeater can
// neither push a model nor stand in for a trusted one.
//
// No mesh or filesystem dependencies: the repeater passes in send, sign,
// verify, install and busy callbacks, and persists cfgBytes() itself.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include "SpamScorer.h"

#define MS_SIG            64
#define MS_KEY            32
#define MS_PKG_MAX        (SPAM_PKG_BYTES + MS_SIG)   // a signed spam package
#define MS_CHUNK_DATA     136
#define MS_MAX_CHUNKS     ((MS_PKG_MAX + MS_CHUNK_DATA - 1) / MS_CHUNK_DATA)
#define MS_TRUST_MAX      8
#define MS_KIND_SPAM      1

#define MS_MSG_BEACON     4                           // 1 was the beacon without chunk hashes: ignored
#define MS_MSG_GET        2
#define MS_MSG_CHUNK      3
#define MS_HASH           8                           // bytes of a chunk's SHA-512 carried in the beacon
#define MS_BEACON_HASHES  51                          // where they start: one per chunk, MS_MAX_CHUNKS of them
#define MS_BEACON_SIGNED  (MS_BEACON_HASHES + MS_MAX_CHUNKS * MS_HASH)   // bytes covered by the beacon signature
#define MS_BEACON_LEN     (MS_BEACON_SIGNED + MS_SIG)
#define MS_GET_LEN        13
#define MS_CHUNK_HDR      14

#define MS_BEACON_EVERY_S (6UL * 3600UL)
#define MS_OFFER_TTL_S    (6UL * 3600UL)
#define MS_QUIET_BUSY     0.15f
#define MS_SERVE_GAP_S    60
#define MS_GET_BACKOFF_S  120
#define MS_FETCH_S        120                         // chunks are kept this long after our GET
#define MS_GET_BACKOFF_MAX_S 3600
#define MS_CFG_VERSION    1
#define MS_CFG_BYTES      (8 + MS_KEY + MS_TRUST_MAX * MS_KEY)

struct ModelSyncIO {
  void* ctx;
  bool (*send)(void* ctx, const uint8_t* payload, size_t len, uint32_t delay_ms);   // zero-hop
  void (*sign)(void* ctx, uint8_t sig[MS_SIG], const uint8_t* msg, size_t len);    // this repeater
  bool (*verify)(const uint8_t sig[MS_SIG], const uint8_t pub[MS_KEY], const uint8_t* msg, size_t len);
  // Apply a signed, verified package and save it (and the one it replaces).
  bool (*install)(void* ctx, const uint8_t* signed_pkg, size_t len);
  float (*busy)(void* ctx);
  uint32_t (*rand)(void* ctx, uint32_t lo, uint32_t hi);
  uint8_t self_pub[MS_KEY];
};

// Result of offering a package (local load or completed fetch).
enum ModelSyncResult : uint8_t {
  MS_OK = 0, MS_ERR_SIZE, MS_ERR_NO_OWNER, MS_ERR_SIGNATURE, MS_ERR_FEATSET, MS_ERR_OLD, MS_ERR_INSTALL,
  MS_ERR_FORMAT,   // another package format (an older exporter): refused whatever its size
  MS_ERR_VALUES    // signed, but a number in it is NaN, infinite or out of range
};

class ModelSync {
  ModelSyncIO io;
  bool io_set;

  // held package: the signed bytes this repeater serves (0 length = none)
  uint8_t pkg[MS_PKG_MAX];
  uint16_t pkg_len;
  uint32_t pkg_id;

  // the newest trusted offer and its partial download
  bool offer_set;
  uint8_t offer_from[MS_KEY];
  uint32_t offer_version, offer_id, offer_t;
  uint16_t offer_len;
  uint8_t offer_hash[MS_MAX_CHUNKS * MS_HASH];   // from the signed beacon: what each chunk must hash to
  uint8_t stage[MS_PKG_MAX];
  uint8_t have_mask;
  bool stage_ready;   // all chunks in: checked and installed by loop(), off the receive path
  uint32_t next_get, get_backoff, last_get;
  bool get_set;       // a GET went out for this offer: chunks are expected until last_get + MS_FETCH_S

  uint32_t next_beacon, last_serve;
  bool beacon_set, serve_set;
  uint8_t serve_want;   // chunks asked for since the last burst

  bool trusted(const uint8_t pub[MS_KEY]) const;
  void onBeacon(uint32_t now_s, const uint8_t* p, size_t len);
  void onGet(uint32_t now_s, const uint8_t* p, size_t len);
  void onChunk(uint32_t now_s, const uint8_t* p, size_t len);
  void sendBeacon(uint32_t now_s);
  void serve(uint32_t now_s);
  static uint8_t chunksFor(uint16_t len) { return (uint8_t)((len + MS_CHUNK_DATA - 1) / MS_CHUNK_DATA); }

public:
  // configuration (saved by the caller as cfgBytes())
  bool enabled;
  bool owner_set;
  uint8_t owner[MS_KEY];
  uint8_t trust[MS_TRUST_MAX][MS_KEY];
  uint8_t n_trust;
  uint32_t blocked_upto;   // versions up to this were rolled back: never installed again

  uint32_t active_version;   // the model in use (built-in or installed)

  // counters since boot
  uint32_t beacons_sent, beacons_heard, untrusted, installs, refused, served, gets_sent;
  uint8_t last_result;

  ModelSync();
  void begin(const ModelSyncIO& io, uint32_t now_s, uint32_t active_version);

  // Every RAW_CUSTOM zero-hop payload starting with 'M' 'D'.
  void onRaw(uint32_t now_s, const uint8_t* p, size_t len);
  void loop(uint32_t now_s);

  // A signed package from the operator (CLI) or a completed fetch: check and
  // install. from_flash: restoring the saved package at boot (not counted or
  // beaconed straight away; it must still beat the built-in model).
  ModelSyncResult offer(const uint8_t* signed_pkg, size_t len, uint32_t now_s, bool from_flash = false);
  ModelSyncResult check(const uint8_t* signed_pkg, size_t len) const;   // signature, shape, feature set
  void forget();   // stop holding/serving a package (after a rollback to built-in)
  // Back to the previous package (if older and still valid) or the built-in
  // model; the current version is blocked from coming back over the air.
  // Returns true if prev was installed, false if the caller should use built-in.
  bool rollback(const uint8_t* prev, size_t len, uint32_t builtin_version);
  void beaconNow(uint32_t now_s);

  bool addTrust(const uint8_t pub[MS_KEY]);
  bool delTrust(const uint8_t* prefix, size_t n);
  void setOwner(const uint8_t pub[MS_KEY]);

  void cfgBytes(uint8_t out[MS_CFG_BYTES]) const;
  bool loadCfg(const uint8_t* in, size_t len);
  static bool cfgValid(const uint8_t* in, size_t len);   // no object needed (keeps it off small stacks)

  const uint8_t* held() const { return pkg; }
  uint16_t heldLen() const { return pkg_len; }
  bool offering() const { return offer_set; }

  void formatStatus(char* out, size_t len, bool builtin) const;
  static uint32_t fnv1a32(const uint8_t* d, size_t n);
  static const char* resultText(uint8_t r);
};
