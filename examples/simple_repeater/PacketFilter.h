// PacketFilter.h — remote-configurable packet drop rules for the simple_repeater
// firmware. Personal fork feature; all fork-owned code lives in this file set
// (PacketFilter.h/.cpp, PacketFilterConfig.h, TinyRegex.h/.cpp) plus minimal
// hook lines in MyMesh.h/MyMesh.cpp. No changes to MeshCore core sources.
//
// A rule is a conjunction of optional predicates; the enabled rules are
// evaluated in listed order and the first one whose predicates all match
// decides the packet's verdict (first match wins). Unspecified predicate =
// wildcard. On top of the predicates, prob= and throttle= are match gates: a
// rule whose predicates match still only decides a packet its gates admit
// (see probDecides/throttleDecides). Actions: drop (enforce) and forward
// (terminal: stop the list, count the hit, let the packet through).
//
// For a decrypted group packet the whole rule list — packet-level and content
// predicates alike — is evaluated once in checkContent() (called from
// onGroupDataRecv(); keyed channel identity is proven by successful MAC
// verification) and the verdict is handed to checkPacket() via a
// pointer+content-hash-tagged stash. For every other packet (adverts, trace, direct,
// group that fails to decrypt) checkPacket() runs the packet-level predicates
// only: content predicates (keyed channel / sender / text) can only match
// decryption-proven traffic, so rules carrying them are skipped.
//
// CLI: "filter ..." commands, handled by filterCLI() (see PacketFilter.cpp).

#ifndef _PACKET_FILTER_H
#define _PACKET_FILTER_H

#include <Arduino.h>
#include <Mesh.h>
#include <helpers/IdentityStore.h>   // FILESYSTEM typedef
#include <helpers/RegionMap.h>       // RegionEntry (region= predicate)
#include "PacketFilterConfig.h"
#include "PatternMatch.h"
#include "PersistUtil.h"
#include "AdvertRateLimiter.h"
#include "SpamScorer.h"
#include "FlowGuard.h"

// Spam scorer config: its own small file, so the frozen v7 rule records are
// untouched. Record: version, mode (SPAM_MODE_*), threshold (1..100).
#define SPAM_CFG_FILE          "/spam_cfg"
#define SPAM_NAMES_FILE        "/spam_names"   // scorer name memory, so a reboot does not make regulars look new
// The scorer's memory is 8 KB on a 28 KB filesystem (nRF52), so it is written
// rarely and as a single copy: an hour after the scorer starts, then every two
// days if anything was scored. A failed save doubles its wait, 1 h up to 24 h.
// Every save rewrites the flash page that holds the root directory about five
// times (compare/round5/lfs): at one save a day, with the flow baselines, that
// page would reach its rated 10,000 erases in under five years.
#define SPAM_NAMES_FIRST_S     3600
#define SPAM_NAMES_SAVE_S      (48UL * 3600UL)
#define SPAM_NAMES_RETRY_MAX_S (24UL * 3600UL)
#define SPAM_LINES_FILE        "/spam_lines"   // convicted-line memory (days), saved with the names
#define SPAM_LAST_N            64     // about a day of drops on a busy repeater (~2.3 KB)
#define SPAM_CFG_VERSION       1
#define SPAM_CFG_RECORD_BYTES  3

// Flow guard config (FlowGuard.h): its append-only fields, then a CRC-16.
#define FLOW_CFG_FILE          "/flow_cfg"
// Flow guard baselines (FlowGuard::stateEncode), then a CRC-16: at most 123
// bytes, written in place when FlowGuard::stateDue(): once a day at most. No .tmp and no .bak: a torn write
// fails the CRC and the guard starts cold.
#define FLOW_STATE_FILE        "/flow_base"

// actions
#define FILTER_ACT_ALLOW     0
#define FILTER_ACT_DROP      1
#define FILTER_STASH_NO_FLOOD 0x80   // on a stashed verdict only: the scorer read the text and did not flag it,
                                   // so the flow guard must not hold it (never returned to a caller)
#define FILTER_ACT_FORWARD   2   // value 2 = the old logonly byte; configs
                                 // load identically across the rename

// payload-type mask bits (indexed by mesh::Packet payload type, 4 bits).
// All types a rule can name, low byte first: the filter sees every packet the
// repeater would relay, so these are naming/visibility only.
#define FILTER_TYPE_REQ      (1 << PAYLOAD_TYPE_REQ)
#define FILTER_TYPE_RESPONSE (1 << PAYLOAD_TYPE_RESPONSE)
#define FILTER_TYPE_TXT_MSG  (1 << PAYLOAD_TYPE_TXT_MSG)
#define FILTER_TYPE_ACK      (1 << PAYLOAD_TYPE_ACK)
#define FILTER_TYPE_ADVERT  (1 << PAYLOAD_TYPE_ADVERT)
#define FILTER_TYPE_GRP_TXT (1 << PAYLOAD_TYPE_GRP_TXT)
#define FILTER_TYPE_GRP_DATA (1 << PAYLOAD_TYPE_GRP_DATA)
#define FILTER_TYPE_ANON_REQ (1 << PAYLOAD_TYPE_ANON_REQ)
#define FILTER_TYPE_PATH      (1 << PAYLOAD_TYPE_PATH)
#define FILTER_TYPE_TRACE     (1 << PAYLOAD_TYPE_TRACE)
#define FILTER_TYPE_MULTIPART (1 << PAYLOAD_TYPE_MULTIPART)
#define FILTER_TYPE_CONTROL   (1 << PAYLOAD_TYPE_CONTROL)
#define FILTER_TYPE_RAW       (1 << PAYLOAD_TYPE_RAW_CUSTOM)

// Every bit a rule may carry: payload types 0x00..0x0B and 0x0F are defined in
// Packet.h; bits 12..14 are not, so validRule() refuses them everywhere.
#define FILTER_TYPE_MASK_ALL (FILTER_TYPE_REQ | FILTER_TYPE_RESPONSE | FILTER_TYPE_TXT_MSG | \
                              FILTER_TYPE_ACK | FILTER_TYPE_ADVERT | FILTER_TYPE_GRP_TXT | \
                              FILTER_TYPE_GRP_DATA | FILTER_TYPE_ANON_REQ | FILTER_TYPE_PATH | \
                              FILTER_TYPE_TRACE | FILTER_TYPE_MULTIPART | FILTER_TYPE_CONTROL | \
                              FILTER_TYPE_RAW)

// Types that name a source node on air (src=, peer=): its 1-byte hash at
// payload[1] on req/response/msg/path, the leading bytes of its public key at
// payload[1] on anonreq and at payload[0] on advert. All but advert also name
// a destination (dst=, peer=): its 1-byte hash at payload[0].
#define FILTER_TYPE_SRC_MASK (FILTER_TYPE_REQ | FILTER_TYPE_RESPONSE | FILTER_TYPE_TXT_MSG | \
                              FILTER_TYPE_PATH | FILTER_TYPE_ANON_REQ | FILTER_TYPE_ADVERT)

// FilterRule::ext bits (record byte 187). Firmware older than these refuses a
// record with the byte set and ends its rule list there, so a rule is never
// loaded without the condition it was written with.
#define FILTER_EXT_SRC      0x01   // the node list matches the packet's source
#define FILTER_EXT_DST      0x02   // the node list matches the packet's destination
#define FILTER_EXT_PEER     (FILTER_EXT_SRC | FILTER_EXT_DST)
#define FILTER_EXT_SRCNAME  0x04   // `sender` holds an exact folded name (srcname=), not a pattern
#define FILTER_EXT_ALL      (FILTER_EXT_PEER | FILTER_EXT_SRCNAME)

// route_mask bits
#define FILTER_ROUTE_FLOOD   0x01
#define FILTER_ROUTE_DIRECT  0x02

// path predicate position (anchor) flags
#define FILTER_PATH_ANY      0
#define FILTER_PATH_FIRST    1
#define FILTER_PATH_LAST     2

// chan_flags bits
#define FILTER_CHANFLG_MASK_SET   0x01
#define FILTER_CHANFLG_HASH_SET   0x02

// Interval flags: shared numeric-predicate form (hops, len, snr)
#define FILTER_IV_LO_INC  0x01   // lo endpoint inclusive
#define FILTER_IV_HI_INC  0x02   // hi endpoint inclusive
#define FILTER_IV_LO_ANY  0x04   // lo unbounded (*)
#define FILTER_IV_HI_ANY  0x08   // hi unbounded (*)
// flags == 0 -> predicate unset (wildcard). A both-exclusive interval
// "(a,b)" would otherwise encode as 0 and read back as a wildcard, so
// parseInterval() stores FILTER_IV_SET alone for that case (endpoint logic
// is unchanged: absent LO_INC/HI_INC still means exclusive).
#define FILTER_IV_SET     0x10   // predicate is set (both endpoints exclusive)

#if FILTER_MAX_CHANNELS > 32
  #error "FILTER_MAX_CHANNELS > 32 needs a wider FilterRule::chan_mask"
#endif

struct FilterChannel {                  // keyed channel store
  char     name[FILTER_CHAN_NAME_LEN]; // e.g. "Public", "#test" (hash channels keep their '#')
  uint8_t  secret[32];                 // zero-padded PSK (16 or 32 bytes used)
  uint8_t  secret_len;                 // 16 or 32
  uint8_t  hash;                       // sha256(secret)[0]: the 1-byte on-air
                                       // channel hash (core PATH_HASH_SIZE)
};

struct Interval {
  uint16_t lo, hi;       // predicate-specific units (hops, bytes, quarter-dB)
  uint8_t  flags;        // FILTER_IV_* bits; 0 = unset
};

struct FilterRule {
  bool     enabled;
  uint8_t  action;        // FILTER_ACT_DROP | FILTER_ACT_FORWARD
  uint8_t  type_mask;     // bits 0..7 by payload type (see FILTER_TYPE_*); 0 = any
  uint8_t  route_mask;    // FILTER_ROUTE_* bits; 0 = any
  Interval hops;          // flood path length (getPathHashCount)
  Interval len;           // payload length
  Interval snr;           // SNR in quarter-dB units (int16 stored in lo/hi)
  struct {                // path predicate; count == 0 = unset
    uint8_t bytes[FILTER_PATH_HASH_SLOTS][4];   // leading bytes of repeater pubkey hashes
    uint8_t len[FILTER_PATH_HASH_SLOTS];        // 1-4 bytes matched per entry
    uint8_t count;        // hashes in the '>'-separated chain (1-4)
    uint8_t pos;          // FILTER_PATH_* ; anchor position
  } path;
  uint8_t  hash_size_mask; // bit0..3 = path hash size 1..4; 0 = any
  uint32_t chan_mask;      // keyed channels by stored name; bitmask over the
                           // FILTER_MAX_CHANNELS store; 0 = unset (deferred to
                           // onGroupDataRecv, identity proven by MAC decrypt)
  uint8_t  chan_hash;      // 1-byte air hash (chanhash=XX); valid only w/ flag
  uint8_t  chan_flags;     // FILTER_CHANFLG_* bits
  char     sender[FILTER_SENDER_PATTERN_LEN];  // regex over "<sender>:"; empty = wildcard
  char     text[FILTER_TEXT_PATTERN_LEN];      // regex over message text;   empty = wildcard
  char     regions[FILTER_REGION_LIST_LEN];    // comma list of canonical region names
                                           // and/or "unscoped"; empty = wildcard
  uint8_t  prob;           // match probability %; 0 = unset = always (100 %).
                           // Lands in the tail padding after regions, so the
                           // persisted record size is unchanged (v4 configs read
                           // back with prob == 0)
  uint16_t throttle;       // rate gate: the rule decides only matches over one
                           // per N seconds (1..65535 s); 0 = unset = no limit.
                           // (Historical: the v4/v5 record ended exactly where
                           // this field begins, which is why it sits here.)
  uint8_t  type_mask_hi;   // payload-type bits 8..15 (see FILTER_TYPE_*); 0 =
                           // any there. Sits in the 2 bytes v6 records left as
                           // unguaranteed tail padding before `hits`: v7 owns
                           // them now, one field plus one reserved byte.
  uint8_t  ext;            // FILTER_EXT_* bits; 0 in every record written before
                           // them. Byte 187, the last before `hits`: it was
                           // padding, format-guaranteed zero, kept for this
  uint32_t hits;           // match counter (forward/drop telemetry + validation)
  uint64_t air_ms;         // estimated on-air time (ms) billed by this rule's
                           // DROP decisions; RAM-only stat, after `hits` so it
                           // is never persisted (persist ends at offsetof(hits))
  // RAM-only throttle state — never persisted (persist ends at offsetof(hits));
  // travels with the rule on move/del, like hits
  uint64_t throttle_last_ms; // stamp of the last within-budget pass, on this
                            // repeater's 64-bit monotonic clock (never persisted)
  uint32_t throttle_pass;    // within-budget passes (slipped past the rule)
  bool     throttle_seen;    // a pass has been stamped (first match = free pass)
  // src=/dst=/peer= node list. Not in the frozen record: saved as an appended
  // field of the config file (see the persistence notes in PacketFilter.cpp).
  uint8_t  peer_n;           // entries used; non-zero exactly when ext has a FILTER_EXT_PEER bit
  uint8_t  peer[FILTER_PEER_MAX][5];   // per entry: byte count 1..4, then the leading ID bytes
};

// The v7 record layout is frozen: the persisted payload (struct bytes 0..187)
// ends where the RAM-only `hits` counter begins, and a 2-byte CRC-16 closes the
// 190-byte record on disk. type_mask_hi took the first of the 2 bytes v6 left
// as unguaranteed tail padding. A build-time override of FILTER_REGION_LIST_LEN,
// FILTER_SENDER_PATTERN_LEN, FILTER_TEXT_PATTERN_LEN or FILTER_PATH_HASH_SLOTS
// that moves any of the pinned fields would silently corrupt config upgrades;
// refuse to build. (Earlier layouts: v4/v5 ended at offsetof(throttle), v3 at
// 124 B; their records are migrated stepwise in load(), never re-derived.)
static_assert(offsetof(FilterRule, throttle) == 184,
              "FilterRule::throttle must stay at 184 (v7 record layout)");
static_assert(offsetof(FilterRule, type_mask_hi) == 186,
              "FilterRule::type_mask_hi must stay at 186 (v7 record layout)");
static_assert(offsetof(FilterRule, ext) == 187,
              "FilterRule::ext must stay at 187 (v7 record layout)");
static_assert(offsetof(FilterRule, hits) == 188,
              "FilterRule::hits must stay at 188: the v7 payload is frozen at 188 B");
// FILTER_PATH_HASH_SLOTS sizes FilterRule::path, so it moves every field after
// it and a config saved by one build would not load in another. Name the knob
// that was raised here, rather than failing on the record invariant it broke.
static_assert(FILTER_PATH_HASH_SLOTS == 4,
              "FilterRule::path size is in the persisted record: this needs a "
              "FILTER_CFG_VERSION bump and migration code in load()");

// On-disk rule record sizes, in BYTES, frozen as literals.
//
// These used to be derived from offsetof(FilterRule, ...). That was a trap: the
// moment a field moved, every historical size silently changed too, and a config
// written by an older firmware would load as something it never was — with no
// compile error and no test failure to explain it. A format is a promise to
// bytes that already exist in the field, so the historical sizes are numbers,
// not expressions.
#define FILTER_RULE_V3_BYTES  124   // ends where `regions` began, padded to uint32_t
#define FILTER_RULE_V4_BYTES  156   // v4 and v5 share one size: ends where `throttle` begins
#define FILTER_RULE_V6_BYTES  160   // v6: ends where the RAM-only `hits` counter begins
#define FILTER_RULE_V7_PAYLOAD 188  // v7: struct bytes 0..187 (same rule as v6's 160)
#define FILTER_RULE_V7_BYTES  190   // v7 rule record on disk: payload + 2 B CRC-16
#define FILTER_CHAN_PERSIST_BYTES  50

// The frozen sizes must still describe THIS struct. These asserts are the
// tripwire: a new or moved field in the persisted prefix makes one of them fail,
// which is the moment to bump FILTER_CFG_VERSION and add migration code in
// load() — never to edit the frozen numbers to match.
static_assert(offsetof(FilterRule, hits) == FILTER_RULE_V7_PAYLOAD,
              "v7 payload size is frozen at 188 B; the live struct no longer matches");
static_assert(sizeof(FilterChannel) == FILTER_CHAN_PERSIST_BYTES,
              "channel record size is frozen at 50 B; the live struct no longer matches");

// One packet hash per scan, computed on first use. The prob roll and the
// content-verdict stash guard both need Packet::calculatePacketHash(), a SHA-256
// over the payload; hashing per prob-enabled rule made a list of prob rules pay
// one hash per matching rule on every packet.
class PacketHashCache {
  const mesh::Packet* pkt;
  uint8_t hash[MAX_HASH_SIZE];
  bool valid;
public:
  explicit PacketHashCache(const mesh::Packet* p) : pkt(p), valid(false) { memset(hash, 0, sizeof(hash)); }
  const uint8_t* get() {
    if (!valid) { pkt->calculatePacketHash(hash); valid = true; }
    return hash;
  }
};

constexpr uint8_t FILTER_FORWARDING_KEYS = 5;

class FilterRuleOverlay {
public:
  virtual int ruleCount(uint64_t now) = 0;
  virtual FilterRule* ruleAt(int index) = 0;
  virtual uint16_t publisherBit(int index) const = 0;
  virtual void applySpamPolicy(uint64_t now, uint8_t& mode, uint8_t& threshold) const = 0;
  virtual void clearSpamPolicy() = 0;
  virtual bool matchesChannel(int index, const mesh::GroupChannel& channel) = 0;
  virtual bool contentOnly(int) const { return false; }
  virtual bool customSender(int) const { return false; }
  virtual bool customText(int) const { return false; }
  virtual bool matchesContent(int, const char*, const char*, uint64_t) const { return true; }
  virtual bool shadowMatch(int) { return false; }
  virtual void recordDrop(int, uint64_t) {}
  virtual bool matchesVerifiedOrigin(int index, const uint8_t* advertKey) const = 0;
  virtual bool admitsAdvert(int index, const uint8_t* advertKey, uint64_t now) = 0;

protected:
  ~FilterRuleOverlay() = default;
};

class ForkWriter;
class ForkReader;

class FilterRules {
  FilterRule rules[FILTER_MAX_RULES];
  int num_rules;
  FilterRuleOverlay* rule_overlay = nullptr;
  bool spam_feed = false;
  LazySave forwarding_save;
  void loadForwarding(FILESYSTEM* fs);
  void saveForwarding(FILESYSTEM* fs);
  FilterChannel channels[FILTER_MAX_CHANNELS];
  int num_channels;
  AdvertRateLimiter limiter;   // per-node advert repeat window
  SpamScorer spam;             // behaviour-based flood scorer for decrypted group text
  uint32_t spam_drops;         // packets dropped by the scorer (RAM-only)
  uint32_t spam_reply_held;    // replies to a just-flagged sender: dropped (drop mode) or counted (RAM-only)
  LazySave spam_save;          // spam config dirty flag, written back by loop()
  FlowGuard flow;              // outcome-based mesh degradation tier
  const mesh::Packet* flow_read_pkt = NULL;   // the packet checkContent() last saw decrypted: not opaque to the flow guard
  bool flow_no_hold = false;   // the packet about to be checked is never held by the flow guard
  bool admin_pkt = false;      // this receive is fleet-channel traffic: not scored, not held by either tier
  LazySave flow_save;          // flow config dirty flag, written back by loop()
  uint32_t spam_names_saved_s; // uptime of the last name-memory save attempt
  uint32_t spam_names_wait_s;  // ...and how long after it the next one is due
  uint32_t spam_names_mark;    // messages scored at the last good save: nothing new, nothing to write
  bool spam_names_failed;      // the last attempt failed: the wait doubles
  // Recent flagged group texts and held replies, for `filter spam last` (RAM-only;
  // no message text).
  struct SpamFlag {
    uint32_t t;                  // uptime seconds
    uint8_t score, hops;
    uint8_t first_hop;           // first repeater on a flood path (when hops > 0)
    int8_t snr;                  // SNR x4 as received from the last hop
    char what;                   // d dropped, f flagged only, h reply held, r reply counted (shadow)
    bool floored;                // a spam-on-sight rule, not the model, set the score
    char chan[10];               // channel store name, or "?xx" (on-air hash)
    char sender[13];             // trimmed on a UTF-8 boundary
  };
  SpamFlag spam_last[SPAM_LAST_N];
  uint8_t spam_last_head, spam_last_used;
  SpamFlag& recordSpamFlag(uint32_t now_s, uint8_t score, uint8_t hops, uint8_t chash,
                      const mesh::GroupChannel& channel, const char* sender);
  // A 64-bit monotonic clock folded from the 32-bit millis(). Unsigned
  // subtraction handles exactly one wrap: it cannot tell 49.7 days + 1 s from
  // 1 s, so a repeater left up long enough would spuriously rate-limit a rule or
  // an origin the moment it returned. RAM-only; nothing here is persisted.
  uint64_t uptime_ms;
  uint32_t last_millis;
  uint32_t budget_aborts;     // regex evaluations aborted on step-budget exhaustion
  uint64_t air_saved_ms;      // estimated TX airtime (ms) saved by rule + limiter drops
  uint64_t air_evaluated_ms;  // estimated TX airtime (ms) evaluated; both counters RAM-only
  struct {                    // verdict stashed by checkContent() for the packet
    const mesh::Packet* pkt;  // currently being relayed; consumed by checkPacket()
    uint8_t hash[MAX_HASH_SIZE];  // pointer + content hash guard against pool reuse
    uint8_t verdict;          // FILTER_ACT_* (allow included), with FILTER_STASH_NO_FLOOD
  } content_verdict;
  bool enabled;
  friend class ForkConfig;
  void loadLegacyRules(FILESYSTEM* fs);
  void applyLoadedRules(bool enabled, uint8_t rules, uint8_t channels, uint16_t hours);
  bool fork_managed_ = false;
  LazySave save_flag;         // needs save, written back by loop()
  bool (*fits_fn)(void* ctx, const char* file, uint32_t bytes) = nullptr;
  void* fits_ctx = nullptr;

  uint8_t forwarding_keys[FILTER_FORWARDING_KEYS][PUB_KEY_SIZE];
  uint8_t forwarding_key_count;
  uint64_t forward_pause_until_ms;
  const mesh::Packet* verified_forwarding_packet;
  const mesh::Packet* verified_advert_packet;
  const mesh::Packet* verified_management_packet;
  bool noc_channel_hash_enabled = false;
  bool overlayCanMatch(int index, const mesh::Packet* packet, uint16_t exempt) const;
  bool decideOrderedMatch(FilterRule* rule, PacketHashCache& hash, uint64_t now, uint32_t air_ms,
                          int overlayIndex, uint16_t& exempt, uint8_t& action);

public:
  FilterRules();

  bool forkWrite(ForkWriter& out);
  bool forkRead(ForkReader& in, uint32_t end, bool apply);
  void forkReset() { resetToDefaults(); save_flag.reset(); }
  bool forkDirty() const { return save_flag.isDirty(); }
  void forkClearDirty() { save_flag.clear(); }
  void setForkManaged(bool managed) { fork_managed_ = managed; }
  void begin(FILESYSTEM* fs);      // load persisted config, pre-provision Public channel
  void loop(FILESYSTEM* fs);       // lazy dirty-flag save (same pattern as ClientACL)

  // Forget any content verdict stashed for the packet currently being received.
  // MyMesh::onRecvPacket() brackets one receive with this so a verdict can never
  // outlive the operation that produced it; checkPacket() also consumes it.
  void clearContentVerdict() { content_verdict.pkt = NULL; }
  // The end (and the start) of one receive: also forget which packet
  // checkContent() decrypted. A packet that never reached checkPacket() (path
  // full, direct route, a policy drop) would otherwise leave the mark for the
  // next packet handed the same pool slot, and an unreadable group packet
  // would be judged at the ordinary hold thresholds.
  void endReceive() { clearContentVerdict(); flow_read_pkt = NULL; admin_pkt = false; }
  // The packet being received verified under the operator's fleet channel key.
  // Fleet commands and node replies are short, repetitive and bursty by
  // nature (the scorer's repeat and rate rules held them): until endReceive()
  // the scorer does not see this packet and the flow guard does not hold it.
  // The operator's own filter rules still apply.
  void setAdminPacket(bool on) { admin_pkt = on; }

  // Fold the 32-bit millis() into the 64-bit accumulator and return it. Safe to
  // call as often as the loop runs — each call adds the time since the previous
  // one, and equal readings add zero — which is what lets loop() guarantee the
  // wrap is noticed even when no packet arrives.
  uint64_t uptimeMillis(uint32_t now_millis) {
    uptime_ms += (uint32_t)(now_millis - last_millis);
    last_millis = now_millis;
    return uptime_ms;
  }

  bool isEnabled() const { return enabled; }
  void setEnabled(bool on);

  // A pause controls transit only. An exception still goes through the
  // usual route, battery and filter checks.
  bool setForwardingPaused(bool on, uint32_t now_millis);
  uint32_t forwardingPauseSeconds(uint32_t now_millis);
  bool allowsForwardingDuringPause(const mesh::Packet* packet, uint32_t now_millis);
  // Call only after authenticating the packet to this exact public key.
  void recordAuthenticatedForwardingSource(const mesh::Packet* packet, const uint8_t* public_key);
  // Call only for a separately verified, locally trusted management packet.
  void allowAuthenticatedManagementForward(const mesh::Packet* packet) { verified_management_packet = packet; }
  bool nocChannelHashEnabled() const { return noc_channel_hash_enabled; }
  void setNocChannelHashEnabled(bool on) { noc_channel_hash_enabled = on; }
  void setRuleOverlay(FilterRuleOverlay& overlay) { rule_overlay = &overlay; }
  void clearAuthenticatedForwardingSource() {
    verified_forwarding_packet = nullptr;
    verified_advert_packet = nullptr;
    verified_management_packet = nullptr;
  }
  uint8_t forwardingKeyCount() const { return forwarding_key_count; }
  const uint8_t* forwardingKey(uint8_t index) const {
    return index < forwarding_key_count ? forwarding_keys[index] : nullptr;
  }
  bool addForwardingKey(const uint8_t* public_key);
  bool removeForwardingKey(const uint8_t* public_key);

  bool spamFeedEnabled() const { return spam_feed; }
  void setSpamFeed(bool on);
  void effectiveSpamPolicy(uint64_t now, uint8_t& mode, uint8_t& threshold) const;
  // rule management
  int getNumRules() const { return num_rules; }
  FilterRule* getRule(int idx) { return &rules[idx]; }
  FilterRule* addRule();           // returns NULL if full
  void delRule(int idx);
  void moveRule(int from, int to); // rule ends up AT index `to`; hits travel with it
  void clearRules();

  // keyed channel store
  int getNumChannels() const { return num_channels; }
  FilterChannel* getChannel(int idx) { return &channels[idx]; }
  FilterChannel* findChannel(const char* name);
  // index of a stored channel, or -1; the store is dense, so the index is also
  // the bit a rule's chan_mask uses
  int indexOfChannel(const char* name) const;
  // addChannel: psk_hex required for non-'#' names; NULL/empty for '#name'
  // derives secret = sha256(name)[0..15] per the companion protocol.
  FilterChannel* addChannel(const char* name, const char* psk_hex);
  void delChannel(int idx);

  // For a packet whose verdict was stashed by checkContent() (same buffer and
  // content hash): return that verdict without rescanning. Otherwise
  // match packet-level predicates (type/route/region/hops/len/snr/chanhash/
  // path/hashsize/src/dst/peer; content rules are skipped) and apply the advert rate
  // limiter — it runs unless the verdict is DROP, so it still applies after a
  // forward verdict. `region` is the region the packet arrived in (NULL =
  // direct-routed or unknown transport code). `est_air_ms` is the estimated
  // time-on-air of retransmitting the packet (ms), billed to airtime telemetry
  // on DROP decisions (0 = unknown: nothing billed). Returns FILTER_ACT_*.
  uint8_t checkPacket(const mesh::Packet* pkt, uint32_t now_millis, const RegionEntry* region,
                      uint32_t est_air_ms = 0);

  // Commit a forwarding decision that actually succeeded: starts an advert's
  // rate-limit window. Called from the end of allowPacketForward(), never from
  // the check, so the window means "relayed", not "received".
  void onForwardAllowed(const mesh::Packet* pkt, uint32_t now_millis);

  // Single-pass evaluation of the ENTIRE rule list on a decrypted group
  // payload (packet-level predicates via ruleMatchesPacket, then chan keyed /
  // sender / text), in listed order; first enabled match decides (first match
  // wins) and its verdict — allow, forward or drop — is stashed for
  // checkPacket(). Caller drops the packet if this returns FILTER_ACT_DROP.
  // `est_air_ms`: see checkPacket().
  uint8_t checkContent(mesh::Packet* pkt, uint8_t type, const mesh::GroupChannel& channel,
                       const uint8_t* data, size_t len, const RegionEntry* region,
                       uint32_t est_air_ms = 0);

  // supply keyed-channel candidates for core's group decryption
  int searchChannelsByHash(const uint8_t* hash, mesh::GroupChannel dest[], int max_matches);

  // advert rate limiter (state lives in AdvertRateLimiter)
  void setAdvertRatelimit(uint16_t hours) { limiter.setHours(hours); markDirty(); }
  uint16_t getAdvertRatelimit() const { return limiter.getHours(); }
  void clearAdvertCache() { limiter.clearCache(); }
  // Age out expired admissions even if no new advert has arrived.
  int getAdvertCacheCount() {
    return limiter.getHours() ? limiter.getCacheCount(uptimeMillis(millis())) : 0;
  }
  // Any rule or channel mutation: the config is changing, so a verdict stashed
  // under the old rules must not be honoured afterwards. markDirty() is the one
  // place every mutation already passes through.
  void markDirty() { clearContentVerdict(); save_flag.markDirty(); }

  // Storage probe (FsSpace.h), set by the firmware. `filter add` and `filter
  // chan add` ask it whether the config as it now stands can still be saved,
  // and refuse the change when it cannot: without it the CLI answered OK for
  // a rule that every save then failed to write. Unset means "fits".
  typedef bool (*StorageFitsFn)(void* ctx, const char* file, uint32_t bytes);
  void setStorageProbe(StorageFitsFn fn, void* ctx) { fits_fn = fn; fits_ctx = ctx; }
  bool configFitsStorage() const;
  uint32_t getLimiterDrops() const { return limiter.getDrops(); }

  // Spam scorer. Scores every decrypted group text while mode != off (and the
  // filter is on), so its history is complete; it decides a packet only when
  // no rule did, so an explicit forward or drop rule always wins. Shadow mode
  // scores and counts but never drops. Config lives in SPAM_CFG_FILE.
  SpamScorer& spamScorer() { return spam; }   // model sync swaps its weights; the lines file writer reads it
  bool isUnfamiliarName(const char* sender, uint32_t now) { return spam.isUnfamiliarName(sender, now); }
  uint8_t getSpamMode() const { return spam.getMode(); }
  void setSpamMode(uint8_t m) { spam.setMode(m); clearContentVerdict(); spam_save.markDirty(); }
  uint8_t getSpamThreshold() const { return spam.getThreshold(); }
  void setSpamThreshold(uint8_t t) { spam.setThreshold(t); clearContentVerdict(); spam_save.markDirty(); }
  uint32_t getSpamScored() const { return spam.getScored(); }
  uint32_t getSpamFlagged() const { return spam.getFlagged(); }
  uint32_t getSpamDrops() const { return spam_drops; }
  uint32_t getSpamRepliesHeld() const { return spam_reply_held; }
  void resetSpamCounters() { spam.resetCounters(); spam_drops = 0; spam_reply_held = 0; spam_last_head = spam_last_used = 0; }
  // Writes the last flagged messages, newest first: "<age> <chan> <sender> h<hops> s<score>".
  // Newest first, after `skip` shown entries; model_only lists just the model's own
  // flags and drops (no `*` rule, no replies), where any false drop would be.
  void formatSpamLast(char* out, size_t out_len, uint32_t now_s, int skip = 0, bool model_only = false) const;
  uint32_t uptimeSeconds() { return (uint32_t)(uptimeMillis(millis()) / 1000); }
  void loadSpam(FILESYSTEM* fs);
  void loadSpamState(FILESYSTEM* fs);   // names and lines, once the scorer has memory to hold them
  void loadSpamNames(FILESYSTEM* fs);
  void loadSpamLines(FILESYSTEM* fs);
  bool saveSpamLines(FILESYSTEM* fs);
  uint32_t spamNowS() { return uptimeSeconds(); }
  uint16_t getSpamLines() { return spam.convCount(uptimeSeconds()); }
  void freeSpamCopies(FILESYSTEM* fs);   // boot: drop scratch/backup copies older firmware left
  bool saveSpamNames(FILESYSTEM* fs);   // also called by loop(), see SPAM_NAMES_SAVE_S
  uint32_t spamNamesNextSaveS() const { return spam_names_wait_s; }   // seconds from the last attempt to the next
  void spamNamesHeader(uint8_t hdr[SPAM_NAMES_HDR]);
  const uint8_t* spamNamesData() const { return spam.namesData(); }
  bool isSpamWarming() const { return spam.isWarming(); }
  bool spamNamesLoaded() const { return spam.namesLoaded(); }
  uint32_t spamWarmRemaining() { return spam.warmRemaining(uptimeSeconds()); }
  void saveSpam(FILESYSTEM* fs);
  // Flow guard: sees every packet the filter sees; in hold mode it decides a
  // packet only when no rule did. The CLI changes RAM only; loop() saves.
  FlowGuard& flowGuard() { return flow; }
  void loadFlow(FILESYSTEM* fs);
  void saveFlow(FILESYSTEM* fs);
  void loadFlowState(FILESYSTEM* fs);
  bool saveFlowState(FILESYSTEM* fs);
  // Set before checkPacket() for a packet the flow guard must not hold (a
  // verified fleet-channel packet); it stays set until the next call.
  void setFlowNoHold(bool on) { flow_no_hold = on; }
  uint32_t getBudgetAborts() const { return budget_aborts; }
  uint64_t getAirSavedMs() const { return air_saved_ms; }   // airtime not relayed (drops)
  uint64_t getAirEvaluatedMs() const { return air_evaluated_ms; }
  unsigned getAirSavedPercent() const {
    return air_evaluated_ms ? (air_saved_ms * 100 + air_evaluated_ms / 2) / air_evaluated_ms : 0;
  }
  void resetStats();

  // persistence
  void load(FILESYSTEM* fs);
  bool save(FILESYSTEM* fs);

private:
  // state of a fresh node, and the baseline load() resets to before reading
  void resetToDefaults();
  bool appendForwardingKey(const uint8_t* key);
  uint8_t findForwardingKey(const uint8_t* key) const;
  // Airtime telemetry, both RAM-only. `billEvaluated` counts a packet that was
  // looked at exactly once per packet — checkPacket() bills every packet it
  // scans, except one checkContent() already dropped and billed there.
  // `billSaved` counts airtime a drop or a limiter drop will not spend.
  void billEvaluated(uint32_t est_air_ms) { air_evaluated_ms += est_air_ms; }
  void billSaved(uint32_t est_air_ms) { air_saved_ms += est_air_ms; }
  bool regexMatches(const char* pattern, const char* subject);
  // sender= pattern, or the exact folded name of srcname=
  bool senderMatches(const FilterRule* r, const char* sender);
  // Feed the flow guard one heard packet; true when it holds the packet (airtime billed).
  bool flowHolds(const mesh::Packet* pkt, uint64_t now_millis, uint32_t est_air_ms, bool may_hold);
  bool channelMatchesStore(const FilterRule* r, const mesh::GroupChannel& channel) const;
  // match gates + commit, shared by checkPacket()/checkContent(): run the prob
  // roll and the throttle gate; when the rule decides, record the hit, bill
  // the saved airtime, and store its action in `out`. Returns false when a
  // gate slips the packet past the rule (evaluation continues with the next
  // rule, exactly as on a failed predicate).
  bool decideMatch(FilterRule* r, PacketHashCache& pkt_hash, uint64_t now_millis,
                   uint32_t est_air_ms, uint8_t& out);
};

// CLI command handler: invoke with the command after "filter" (prefix removed).
// `regions` resolves region names for the region= predicate.
// Replies must fit the 160-byte CLI reply buffer.
void filterCLI(FilterRules& filter, const char* command, char* reply, RegionMap* regions);

#endif // _PACKET_FILTER_H