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
// (terminal: stop the list, count the hit, let the packet through). Other code
// may add rules at run time through FilterRuleSource: they run after the
// manual list, under the same switch and the same matcher.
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
#include "ForkConfig.h"
#include "AdvertRateLimiter.h"
#include "SpamScorer.h"
#include "FlowGuard.h"
#include <memory>

// What the spam scorer and the flow guard have learned, each in a file of its
// own (FilterMemory.cpp). The repeater works without them: it learns again.
#define SPAM_NAMES_FILE        "/spam_names"   // scorer name memory, so a reboot does not make regulars look new
// The scorer's memory is 8 KB on a 28 KB filesystem (nRF52), so it is written
// rarely and as a single copy: an hour after the scorer starts, then every two
// days if anything was scored. A failed save doubles its wait, 1 h up to 24 h.
// Every save rewrites the flash page that holds the root directory about five
// times: at one save a day, with the flow baselines, that page would reach its
// rated 10,000 erases in under five years.
#define SPAM_NAMES_FIRST_S     3600
#define SPAM_NAMES_AGAIN_S     1800   // switched on again: learn for this long before a save that is due
#define SPAM_NAMES_SAVE_S      (48UL * 3600UL)
#define SPAM_NAMES_RETRY_MAX_S (24UL * 3600UL)
#define SPAM_LINES_FILE        "/spam_lines"   // convicted-line memory (days), saved with the names
#define SPAM_LAST_N            64     // about a day of drops on a busy repeater (~2.3 KB, only once something is flagged)
// Flow guard baselines (FlowGuard::stateEncode), then a CRC-16: at most 123
// bytes, written in place when FlowGuard::stateDue(): once a day at most. No
// .tmp and no .bak: a torn write fails the CRC and the guard starts cold.
#define FLOW_STATE_FILE        "/flow_base"

// actions
#define FILTER_ACT_ALLOW     0
#define FILTER_ACT_DROP      1
#define FILTER_STASH_NO_FLOOD 0x80   // on a stashed verdict only: the scorer read the text and did not flag it,
                                   // so the flow guard must not hold it (never returned to a caller)
#define FILTER_ACT_FORWARD   2   // value 2 = the old logonly byte; configs
                                 // load identically across the rename
#define FILTER_RSSI_UNSET (-32769)   // outside int16: use captured RSSI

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
// The types src= matched in builds before anonreq and advert were added. A
// rule saved by one of them keeps to these.
#define FILTER_TYPE_OLD_SRC_MASK (FILTER_TYPE_REQ | FILTER_TYPE_RESPONSE | FILTER_TYPE_TXT_MSG | \
                                  FILTER_TYPE_PATH)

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

// match_flags bits
#define FILTER_MATCH_NOCASE       0x01   // case=any: sender=/text= ignore ASCII capitals

// Interval flags: shared numeric-predicate form (hops, len, snr, rssi)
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
  uint16_t lo, hi;       // predicate-specific units (hops, bytes, quarter-dB, dBm)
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
  // The frozen v7 record ended at `hits`, so these live in the RAM-only
  // tail. The settings file has fields for them; the old record format gets the
  // node list as an appended field and has no place for rssi.
  uint8_t  peer_n;           // src=/dst=/peer= entries used; non-zero exactly when ext has a FILTER_EXT_PEER bit
  uint8_t  peer[FILTER_PEER_MAX][5];   // per entry: byte count 1..4, then the leading ID bytes
  Interval rssi;             // CARRIED ONLY: a rule saved by another build may hold an rssi
                             // condition (fork-store fields 30-32). This build keeps it,
                             // never applies it (the rule never matches), refuses to
                             // create one, and writes it back unchanged.
  uint8_t  match_flags;      // FILTER_MATCH_* bits; fork-store codec only (id 33)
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
  const mesh::Packet& packet() const { return *pkt; }   // the packet being checked: valid only during the call, do not keep it
  const uint8_t* get() {
    if (!valid) { pkt->calculatePacketHash(hash); valid = true; }
    return hash;
  }
};

// Rules supplied by other code at run time. Held in its RAM: never saved, shown or edited by
// `filter` commands; gated by the same root switch as manual rules; run after them, only when no
// manual rule decided, first match wins, same matcher.
struct FilterMessage { const char* sender; const char* text; const mesh::GroupChannel* channel; };
class FilterRuleSource {
public:
  virtual int count(uint64_t now) = 0;          // start of one evaluation pass
  virtual FilterRule* at(int index) = 0;
  // Asked first, before any condition the filter checks (so before any sender= or text= pattern
  // runs). False rules the rule out for this message cheaply; it doesn't match. `msg` is null in
  // the packet pass. Optional: by default every rule may match.
  virtual bool mayMatch(int index, const FilterMessage* msg) { return true; }
  // Asked last, after every condition the filter knows matched, before the prob roll and the
  // throttle. `msg` is null in the packet pass. Pure virtual: a source must say how its own
  // conditions decide; there is no "match by default".
  virtual bool alsoMatches(int index, PacketHashCache& hash, const FilterMessage* msg, uint64_t now) = 0;
  virtual void applied(int index, const mesh::Packet* packet, uint8_t action, uint64_t now) {}
  // Ours only, not in the general hook (patch/filter-rule-source): the key of a channel the rule
  // names and the owner hasn't stored, if its on-air tag is `tag`. The filter reads such a
  // message for the source's rules only, and no other rule, scorer or feature sees it, which a
  // key offered through the feature hooks can't do.
  virtual bool extraKey(int, uint8_t /*tag*/, mesh::GroupChannel&) const { return false; }
protected:
  ~FilterRuleSource() = default;
};

// A spam mode and threshold other code asks for. Asked only while the owner has
// `filter spam feed on`, and what it answers is used only where the owner hasn't chosen:
// see FilterRules::effectiveSpamPolicy().
class FilterPolicySource {
public:
  // In: the owner's own.
  virtual void applySpamPolicy(uint64_t now, uint8_t& mode, uint8_t& threshold) const = 0;
  // The owner has turned the feed off: forget what was asked.
  virtual void clearSpamPolicy() = 0;

protected:
  ~FilterPolicySource() = default;
};

class ForkReader;
class ForkWriter;

constexpr uint8_t FILTER_FORWARDING_KEYS = 5;
// The NOC feed parts a pause has let through, kept in RAM so a replay doesn't pass it again
// (card 10a-P). 48 hold two hours of one publisher at 5 parts per 15 minutes (40), plus 8 spare.
// 12 bytes each: 576 bytes. When all are under 2 hours old, a new part is refused and counted.
constexpr uint8_t FILTER_FEED_PARTS_KEPT = 48;
constexpr uint8_t FILTER_FEED_PART_HASH = 8;              // bytes of SHA-256 over the signed bytes
constexpr uint32_t FILTER_FEED_PART_KEEP_S = 2 * 3600;    // the receiver's longest part age

// The signal strength a packet was received at, in dBm. False if it isn't known.
typedef bool (*FilterRssiFn)(const mesh::Packet* packet, int16_t& dbm);

class FilterRules {
  FilterRule rules[FILTER_MAX_RULES];
  int num_rules;
  FilterRssiFn rssi_source = nullptr;   // without one, rssi= rules are kept but match nothing
  FilterChannel channels[FILTER_MAX_CHANNELS];
  int num_channels;
  uint8_t first_untried_channel = 0;
  AdvertRateLimiter limiter;   // per-node advert repeat window
  uint8_t dead_pair_carried;   // fork-store field 5 (dead-pair switch): kept through load and
                               // save. Dead-pair backoff, if the build has it, uses it through
                               // deadPairEnabled().
  SpamScorer spam;             // behaviour-based flood scorer; runs with the effective mode and threshold
  FilterPolicySource* policy_source = nullptr;
  uint8_t own_spam_mode;       // the owner's settings, or the defaults when not chosen
  uint8_t own_spam_threshold;
  bool spam_mode_chosen;       // the owner has set it, "off" included: nothing else may change it
  bool spam_threshold_chosen;
  bool spam_feed;              // the owner lets the overlay set what isn't chosen
  void refreshSpamPolicy(uint64_t now);
  uint32_t spam_drops = 0;       // packets dropped by the scorer (RAM-only)
  uint32_t spam_reply_held = 0;  // replies to a just-flagged sender: dropped (drop mode) or counted (RAM-only)
  FlowGuard flow;              // outcome-based mesh degradation tier; TrafficFeature saves its settings
  const mesh::Packet* flow_read_pkt = NULL;   // the packet checkContent() last saw decrypted: not opaque to the flow guard
  bool admin_pkt = false;      // this packet must get through: not scored, not held by either tier
  uint32_t spam_names_saved_s = 0;   // uptime of the last name-memory save attempt
  uint32_t spam_names_wait_s = SPAM_NAMES_FIRST_S;   // ...and how long after it the next one is due
  bool spam_names_timed = false;     // those two are set: switching the scorer off and on doesn't start them again
  uint32_t spam_on_s = 0;            // uptime when the scorer was last switched on
  uint32_t spam_names_mark = 0;      // messages scored at the last good save: nothing new, nothing to write
  bool spam_names_failed = false;    // the last attempt failed: the wait doubles
  // Recent flagged group texts and held replies, for `filter spam last` (RAM-only;
  // no message text). Allocated when the first one is recorded.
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
  std::unique_ptr<SpamFlag[]> spam_last;
  uint8_t spam_last_head = 0, spam_last_used = 0;
  SpamFlag* recordSpamFlag(uint32_t now_s, uint8_t score, uint8_t hops, uint8_t chash,
                           const mesh::GroupChannel& channel, const char* sender);
  // A 64-bit monotonic clock folded from the 32-bit millis(). Unsigned
  // subtraction handles exactly one wrap: it cannot tell 49.7 days + 1 s from
  // 1 s, so a repeater left up long enough would spuriously rate-limit a rule or
  // an origin the moment it returned. RAM-only; nothing here is persisted.
  uint64_t uptime_ms;
  uint32_t last_millis;
  // Seconds of the monotonic clock, kept so the loop need not divide a 64-bit
  // value by 1000 (done in software on the ESP32) each pass. Invariant once
  // secs_valid: secs_ms == secs_now * 1000 + secs_rem, secs_rem < 1000.
  uint64_t secs_ms = 0;
  uint32_t secs_now = 0;
  uint16_t secs_rem = 0;
  bool secs_valid = false;
  uint32_t budget_aborts;     // regex evaluations aborted on step-budget exhaustion
  uint64_t air_saved_ms;      // estimated TX airtime (ms) saved by rule + limiter drops
  uint64_t air_evaluated_ms;  // estimated TX airtime (ms) evaluated; both counters RAM-only
  struct {                    // verdict stashed by checkContent() for the packet
    const mesh::Packet* pkt;  // currently being relayed; consumed by checkPacket()
    uint8_t hash[MAX_HASH_SIZE];  // pointer + content hash guard against pool reuse
    uint8_t verdict;          // FILTER_ACT_* (allow included), with FILTER_STASH_NO_FLOOD
  } content_verdict;
  bool enabled;               // manual-rules switch: spam, the flow guard and the advert
                              // limiter follow their own settings; dead-pair stops with it
  LazySave save_flag;         // needs save, written back by loop()
  bool (*fits_fn)(void* ctx, const char* file, uint32_t bytes) = nullptr;
  void* fits_ctx = nullptr;
  bool fork_managed = false;  // ForkConfig owns the save when true
  FilterRuleSource* source = nullptr;   // extra rules from other code; not owned, never saved
  // Lowered "<sender>\0<text>\0" for case=any rules. A member, not a local in
  // checkContent(): the receive path is where stack is scarce on nRF52. Both
  // fields come from one decrypted payload, so together they fit.
  char folded[MAX_PACKET_PAYLOAD + 2];
  uint8_t forwarding_keys[FILTER_FORWARDING_KEYS][PUB_KEY_SIZE];
  uint8_t forwarding_key_count;
  uint64_t forward_pause_until_ms;
  const mesh::Packet* verified_forwarding_packet;
  const mesh::Packet* verified_management_packet;
  struct FeedPartSeen {
    uint8_t hash[FILTER_FEED_PART_HASH];
    uint32_t at_s;   // uptime in seconds, plus 1, when it was let through; 0: empty
  };
  FeedPartSeen feed_parts_seen[FILTER_FEED_PARTS_KEPT];
  uint16_t feed_parts_held;  // parts refused because every slot was fresh (saturating)

public:
  FilterRules();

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
  void endReceive() {
    clearContentVerdict();
    clearUntriedChannel();
    clearAuthenticatedForwardingSource();
    flow_read_pkt = NULL;
    admin_pkt = false;
  }
  // The packet being received is one that must get through (MyMesh::relayProtected),
  // such as a checked management message. Those are short, repetitive and bursty by
  // nature: until endReceive() the scorer does not see this packet and the flow
  // guard does not hold it. The owner's own filter rules still apply.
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

  // For dead-pair backoff: its switch is saved with the filter's settings, and
  // the airtime of the packets it stops counts as saved by the filter.
  bool deadPairEnabled() const { return dead_pair_carried != 0; }
  void setDeadPairEnabled(bool on) {
    if (deadPairEnabled() == on) return;
    dead_pair_carried = on ? 1 : 0;
    markDirty();
  }
  void addAirSaved(uint32_t est_air_ms) { billSaved(est_air_ms); }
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
  // Call only for a NOC feed part the receiver has verified as fresh, with the part's signed bytes.
  // It passes a pause once: within FILTER_FEED_PART_KEEP_S of being let through, the same signed
  // bytes don't pass again, whatever the receiver made of the part (applied, unsupported, not for
  // this node). Parts of one revision differ in their index, so each is told apart. True if
  // `packet` was let through the pause, as allowAuthenticatedManagementForward() does.
  uint16_t feedPartsHeld() const { return feed_parts_held; }
  bool allowVerifiedFeedPart(const mesh::Packet* packet, const uint8_t* signed_bytes, size_t len,
                             uint32_t now_millis);
  void clearAuthenticatedForwardingSource() {
    verified_forwarding_packet = nullptr;
    verified_management_packet = nullptr;
    first_untried_channel = 0;
  }
  uint8_t forwardingKeyCount() const { return forwarding_key_count; }
  const uint8_t* forwardingKey(uint8_t index) const {
    return index < forwarding_key_count ? forwarding_keys[index] : nullptr;
  }
  bool addForwardingKey(const uint8_t* public_key);
  bool removeForwardingKey(const uint8_t* public_key);

  // Install (or, with NULL, remove) the source of extra rules. A verdict
  // stashed under the old set must not answer for the new one.
  void setRuleSource(FilterRuleSource* s) { source = s; clearContentVerdict(); }
  void setPolicySource(FilterPolicySource* s) { policy_source = s; }

  // True when any filter subfeature can act or bill airtime: manual rules,
  // the spam scorer, the flow guard or the advert limiter each count on their
  // own. Dead-pair backoff runs only with the filter on, so `enabled` covers it.
  // MyMesh uses it to skip the airtime estimate when all are off.
  bool needsAirtime() const {
    return enabled || limiter.getHours() != 0 ||
           spam.getMode() != SPAM_MODE_OFF || flow.getMode() != FLOW_MODE_OFF;
  }

  // True when an enabled rule carries rssi=. MyMesh gates its receive-time
  // radio read on this so no extra radio access runs without an rssi= rule.
  bool needsRssi() const;
  // For a feature that knows each packet's signal strength: rssi= rules then work.
  // Without one they are carried only: kept and written back, never matched.
  void setRssiSource(FilterRssiFn source) { rssi_source = source; }
  bool canMatchRssi() const { return rssi_source != nullptr; }
  // Rules kept from an older build with an rssi condition this build cannot check.
  int unsupportedRuleCount() const {
    int n = 0;
    if (canMatchRssi()) return 0;
    for (int i = 0; i < num_rules; i++) if (rules[i].rssi.flags != 0) n++;
    return n;
  }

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
  // match packet-level predicates (type/route/region/hops/len/snr/rssi/
  // chanhash/path/hashsize/src/dst/peer; content rules are skipped) and apply the
  // advert rate limiter, which runs unless the verdict is DROP, so it still
  // applies after a forward verdict. `region` is the region the packet
  // arrived in (NULL = direct-routed or unknown transport code).
  // `est_air_ms` is the estimated time-on-air of retransmitting the packet
  // (ms), billed to airtime telemetry on DROP decisions (0 = unknown: nothing
  // billed). `rssi_dbm` is the received signal in dBm for rssi= matching;
  // pass FILTER_RSSI_UNSET (default), which this build has no reading for, or
  // an explicit value for tests. With no value available, an rssi= condition
  // does not match. Returns FILTER_ACT_*.
  uint8_t checkPacket(const mesh::Packet* pkt, uint32_t now_millis, const RegionEntry* region,
                      uint32_t est_air_ms = 0, int32_t rssi_dbm = FILTER_RSSI_UNSET);

  // Commit a forwarding decision that actually succeeded: starts an advert's
  // rate-limit window. Called from the end of allowPacketForward(), never from
  // the check, so the window means "relayed", not "received".
  void onForwardAllowed(const mesh::Packet* pkt, uint32_t now_millis);

  // Single-pass evaluation of the ENTIRE rule list on a decrypted group
  // payload (packet-level predicates via ruleMatchesPacket, then chan keyed /
  // sender / text), in listed order; first enabled match decides (first match
  // wins) and its verdict — allow, forward or drop — is stashed for
  // checkPacket(). Caller drops the packet if this returns FILTER_ACT_DROP.
  // `est_air_ms`: see checkPacket(). `rssi_dbm`: see checkPacket().
  uint8_t checkContent(mesh::Packet* pkt, uint8_t type, const mesh::GroupChannel& channel,
                       const uint8_t* data, size_t len, const RegionEntry* region,
                       uint32_t est_air_ms = 0, int32_t rssi_dbm = FILTER_RSSI_UNSET);

  // supply keyed-channel candidates for core's group decryption
  int searchChannelsByHash(const uint8_t* hash, mesh::GroupChannel dest[], int max_matches);
  // Core tries four keys at most. Stored channels from this index on weren't offered to it
  // for the packet being received, so one of them may still be able to read it.
  int firstUntriedChannel() const { return first_untried_channel; }
  // The next packet: none of the store has been offered to core for it yet.
  void clearUntriedChannel() { first_untried_channel = 0; }
  // Is this channel, by its key, one the owner has stored? The scorer learns names on those.
  bool storesChannel(const mesh::GroupChannel& channel) const;
  // checkContent() just dropped a message on a channel the owner hasn't stored, and only a
  // source rule wanted that. It isn't relayed, but the feature whose key read it still gets
  // to see it: a feed mustn't silence the owner's bot.
  bool droppedForOverlayOnly() const { return overlay_only_drop; }

  // Spam scorer. Scores every decrypted group text while its mode isn't off,
  // whatever the filter's own switch, so its history is complete; it decides a packet only when
  // no rule did, so an explicit forward or drop rule always wins. Shadow mode
  // scores and counts but never drops.
  //
  // get/set are the owner's own settings, and setting one marks it as chosen.
  // An overlay can only fill in what the owner hasn't chosen, and only while the
  // owner has the feed on.
  SpamScorer& spamScorer() { return spam; }
  bool isUnfamiliarName(const char* sender, uint32_t now) { return spam.isUnfamiliarName(sender, now); }
  uint8_t getSpamMode() const { return own_spam_mode; }
  void setSpamMode(uint8_t m);
  uint8_t getSpamThreshold() const { return own_spam_threshold; }
  void setSpamThreshold(uint8_t t);
  bool spamModeChosen() const { return spam_mode_chosen; }
  bool spamThresholdChosen() const { return spam_threshold_chosen; }
  void setSpamDefault();   // back to the defaults, as if the owner had never chosen
  bool spamFeedEnabled() const { return spam_feed; }
  void setSpamFeed(bool on);
  void effectiveSpamPolicy(uint64_t now, uint8_t& mode, uint8_t& threshold) const;
  uint32_t getSpamScored() const { return spam.getScored(); }
  uint32_t getSpamFlagged() const { return spam.getFlagged(); }
  uint32_t getSpamDrops() const { return spam_drops; }
  uint32_t getSpamRepliesHeld() const { return spam_reply_held; }
  void resetSpamCounters() { spam.resetCounters(); spam_drops = 0; spam_reply_held = 0; spam_last_head = spam_last_used = 0; }
  // The last flagged messages, newest first, after `skip` shown entries; model_only
  // lists just the model's own flags and drops (no `*` rule, no replies), where any
  // false drop would be.
  void formatSpamLast(char* out, size_t out_len, uint32_t now_s, int skip = 0, bool model_only = false) const;
  // Same value as (uint32_t)(now_ms / 1000), for a now_ms that only ever moves
  // forward (the uptimeMillis() result). Does a 32-bit divide in the normal case.
  uint32_t uptimeSecondsAt(uint64_t now_ms) {
    if (secs_valid && now_ms >= secs_ms && now_ms - secs_ms < 0xFFFFF000ULL) {
      const uint32_t total = (uint32_t)(now_ms - secs_ms) + secs_rem;   // < 2^32
      secs_now += total / 1000;
      secs_rem = (uint16_t)(total % 1000);
    } else {
      secs_now = (uint32_t)(now_ms / 1000);
      secs_rem = (uint16_t)(now_ms % 1000);
      secs_valid = true;
    }
    secs_ms = now_ms;
    return secs_now;
  }
  uint32_t uptimeSeconds() { return (uint32_t)(uptimeMillis(millis()) / 1000); }
  uint16_t getSpamLines() { return spam.convCount(uptimeSeconds()); }
  bool isSpamWarming() const { return spam.isWarming(); }
  bool spamNamesLoaded() const { return spam.namesLoaded(); }
  uint32_t spamWarmRemaining() { return spam.warmRemaining(uptimeSeconds()); }

  // Flow guard: sees every packet the filter sees, on its own switch like the
  // scorer; in hold mode it decides a packet only when no rule did. The CLI
  // changes RAM only.
  FlowGuard& flowGuard() { return flow; }

  // Learned state (FilterMemory.cpp).
  void loadLearned(FILESYSTEM* fs);     // once at start-up, after the settings
  void loopLearned(FILESYSTEM* fs, uint64_t now_ms);
  bool dropLearned(FILESYSTEM* fs);     // frees the scorer's files for something that matters more; false: none there
  void loadSpamState(FILESYSTEM* fs);   // names and lines, once the scorer has memory to hold them
  bool saveSpamNames(FILESYSTEM* fs);
  bool saveSpamLines(FILESYSTEM* fs);
  uint32_t spamNamesNextSaveS() const { return spam_names_wait_s; }   // seconds from the last attempt to the next
  void loadFlowState(FILESYSTEM* fs);
  bool saveFlowState(FILESYSTEM* fs);
  // Says whether the name memory fits (LearnedFiles.h). Unset means it does.
  typedef bool (*StorageFitsFn)(void* ctx, const char* file, uint32_t bytes);
  void setStorageProbe(StorageFitsFn fn, void* ctx) { fits_fn = fn; fits_ctx = ctx; }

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
  uint32_t getLimiterDrops() const { return limiter.getDrops(); }
  uint32_t getBudgetAborts() const { return budget_aborts; }
  uint64_t getAirSavedMs() const { return air_saved_ms; }   // airtime not relayed (drops)
  uint64_t getAirEvaluatedMs() const { return air_evaluated_ms; }
  unsigned getAirSavedPercent() const {
    return air_evaluated_ms ? (air_saved_ms * 100 + air_evaluated_ms / 2) / air_evaluated_ms : 0;
  }
  void resetStats();

  // persistence
  void load(FILESYSTEM* fs);
  void save(FILESYSTEM* fs);

  // Unified fork-store codec (see ForkConfig.h).
  bool forkWrite(ForkWriter& out);
  bool forkRead(ForkReader& in, uint32_t endPos, bool apply);
  void forkReset() { resetToDefaults(); }
  bool forkDirty() const { return save_flag.isDirty(); }
  void forkClearDirty() { save_flag.reset(); }
  void setForkManaged(bool managed) { fork_managed = managed; }
  void forkImportLegacy(FILESYSTEM* fs) { begin(fs); }   // also adds Public on a new node
  void forkRemoveLegacy(FILESYSTEM* fs) { forkLegacyRemove(fs, "/filter_cfg"); }

private:
  // state of a fresh node, and the baseline load() resets to before reading
  void resetToDefaults();
  void loadSpamNames(FILESYSTEM* fs);
  void loadSpamLines(FILESYSTEM* fs);
  bool appendForwardingKey(const uint8_t* public_key);
  uint8_t findForwardingKey(const uint8_t* public_key) const;
  // Airtime telemetry, both RAM-only. `billEvaluated` counts a packet that was
  // looked at exactly once per packet — checkPacket() bills every packet it
  // scans, except one checkContent() already dropped and billed there.
  // `billSaved` counts airtime a drop or a limiter drop will not spend.
  void billEvaluated(uint32_t est_air_ms) { air_evaluated_ms += est_air_ms; }
  void billSaved(uint32_t est_air_ms) { air_saved_ms += est_air_ms; }
  bool regexMatches(const char* pattern, const char* subject);
  // case=any subjects: sender and text with ASCII A-Z lowered, written into
  // `folded` on the first case=any rule of a scan and shared by the rest.
  void foldContent(const char* sender, const char* text, const char*& folded_sender,
                   const char*& folded_text);
  // sender= pattern, or the exact folded name of srcname=
  bool senderMatches(const FilterRule* r, const char* sender, const char* subject);
  // Feed the flow guard one heard packet; true when it holds the packet (airtime billed).
  bool flowHolds(const mesh::Packet* pkt, uint64_t now_millis, uint32_t est_air_ms, bool may_hold);
  bool channelMatchesStore(const FilterRule* r, const mesh::GroupChannel& channel) const;
  bool resolveRssi(const mesh::Packet* pkt, int32_t& rssi) const;
  bool overlay_only_drop = false;   // see droppedForOverlayOnly()
  bool decideUnstoredChannel(const mesh::Packet* pkt, PacketHashCache& pkt_hash, uint64_t now,
                             const RegionEntry* region, uint32_t est_air_ms, int32_t rssi,
                             bool rssi_known, int count, uint8_t& action);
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