// PacketFilter.cpp — remote-configurable packet drop rules for simple_repeater.
// See PacketFilter.h for the rule model.

#include "PacketFilter.h"
#include "CliUtil.h"
#include "ForkConfig.h"
#include "AdvertRateLimiter.h"
#include "KeyedChannel.h"
#include <helpers/TxtDataHelpers.h>

#define FILTER_CFG_FILE        "/filter_cfg"
#define FILTER_CFG_VERSION     7   // v7: all payload types typeable (type_mask_hi
                                   // joins the record), capacity growth (32 rules /
                                   // channels, wider patterns, u32 chan_mask) and a
                                   // per-record CRC-16; record grows 160 -> 190 B
                                   // (188 B payload + 2 B CRC). Older records load
                                   // through the stepwise migration chain below.
// Rule and channel record sizes live in PacketFilter.h, frozen as literals
// alongside the static_asserts that tie them to the live struct.

#define FILTER_ADVERT_HOURS_MAX 720          // ~30 days; millis() wraps at ~49.7 days

// The user-facing type= names, in the order `filter get` renders them: the
// original three stay first so rules written before payload-type expansion
// keep byte-identical replies, the rest follow payload-type order. One table
// is the single authority for both the parser and the renderer.
static const struct { const char* name; uint8_t type; } FILTER_TYPE_NAMES[] = {
  { "advert",    PAYLOAD_TYPE_ADVERT },
  { "txt",       PAYLOAD_TYPE_GRP_TXT },
  { "data",      PAYLOAD_TYPE_GRP_DATA },
  { "req",       PAYLOAD_TYPE_REQ },
  { "response",  PAYLOAD_TYPE_RESPONSE },
  { "msg",       PAYLOAD_TYPE_TXT_MSG },
  { "ack",       PAYLOAD_TYPE_ACK },
  { "anonreq",   PAYLOAD_TYPE_ANON_REQ },
  { "path",      PAYLOAD_TYPE_PATH },
  { "trace",     PAYLOAD_TYPE_TRACE },
  { "multipart", PAYLOAD_TYPE_MULTIPART },
  { "control",   PAYLOAD_TYPE_CONTROL },
  { "raw",       PAYLOAD_TYPE_RAW_CUSTOM },
};
#define FILTER_TYPE_NAME_COUNT (sizeof(FILTER_TYPE_NAMES) / sizeof(FILTER_TYPE_NAMES[0]))

// ---------------------------------------------------------------- initialization

// The state a node starts in, and the state load() must return to before it
// reads the file: empty rule and channel stores, filter on, no RAM-only stats.
// One definition, so construction and reload cannot drift apart — a field added
// here is reset by both.
void FilterRules::resetToDefaults() {
  clearContentVerdict();   // a reload must never honour a verdict for the old rules
  memset(rules, 0, sizeof(rules));   // unpersisted tail bytes (padding, stats) stay deterministic
  memset(channels, 0, sizeof(channels));
  num_rules = 0;
  num_channels = 0;
  forwarding_key_count = 0;
  forward_pause_until_ms = 0;
  clearAuthenticatedForwardingSource();
  memset(feed_parts_seen, 0, sizeof(feed_parts_seen));   // its times are uptime, reset below
  feed_parts_held = 0;
  uptime_ms = 0;
  last_millis = millis();   // the accumulator starts from the boot clock
  limiter.reset();
  dead_pair_carried = 0;
  spam_feed = false;
  own_spam_mode = SPAM_DEFAULT_MODE;
  own_spam_threshold = SPAM_DEFAULT_THRESHOLD;
  spam_mode_chosen = spam_threshold_chosen = false;
  spam.setMode(own_spam_mode);
  spam.setThreshold(own_spam_threshold);
  resetSpamCounters();
  budget_aborts = 0;
  air_saved_ms = 0;
  air_evaluated_ms = 0;
  enabled = true;
}

FilterRules::FilterRules() {
  resetToDefaults();
}

void FilterRules::begin(FILESYSTEM* fs) {
  bool fresh = !fs->exists(FILTER_CFG_FILE);
  load(fs);

  // pre-provision the well-known Public channel on a fresh node
  if (fresh && findChannel("Public") == NULL) {
    addChannel("Public", MESHCORE_PUBLIC_PSK_HEX);
  }
}

void FilterRules::loop(FILESYSTEM* fs) {
  // Keep the monotonic clock moving even when nothing else does: an idle
  // repeater still has to notice the 32-bit wrap, and it gets at least one loop
  // per 49.7 days without trying.
  const uint64_t now_ms = uptimeMillis(millis());
  if (spam_feed) refreshSpamPolicy(now_ms);   // a lease may have ended
  if (!fork_managed && save_flag.due()) save(fs);
  loopLearned(fs, now_ms);
}

// ---------------------------------------------------------------- enable / stats

void FilterRules::setEnabled(bool on) {
  if (!on) forward_pause_until_ms = 0;
  clearContentVerdict();   // the rule list just changed meaning for any stashed packet
  if (enabled != on) {
    enabled = on;
    markDirty();
    if (spam_feed) refreshSpamPolicy(uptimeMillis(millis()));   // E1: a lease acts only with the filter on
  }
}

// ---------------------------------------------------------------- spam policy
//
// The owner's own choice always wins. Once the owner has set the mode, "off"
// included, an overlay changes nothing at all: not the mode, and not the
// threshold the owner's mode runs with. An owner who set only a threshold
// keeps it. This is decided here and not by the overlay, so nothing an overlay
// answers can get round it. With the filter off, a NOC's setting is ignored as its rules are
// (card 10a-E1): the lease itself is kept and runs out as it would, and acts again on `filter on`.
void FilterRules::effectiveSpamPolicy(uint64_t now, uint8_t& mode, uint8_t& threshold) const {
  mode = own_spam_mode;
  threshold = own_spam_threshold;
  if (!spam_feed || !policy_source || !enabled || spam_mode_chosen) return;
  uint8_t asked_mode = mode, asked_threshold = threshold;
  policy_source->applySpamPolicy(now, asked_mode, asked_threshold);
  if (asked_mode > mode && asked_mode <= SPAM_MODE_DROP) mode = asked_mode;
  if (!spam_threshold_chosen && asked_threshold >= 1 && asked_threshold <= 100) threshold = asked_threshold;
}

void FilterRules::refreshSpamPolicy(uint64_t now) {
  uint8_t mode, threshold;
  effectiveSpamPolicy(now, mode, threshold);
  if (spam.getMode() == mode && spam.getThreshold() == threshold) return;
  spam.setMode(mode);   // off frees what it learned; the saved copy stays
  spam.setThreshold(threshold);
  clearContentVerdict();
}

void FilterRules::setSpamMode(uint8_t m) {
  own_spam_mode = m <= SPAM_MODE_DROP ? m : SPAM_MODE_OFF;
  spam_mode_chosen = true;
  refreshSpamPolicy(uptimeMillis(millis()));
  markDirty();
}

void FilterRules::setSpamThreshold(uint8_t t) {
  own_spam_threshold = t < 1 ? 1 : (t > 100 ? 100 : t);
  spam_threshold_chosen = true;
  refreshSpamPolicy(uptimeMillis(millis()));
  markDirty();
}

void FilterRules::setSpamDefault() {
  own_spam_mode = SPAM_DEFAULT_MODE;
  own_spam_threshold = SPAM_DEFAULT_THRESHOLD;
  spam_mode_chosen = spam_threshold_chosen = false;
  refreshSpamPolicy(uptimeMillis(millis()));
  markDirty();
}

void FilterRules::setSpamFeed(bool on) {
  spam_feed = on;
  if (!on && policy_source) policy_source->clearSpamPolicy();
  refreshSpamPolicy(uptimeMillis(millis()));
  markDirty();
}

bool FilterRules::needsRssi() const {
  if (!enabled) return false;
  for (int i = 0; i < num_rules; i++) {
    if (rules[i].enabled && rules[i].rssi.flags != 0) return true;
  }
  return false;
}

bool FilterRules::setForwardingPaused(bool on, uint32_t now_millis) {
  if (on && !enabled) return false;
  forward_pause_until_ms = on ? uptimeMillis(now_millis) + 3600000UL : 0;
  clearAuthenticatedForwardingSource();
  return true;
}

uint32_t FilterRules::forwardingPauseSeconds(uint32_t now_millis) {
  if (forward_pause_until_ms == 0) return 0;
  const uint64_t now = uptimeMillis(now_millis);
  if (now >= forward_pause_until_ms) {
    forward_pause_until_ms = 0;
    return 0;
  }
  return (forward_pause_until_ms - now + 999) / 1000;
}

bool FilterRules::allowsForwardingDuringPause(const mesh::Packet* packet, uint32_t now_millis) {
  return forwardingPauseSeconds(now_millis) == 0 ||
         (verified_forwarding_packet && verified_forwarding_packet == packet) ||
         (verified_management_packet && verified_management_packet == packet);
}

void FilterRules::recordAuthenticatedForwardingSource(const mesh::Packet* packet, const uint8_t* public_key) {
  if (forward_pause_until_ms && findForwardingKey(public_key) < forwarding_key_count) {
    verified_forwarding_packet = packet;
  }
}

bool FilterRules::allowVerifiedFeedPart(const mesh::Packet* packet, const uint8_t* signed_bytes, size_t len,
                                        uint32_t now_millis) {
  // The whole digest, folded to 8 bytes, so every byte of it counts (the native tests' stand-in
  // SHA-256 puts later input bytes only in later digest bytes).
  uint8_t digest[32], hash[FILTER_FEED_PART_HASH] = {};
  mesh::Utils::sha256(digest, sizeof(digest), signed_bytes, len);
  for (size_t i = 0; i < sizeof(digest); ++i) hash[i % sizeof(hash)] ^= digest[i];
  const uint32_t now_s = uint32_t(uptimeMillis(now_millis) / 1000) + 1;
  for (const FeedPartSeen& seen : feed_parts_seen) {
    if (seen.at_s && now_s - seen.at_s < FILTER_FEED_PART_KEEP_S &&
        memcmp(seen.hash, hash, sizeof(hash)) == 0) return false;
  }
  // An empty slot, or one whose part is 2 h old or more. A fresh slot is never overwritten: if
  // none is free the part is refused and counted, so a replay can't pass.
  FeedPartSeen* slot = nullptr;
  for (FeedPartSeen& seen : feed_parts_seen) {
    if (seen.at_s == 0 || now_s - seen.at_s >= FILTER_FEED_PART_KEEP_S) { slot = &seen; break; }
  }
  if (!slot) {
    if (feed_parts_held < 0xFFFF) feed_parts_held++;
    return false;
  }
  memcpy(slot->hash, hash, sizeof(hash));
  slot->at_s = now_s;
  verified_management_packet = packet;
  return true;
}

uint8_t FilterRules::findForwardingKey(const uint8_t* public_key) const {
  for (uint8_t i = 0; i < forwarding_key_count; ++i) {
    if (memcmp(forwarding_keys[i], public_key, PUB_KEY_SIZE) == 0) return i;
  }
  return forwarding_key_count;
}

bool FilterRules::appendForwardingKey(const uint8_t* public_key) {
  const uint8_t zero_key[PUB_KEY_SIZE] = {};
  if (forwarding_key_count == FILTER_FORWARDING_KEYS ||
      memcmp(public_key, zero_key, PUB_KEY_SIZE) == 0 ||
      findForwardingKey(public_key) < forwarding_key_count) return false;
  memcpy(forwarding_keys[forwarding_key_count++], public_key, PUB_KEY_SIZE);
  return true;
}

bool FilterRules::addForwardingKey(const uint8_t* public_key) {
  if (!appendForwardingKey(public_key)) return false;
  markDirty();
  return true;
}

bool FilterRules::removeForwardingKey(const uint8_t* public_key) {
  const uint8_t index = findForwardingKey(public_key);
  if (index == forwarding_key_count) return false;
  --forwarding_key_count;
  if (index < forwarding_key_count) {
    memmove(forwarding_keys[index], forwarding_keys[index + 1],
            (forwarding_key_count - index) * PUB_KEY_SIZE);
  }
  clearAuthenticatedForwardingSource();
  markDirty();
  return true;
}

// An explicit value (the tests) wins. Otherwise the source set by setRssiSource()
// is asked. Without a source, or when it doesn't know this packet's, an rssi
// condition is carried, never applied: the rule matches nothing rather than more
// than its owner meant.
bool FilterRules::resolveRssi(const mesh::Packet* pkt, int32_t& rssi) const {
  if (rssi != FILTER_RSSI_UNSET) return true;
  int16_t dbm;
  if (rssi_source == nullptr || pkt == nullptr || !rssi_source(pkt, dbm)) return false;
  rssi = dbm;
  return true;
}

// Called from the successful end of allowPacketForward(), once every stock
// forwarding check has passed. This is the only place an advert's window starts,
// so a repeater that refuses to relay (manual off, hop limit, unknown region,
// loop detect) never spends a node's budget.
void FilterRules::onForwardAllowed(const mesh::Packet* pkt, uint32_t now_millis) {
  // The limiter follows its own window, not the rules switch. A 0h window is
  // off, so skip the payload checks and keep no history at all.
  if (limiter.getHours() == 0) return;
  if (pkt->getPayloadType() != PAYLOAD_TYPE_ADVERT) return;
  if (!pkt->isRouteFlood()) return;      // the limiter only governs flood adverts
  limiter.recordForward(pkt, uptimeMillis(now_millis));
}

void FilterRules::resetStats() {
  limiter.resetDrops();
  budget_aborts = 0;
  air_saved_ms = 0;
  air_evaluated_ms = 0;
  for (int i = 0; i < num_rules; i++) {
    rules[i].hits = 0;
    rules[i].air_ms = 0;
    rules[i].throttle_pass = 0;   // rate state kept: resetting stats never grants a free pass
  }
}

// ---------------------------------------------------------------- rule management

// Fresh rule defaults: zeroed predicates and RAM-only state, enabled drop.
// Shared by addRule() and the CLI's in-place replace candidate.
static void initRule(FilterRule& r) {
  memset(&r, 0, sizeof(FilterRule));
  r.enabled = true;
  r.action = FILTER_ACT_DROP;
}

FilterRule* FilterRules::addRule() {
  if (num_rules >= FILTER_MAX_RULES) return NULL;
  FilterRule* r = &rules[num_rules++];
  initRule(*r);
  markDirty();
  return r;
}

void FilterRules::delRule(int idx) {
  if (idx < 0 || idx >= num_rules) return;
  memmove(&rules[idx], &rules[idx + 1], (num_rules - idx - 1) * sizeof(FilterRule));
  memset(&rules[num_rules - 1], 0, sizeof(FilterRule));
  num_rules--;
  markDirty();
}

void FilterRules::clearRules() {
  memset(rules, 0, sizeof(rules));
  num_rules = 0;
  markDirty();
}

void FilterRules::moveRule(int from, int to) {
  if (from < 0 || from >= num_rules || to < 0 || to >= num_rules || from == to) return;
  FilterRule tmp = rules[from];
  if (from < to) {
    memmove(&rules[from], &rules[from + 1], (to - from) * sizeof(FilterRule));
  } else {
    memmove(&rules[to + 1], &rules[to], (from - to) * sizeof(FilterRule));
  }
  rules[to] = tmp;   // hits travel with the rule
  markDirty();
}

// ---------------------------------------------------------------- channel store

FilterChannel* FilterRules::findChannel(const char* name) {
  int i = indexOfChannel(name);
  return i < 0 ? NULL : &channels[i];
}

int FilterRules::indexOfChannel(const char* name) const {
  for (int i = 0; i < num_channels; i++) {
    if (strcmp(channels[i].name, name) == 0) return i;   // every slot below the count is named
  }
  return -1;
}

FilterChannel* FilterRules::addChannel(const char* name, const char* psk_hex) {
  if (num_channels >= FILTER_MAX_CHANNELS) return NULL;
  if (name[0] == 0 || strlen(name) >= FILTER_CHAN_NAME_LEN) return NULL;
  if (findChannel(name) != NULL) return NULL;   // already in the store
  if (!validChannelName(name)) return NULL;

  // build the whole entry off to the side: a rejected key must leave the next
  // live slot, and every existing channel, byte-for-byte unchanged
  FilterChannel candidate;
  memset(&candidate, 0, sizeof(candidate));

  // A '#'-name with no explicit key derives its PSK from the name; otherwise
  // the key is the supplied hex. parseChannelSpec zero-pads the secret, and
  // computes the hash for both forms.
  const bool derive = (psk_hex == NULL || psk_hex[0] == 0);
  if (derive && name[0] != '#') return NULL;   // psk required for non-hash channels
  const char* spec = derive ? name : psk_hex;
  uint8_t len = 0;
  if (!parseChannelSpec(spec, candidate.secret, &len, &candidate.hash)) return NULL;
  candidate.secret_len = len;
  StrHelper::strzcpy(candidate.name, name, FILTER_CHAN_NAME_LEN);
  channels[num_channels] = candidate;   // commit only once everything validated
  num_channels++;
  markDirty();
  return &channels[num_channels - 1];
}

void FilterRules::delChannel(int idx) {
  if (idx < 0 || idx >= num_channels) return;
  memmove(&channels[idx], &channels[idx + 1], (num_channels - idx - 1) * sizeof(FilterChannel));
  memset(&channels[num_channels - 1], 0, sizeof(FilterChannel));
  num_channels--;
  // channels above idx shift down one slot: drop the deleted channel's bit and
  // remap rule masks so they keep pointing at the same channels
  for (int i = 0; i < num_rules; i++) {
    FilterRule* r = &rules[i];
    uint32_t lo = r->chan_mask & (uint32_t)((1u << idx) - 1);
    // a full store deletes at idx == FILTER_MAX_CHANNELS - 1: nothing sits
    // above it, and chan_mask >> 32 would be an undefined shift
    uint32_t hi = (idx + 1 < FILTER_MAX_CHANNELS) ? ((r->chan_mask >> (idx + 1)) << idx) : 0;
    r->chan_mask = lo | hi;
  }
  markDirty();
}

int FilterRules::searchChannelsByHash(const uint8_t* hash, mesh::GroupChannel dest[], int max_matches) {
  // Rules off with spam off: behave like stock (no channel DB). With spam on
  // the store still supplies keys so group traffic decrypts and can be scored,
  // and with the flow guard on so it is read, not judged as unreadable.
  if (!enabled && spam.getMode() == SPAM_MODE_OFF && flow.getMode() == FLOW_MODE_OFF) return 0;
  int n = 0, i = 0;
  for (; i < num_channels && n < max_matches; i++) {
    if (channels[i].name[0] == 0) continue;   // null-key guard (same as BaseChatMesh)
    n += appendKeyedChannel(hash, channels[i].secret, channels[i].hash, dest, max_matches, n);
  }
  first_untried_channel = i;
  return n;
}

// Distinct secrets behind one on-air tag: aliases of a single key cost core
// nothing, and this is what tells an admin a tag is carrying more keys than
// core will ever try.
static int distinctKeysOnHash(FilterRules& filter, uint8_t hash) {
  int n = 0;
  for (int i = 0; i < filter.getNumChannels(); i++) {
    auto c = filter.getChannel(i);
    if (c->hash != hash) continue;
    bool seen = false;
    for (int j = 0; j < i; j++) {
      auto o = filter.getChannel(j);
      if (o->hash == hash && memcmp(o->secret, c->secret, sizeof(c->secret)) == 0) { seen = true; break; }
    }
    if (!seen) n++;
  }
  return n;
}

// FNV-1a over the rule's stored predicate fields, the per-rule salt of the prob
// roll (see probDecides()). It used to also be printed by `filter list` as a
// short change-indicator digest, until the readable listing replaced that.
//
// Its range is the whole persisted record — &action up to &hits — which
// includes reserved tail padding that is not format-guaranteed. So editing a
// rule, or reading it under firmware whose record differs, changes this digest
// and therefore re-rolls which packets a prob= rule decides. That is intended:
// prob is dosing, not a stable contract (see FILTER.md). Anything that needs a
// stable rule identity wants a different function, not this one.
static uint32_t ruleDigest(const FilterRule* r) {
  uint32_t h = 2166136261u;
  const uint8_t* p = (const uint8_t*)&r->action;
  const uint8_t* end = (const uint8_t*)&r->hits;
  for (; p < end; p++) {
    h ^= *p;
    h *= 16777619u;
  }
  return h;
}

// Deterministic per (packet, rule) match-probability roll: FNV-1a over the
// packet hash salted with the rule digest. rand() is never seeded anywhere, so
// it would replay the same sequence every boot; this roll is idempotent under
// the stash re-scan (same packet -> same verdict) and exact-testable.
static bool probDecides(const FilterRule* r, const uint8_t* pkt_hash) {
  if (r->prob == 0 || r->prob >= 100) return true;   // unset = always (100 %)
  uint32_t x = ruleDigest(r) ^ 2166136261u;   // per-rule salt
  for (int i = 0; i < MAX_HASH_SIZE; i++) { x ^= pkt_hash[i]; x *= 16777619u; }
  return (x % 100) < r->prob;
}

// Rate gate for throttle=N rules: the stateful counterpart of probDecides().
// Within budget the packet slips past the rule — the clock stamps, the pass
// counts, and evaluation continues with the next rule exactly as on a failed
// prob roll. Over rate (or throttle unset) the rule decides (fires): its
// action applies. Over-rate drops do NOT extend the window, so a matching
// stream sustains exactly one pass per N seconds however hard it is pushed
// (the advert limiter's model, per rule).
static bool throttleDecides(FilterRule* r, uint64_t now_millis) {
  if (r->throttle == 0) return true;   // unset = no limit: every match decides
  if (r->throttle_seen &&
      now_millis - r->throttle_last_ms < (uint64_t)r->throttle * 1000ULL) {
    return true;                       // over rate: decide (action applies)
  }
  r->throttle_last_ms = now_millis;    // within budget: slips past the rule
  r->throttle_seen = true;
  r->throttle_pass++;
  return false;
}

// Shared tail of checkPacket()/checkContent(): gates first (prob roll, then
// throttle), then commit — count the hit and bill the saved airtime for DROP
// decisions. `out` receives the rule's action.
bool FilterRules::decideMatch(FilterRule* r, PacketHashCache& pkt_hash, uint64_t now_millis,
                              uint32_t est_air_ms, uint8_t& out) {
  // probDecides() would call pkt_hash.get() — a SHA-256 over the packet — even
  // for the common unset/100 rule that returns true immediately. Gate it at the
  // caller so only a rule that can actually fail the roll pays for the hash.
  // Probability still runs before throttle.
  if (r->prob > 0 && r->prob < 100 && !probDecides(r, pkt_hash.get())) return false;   // failed roll: fall through as if not matched
  if (!throttleDecides(r, now_millis)) return false;   // within budget: slips past, like a failed roll
  r->hits++;
  if (r->action == FILTER_ACT_DROP) {   // bill the airtime this drop saves
    r->air_ms += est_air_ms;
    billSaved(est_air_ms);
  }
  out = r->action;
  return true;
}

// ---------------------------------------------------------------- matching

static bool intervalMatches(const Interval& iv, int32_t v) {
  if (iv.flags == 0) return true;   // unset predicate = wildcard
  if (!(iv.flags & FILTER_IV_LO_ANY)) {
    int32_t lo = (int32_t)(int16_t)iv.lo;
    if (v < lo || (v == lo && !(iv.flags & FILTER_IV_LO_INC))) return false;
  }
  if (!(iv.flags & FILTER_IV_HI_ANY)) {
    int32_t hi = (int32_t)(int16_t)iv.hi;
    if (v > hi || (v == hi && !(iv.flags & FILTER_IV_HI_INC))) return false;
  }
  return true;
}

// Path chain predicate: sliding window of adjacent hash entries over pkt->path.
// Each entry is a prefix compare of min(rule_len, path_hash_size) bytes.
// Binary per-entry compare, NOT hex-string matching (odd-nibble alignment and
// variable entry sizes make string matching incorrect).
static bool pathMatches(const FilterRule* r, const mesh::Packet* pkt) {
  // A recorded path is the flood relay history. A routed-direct packet's path is
  // an itinerary between two endpoints, and a TRACE path collects SNRs rather
  // than repeater IDs — neither is relay history, so neither may satisfy path=.
  if (!pkt->isRouteFlood()) return false;
  uint8_t hsz = pkt->getPathHashSize();
  uint8_t n = pkt->getPathHashCount();
  if (n == 0) return false;          // 0-hop traffic never matches
  if (r->path.count > n) return false;

  int start_min = 0, start_max = n - r->path.count;
  switch (r->path.pos) {
    case FILTER_PATH_FIRST: start_min = 0; start_max = 0; break;
    case FILTER_PATH_LAST:  start_min = n - r->path.count; start_max = start_min; break;
    case FILTER_PATH_FIRST | FILTER_PATH_LAST:   // ^A$ / ^A>B$: whole path only
      if (n != r->path.count) return false;
      break;   // start_min == start_max == 0
    default: break;   // FILTER_PATH_ANY: every window position
  }
  for (int w = start_min; w <= start_max; w++) {
    bool ok = true;
    for (int e = 0; e < r->path.count; e++) {
      uint8_t cmp = r->path.len[e] < hsz ? r->path.len[e] : hsz;
      if (memcmp(&pkt->path[(w + e) * hsz], r->path.bytes[e], cmp) != 0) { ok = false; break; }
    }
    if (ok) return true;
  }
  return false;
}

// Which content predicates a rule carries. Content predicates can only be
// decided on decrypted group data, so the packet-level phase skips every rule
// with a non-zero set, and checkContent() switches on that same value: the two
// phases cannot disagree about what is deferred.
enum FilterContent : uint8_t {
  FILTER_CONTENT_NONE   = 0,
  FILTER_CONTENT_CHAN   = 1 << 0,   // chan=   : the MAC-proven delivery channel
  FILTER_CONTENT_SENDER = 1 << 1,   // sender= : regex over "<sender>:"
  FILTER_CONTENT_TEXT   = 1 << 2,   // text=   : regex over the message text
};

static uint8_t contentPredicates(const FilterRule* r) {
  uint8_t p = FILTER_CONTENT_NONE;
  if (r->chan_flags & FILTER_CHANFLG_MASK_SET) p |= FILTER_CONTENT_CHAN;
  if (r->sender[0] != 0) p |= FILTER_CONTENT_SENDER;
  if (r->text[0] != 0) p |= FILTER_CONTENT_TEXT;
  return p;
}

// Rules with content predicates are deferred to checkContent() (decrypted data).
static bool ruleIsDeferred(const FilterRule* r) {
  return contentPredicates(r) != FILTER_CONTENT_NONE;
}

// exact match of `name` against one comma token of `list`
static bool regionListContains(const char* list, const char* name) {
  size_t nlen = strlen(name);
  while (*list) {
    const char* comma = strchr(list, ',');
    size_t tlen = comma ? (size_t)(comma - list) : strlen(list);
    if (tlen == nlen && memcmp(list, name, tlen) == 0) return true;
    if (!comma) break;
    list = comma + 1;
  }
  return false;
}

// A rule's payload-type predicate as one mask over the raw 4-bit type:
// type_mask carries bits 0..7, type_mask_hi bits 8..15.
static uint16_t ruleTypeMask(const FilterRule* r) {
  return (uint16_t)r->type_mask | ((uint16_t)r->type_mask_hi << 8);
}

// src=/dst=/peer=: is one of the rule's node IDs the packet's source or
// destination? Only the types of FILTER_TYPE_SRC_MASK name a node in the clear.
// A datagram carries ONE byte of each hash, so there a longer ID is compared
// by its first byte; an advert or an anonymous request carries the sender's
// whole public key, and up to four bytes are compared. An advert has no
// destination. The shortest of these packets is far longer than 5 bytes.
static bool peerMatches(const FilterRule* r, const mesh::Packet* pkt, uint8_t payload_type) {
  if (!(FILTER_TYPE_SRC_MASK & (1 << payload_type)) || pkt->payload_len < 5) return false;
  const bool advert = payload_type == PAYLOAD_TYPE_ADVERT;
  const uint8_t* src = &pkt->payload[advert ? 0 : 1];
  const uint8_t src_n = (advert || payload_type == PAYLOAD_TYPE_ANON_REQ) ? 4 : 1;
  for (uint8_t i = 0; i < r->peer_n; i++) {
    const uint8_t* id = r->peer[i];   // byte count, then the bytes
    if ((r->ext & FILTER_EXT_SRC) && memcmp(src, &id[1], id[0] < src_n ? id[0] : src_n) == 0) return true;
    if ((r->ext & FILTER_EXT_DST) && !advert && id[1] == pkt->payload[0]) return true;
  }
  return false;
}

// Evaluate the packet-level predicates of one rule (shared by both phases).
static bool ruleMatchesPacket(const FilterRule* r, const mesh::Packet* pkt, uint8_t payload_type,
                              const RegionEntry* region, int32_t rssi_dbm, bool rssi_known) {
  uint16_t type_all = ruleTypeMask(r);
  if (type_all != 0 && !(type_all & (1 << payload_type))) return false;

  if (r->route_mask != 0) {
    uint8_t bit = pkt->isRouteFlood() ? FILTER_ROUTE_FLOOD : FILTER_ROUTE_DIRECT;
    if (!(r->route_mask & bit)) return false;
  }

  if (r->regions[0]) {               // region= predicate: comma list of canonical names
    if (region == NULL) return false;   // direct-routed (or unknown code): no region at all
    const char* want = region->isWildcard() ? "unscoped" : region->name;
    if (!regionListContains(r->regions, want)) return false;
  }

  if (r->hops.flags != 0) {          // hop count is meaningful for flood path only
    if (!pkt->isRouteFlood()) return false;
    if (!intervalMatches(r->hops, pkt->getPathHashCount())) return false;
  }

  if (r->len.flags != 0 && !intervalMatches(r->len, pkt->payload_len)) return false;

  if (r->snr.flags != 0 && !intervalMatches(r->snr, (int16_t)lroundf(pkt->getSNR() * 4.0f))) return false;

  if (r->rssi.flags != 0 && (!rssi_known || !intervalMatches(r->rssi, rssi_dbm))) return false;

  if (r->hash_size_mask != 0 &&
      !(r->hash_size_mask & (1 << (pkt->getPathHashSize() - 1)))) return false;

  if (r->chan_flags & FILTER_CHANFLG_HASH_SET) {   // bare 1-byte air hash (collision-prone)
    if (payload_type != PAYLOAD_TYPE_GRP_TXT && payload_type != PAYLOAD_TYPE_GRP_DATA) return false;
    if (pkt->payload_len < 1 || pkt->payload[0] != r->chan_hash) return false;
  }

  if (r->path.count > 0 && !pathMatches(r, pkt)) return false;

  if ((r->ext & FILTER_EXT_PEER) && !peerMatches(r, pkt, payload_type)) return false;

  return true;
}

uint8_t FilterRules::checkPacket(const mesh::Packet* pkt, uint32_t now_millis, const RegionEntry* region,
                                 uint32_t est_air_ms, int32_t rssi_dbm) {
  // Fully idle (rules off, limiter 0h, spam off): allow without hashing,
  // scanning or billing, so a node with everything off does no filter work.
  // Dead-pair needs no work here; it runs in allowPacketForward().
  if (!enabled && limiter.getHours() == 0 && spam.getMode() == SPAM_MODE_OFF && flow.getMode() == FLOW_MODE_OFF) {
    clearContentVerdict();
    return FILTER_ACT_ALLOW;
  }

  // one hash for this packet, shared by the stash guard and any prob roll below
  const uint64_t now = uptimeMillis(now_millis);
  PacketHashCache pkt_hash(pkt);

  // A verdict stashed by checkContent() for this exact packet is final: return it
  // without rescanning (no double-counted hits, no reordering).
  //
  // Whether the pointer matched or not, the stash is consumed HERE and now. It
  // used to be cleared only inside the match branch, so a content verdict for a
  // packet that never reached this hook — dropped earlier, or on a path that skips
  // forwarding — lingered until some later packet happened to reuse the buffer.
  // The pointer+hash pair is defence in depth for pool reuse, not the thing that
  // bounds the stash's life; the receive bracketing in MyMesh::onRecvPacket() is.
  const bool stash_matched = (content_verdict.pkt == pkt);
  uint8_t stash_hash[MAX_HASH_SIZE];
  memcpy(stash_hash, content_verdict.hash, MAX_HASH_SIZE);
  const uint8_t stash_verdict = content_verdict.verdict & ~FILTER_STASH_NO_FLOOD;
  const bool no_flood = (content_verdict.verdict & FILTER_STASH_NO_FLOOD) != 0;
  clearContentVerdict();
  if (stash_matched && memcmp(pkt_hash.get(), stash_hash, MAX_HASH_SIZE) == 0) {
    if (stash_verdict != FILTER_ACT_DROP) billEvaluated(est_air_ms);
    if (stash_verdict != FILTER_ACT_DROP && flowHolds(pkt, now, est_air_ms, stash_verdict == FILTER_ACT_ALLOW && !no_flood)) return FILTER_ACT_DROP;
    return stash_verdict;
  }

  billEvaluated(est_air_ms);
  uint8_t payload_type = pkt->getPayloadType();
  int32_t rssi = rssi_dbm;
  const bool rssi_known = resolveRssi(pkt, rssi);
  // one matcher for manual and source rules alike
  auto matches = [&](const FilterRule* r) {
    if (!r || !r->enabled || ruleIsDeferred(r)) return false;   // deferred rules decide on decrypted content
    return ruleMatchesPacket(r, pkt, payload_type, region, rssi, rssi_known);
  };
  uint8_t action = FILTER_ACT_ALLOW;
  bool decided = false;
  for (int i = 0; enabled && i < num_rules; i++) {
    FilterRule* r = &rules[i];
    if (!matches(r)) continue;
    if (decideMatch(r, pkt_hash, now, est_air_ms, action)) { decided = true; break; }   // first match wins
  }
  // Source rules: asked only when no manual rule decided, behind the same switch.
  if (enabled && source && !decided) {
    const int n = source->count(now);
    const bool read = decideUnstoredChannel(pkt, pkt_hash, now, region, est_air_ms, rssi, rssi_known, n, action);
    for (int i = 0; !read && i < n; i++) {
      FilterRule* r = source->at(i);
      if (!source->mayMatch(i, nullptr) || !matches(r) || !source->alsoMatches(i, pkt_hash, nullptr, now)) continue;
      if (decideMatch(r, pkt_hash, now, est_air_ms, action)) {
        source->applied(i, pkt, action, now);
        break;
      }
    }
  }
  if (flowHolds(pkt, now, est_air_ms, action == FILTER_ACT_ALLOW)) return FILTER_ACT_DROP;   // its own switch, not the filter's
  if (action == FILTER_ACT_DROP) return FILTER_ACT_DROP;

  // limiter runs unless the rule list already dropped; forward adverts too
  if (payload_type == PAYLOAD_TYPE_ADVERT && pkt->isRouteFlood() && limiter.wouldDrop(pkt, now)) {
    billSaved(est_air_ms);   // a limiter drop saves the same airtime
    return FILTER_ACT_DROP;
  }

  return action;
}

bool FilterRules::flowHolds(const mesh::Packet* pkt, uint64_t now_millis, uint32_t est_air_ms, bool may_hold) {
  if (flow.getMode() == FLOW_MODE_OFF) return false;
  const uint8_t type = pkt->getPayloadType();
  const bool group = type == PAYLOAD_TYPE_GRP_TXT || type == PAYLOAD_TYPE_GRP_DATA;
  const uint8_t hops = pkt->getPathHashCount();
  // A group packet nobody decrypted for this node is opaque: held only when
  // its flow is extreme. The mark is used once, so it cannot outlive its packet
  // by more than one call.
  uint8_t flags = may_hold && !admin_pkt ? FLOW_MAY_HOLD : 0;
  if (group && flow_read_pkt != pkt) flags |= FLOW_OPAQUE;
  if (type == PAYLOAD_TYPE_GRP_DATA) flags |= FLOW_DATA;
  flow_read_pkt = NULL;
  if (flow.observe((uint32_t)(now_millis / 1000), pkt->isRouteFlood(), group, group ? pkt->payload[0] : type, hops,
                   hops > 0 ? pkt->path[0] : 0, (uint16_t)pkt->getRawLength(), flags) != FLOW_TIER_HOLD) return false;
  billSaved(est_air_ms);
  return true;
}

// ---------------------------------------------------------------- content rules

FilterRules::SpamFlag* FilterRules::recordSpamFlag(uint32_t now_s, uint8_t score, uint8_t hops, uint8_t chash,
                                 const mesh::GroupChannel& channel, const char* sender) {
  if (!spam_last) spam_last.reset(new (std::nothrow) SpamFlag[SPAM_LAST_N]);
  if (!spam_last) return NULL;   // no memory: only this log goes without
  SpamFlag& f = spam_last[spam_last_head];
  f.t = now_s;
  f.score = score;
  f.hops = hops;
  snprintf(f.chan, sizeof(f.chan), "?%02x", chash);
  for (int i = 0; i < num_channels; i++) {
    if (memcmp(channels[i].secret, channel.secret, sizeof(channel.secret)) == 0) {
      snprintf(f.chan, sizeof(f.chan), "%s", channels[i].name);
      break;
    }
  }
  // trim on a UTF-8 boundary: never keep a lead byte without its continuations
  size_t n = strlen(sender);
  if (n >= sizeof(f.sender)) {
    n = sizeof(f.sender) - 1;
    while (n > 0 && ((uint8_t)sender[n] & 0xC0) == 0x80) n--;
  }
  memcpy(f.sender, sender, n);
  f.sender[n] = 0;
  // The name is shown on the operator's terminal: no control bytes (ESC, CR, ...).
  for (size_t i = 0; i < n; i++) if ((uint8_t)f.sender[i] < 0x20 || f.sender[i] == 0x7F) f.sender[i] = '?';
  spam_last_head = (spam_last_head + 1) % SPAM_LAST_N;
  if (spam_last_used < SPAM_LAST_N) spam_last_used++;
  return &f;
}

void FilterRules::formatSpamLast(char* out, size_t out_len, uint32_t now_s, int skip, bool model_only) const {
  const SpamFlag* shown[SPAM_LAST_N];   // newest first, after the model_only filter
  int n = 0;
  for (int k = 0; k < spam_last_used; k++) {
    const SpamFlag& f = spam_last[(spam_last_head + SPAM_LAST_N - 1 - k) % SPAM_LAST_N];
    if (!model_only || (!f.floored && (f.what == 'd' || f.what == 'f'))) shown[n++] = &f;
  }
  const char* label = model_only ? "spam last model" : "spam last";
  if (n == 0) {
    snprintf(out, out_len, "%s: none flagged", label);
    return;
  }
  if (skip >= n) {
    snprintf(out, out_len, "%s: only %d", label, n);
    return;
  }
  static const char MORE[] = "; more: last model 99";   // longest paging hint, kept free
  static const char* const WHAT[] = {"drop", "flag", "held", "reply"};
  size_t w = 0;
  int k = skip;
  for (; k < n; k++) {
    const SpamFlag& f = *shown[k];
    uint32_t age = now_s - f.t;
    char a[8], fh[5] = "";
    if (age < 3600) snprintf(a, sizeof(a), "%lum", (unsigned long)(age / 60));
    else snprintf(a, sizeof(a), "%luh", (unsigned long)(age / 3600));
    if (f.hops > 0) snprintf(fh, sizeof(fh), " @%02x", f.first_hop);
    const int snr = (f.snr >= 0 ? f.snr + 2 : f.snr - 2) / 4;   // whole dB
    const char* what = WHAT[f.what == 'd' ? 0 : f.what == 'f' ? 1 : f.what == 'h' ? 2 : 3];
    const size_t room = out_len - w - (k + 1 < n ? sizeof(MORE) - 1 : 0);
    int r = snprintf(out + w, room, "%s%s %s %s h%u s%u%s %ddB%s %s", k > skip ? "; " : "", a, f.chan, f.sender,
                     f.hops, f.score, f.floored ? "*" : "", snr, fh, what);
    if (r < 0 || (size_t)r >= room) {   // entry would not fit: end on the last whole one
      out[w] = 0;
      break;
    }
    w += r;
  }
  if (k < n && k > skip) snprintf(out + w, out_len - w, "; more: last %s%d", model_only ? "model " : "", k);
}

// A rule's keyed-channel predicate matches if the delivered (MAC-proven) channel
// is one of the store entries named by the rule's bitmask.
bool FilterRules::channelMatchesStore(const FilterRule* r, const mesh::GroupChannel& channel) const {
  for (int i = 0; i < num_channels; i++) {
    if (!(r->chan_mask & (1u << i))) continue;
    if (memcmp(channels[i].secret, channel.secret, sizeof(channel.secret)) == 0) return true;
  }
  return false;
}

bool FilterRules::storesChannel(const mesh::GroupChannel& channel) const {
  for (int i = 0; i < num_channels; i++) {
    if (memcmp(channels[i].secret, channel.secret, sizeof(channel.secret)) == 0) return true;
  }
  return false;
}

// A source rule can name a channel the owner hasn't stored. Core has no key for
// it, so the message arrives here unread, like any other unread one. It is read now,
// for the source's rules only and after the owner's: no other rule, scorer, guard
// or feature is told, and all of them go on treating it as unread. A message that
// core did read never gets this far: checkPacket() answers from the stash.
// Returns true if the message was read, with the source's decision in `action`.
// Not inlined: its buffers would otherwise be on the stack for every packet.
__attribute__((noinline)) bool FilterRules::decideUnstoredChannel(
    const mesh::Packet* pkt, PacketHashCache& pkt_hash, uint64_t now, const RegionEntry* region,
    uint32_t est_air_ms, int32_t rssi, bool rssi_known, int count, uint8_t& action) {
  if (count <= 0 || pkt->getPayloadType() != PAYLOAD_TYPE_GRP_TXT || !pkt->isRouteFlood() ||
      pkt->payload_len < 1) return false;
  mesh::GroupChannel channel;
  uint8_t data[MAX_PACKET_PAYLOAD];
  int len = 0;
  for (int i = 0; i < count && len <= 0; i++) {
    if (!source->extraKey(i, pkt->payload[0], channel)) continue;
    len = mesh::Utils::MACThenDecrypt(channel.secret, data, &pkt->payload[1], pkt->payload_len - 1);
  }
  if (len <= 0) return false;

  char sender[MAX_PACKET_PAYLOAD + 1];
  char text[MAX_PACKET_PAYLOAD + 1];
  bool has_text = false, has_sender = false;
  parseGroupText(data, len, sender, sizeof(sender), text, sizeof(text), &has_text, &has_sender);
  const FilterMessage msg = { has_sender ? sender : nullptr, has_text ? text : nullptr, &channel };
  const char* folded_sender = NULL;   // case=any, as in checkContent()'s matcher
  const char* folded_text = NULL;
  for (int i = 0; i < count; i++) {
    FilterRule* r = source->at(i);
    if (!r || !r->enabled || !source->mayMatch(i, &msg)) continue;
    if (!ruleMatchesPacket(r, pkt, PAYLOAD_TYPE_GRP_TXT, region, rssi, rssi_known)) continue;
    const uint8_t cp = contentPredicates(r);
    if ((cp & FILTER_CONTENT_CHAN) && !channelMatchesStore(r, channel)) continue;
    const bool nocase = (r->match_flags & FILTER_MATCH_NOCASE) != 0;
    if (nocase && folded_sender == NULL) foldContent(sender, text, folded_sender, folded_text);
    if ((cp & FILTER_CONTENT_SENDER) &&
        (!has_sender || !senderMatches(r, sender, nocase ? folded_sender : sender))) continue;
    if ((cp & FILTER_CONTENT_TEXT) &&
        (!has_text || !regexMatches(r->text, nocase ? folded_text : text))) continue;
    if (!source->alsoMatches(i, pkt_hash, &msg, now)) continue;
    if (decideMatch(r, pkt_hash, now, est_air_ms, action)) {
      source->applied(i, pkt, action, now);
      break;
    }
  }
  return true;
}

bool FilterRules::regexMatches(const char* pattern, const char* subject) {
  bool aborted = false;
  if (patternMatches(pattern, subject, &aborted)) return true;
  if (aborted) budget_aborts++;   // fail-open: worst case is a spam message repeated
  return false;
}

void FilterRules::foldContent(const char* sender, const char* text, const char*& folded_sender,
                              const char*& folded_text) {
  // sender[] is at most MAX_PACKET_PAYLOAD bytes, so text keeps at least its NUL
  const size_t at = patternFold(folded, sizeof(folded), sender) + 1;
  patternFold(folded + at, sizeof(folded) - at, text);
  folded_sender = folded;
  folded_text = folded + at;
}

// srcname= compares the sender name as the spam scorer's look-alike folding
// leaves it (the stored name was folded when the rule was written), so a name
// respelt with Cyrillic or fullwidth letters or zero-width characters is the
// same name. Exact after that: case-sensitive, or with case=any, as the other
// patterns, A-Z read as a-z (after the look-alikes, so a Cyrillic capital that
// folds to one counts too) against a name written in lowercase.
// `subject` is what a sender= pattern runs on: the sender, or its case=any fold.
bool FilterRules::senderMatches(const FilterRule* r, const char* sender, const char* subject) {
  if (!(r->ext & FILTER_EXT_SRCNAME)) return regexMatches(r->sender, subject);
  char name[MAX_PACKET_PAYLOAD + 1];   // fold() never writes more than it reads
  const size_t n = SpamScorer::fold(sender, strlen(sender), name);
  name[n] = 0;
  if (r->match_flags & FILTER_MATCH_NOCASE) {
    for (size_t i = 0; i < n; i++) if (name[i] >= 'A' && name[i] <= 'Z') name[i] = char(name[i] - 'A' + 'a');
  }
  return strcmp(name, r->sender) == 0;
}

uint8_t FilterRules::checkContent(mesh::Packet* pkt, uint8_t type, const mesh::GroupChannel& channel,
                                  const uint8_t* data, size_t len, const RegionEntry* region,
                                  uint32_t est_air_ms, int32_t rssi_dbm) {
  // Rules and spam both off, or non-group traffic, reaches no content scan.
  // That must not carry a verdict over from an earlier sequence in this same
  // receive, so drop any stash before returning rather than leaving it to
  // answer later.
  clearContentVerdict();
  overlay_only_drop = false;
  if (type != PAYLOAD_TYPE_GRP_TXT && type != PAYLOAD_TYPE_GRP_DATA) return FILTER_ACT_ALLOW;
  // The filter's switch is the owner's rules (and a source's) only: Dale's scorer and flow
  // guard follow their own switches, as Jason's scorer and limiter do (#71; Sam, "ii").
  flow_read_pkt = pkt;   // decrypted here: the flow guard may hold it at the ordinary thresholds
  // With the rules off there is no rule scan, and an empty store can match
  // nothing, so a fresh node does no content work at all unless the spam
  // scorer is active: no parse, no stack buffers, no packet hash for the stash.
  const bool spam_on = spam.getMode() != SPAM_MODE_OFF;
  if (!spam_on && (!enabled || (num_rules == 0 && !source))) return FILTER_ACT_ALLOW;
  const uint64_t now = uptimeMillis(millis());
  if (spam_feed) refreshSpamPolicy(now);
  const bool score_it = spam.getMode() != SPAM_MODE_OFF && !admin_pkt;   // a protected message is never scored, nor learned from
  if (!score_it && (!enabled || (num_rules == 0 && !source))) return FILTER_ACT_ALLOW;

  // single pass over the WHOLE rule list in listed order: packet-level
  // predicates and content predicates alike — every predicate is computable
  // here, and first enabled match is terminal
  char sender[MAX_PACKET_PAYLOAD + 1];
  char text[MAX_PACKET_PAYLOAD + 1];
  bool has_text = false, has_sender = false;
  bool parsed = (type == PAYLOAD_TYPE_GRP_TXT);
  if (parsed) parseGroupText(data, len, sender, sizeof(sender), text, sizeof(text), &has_text, &has_sender);

  uint8_t verdict = FILTER_ACT_ALLOW;
  uint8_t no_flood = 0;
  bool rule_decided = false;
  PacketHashCache pkt_hash(pkt);
  // `now` above is one clock reading for the whole scan, folded into the same
  // 64-bit accumulator checkPacket() reads: a raw millis() reading would compare
  // as a 32-bit wrap and hand out a fresh throttle pass milliseconds after the
  // last one, and both phases stamp the same rule's rate state
  int32_t rssi = rssi_dbm;
  const bool rssi_known = resolveRssi(pkt, rssi);
  const char* folded_sender = NULL;   // set by the first case=any rule that gets here
  const char* folded_text = NULL;
  // one matcher for manual and source rules alike
  auto matches = [&](const FilterRule* r) {
    if (!r || !r->enabled) return false;
    if (!ruleMatchesPacket(r, pkt, type, region, rssi, rssi_known)) return false;
    uint8_t cp = contentPredicates(r);
    if ((cp & FILTER_CONTENT_CHAN) && !channelMatchesStore(r, channel)) return false;
    const bool nocase = parsed && (r->match_flags & FILTER_MATCH_NOCASE);
    if (nocase && folded_sender == NULL) foldContent(sender, text, folded_sender, folded_text);
    if ((cp & FILTER_CONTENT_SENDER) &&
        (!parsed || !has_sender || !senderMatches(r, sender, nocase ? folded_sender : sender))) return false;
    if ((cp & FILTER_CONTENT_TEXT) &&
        (!parsed || !has_text || !regexMatches(r->text, nocase ? folded_text : text))) return false;
    return true;
  };
  for (int i = 0; enabled && i < num_rules; i++) {
    FilterRule* r = &rules[i];
    if (!matches(r)) continue;
    if (decideMatch(r, pkt_hash, now, est_air_ms, verdict)) {   // first match wins
      rule_decided = true;
      break;
    }
  }
  // Source rules: asked only when no manual rule decided, behind the same switch.
  if (enabled && source && !rule_decided) {
    const FilterMessage msg = { has_sender ? sender : nullptr, has_text ? text : nullptr, &channel };
    const int n = source->count(now);
    for (int i = 0; i < n; i++) {
      FilterRule* r = source->at(i);
      if (!source->mayMatch(i, &msg) || !matches(r) || !source->alsoMatches(i, pkt_hash, &msg, now)) continue;
      if (decideMatch(r, pkt_hash, now, est_air_ms, verdict)) {
        rule_decided = true;
        source->applied(i, pkt, verdict, now);
        overlay_only_drop = verdict == FILTER_ACT_DROP && !storesChannel(channel);
        break;
      }
    }
  }

  // Spam scorer: every decrypted group text feeds its history, but it decides
  // only when no rule did. Inputs match ml/spamref.py: the first repeater on a
  // flood path, the on-air channel hash and payload length, the hop count.
  if (parsed && score_it) {
    const uint8_t hops = pkt->getPathHashCount();
    const uint8_t first_hop = (pkt->isRouteFlood() && hops > 0) ? pkt->path[0] : 0;
    const char* name = has_sender ? sender : "";
    const char* body = has_text ? text : "";
    const uint8_t score = spam.score((uint32_t)(now / 1000), first_hop, pkt->payload[0], hops,
                                     (uint16_t)pkt->payload_len, name, strlen(name), body, strlen(body));
    char what = spam.flags(score) ? 'f' : 0;   // drop log tag (SpamFlag::what)
    // The scorer read this text and did not flag it: the flow guard counts it
    // but does not hold it. A busy new hub of people talking (an event) looks
    // like a flood by volume alone; text the scorer flags, and everything it
    // cannot read or did not score, is still the flow guard's to hold.
    if (!what && spam.hasState()) no_flood = FILTER_STASH_NO_FLOOD;
    if (spam.shouldDrop(score)) overlay_only_drop = false;   // the owner's scorer wanted it too
    if (!rule_decided && spam.shouldDrop(score)) {
      verdict = FILTER_ACT_DROP;
      spam_drops++;
      billSaved(est_air_ms);
      what = 'd';
    } else if (!spam.flags(score) && spam.mentionsFlagged((uint32_t)(now / 1000), body, strlen(body))) {
      // A reply to a sender just flagged (a bot answering the flood): the
      // flood's echo. Shadow mode counts it; drop mode holds it.
      spam_reply_held++;
      what = 'r';
      if (spam.shouldDropReply()) overlay_only_drop = false;
      if (!rule_decided && spam.shouldDropReply()) {
        verdict = FILTER_ACT_DROP;
        billSaved(est_air_ms);
        what = 'h';
      }
    }
    if (what) {
      if (SpamFlag* f = recordSpamFlag((uint32_t)(now / 1000), score, hops, pkt->payload[0], channel, name)) {
        f->first_hop = first_hop;
        f->snr = pkt->_snr;
        f->what = what;
        f->floored = spam.lastFloored();
      }
    }
  }

  // Content drops never reach the forwarding hook; passes are counted in checkPacket().
  if (verdict == FILTER_ACT_DROP) {
    billEvaluated(est_air_ms);
    flowHolds(pkt, now, 0, false);   // heard all the same: it counts towards its flow
  }

  // Stash the verdict for checkPacket() within this receive. Content drops skip
  // that hook, so MyMesh::onRecvPacket() clears any unconsumed verdict on return.
  content_verdict.pkt = pkt;
  memcpy(content_verdict.hash, pkt_hash.get(), MAX_HASH_SIZE);   // same hash the roll uses
  content_verdict.verdict = verdict | no_flood;
  return verdict;
}

// ---------------------------------------------------------------- persistence
// Binary format (version 7): header + config-only rule records + raw channel
// structs. Rule records are the FilterRule struct up to (excluding) `hits`
// plus a 2-byte CRC-16 over those payload bytes — stats are memory-only and
// never touch the file. All struct members are fixed-size arrays/scalars (no
// pointers) and structs are memset(0) before use, so a raw write/read is
// deterministic on a given platform; the version byte guards against layout
// drift.
//
// Appended fields follow the channel records, for what the frozen rule record
// has no room for: {id, length, bytes, CRC-16 over all three, high byte first}
// each, written only when there is something to say, so a config that uses
// none of them is byte for byte what it always was. Ids are append only: never
// reused or renumbered. A reader skips an id it does not know, and stops at a
// field that is cut short, fails its CRC or is longer than any it knows.
#define FILTER_FLD_PEERS  1   // a rule's src=/dst=/peer= list: rule index, then FilterRule::peer entries
#define FILTER_FLD_MAX    (1 + FILTER_PEER_MAX * 5)

// One copy of the CRC loop for this file's four users (the compiler unrolls
// it to over 200 bytes, and would clone it again for the fixed record length).
__attribute__((noinline)) static uint16_t filterCrc(const uint8_t* data, size_t len) {
  return crc16_ccitt(data, len);
}


// Stepwise record migration: one named function per version pair, applied in
// order until the record is v7-shaped. No direct vN->v7 shortcuts. Each step
// is small and independently excisable — retiring a version later is deleting
// its function + its fixtures + raising the floor in rule_bytes_for(), never
// a scavenger hunt. Called on the raw record bytes before conversion.

// v3 (124 B): ends where `regions` begins, rounded to 124. Zero from there
// through the v4 record end so regions/prob read back as unset rather than as
// the old record's trailing padding.
static void migrateV3ToV4(uint8_t* rec) {
  memset(&rec[122], 0, FILTER_RULE_V4_BYTES - 122);
}

// v4 (156 B): same size as v5. Its prob byte was tail padding, not
// format-guaranteed, so a v4 record must read back with prob == 0.
static void migrateV4ToV5(uint8_t* rec) {
  rec[154] = 0;
}

// v5 (156 B): has no throttle; zero the 4 bytes v6 adds so the reserved tail
// is deterministic.
static void migrateV5ToV6(uint8_t* rec) {
  memset(&rec[156], 0, FILTER_RULE_V6_BYTES - FILTER_RULE_V4_BYTES);
}

// v6 (160 B): full layout break — v7 widened chan_mask to 32 bits, grew the
// sender/text patterns, and appended type_mask_hi. Field-by-field relocation
// (offset map in the implementation plan); type_mask_hi and the pad byte stay
// zero: no v6 record could have stored them.
static void migrateV6ToV7(uint8_t* rec) {
  uint8_t old[FILTER_RULE_V6_BYTES];
  memcpy(old, rec, sizeof(old));
  memset(rec, 0, FILTER_RULE_V7_PAYLOAD);
  memcpy(rec, old, 46);                        // hdr + intervals + path + hash_size_mask
  rec[48] = old[46];                           // chan_mask u16 -> u32, zero-extended
  rec[49] = old[47];
  rec[52] = old[48];                           // chan_hash
  rec[53] = old[49];                           // chan_flags
  memcpy(&rec[54], &old[50], 24);              // sender[24] -> [32]
  memcpy(&rec[86], &old[74], 48);              // text[48] -> [64]
  memcpy(&rec[150], &old[122], 32);            // regions[32]
  rec[182] = old[154];                         // prob
  rec[184] = old[156];                         // throttle u16
  rec[185] = old[157];
  // rec[186] (type_mask_hi) and rec[187] (pad) stay zero
}

static void (*const RULE_MIGRATIONS[])(uint8_t*) = {
  migrateV3ToV4, migrateV4ToV5, migrateV5ToV6, migrateV6ToV7
};

// Rule-record size on disk for one config version. Frozen literals only.
static size_t rule_bytes_for(uint8_t ver) {
  if (ver >= 7) return FILTER_RULE_V7_BYTES;
  if (ver >= 6) return FILTER_RULE_V6_BYTES;
  if (ver >= 4) return FILTER_RULE_V4_BYTES;
  return FILTER_RULE_V3_BYTES;
}

// Pre-migration check for the one validity property that depends on a pre-v7
// record's OWN field widths: sender/text/regions sit at the same offsets in
// v3..v6, and a string that did not terminate inside its old storage was never
// writable by that firmware. Migrating would mask it (the zero-filled
// extension terminates the copy), so refuse the record up front; validRule()
// re-checks everything else on the migrated record.
static bool oldStringsTerminate(uint8_t ver, const uint8_t* rec) {
  if (memchr(&rec[50], 0, 24) == NULL) return false;    // sender[24]
  if (memchr(&rec[74], 0, 48) == NULL) return false;    // text[48]
  if (ver >= 4 && memchr(&rec[122], 0, 32) == NULL) return false;   // regions[32]
  return true;
}

// A config file is untrusted input, not a serialized live C++ object: these
// bytes came off a flash filesystem and may be truncated, stale, or hand-made.
// A record is adopted only if every field in it is one this firmware could
// itself have written.
//
// Malformed values REJECT the record rather than being masked or clamped into
// range. Sanitising would silently turn a rule into a *different* rule, and
// because matching is first-match-wins that changes which rule decides a packet
// — quietly losing a predicate is worse than not having the rule at all.
static bool validRule(const FilterRule* r) {
  if (r->action != FILTER_ACT_DROP && r->action != FILTER_ACT_FORWARD) return false;
  if (ruleTypeMask(r) & ~FILTER_TYPE_MASK_ALL) return false;
  if (r->route_mask & ~(FILTER_ROUTE_FLOOD | FILTER_ROUTE_DIRECT)) return false;

  // interval predicates: known flag bits, and an endpoint pair that is not
  // inverted (lo > hi can never be satisfied)
  const uint8_t iv_bits = FILTER_IV_LO_INC | FILTER_IV_HI_INC | FILTER_IV_LO_ANY |
                          FILTER_IV_HI_ANY | FILTER_IV_SET;
  const Interval* ivs[4] = { &r->hops, &r->len, &r->snr, &r->rssi };
  for (int i = 0; i < 4; i++) {
    if (ivs[i]->flags & ~iv_bits) return false;
    if (!(ivs[i]->flags & (FILTER_IV_LO_ANY | FILTER_IV_LO_INC)) &&
        !(ivs[i]->flags & (FILTER_IV_HI_ANY | FILTER_IV_HI_INC)) &&
        (int32_t)(int16_t)ivs[i]->lo > (int32_t)(int16_t)ivs[i]->hi) return false;
  }

  // path: a chain shorter than its slot count, entries no wider than a hash,
  // and an anchor this firmware knows
  if (r->path.count > FILTER_PATH_HASH_SLOTS) return false;
  if (r->path.pos & ~(FILTER_PATH_FIRST | FILTER_PATH_LAST)) return false;
  for (uint8_t i = 0; i < r->path.count; i++) {
    if (r->path.len[i] == 0 || r->path.len[i] > sizeof(r->path.bytes[i])) return false;
  }
  if (r->hash_size_mask & ~0x0F) return false;            // sizes 1..4

  if (r->chan_flags & ~(FILTER_CHANFLG_MASK_SET | FILTER_CHANFLG_HASH_SET)) return false;
  // A chan_mask naming a channel the file does not store is tolerated here and
  // confined after the channels are known: narrowing a rule's scope can only
  // make it match less, whereas rejecting the whole record would change which
  // rule decides a packet. MASK_SET with an empty mask is legal — a chan= whose
  // last channel was deleted is inert, never a wildcard.

  // every stored string must be NUL-terminated inside its own storage
  if (memchr(r->sender, 0, sizeof(r->sender)) == NULL) return false;
  if (memchr(r->text, 0, sizeof(r->text)) == NULL) return false;
  if (memchr(r->regions, 0, sizeof(r->regions)) == NULL) return false;

  if (r->prob > 100) return false;                       // 0 = unset = 100 %
  if (r->match_flags & ~FILTER_MATCH_NOCASE) return false;
  if (r->ext & ~FILTER_EXT_ALL) return false;
  // an exact name that is empty would read back as "any sender"
  if ((r->ext & FILTER_EXT_SRCNAME) && r->sender[0] == 0) return false;
  if (r->peer_n > FILTER_PEER_MAX) return false;
  return true;
}

// A channel entry needs a name that fits and terminates, and a key length this
// firmware uses. The stored hash is a derived byte, not an input, so any value
// is accepted — but an empty name is not: it would occupy a slot that no rule
// and no `chan del <name>` can ever refer to.
static bool validChannel(const FilterChannel* c) {
  if (c->name[0] == 0) return false;
  if (memchr(c->name, 0, sizeof(c->name)) == NULL) return false;
  if (c->secret_len != 16 && c->secret_len != 32) return false;
  return true;
}

// Parse a config file from an open handle.
//
// Shared by load() and by the staged-save readback validator, so there is exactly
// one definition of "a file this firmware can use". `rules_out`/`chans_out` may be
// NULL for a validation-only pass: the counts are still reported, so a scratch
// file can be checked without allocating a second whole filter, and nothing live
// (counters, throttle/rate state, limiter history) is touched either way.
//
// Returns false only when the file is unusable as a whole (bad header, truncated
// header, or a ratelimit outside the documented range). A bad RECORD ends the
// RULE list at that point and leaves the rule count short: sizes are fixed, so
// the valid prefix is what loads and surviving rules keep their indices.
static bool parseConfigFile(File& file, FilterRule* rules_out, FilterChannel* chans_out,
                            bool& out_enabled, uint8_t& out_nr, uint8_t& out_nc,
                            uint16_t& out_rl) {
  out_enabled = true;
  out_nr = 0;
  out_nc = 0;
  out_rl = 0;

  uint8_t hdr[5];   // version, enabled, num_rules, num_channels, (spare)
  uint8_t ver;      // version byte; hdr[] is reused for the remaining fields
  if (file.read(hdr, 1) != 1) return false;
  ver = hdr[0];
  if (ver < 3 || ver > FILTER_CFG_VERSION) return false;
  if (file.read(hdr, 4) != 4) return false;

  // The header describes the file's own SHAPE, so a bad one means we no longer
  // know where the records are: reject the whole file rather than guess.
  if (hdr[0] > 1 || hdr[1] > FILTER_MAX_RULES || hdr[2] > FILTER_MAX_CHANNELS) return false;

  uint8_t nr = hdr[1];
  uint8_t nc = hdr[2];
  size_t rule_bytes = rule_bytes_for(ver);
  uint16_t rl_hours;
  if (file.read((uint8_t*)&rl_hours, 2) != 2) return false;
  if (rl_hours > FILTER_ADVERT_HOURS_MAX) return false;   // not a window we write
  out_rl = rl_hours;
  out_enabled = hdr[0] != 0;

  // A bad record ends the rule list — the prefix that survived is what loads, and
  // surviving rules keep their indices. The records after it are still consumed
  // so the channel records stay at their own offset; reading channels from the
  // middle of a rule record would adopt that rule's bytes as a channel.
  bool bad_rule = false;
  bool truncated = false;
  for (int i = 0; i < nr; i++) {
    uint8_t raw[FILTER_RULE_V7_BYTES] = { 0 };   // migration zero-fills what a
                                                 // shorter record lacks
    if (file.read(raw, rule_bytes) != rule_bytes) { truncated = true; break; }   // truncated
    if (bad_rule) continue;
    // `enabled` is a bool, so a persisted byte it could never hold is
    // unrepresentable in the converted field and cannot be range-checked there —
    // it has to be refused while it is still just bytes.
    if (raw[0] > 1) { bad_rule = true; continue; }
    if (ver < 7) {
      if (!oldStringsTerminate(ver, raw)) { bad_rule = true; continue; }
      // one named step per version pair, all the way to v7 shape
      for (uint8_t v = ver; v < 7; v++) RULE_MIGRATIONS[v - 3](raw);
    } else {
      // v7 integrity: the CRC-16 closes the record. A mismatch is a
      // torn/corrupted record: reject it (bad_rule), never salvage it.
      uint16_t stored_crc = (uint16_t)(raw[188] | ((uint16_t)raw[189] << 8));
      if (filterCrc(raw, FILTER_RULE_V7_PAYLOAD) != stored_crc) { bad_rule = true; continue; }
    }
    FilterRule probe;
    memset(&probe, 0, sizeof(probe));   // RAM-only stats/state stay zero
    memcpy(&probe, raw, FILTER_RULE_V7_PAYLOAD);
    if (!validRule(&probe)) { bad_rule = true; continue; }
    if (rules_out) rules_out[i] = probe;
    out_nr++;
  }
  // A truncated rule region leaves the channel offset unknown, so channels are
  // read only when every rule record the header promised was there.
  if (truncated) return true;

  for (int i = 0; i < nc; i++) {
    FilterChannel probe;
    memset(&probe, 0, sizeof(probe));
    if (file.read((uint8_t*)&probe, FILTER_CHAN_PERSIST_BYTES) != FILTER_CHAN_PERSIST_BYTES) break;
    if (!validChannel(&probe)) break;
    if (chans_out) chans_out[i] = probe;
    out_nc++;
  }

  // Appended fields, when the channel records ended where the header said. A
  // src=/dst=/peer= rule whose list does not come back here keeps an empty
  // one: it matches nothing, it never turns into a rule for every sender.
  uint8_t fld[2 + FILTER_FLD_MAX + 2];
  while (out_nc == nc && file.read(fld, 2) == 2) {
    const size_t n = fld[1];
    if (n > FILTER_FLD_MAX || file.read(&fld[2], n + 2) != n + 2 || filterCrc(fld, n + 4) != 0) break;
    const uint8_t idx = fld[2];
    bool ok = fld[0] == FILTER_FLD_PEERS && rules_out != NULL && n > 1 && (n - 1) % 5 == 0 &&
              idx < out_nr && (rules_out[idx].ext & FILTER_EXT_PEER);
    for (size_t k = 3; ok && k < n + 2; k += 5) ok = fld[k] >= 1 && fld[k] <= 4;
    if (!ok) continue;   // another firmware's field, or not a list this one could have written
    rules_out[idx].peer_n = (uint8_t)((n - 1) / 5);
    memcpy(rules_out[idx].peer, &fld[3], n - 1);
  }
  return true;
}

// --- staged save callbacks -------------------------------------------------
//
// These take only what is being written, never live state: the readback check
// runs on the scratch file and must not disturb counters, rate history or the
// advert cache.

struct FilterFileCtx {
  int expect_rules;     // -1 = "just tell me it parses" (load/probe mode)
  int expect_channels;
};

static bool filterWriteFile(File& f, void* ctx) {
  FilterRules& filter = *(FilterRules*)ctx;
  uint8_t hdr[5];
  hdr[0] = FILTER_CFG_VERSION;
  hdr[1] = filter.isEnabled() ? 1 : 0;
  hdr[2] = (uint8_t)filter.getNumRules();
  hdr[3] = (uint8_t)filter.getNumChannels();
  hdr[4] = 0;
  if (f.write(hdr, 5) != 5) return false;
  uint16_t rl_hours = filter.getAdvertRatelimit();
  if (f.write((uint8_t*)&rl_hours, 2) != 2) return false;
  for (int i = 0; i < filter.getNumRules(); i++) {
    // one v7 record: payload bytes 0..187 followed by the CRC-16 over the payload
    uint8_t rec[FILTER_RULE_V7_BYTES];
    memcpy(rec, filter.getRule(i), FILTER_RULE_V7_PAYLOAD);
    uint16_t crc = filterCrc(rec, FILTER_RULE_V7_PAYLOAD);
    rec[188] = (uint8_t)(crc & 0xFF);
    rec[189] = (uint8_t)(crc >> 8);
    if (f.write(rec, FILTER_RULE_V7_BYTES) != FILTER_RULE_V7_BYTES) return false;
  }
  for (int i = 0; i < filter.getNumChannels(); i++) {
    if (f.write((const uint8_t*)filter.getChannel(i), FILTER_CHAN_PERSIST_BYTES) != FILTER_CHAN_PERSIST_BYTES) return false;
  }
  for (int i = 0; i < filter.getNumRules(); i++) {
    const FilterRule* r = filter.getRule(i);
    if (r->peer_n == 0) continue;
    uint8_t fld[2 + FILTER_FLD_MAX + 2];
    const size_t n = 3 + (size_t)r->peer_n * 5;   // id, length, rule index, entries
    fld[0] = FILTER_FLD_PEERS;
    fld[1] = (uint8_t)(n - 2);
    fld[2] = (uint8_t)i;
    memcpy(&fld[3], r->peer, n - 3);
    const uint16_t crc = filterCrc(fld, n);
    fld[n] = (uint8_t)(crc >> 8);
    fld[n + 1] = (uint8_t)crc;
    if (f.write(fld, n + 2) != n + 2) return false;
  }
  return true;
}

static bool filterValidateFile(File& f, void* ctx) {
  const FilterFileCtx* want = (const FilterFileCtx*)ctx;
  bool en;
  uint8_t nr, nc;
  uint16_t rl;
  if (!parseConfigFile(f, NULL, NULL, en, nr, nc, rl)) return false;
  // on a save readback, the file must hold exactly what we just wrote
  if (want != NULL) {
    if (want->expect_rules >= 0 && nr != (uint8_t)want->expect_rules) return false;
    if (want->expect_channels >= 0 && nc != (uint8_t)want->expect_channels) return false;
  }
  return true;
}

// A rule whose chan_mask named a channel the file did not adopt still
// counts, but its mask is confined to the channels that exist: MASK_SET
// with no bits is the documented inert rule, never a catch-all. Shared by
// the legacy loader and the fork-store codec, which adopt channels the
// same way.
static void confineChanMasks(FilterRule* rules, int num_rules, int num_channels) {
  for (int i = 0; i < num_rules; i++) {
    uint32_t keep = 0;
    for (int c = 0; c < num_channels; c++) if (rules[i].chan_mask & (1u << c)) keep |= (1u << c);
    rules[i].chan_mask = keep;
  }
}

void FilterRules::load(FILESYSTEM* fs) {
  resetToDefaults();   // the file decides everything below; nothing survives from before
  save_flag.reset();   // a reload supersedes any edit still waiting to be written

  char path[64];
  PersistLoadSource src = chooseConfigToLoad(fs, FILTER_CFG_FILE, filterValidateFile, NULL,
                                             path, sizeof(path));
  if (src == PERSIST_LOAD_NONE) return;   // nothing usable: keep the defaults
  File file = fsOpenRead(fs, path);
  if (!file) return;

  // Parse straight into the member stores: 32 rules + 32 channels of scratch
  // copies need ~8.5 KB of stack in this frame, which overflowed the 8 KB
  // Arduino loop stack on ESP32 and crash-looped the boot. resetToDefaults()
  // above already zeroed the members (RAM-only stats included), and a failed
  // parse below puts the whole store back into that same state.
  bool en = true;
  uint8_t nr = 0, nc = 0;
  uint16_t rl = 0;
  if (parseConfigFile(file, rules, channels, en, nr, nc, rl)) {
    file.close();
    enabled = en;
    limiter.setHours(rl);
    num_rules = nr;
    num_channels = nc;
    confineChanMasks(rules, num_rules, num_channels);
  } else {
    file.close();
    resetToDefaults();   // a partial parse must not leave half a store behind
  }

  // Loaded from the backup, so the canonical file is missing or unusable: get a
  // good one back on disk at the next opportunity. The backup itself stays valid
  // in the meantime, so a further failure costs nothing.
  if (src == PERSIST_LOAD_RECOVERED) markDirty();
}

void FilterRules::save(FILESYSTEM* fs) {
  // Staged: write a scratch file, read it back through the same parser, keep the
  // current good file as a backup, and only then promote. Either the complete
  // old config or the complete new one survives a failure or a brownout.
  FilterFileCtx want = { getNumRules(), getNumChannels() };   // the writeback must match these
  FilterFileCtx any = { -1, -1 };                             // "just tell me it parses"
  bool ok = saveStaged(fs, FILTER_CFG_FILE, filterWriteFile, this,
                       filterValidateFile, &want, filterValidateFile, &any);
  // Dirty state is cleared only once the new file is committed and validated.
  if (ok) save_flag.clear();
  else save_flag.retryLater();
}

// --- unified fork-store codec (see ForkConfig.h) ---
// Field ids: message 1 enabled, 2 advert hours, 3 channel (repeated),
// 4 rule (repeated), 5 dead-pair switch (carried, no effect here), 6 spam mode, 7 spam threshold,
// 0x8001 spam feed, 0x8002 which of 6 and 7 the owner chose (0x8000 is the forwarding pause's).
// Channel: 1 name, 2 secret.
// Rule fields are the FilterRule members flattened in declaration order;
// the RAM-only tail is written except for its stats (hits, airtime, throttle
// stamps), so the predicates src and rssi and the match flags persist here and
// never in the v7 record. A build without id 33 skips it and keeps the rule
// case-sensitive: its patterns are lowercase, so it matches less, never more.
//
// src=/dst=/peer=/srcname= have fields of their own, 0x8000 and 0x8001, that
// builds without them skip. Such a build must not then run the rule without its
// condition, so the rule also carries an rssi condition nothing can meet: one
// that knows rssi= never matches, and one that doesn't keeps the rule and says
// "unsupported". A node list those builds do have (up to four 1-byte src= on the
// types they check) is written their way instead, and works in both.

static bool forkWriteChannel(ForkWriter& out, const FilterChannel& c) {
  return out.strf(1, c.name, sizeof(c.name)) &&
         out.bytesf(2, c.secret, c.secret_len);
}

static constexpr uint16_t ForkRuleExtField = 0x8000;
static constexpr uint16_t ForkRulePeersField = 0x8001;
static constexpr Interval NEVER_RSSI = { 0x8000, 0x8000, FILTER_IV_LO_INC | FILTER_IV_HI_INC };   // exactly -32768 dBm

static bool isOldSrcList(const FilterRule& r) {
  const uint16_t types = ruleTypeMask(&r);
  if (r.ext != FILTER_EXT_SRC || r.peer_n == 0 || r.peer_n > FILTER_OLD_SRC_MAX ||
      types == 0 || (types & ~FILTER_TYPE_OLD_SRC_MASK)) return false;
  for (uint8_t i = 0; i < r.peer_n; i++) if (r.peer[i][0] != 1) return false;
  return true;
}

// The other way: a src= list saved by an older build becomes a node list on the
// types that build checked, so the rule matches exactly what it did there.
static void adoptOldSrcList(FilterRule& r, const uint8_t* src, uint8_t count) {
  const uint16_t types = ruleTypeMask(&r);
  const uint16_t kept = types ? types & FILTER_TYPE_OLD_SRC_MASK : FILTER_TYPE_OLD_SRC_MASK;
  r.ext |= FILTER_EXT_SRC;
  if (!kept) return;   // it matched nothing there; with no list it matches nothing here
  r.type_mask = (uint8_t)kept;
  r.type_mask_hi = (uint8_t)(kept >> 8);
  r.peer_n = count;
  for (uint8_t i = 0; i < count; i++) { r.peer[i][0] = 1; r.peer[i][1] = src[i]; }
}

static bool forkWriteRule(ForkWriter& out, const FilterRule& r) {
  const bool old_src = isOldSrcList(r);
  uint8_t src[FILTER_OLD_SRC_MAX] = {};
  if (old_src) for (uint8_t i = 0; i < r.peer_n; i++) src[i] = r.peer[i][1];
  const uint8_t src_n = old_src ? r.peer_n : 0;
  const bool newer = r.ext != 0 && !old_src;
  const Interval& rssi = newer && !r.rssi.flags ? NEVER_RSSI : r.rssi;
  return out.boolf(1, r.enabled) &&
         out.u8f(2, r.action) &&
         out.u8f(3, r.type_mask) &&
         out.u8f(4, r.type_mask_hi) &&
         out.u8f(5, r.route_mask) &&
         out.u16f(6, r.hops.lo) && out.u16f(7, r.hops.hi) && out.u8f(8, r.hops.flags) &&
         out.u16f(9, r.len.lo) && out.u16f(10, r.len.hi) && out.u8f(11, r.len.flags) &&
         out.u16f(12, r.snr.lo) && out.u16f(13, r.snr.hi) && out.u8f(14, r.snr.flags) &&
         out.bytesf(15, &r.path.bytes[0][0], sizeof(r.path.bytes)) &&
         out.bytesf(16, r.path.len, sizeof(r.path.len)) &&
         out.u8f(17, r.path.count) && out.u8f(18, r.path.pos) &&
         out.u8f(19, r.hash_size_mask) &&
         out.u32f(20, r.chan_mask) &&
         out.u8f(21, r.chan_hash) && out.u8f(22, r.chan_flags) &&
         out.strf(23, r.sender, sizeof(r.sender)) &&
         out.strf(24, r.text, sizeof(r.text)) &&
         out.strf(25, r.regions, sizeof(r.regions)) &&
         out.u8f(26, r.prob) &&
         out.u16f(27, r.throttle) &&
         out.u8f(28, src_n) &&
         out.bytesf(29, src, src_n) &&
         out.u16f(30, rssi.lo) && out.u16f(31, rssi.hi) && out.u8f(32, rssi.flags) &&
         out.u8f(33, r.match_flags) &&
         (!newer || (out.u8f(ForkRuleExtField, r.ext) &&
                     out.bytesf(ForkRulePeersField, &r.peer[0][0], (size_t)r.peer_n * 5)));
}

// Downstream field in the filter message (see ForkConfig.h).
static constexpr uint16_t ForkForwardingKeyField = 0x8000;
static constexpr uint16_t ForkSpamFeedField = 0x8001;
static constexpr uint16_t ForkSpamChosenField = 0x8002;   // bit 0 the mode, bit 1 the threshold

bool FilterRules::forkWrite(ForkWriter& out) {
  if (!out.boolf(1, enabled)) return false;
  if (!out.u16f(2, getAdvertRatelimit())) return false;
  if (!out.boolf(5, dead_pair_carried != 0)) return false;
  for (int i = 0; i < num_channels; i++) {
    if (!out.composite(3, forkWriteChannel, channels[i])) return false;
  }
  for (int i = 0; i < num_rules; i++) {
    if (!out.composite(4, forkWriteRule, rules[i])) return false;
  }
  if (!out.u8f(6, own_spam_mode)) return false;
  if (!out.u8f(7, own_spam_threshold)) return false;
  if (spam_feed && !out.boolf(ForkSpamFeedField, true)) return false;
  if (!(spam_mode_chosen && spam_threshold_chosen) &&   // both is what a file without the field means
      !out.u8f(ForkSpamChosenField, (spam_mode_chosen ? 1 : 0) | (spam_threshold_chosen ? 2 : 0))) return false;
  for (uint8_t i = 0; i < forwarding_key_count; ++i) {
    if (!out.bytesf(ForkForwardingKeyField, forwarding_keys[i], PUB_KEY_SIZE)) return false;
  }
  return true;
}

static bool forkReadChannel(ForkReader& in, uint32_t end, FilterChannel& c, bool& invalid) {
  uint16_t secretLen = 0;
  uint16_t id;
  uint16_t len;
  while (in.nextField(end, id, len)) {
    switch (id) {
      case 1: if (!in.stringValue(len, c.name, sizeof(c.name), invalid)) return false; break;
      case 2:
        secretLen = len;
        if (!in.bytesValue(len, c.secret, sizeof(c.secret), invalid)) return false;
        break;
      default: if (!in.skip(len)) return false; break;
    }
  }
  if (secretLen == 16 || secretLen == 32) c.secret_len = (uint8_t)secretLen;
  else invalid = true;
  return !in.failed();
}

static bool forkReadRule(ForkReader& in, uint32_t end, FilterRule& r, bool& invalid) {
  uint8_t src[FILTER_OLD_SRC_MAX] = {}, src_n = 0;
  bool newer = false;
  uint16_t id;
  uint16_t len;
  while (in.nextField(end, id, len)) {
    switch (id) {
      case 1: if (!in.boolValue(len, r.enabled, invalid)) return false; break;
      case 2: if (!in.u8Value(len, r.action)) return false; break;
      case 3: if (!in.u8Value(len, r.type_mask)) return false; break;
      case 4: if (!in.u8Value(len, r.type_mask_hi)) return false; break;
      case 5: if (!in.u8Value(len, r.route_mask)) return false; break;
      case 6: if (!in.u16Value(len, r.hops.lo)) return false; break;
      case 7: if (!in.u16Value(len, r.hops.hi)) return false; break;
      case 8: if (!in.u8Value(len, r.hops.flags)) return false; break;
      case 9: if (!in.u16Value(len, r.len.lo)) return false; break;
      case 10: if (!in.u16Value(len, r.len.hi)) return false; break;
      case 11: if (!in.u8Value(len, r.len.flags)) return false; break;
      case 12: if (!in.u16Value(len, r.snr.lo)) return false; break;
      case 13: if (!in.u16Value(len, r.snr.hi)) return false; break;
      case 14: if (!in.u8Value(len, r.snr.flags)) return false; break;
      case 15:
        if (!in.bytesValue(len, &r.path.bytes[0][0], sizeof(r.path.bytes), invalid)) return false;
        break;
      case 16:
        if (!in.bytesValue(len, r.path.len, sizeof(r.path.len), invalid)) return false;
        break;
      case 17: if (!in.u8Value(len, r.path.count)) return false; break;
      case 18: if (!in.u8Value(len, r.path.pos)) return false; break;
      case 19: if (!in.u8Value(len, r.hash_size_mask)) return false; break;
      case 20: if (!in.u32Value(len, r.chan_mask)) return false; break;
      case 21: if (!in.u8Value(len, r.chan_hash)) return false; break;
      case 22: if (!in.u8Value(len, r.chan_flags)) return false; break;
      case 23: if (!in.stringValue(len, r.sender, sizeof(r.sender), invalid)) return false; break;
      case 24: if (!in.stringValue(len, r.text, sizeof(r.text), invalid)) return false; break;
      case 25: if (!in.stringValue(len, r.regions, sizeof(r.regions), invalid)) return false; break;
      case 26: if (!in.u8Value(len, r.prob)) return false; break;
      case 27: if (!in.u16Value(len, r.throttle)) return false; break;
      case 28: if (!in.u8Value(len, src_n)) return false; break;
      case 29:
        if (!in.bytesValue(len, src, sizeof(src), invalid)) return false;
        break;
      case 30: if (!in.u16Value(len, r.rssi.lo)) return false; break;
      case 31: if (!in.u16Value(len, r.rssi.hi)) return false; break;
      case 32: if (!in.u8Value(len, r.rssi.flags)) return false; break;
      case 33: if (!in.u8Value(len, r.match_flags)) return false; break;
      case ForkRuleExtField:
        newer = true;
        if (!in.u8Value(len, r.ext)) return false;
        break;
      case ForkRulePeersField:
        if (len % 5) invalid = true;
        if (!in.bytesValue(len, &r.peer[0][0], sizeof(r.peer), invalid)) return false;
        r.peer_n = invalid ? 0 : (uint8_t)(len / 5);
        break;
      default: if (!in.skip(len)) return false; break;
    }
  }
  if (in.failed()) return false;
  if (src_n > FILTER_OLD_SRC_MAX) invalid = true;
  for (uint8_t i = 0; i < r.peer_n; i++) if (r.peer[i][0] < 1 || r.peer[i][0] > 4) invalid = true;
  if (invalid) return true;
  if (newer) {
    // Only for the builds that skip the two fields above.
    if (r.rssi.flags == NEVER_RSSI.flags && r.rssi.lo == NEVER_RSSI.lo && r.rssi.hi == NEVER_RSSI.hi) r.rssi = Interval{};
  } else if (src_n) {
    adoptOldSrcList(r, src, src_n);
  }
  return true;
}

bool FilterRules::forkRead(ForkReader& in, uint32_t endPos, bool apply) {
  if (apply) resetToDefaults();
  bool enabledLocal = true;
  uint16_t advertLocal = 0;
  bool deadPairLocal = false;
  const uint8_t spamModeDefault = SPAM_DEFAULT_MODE;
  const uint8_t spamThresholdDefault = SPAM_DEFAULT_THRESHOLD;
  bool spamFeedLocal = false;
  // A file from a build that didn't note this can't say whether "off" was a
  // choice, so it counts as one.
  uint8_t spamChosenLocal = 3;
  uint8_t spamModeLocal = spamModeDefault;
  uint8_t spamThresholdLocal = spamThresholdDefault;
  bool wholeInvalid = false;
  bool badChans = false;
  bool badRules = false;
  int nchans = 0;
  int nrules = 0;
  uint16_t id;
  uint16_t len;
  while (in.nextField(endPos, id, len)) {
    switch (id) {
      case 1:
        if (!in.boolValue(len, enabledLocal, wholeInvalid)) wholeInvalid = true;
        break;
      case 2: {
        uint16_t v = 0;
        if (!in.u16Value(len, v)) wholeInvalid = true;
        else {
          advertLocal = v;
          if (v > FILTER_ADVERT_HOURS_MAX) wholeInvalid = true;
        }
        break;
      }
      case 3: {
        uint32_t childEnd = in.position() + len;
        if (childEnd > endPos) { wholeInvalid = true; break; }
        FilterChannel dst;
        memset(&dst, 0, sizeof(dst));
        bool invalid = false;
        // finishField resyncs a malformed element to its end and marks it
        // invalid, like a semantic rejection; the prefix ends there.
        forkReadChannel(in, childEnd, dst, invalid);
        if (!in.finishField(childEnd, invalid)) { wholeInvalid = true; break; }
        if (!badChans && !invalid && validChannel(&dst) && nchans < FILTER_MAX_CHANNELS) {
          mesh::Utils::sha256(&dst.hash, sizeof(dst.hash), dst.secret, dst.secret_len);
          if (apply) channels[nchans] = dst;
          nchans++;
        } else {
          badChans = true;   // first invalid or excess element ends the prefix
        }
        break;
      }
      case 4: {
        uint32_t childEnd = in.position() + len;
        if (childEnd > endPos) { wholeInvalid = true; break; }
        FilterRule dst;
        memset(&dst, 0, sizeof(dst));
        bool invalid = false;
        forkReadRule(in, childEnd, dst, invalid);
        if (!in.finishField(childEnd, invalid)) { wholeInvalid = true; break; }
        if (!badRules && !invalid && validRule(&dst) && nrules < FILTER_MAX_RULES) {
          if (apply) rules[nrules] = dst;
          nrules++;
        } else {
          badRules = true;
        }
        break;
      }
      case 5: {
        uint8_t v = 0;
        if (!in.u8Value(len, v)) wholeInvalid = true;
        else if (v > 1) wholeInvalid = true;
        else deadPairLocal = (v != 0);
        break;
      }
      case 6: {
        uint8_t v = 0;
        if (!in.u8Value(len, v)) wholeInvalid = true;
        else spamModeLocal = v <= SPAM_MODE_DROP ? v : spamModeDefault;
        break;
      }
      case 7: {
        uint8_t v = 0;
        if (!in.u8Value(len, v)) wholeInvalid = true;
        else spamThresholdLocal = (v >= 1 && v <= 100) ? v : spamThresholdDefault;
        break;
      }
      case ForkSpamFeedField:
        if (!in.boolValue(len, spamFeedLocal, wholeInvalid)) wholeInvalid = true;
        break;
      case ForkSpamChosenField:
        if (!in.u8Value(len, spamChosenLocal)) wholeInvalid = true;
        break;
      case ForkForwardingKeyField: {
        uint8_t key[PUB_KEY_SIZE];
        bool invalid = false;
        if (!in.bytesValue(len, key, sizeof(key), invalid)) wholeInvalid = true;
        else if (apply && !invalid && len == sizeof(key)) appendForwardingKey(key);
        break;
      }
      default:
        if (!in.skip(len)) wholeInvalid = true;
        break;
    }
    if (wholeInvalid) break;
  }
  if (wholeInvalid || in.failed()) {
    if (apply) resetToDefaults();
    return false;
  }
  if (apply) {
    enabled = enabledLocal;
    dead_pair_carried = deadPairLocal ? 1 : 0;
    limiter.setHours(advertLocal);
    num_channels = nchans;
    num_rules = nrules;
    confineChanMasks(rules, num_rules, num_channels);
    own_spam_mode = spamModeLocal;
    own_spam_threshold = spamThresholdLocal;
    spam_mode_chosen = (spamChosenLocal & 1) != 0;
    spam_threshold_chosen = (spamChosenLocal & 2) != 0;
    spam_feed = spamFeedLocal;
    refreshSpamPolicy(uptimeMillis(millis()));
  }
  return true;
}

// ---------------------------------------------------------------- CLI

// Which scale an Interval's endpoints are written in (FilterRule::snr stores
// quarter-dB steps in the same int16 pair hops/len use as plain counts).
enum IvUnit { IV_UNSIGNED,   // hops, len: plain decimal
              IV_SNR_DB,     // snr: signed dB, snapped to the quarter-dB grid
              IV_DBM };      // rssi: signed whole dBm, no snapping

// interval value: hops/len = unsigned decimal; snr = signed dB (snapped to the
// quarter-dB grid, stored as quarter-dB int); rssi = signed whole dBm
static bool parseIvNum(const char* s, IvUnit unit, uint16_t* out) {
  if (unit == IV_SNR_DB) {
    char* end;
    float f = strtof(s, &end);
    if (end == s || *end != 0) return false;
    int32_t q = (int32_t)lroundf(f * 4.0f);
    if (q < -32768 || q > 32767) return false;
    *out = (uint16_t)(int16_t)q;
  } else if (unit == IV_DBM) {
    long v;
    if (!parseIntRange(s, -32768, 32767, &v)) return false;
    *out = (uint16_t)(int16_t)v;
  } else {
    long v;
    if (!parseIntRange(s, 0, 32767, &v)) return false;   // endpoints are compared as int16
    *out = (uint16_t)v;
  }
  return true;
}

// "[a,b]" / "(a,*]" / bare value = exact; bracket/paren = inclusive/exclusive.
// IV_SNR_DB: values are signed dB (e.g. "0.0", "-3.25").
static bool parseInterval(const char* tok, Interval& iv, IvUnit unit) {
  memset(&iv, 0, sizeof(iv));
  if (tok[0] == '[' || tok[0] == '(') {
    uint8_t flags = (tok[0] == '[') ? FILTER_IV_LO_INC : 0;
    const char* comma = strchr(tok, ',');
    if (comma == NULL) return false;
    size_t len = strlen(tok);
    const char* hend = tok + len - 1;
    char endc = *hend;
    if (endc != ']' && endc != ')') return false;
    flags |= (endc == ']') ? FILTER_IV_HI_INC : 0;

    char los[24], his[24];
    size_t llen = (size_t)(comma - tok) - 1;
    size_t hlen = (size_t)(hend - (comma + 1));
    if (llen == 0 || llen >= sizeof(los) || hlen == 0 || hlen >= sizeof(his)) return false;
    memcpy(los, tok + 1, llen); los[llen] = 0;
    memcpy(his, comma + 1, hlen); his[hlen] = 0;

    if (strcmp(los, "*") == 0) {
      flags |= FILTER_IV_LO_ANY;
    } else if (!parseIvNum(los, unit, &iv.lo)) {
      return false;
    }
    if (strcmp(his, "*") == 0) {
      flags |= FILTER_IV_HI_ANY;
    } else if (!parseIvNum(his, unit, &iv.hi)) {
      return false;
    }
    if ((flags & FILTER_IV_LO_ANY) && (flags & FILTER_IV_HI_ANY)) {
      return true;   // (*,*) = "any": leave predicate unset
    }
    // both-exclusive (a,b) encodes to flags==0, which reads back as unset:
    // keep the predicate marked set via the sentinel bit
    iv.flags = flags ? flags : FILTER_IV_SET;
    return true;
  }

  // bare value = exact
  if (!parseIvNum(tok, unit, &iv.lo)) return false;
  iv.hi = iv.lo;
  iv.flags = FILTER_IV_LO_INC | FILTER_IV_HI_INC;
  return true;
}

static void formatInterval(const Interval& iv, char* dest, size_t sz, IvUnit unit) {
  char lo[16], hi[16];
  if (iv.flags & FILTER_IV_LO_ANY) strcpy(lo, "*");
  else if (unit == IV_SNR_DB) snprintf(lo, sizeof(lo), "%.2f", (float)(int16_t)iv.lo / 4.0f);
  else if (unit == IV_DBM) snprintf(lo, sizeof(lo), "%d", (int16_t)iv.lo);
  else snprintf(lo, sizeof(lo), "%u", iv.lo);
  if (iv.flags & FILTER_IV_HI_ANY) strcpy(hi, "*");
  else if (unit == IV_SNR_DB) snprintf(hi, sizeof(hi), "%.2f", (float)(int16_t)iv.hi / 4.0f);
  else if (unit == IV_DBM) snprintf(hi, sizeof(hi), "%d", (int16_t)iv.hi);
  else snprintf(hi, sizeof(hi), "%u", iv.hi);
  snprintf(dest, sz, "%c%s,%s%c",
           (iv.flags & FILTER_IV_LO_INC) ? '[' : '(',
           lo, hi,
           (iv.flags & FILTER_IV_HI_INC) ? ']' : ')');
}

// hex hash: 2..8 hex chars -> up to `max_bytes` leading bytes of a repeater
// pubkey hash (1 for chanhash, 4 for a path entry). `max_bytes` is the caller's
// storage size: a longer value is refused rather than written past it.
// `n` is the value's length: it need not end at a NUL (one ID of a comma list).
static bool parseHexHash(const char* s, size_t n, uint8_t* out, size_t max_bytes, uint8_t* out_len) {
  if (n < 2 || n > 8 || (n & 1) || n / 2 > max_bytes) return false;
  if (!cliDecodeHex(s, n, out, max_bytes)) return false;
  *out_len = (uint8_t)(n / 2);
  return true;
}

// path=^HEX>HEX>...>HEX$  (up to FILTER_PATH_HASH_SLOTS adjacent hashes)
// '^' anchors the first entry, '$' the last; both together mean the rule's
// chain must span the whole path (e.g. path=^10$ matches 1-hop paths only)
static bool parsePath(const char* tok, FilterRule* r) {
  // clear the whole substructure, not just count/pos: replacing a long chain with
  // a short one must leave no stale bytes behind for the rule digest to see
  memset(&r->path, 0, sizeof(r->path));
  r->path.pos = FILTER_PATH_ANY;
  const char* s = tok;
  if (*s == '^') { r->path.pos = FILTER_PATH_FIRST; s++; }

  // worst case: every slot at its 8-hex-char maximum, plus the '>' separators
  char buf[FILTER_PATH_HASH_SLOTS * 9];
  size_t tlen = strlen(s);
  if (tlen == 0 || tlen >= sizeof(buf)) return false;
  memcpy(buf, s, tlen + 1);
  if (buf[tlen - 1] == '$') {
    r->path.pos |= FILTER_PATH_LAST;
    buf[tlen - 1] = 0;
  }

  char* sp = buf;
  char* seg;
  while ((seg = strsep(&sp, ">")) != NULL) {
    if (r->path.count >= FILTER_PATH_HASH_SLOTS) return false;
    uint8_t len;
    if (!parseHexHash(seg, strlen(seg), r->path.bytes[r->path.count],
                      sizeof(r->path.bytes[r->path.count]), &len)) return false;
    r->path.len[r->path.count] = len;
    r->path.count++;
  }
  return true;
}

// ---------------------------------------------------------------- filter add

// Store a sender=/text= pattern: reject a value too long for this rule's
// storage (never truncate a regex) or one the pattern wrapper refuses, then
// copy it verbatim.
static bool setPattern(char* dest, size_t dest_sz, const char* pattern, char* reply) {
  char why[PATTERN_ERR_MAX] = {0};
  bool ok = strlen(pattern) < dest_sz && patternValid(pattern, why, sizeof(why));
  if (ok) {
    strcpy(dest, pattern);
    return true;
  }
  strcpy(reply, cliErrValue);
  return false;
}

static bool addRuleParam(FilterRules& filter, FilterRule* r, RegionMap* regions,
                         const char* key, const char* val, char* reply) {
  if (strcmp(key, "chan") == 0) {
    // The name list is walked in place: the value is a token in the CLI's own
    // scratch buffer, so the names are split without copying the whole list
    // into a second buffer. That also drops the list's own length cap — the
    // command's length is the only limit, and a rule can name every channel
    // the store holds.
    const char* np = val;
    uint32_t mask = 0;
    while (true) {
      const char* comma = strchr(np, ',');
      size_t n = comma ? (size_t)(comma - np) : strlen(np);
      if (n == 0 || (n == 1 && np[0] == '#')) {
        strcpy(reply, cliErrName);
        return false;
      }
      // a stored name is at most FILTER_CHAN_NAME_LEN-1 chars, so a longer one
      // cannot be in the store
      char nm[FILTER_CHAN_NAME_LEN + 1];
      int idx = -1;
      if (n < FILTER_CHAN_NAME_LEN) {
        memcpy(nm, np, n);
        nm[n] = 0;
        idx = filter.indexOfChannel(nm);
        if (idx < 0 && nm[0] == '#') {
          filter.addChannel(nm, NULL);   // auto-provision '#' names with derived PSK
          idx = filter.indexOfChannel(nm);
        }
      }
      if (idx < 0) {
        if (np[0] == '#' && filter.getNumChannels() >= FILTER_MAX_CHANNELS) {
          strcpy(reply, cliErrFull);
        } else {
          strcpy(reply, cliErrNotFound);
        }
        return false;
      }
      mask |= (1u << idx);
      if (comma == NULL) break;
      np = comma + 1;
    }
    // a repeated chan= replaces the earlier list rather than accumulating it;
    // chanhash= is a separate predicate and its flag is left alone
    r->chan_mask = mask;
    r->chan_flags |= FILTER_CHANFLG_MASK_SET;
    return true;
  }
  if (strcmp(key, "chanhash") == 0) {
    uint8_t len;
    if (!parseHexHash(val, strlen(val), &r->chan_hash, sizeof(r->chan_hash), &len)) {
      strcpy(reply, cliErrValue);
      return false;
    }
    r->chan_flags |= FILTER_CHANFLG_HASH_SET;
    return true;
  }
  if (strcmp(key, "type") == 0) {
    char vals[80];   // room for the whole name list, comma-separated
    if (!cliCopyCommand(vals, sizeof(vals), val)) { strcpy(reply, cliErrValue); return false; }
    uint16_t mask = 0;
    bool any = false;
    char* vp = vals;
    char* t;
    while ((t = strsep(&vp, ",")) != NULL) {
      if (strcmp(t, "any") == 0) { any = true; continue; }   // wildcard: wins even beside names
      unsigned i;
      for (i = 0; i < FILTER_TYPE_NAME_COUNT && strcmp(t, FILTER_TYPE_NAMES[i].name) != 0; i++) {}
      if (i == FILTER_TYPE_NAME_COUNT) {
        strcpy(reply, cliErrNotFound);
        return false;
      }
      mask |= (1 << FILTER_TYPE_NAMES[i].type);
    }
    // a repeated type= replaces the earlier one. Alternatives inside ONE value
    // still OR, because that is how the list reads.
    r->type_mask = any ? 0 : (uint8_t)(mask & 0xFF);
    r->type_mask_hi = any ? 0 : (uint8_t)(mask >> 8);
    return true;
  }
  if (strcmp(key, "route") == 0) {
    if (strcmp(val, "flood") == 0) r->route_mask = FILTER_ROUTE_FLOOD;
    else if (strcmp(val, "direct") == 0) r->route_mask = FILTER_ROUTE_DIRECT;
    else { strcpy(reply, cliErrValue); return false; }
    return true;
  }
  if (strcmp(key, "rssi") == 0 && !filter.canMatchRssi()) {
    // Rules saved by an older build may still carry an rssi condition; this
    // build keeps them but cannot apply one, so it will not create another.
    strcpy(reply, "Err - rssi is not supported in this build");
    return false;
  }
  if (strcmp(key, "hops") == 0 || strcmp(key, "len") == 0 || strcmp(key, "snr") == 0 ||
      strcmp(key, "rssi") == 0) {
    const IvUnit unit = strcmp(key, "snr") == 0 ? IV_SNR_DB
                        : strcmp(key, "rssi") == 0 ? IV_DBM
                                                   : IV_UNSIGNED;
    Interval* iv = strcmp(key, "hops") == 0 ? &r->hops
                   : strcmp(key, "len") == 0 ? &r->len
                   : strcmp(key, "snr") == 0 ? &r->snr
                                             : &r->rssi;
    if (!parseInterval(val, *iv, unit)) {
      strcpy(reply, cliErrValue);
      return false;
    }
    return true;
  }
  if (strcmp(key, "path") == 0) {
    if (!parsePath(val, r) || r->path.count == 0) {
      strcpy(reply, cliErrValue);
      return false;
    }
    return true;
  }
  if (strcmp(key, "region") == 0) {
    char vals[80];
    if (!cliCopyCommand(vals, sizeof(vals), val)) { strcpy(reply, cliErrValue); return false; }
    char list[FILTER_REGION_LIST_LEN];
    list[0] = 0;
    char* vp = vals;
    char* t;
    while ((t = strsep(&vp, ",")) != NULL) {
      if (t[0] == 0) { strcpy(reply, cliErrName); return false; }
      const char* canon;
      if (strcmp(t, "unscoped") == 0 || strcmp(t, "*") == 0) {
        canon = "unscoped";   // keyword wins, even if a region were named "unscoped"
      } else {
        RegionEntry* reg = regions->findByNamePrefix(t);
        if (reg == NULL) { strcpy(reply, cliErrNotFound); return false; }
        canon = reg->name;
      }
      size_t used = strlen(list);
      if (used + strlen(canon) + 2 > sizeof(list)) { strcpy(reply, cliErrValue); return false; }
      if (used) list[used++] = ',';
      strcpy(&list[used], canon);
    }
    strcpy(r->regions, list);
    return true;
  }
  if (strcmp(key, "hsize") == 0) {
    char vals[12];
    if (!cliCopyCommand(vals, sizeof(vals), val)) { strcpy(reply, cliErrValue); return false; }
    uint8_t mask = 0;
    char* vp = vals;
    char* t;
    while ((t = strsep(&vp, ",")) != NULL) {
      long v;
      if (!parseIntRange(t, 1, 4, &v)) { strcpy(reply, cliErrRange); return false; }
      mask |= (1 << (v - 1));
    }
    r->hash_size_mask = mask;   // a repeated hsize= replaces the earlier list
    return true;
  }
  const uint8_t role = strcmp(key, "src") == 0 ? FILTER_EXT_SRC
                       : strcmp(key, "dst") == 0 ? FILTER_EXT_DST
                       : strcmp(key, "peer") == 0 ? FILTER_EXT_PEER : 0;
  if (role) {
    // the three share one list, so a rule takes one of them (repeating the
    // same key replaces its list)
    if ((r->ext & FILTER_EXT_PEER) && (r->ext & FILTER_EXT_PEER) != role) {
      strcpy(reply, cliErrValue);
      return false;
    }
    // decoded off to the side: a refused entry leaves the rule's list alone
    uint8_t list[FILTER_PEER_MAX][5];
    memset(list, 0, sizeof(list));
    uint8_t n = 0;
    for (const char* np = val;;) {
      const char* comma = strchr(np, ',');
      const size_t len = comma ? (size_t)(comma - np) : strlen(np);
      if (n >= FILTER_PEER_MAX || !parseHexHash(np, len, &list[n][1], 4, &list[n][0])) {
        strcpy(reply, n >= FILTER_PEER_MAX ? cliErrRange : cliErrValue);
        return false;
      }
      n++;
      if (comma == NULL) break;
      np = comma + 1;
    }
    memcpy(r->peer, list, sizeof(list));
    r->peer_n = n;
    r->ext = (uint8_t)((r->ext & ~FILTER_EXT_PEER) | role);
    return true;
  }
  if (strcmp(key, "srcname") == 0) {
    // stored folded, the way senderMatches() folds the name it compares with
    char name[3 * FILTER_SENDER_PATTERN_LEN];
    const size_t len = strlen(val);
    const size_t n = len < sizeof(name) ? SpamScorer::fold(val, len, name) : 0;
    if (n == 0 || n >= FILTER_SENDER_PATTERN_LEN) {
      strcpy(reply, cliErrValue);
      return false;
    }
    if (r->sender[0] && !(r->ext & FILTER_EXT_SRCNAME)) {
      strcpy(reply, cliErrValue);
      return false;
    }
    memset(r->sender, 0, sizeof(r->sender));
    memcpy(r->sender, name, n);
    r->ext |= FILTER_EXT_SRCNAME;
    return true;
  }
  if (strcmp(key, "sender") == 0 || strcmp(key, "text") == 0) {
    if (val[0] == 0) { strcpy(reply, cliErrValue); return false; }   // matches everything
    const bool is_sender = (strcmp(key, "sender") == 0);
    if (is_sender && (r->ext & FILTER_EXT_SRCNAME)) { strcpy(reply, cliErrValue); return false; }   // they share the rule's sender storage
    return setPattern(is_sender ? r->sender : r->text,
                      is_sender ? FILTER_SENDER_PATTERN_LEN : FILTER_TEXT_PATTERN_LEN,
                      val, reply);
  }
  if (strcmp(key, "case") == 0) {
    if (strcmp(val, "any") == 0) r->match_flags |= FILTER_MATCH_NOCASE;
    else if (strcmp(val, "exact") == 0) r->match_flags &= ~FILTER_MATCH_NOCASE;
    else { strcpy(reply, cliErrValue); return false; }
    return true;
  }
  if (strcmp(key, "action") == 0) {
    if (strcmp(val, "drop") == 0) r->action = FILTER_ACT_DROP;
    else if (strcmp(val, "forward") == 0) r->action = FILTER_ACT_FORWARD;
    else { strcpy(reply, cliErrValue); return false; }
    return true;
  }
  if (strcmp(key, "prob") == 0) {
    long v;
    if (!parseIntRange(val, 1, 100, &v)) {
      strcpy(reply, cliErrRange);
      return false;
    }
    r->prob = (uint8_t)v;
    return true;
  }
  if (strcmp(key, "throttle") == 0) {
    long v;
    if (!parseIntRange(val, 1, 65535, &v)) {
      strcpy(reply, cliErrRange);
      return false;
    }
    r->throttle = (uint16_t)v;
    return true;
  }
  strcpy(reply, cliErrNotFound);   // key is a raw command token
  return false;
}

// ---------------------------------------------------------------- forwarding pause CLI

static void cliForwardingPause(FilterRules& filter, CliCursor& args, char* reply) {
  static const char usage[] = "Err - usage: pause [on|off|add <public-key>|del <public-key>|get <index>]";
  const char* cmd = args.next();
  bool on = false;
  if (!cmd) {
    const uint32_t seconds = filter.forwardingPauseSeconds(millis());
    int n = snprintf(reply, CLI_REPLY_MAX, "pause %s; %lus left; keys %u/%u",
                     seconds ? "on" : "off", (unsigned long)seconds,
                     (unsigned)filter.forwardingKeyCount(), (unsigned)FILTER_FORWARDING_KEYS);
    if (filter.feedPartsHeld() > 0 && n > 0 && n < CLI_REPLY_MAX) {
      snprintf(reply + n, CLI_REPLY_MAX - n, "; held %u", (unsigned)filter.feedPartsHeld());
    }
    return;
  }
  if (cliOnOff(cmd, on)) {
    if (!args.noExtra(reply, usage)) return;
    if (!filter.setForwardingPaused(on, millis())) strcpy(reply, "Err - enable filter first");
    else snprintf(reply, CLI_REPLY_MAX, "OK - forwarding pause %s", on ? "on" : "off");
    return;
  }

  const char* value = args.next();
  if (!value || !args.noExtra(reply, usage)) {
    strcpy(reply, usage);
    return;
  }
  if (strcmp(cmd, "get") == 0) {
    long index;
    if (!parseIntRange(value, 0, filter.forwardingKeyCount() - 1, &index)) {
      strcpy(reply, cliErrNotFound);
      return;
    }
    mesh::Utils::toHex(reply, filter.forwardingKey(index), PUB_KEY_SIZE);
    return;
  }
  const bool adding = strcmp(cmd, "add") == 0;
  if (!adding && strcmp(cmd, "del") != 0) {
    strcpy(reply, usage);
    return;
  }
  uint8_t key[PUB_KEY_SIZE];
  const size_t size = strlen(value);
  if (size != 2 * sizeof(key) || !cliDecodeHex(value, size, key, sizeof(key))) {
    strcpy(reply, "Err - expected full public key");
    return;
  }
  if (adding ? filter.addForwardingKey(key) : filter.removeForwardingKey(key)) strcpy(reply, "OK");
  else strcpy(reply, adding ? "Err - invalid, duplicate or full" : cliErrNotFound);
}

// ---------------------------------------------------------------- spam CLI

static const char* const SPAM_MODE_NAMES[] = { "off", "shadow", "drop" };

// `filter spam`: the owner's own settings first. What the feed makes of them
// is added only where it differs.
static void cliSpamStatus(FilterRules& filter, char* reply) {
  uint8_t mode, threshold;
  filter.effectiveSpamPolicy(filter.uptimeMillis(millis()), mode, threshold);
  CliBuf buf(reply, CLI_REPLY_MAX);
  buf.add("spam %s; threshold %u; scored %lu; flagged %lu; dropped %lu",
          SPAM_MODE_NAMES[filter.getSpamMode()], (unsigned)filter.getSpamThreshold(),
          (unsigned long)filter.getSpamScored(), (unsigned long)filter.getSpamFlagged(),
          (unsigned long)filter.getSpamDrops());
  if (mode != filter.getSpamMode() || (mode && threshold != filter.getSpamThreshold())) {
    buf.add("; feed: %s at %u", SPAM_MODE_NAMES[mode], (unsigned)threshold);
  }
  if (mode == SPAM_MODE_OFF) return;
  const uint32_t rem = filter.spamWarmRemaining();
  if (rem > 0) buf.add("; warming up %luh", (unsigned long)((rem + 3599UL) / 3600UL));
  else buf.addStr("; warmed up");
  buf.add("; replies held %lu; lines %u; names %s", (unsigned long)filter.getSpamRepliesHeld(),
          (unsigned)filter.getSpamLines(), filter.spamNamesLoaded() ? "restored" : "learned");
}

static void cliSpamFeed(FilterRules& filter, CliCursor& args, char* reply) {
  char* arg = args.next();
  bool on = false;
  if (!arg) {
    uint8_t mode, threshold;
    filter.effectiveSpamPolicy(filter.uptimeMillis(millis()), mode, threshold);
    CliBuf buf(reply, CLI_REPLY_MAX);
    buf.add("spam feed %s; effective %s; threshold %u", filter.spamFeedEnabled() ? "on" : "off",
            SPAM_MODE_NAMES[mode], (unsigned)threshold);
    // Your own setting always wins, so say when the feed has nothing it may change.
    if (filter.spamModeChosen()) buf.addStr("; you set the mode, so the feed changes nothing");
    else if (filter.spamThresholdChosen()) buf.addStr("; you set the threshold, so the feed can't");
  } else if (cliOnOff(arg, on)) {
    if (!args.noExtra(reply, cliErrUsage)) return;
    filter.setSpamFeed(on);
    snprintf(reply, CLI_REPLY_MAX, "OK - spam feed %s", on ? "on" : "off");
  } else {
    strcpy(reply, cliErrUsage);
  }
}

static void cliSpam(FilterRules& filter, CliCursor& args, char* reply) {
  char* cmd = args.next();
  if (cmd == NULL) {
    cliSpamStatus(filter, reply);
  } else if (strcmp(cmd, "off") == 0 || strcmp(cmd, "shadow") == 0 || strcmp(cmd, "drop") == 0) {
    if (!args.noExtra(reply, cliErrUsage)) return;
    filter.setSpamMode(cmd[0] == 'd' ? SPAM_MODE_DROP : cmd[0] == 's' ? SPAM_MODE_SHADOW : SPAM_MODE_OFF);
    snprintf(reply, CLI_REPLY_MAX, "OK - spam %s", cmd);
  } else if (strcmp(cmd, "threshold") == 0) {
    long v;
    if (!parseIntRange(args.next(), 1, 100, &v)) {
      strcpy(reply, cliErrRange);
      return;
    }
    if (!args.noExtra(reply, cliErrUsage)) return;
    filter.setSpamThreshold((uint8_t)v);
    snprintf(reply, CLI_REPLY_MAX, "OK - spam threshold %ld", v);
  } else if (strcmp(cmd, "default") == 0) {
    if (!args.noExtra(reply, cliErrUsage)) return;
    filter.setSpamDefault();
    snprintf(reply, CLI_REPLY_MAX, "OK - spam %s; threshold %u; not set by you",
             SPAM_MODE_NAMES[filter.getSpamMode()], (unsigned)filter.getSpamThreshold());
  } else if (strcmp(cmd, "feed") == 0) {
    cliSpamFeed(filter, args, reply);
  } else if (strcmp(cmd, "last") == 0) {
    char* tok = args.next();
    const bool model_only = tok != NULL && strcmp(tok, "model") == 0;
    if (model_only) tok = args.next();
    long skip = 0;
    if (tok != NULL && !parseIntRange(tok, 0, SPAM_LAST_N - 1, &skip)) {
      strcpy(reply, cliErrRange);
      return;
    }
    if (!args.noExtra(reply, cliErrUsage)) return;
    filter.formatSpamLast(reply, CLI_REPLY_MAX, filter.uptimeSeconds(), (int)skip, model_only);
  } else if (strcmp(cmd, "reset") == 0) {
    if (!args.noExtra(reply, cliErrUsage)) return;
    filter.resetSpamCounters();
    strcpy(reply, "OK - spam counters reset");
  } else {
    strcpy(reply, cliErrUsage);
  }
}

// ---------------------------------------------------------------- CLI commands

static void cliStatus(FilterRules& filter, char* reply) {
  CliBuf buf(reply, CLI_REPLY_MAX);
  buf.add("%s; rules %d/%d; chans %d/%d; ratelimit advert %uh; cache %d",
          filter.isEnabled() ? "on" : "off", filter.getNumRules(), FILTER_MAX_RULES,
          filter.getNumChannels(), FILTER_MAX_CHANNELS, filter.getAdvertRatelimit(),
          filter.getAdvertCacheCount());
  buf.add("; limiter %lu; aborted %lu", (unsigned long)filter.getLimiterDrops(),
          (unsigned long)filter.getBudgetAborts());
  // Only when a saved rule has an rssi condition this build can't check, so the
  // reply is unchanged otherwise.
  if (int u = filter.unsupportedRuleCount()) buf.add("; %d unsupported", u);
}

// List channels from `start`. A full store does not fit the 160-byte reply, and
// `chan del` takes a NAME — so a channel that was cut off could neither be seen
// nor reliably removed. `filter chan list <start-idx>` walks the rest, and a
// truncated listing ends with `next=N` naming the first index not shown. Entries
// are only ever appended whole; the bare form keeps its old format whenever
// everything fits.
static void cliChanList(FilterRules& filter, int start, char* reply) {
  const int n = filter.getNumChannels();
  if (n == 0) {
    strcpy(reply, "no channels");
    return;
  }
  if (start >= n) {
    strcpy(reply, cliErrRange);
    return;
  }

  char entry[FILTER_CHAN_NAME_LEN + 16];   // "<idx>:<name>:<2 hex>", plus a leading space
  // pass 1: exactly the old listing, so a store that fits is unchanged
  CliBuf buf(reply, CLI_REPLY_MAX);
  int i = start;
  bool complete = true;
  for (; i < n; i++) {
    auto ch = filter.getChannel(i);
    snprintf(entry, sizeof(entry), "%s%d:%s:%02X", (i > start) ? " " : "", i, ch->name, ch->hash);
    if ((int)strlen(entry) >= buf.remain()) { complete = false; break; }
    buf.addStr(entry);
  }
  if (complete) return;

  // pass 2: re-list with room held back for the continuation marker
  CliBuf page(reply, CLI_REPLY_MAX);   // includes room held back for "; next=NN" + NUL
  i = start;
  for (; i < n; i++) {
    auto ch = filter.getChannel(i);
    snprintf(entry, sizeof(entry), "%s%d:%s:%02X", (i > start) ? " " : "", i, ch->name, ch->hash);
    if ((int)(strlen(entry) + 10) >= page.remain()) break;   // keep room for the marker
    page.addStr(entry);
  }
  page.add("; next=%d", i);   // resume here
}

static void cliChanAdd(FilterRules& filter, CliCursor& args, char* reply) {
  char* name = args.next();
  char* psk = args.next();
  if (name == NULL) { strcpy(reply, cliErrUsage); return; }
  if (!args.noExtra(reply, cliErrUsage)) return;
  if (strlen(name) >= FILTER_CHAN_NAME_LEN) { strcpy(reply, cliErrName); return; }
  if (name[0] == '#' && name[1] == 0) { strcpy(reply, cliErrName); return; }
  if (!validChannelName(name)) {
    strcpy(reply, cliErrName);
    return;
  }
  if (filter.findChannel(name) != NULL) { strcpy(reply, cliErrExists); return; }
  if (psk != NULL && psk[0]) {
    size_t hex_len = strlen(psk);
    if (hex_len != 32 && hex_len != 64) {
      strcpy(reply, cliErrPsk);
      return;
    }
  } else if (name[0] != '#') {
    strcpy(reply, cliErrPsk);
    return;
  }
  auto ch = filter.addChannel(name, psk);
  if (ch == NULL) { strcpy(reply, cliErrValue); return; }
  // Core tries at most four distinct keys per on-air tag (Mesh.cpp). Aliases of
  // one key are free, but a tag carrying more distinct keys than that has
  // channels that will silently never decrypt here — say so instead.
  int distinct = distinctKeysOnHash(filter, ch->hash);
  snprintf(reply, CLI_REPLY_MAX, "OK - chan %s h=%02X%s%s", ch->name, ch->hash,
           psk == NULL ? " (derived)" : "",
           distinct > 1 ? " (multiple keys on this hash; core tries 4)" : "");
}

static void cliChanDel(FilterRules& filter, CliCursor& args, char* reply) {
  char* name = args.next();
  if (name == NULL) { strcpy(reply, cliErrUsage); return; }
  if (!args.noExtra(reply, cliErrUsage)) return;
  int idx = filter.indexOfChannel(name);
  if (idx < 0) { strcpy(reply, cliErrNotFound); return; }
  filter.delChannel(idx);
  snprintf(reply, CLI_REPLY_MAX, "OK - chan %s deleted", name);
}

// Undo a refused rule command's auto-provisioned `chan=` channels. A stored
// '#' key is not inert: it makes the repeater a decryption candidate for that
// channel, so it must not outlive a failed command. Auto-provisioned names are
// appended, so dropping the tail is safe.
static void rollbackChannels(FilterRules& filter, int chans_before) {
  for (int i = filter.getNumChannels(); i > chans_before; i--) filter.delChannel(i - 1);
}

// Parse and validate the remaining key=value conditions into `r`. A refused
// command drops the channels its earlier chan= values auto-provisioned.
static bool parseRule(FilterRules& filter, FilterRule* r, RegionMap* regions, CliCursor& args,
                      char* reply) {
  const int chans_before = filter.getNumChannels();
  char* tok;
  while ((tok = args.next()) != NULL) {
    char* eq = strchr(tok, '=');
    if (eq == NULL) {
      strcpy(reply, cliErrValue);
      rollbackChannels(filter, chans_before);
      return false;
    }
    *eq = 0;
    if (!addRuleParam(filter, r, regions, tok, eq + 1, reply)) {
      rollbackChannels(filter, chans_before);
      return false;
    }
  }
  const uint16_t type_all = ruleTypeMask(r);
  const bool has_content = contentPredicates(r) != FILTER_CONTENT_NONE;
  // sender=/text=/chan= can only ever be decided on decrypted group traffic;
  // a rule narrowed to other payload types would sit deferred forever and
  // never match (the packet-level phase skips content rules). Fire only when
  // the user explicitly named types: an unset type= stays a wildcard.
  if (has_content && type_all != 0 &&
      !(type_all & (FILTER_TYPE_GRP_TXT | FILTER_TYPE_GRP_DATA))) {
    strcpy(reply, cliErrValue);
    rollbackChannels(filter, chans_before);
    return false;
  }
  // A node list reads the addresses of FILTER_TYPE_SRC_MASK packets, so it can
  // never match beside a group-only condition or a type list naming none of them.
  if ((r->ext & FILTER_EXT_PEER) &&
      (has_content || (r->chan_flags & FILTER_CHANFLG_HASH_SET) ||
       (type_all != 0 && !(type_all & FILTER_TYPE_SRC_MASK)))) {
    strcpy(reply, cliErrValue);
    rollbackChannels(filter, chans_before);
    return false;
  }
  // case=any matches the patterns against a lowered copy of the message: it
  // needs a pattern, and a capital in one could never match
  if (r->match_flags & FILTER_MATCH_NOCASE) {
    const char* why = NULL;
    // srcname= is an exact name, not a pattern: lowercase is no capital A-Z at all
    bool sender_lowercase = true;
    if (r->ext & FILTER_EXT_SRCNAME) {
      for (const char* c = r->sender; *c; c++) if (*c >= 'A' && *c <= 'Z') sender_lowercase = false;
    } else {
      sender_lowercase = patternLowercase(r->sender);
    }
    if (!r->sender[0] && !r->text[0]) why = "Err - value: case=any needs sender= or text=";
    else if (!sender_lowercase || !patternLowercase(r->text))
      why = "Err - value: case=any patterns must be lowercase";
    if (why) {
      strcpy(reply, why);
      rollbackChannels(filter, chans_before);
      return false;
    }
  }
  return true;
}

// Append and parse a new rule; a refused parse removes the half-added tail.
static bool parseNewRule(FilterRules& filter, RegionMap* regions, CliCursor& args, char* reply,
                         int& idx) {
  FilterRule* r = filter.addRule();
  if (r == NULL) { strcpy(reply, cliErrFull); return false; }
  idx = filter.getNumRules() - 1;
  if (!parseRule(filter, r, regions, args, reply)) {
    filter.delRule(idx);
    return false;
  }
  return true;
}

static void cliAdd(FilterRules& filter, RegionMap* regions, CliCursor& args, char* reply) {
  int idx;
  if (!parseNewRule(filter, regions, args, reply, idx)) return;
  snprintf(reply, CLI_REPLY_MAX, "OK - rule %d added", idx);
}

// Room held back on a `filter list` page so a trailing "\n..." continuation
// line always fits: 3 dots + newline + NUL.
#define FILTER_LIST_MARKER 5

// Worst-case single predicate field: the `chan=` name list (up to
// FILTER_MAX_CHANNELS names, separators and quotes). Every field is rendered
// whole into a local buffer before it is appended, so a `filter list` line cut
// for space never shows a partial value.
#define FILTER_PRED_FIELD_MAX (FILTER_MAX_CHANNELS * FILTER_CHAN_NAME_LEN + 16)

// Append an already-rendered predicate field only when it fits with its NUL;
// returns false (leaving the builder untouched) when it does not.
static bool addField(CliBuf& buf, const char* field) {
  int n = (int)strlen(field);
  if (n + 1 > buf.remain()) return false;
  buf.addStr(field);
  return true;
}

// Close a rule body cut at a field boundary: two dots, deliberately distinct
// from the three-dot end-of-page marker. Returns false for the caller to relay.
static bool abbreviateRuleBody(CliBuf& buf) {
  buf.addStr("..");
  return false;
}

// Append a formatted piece to a field buffer that is being built up: the
// snprintf return value is the length it *would* have written, so a truncated
// write must be caught here — the caller would otherwise compute a negative
// room and write past the buffer.
static bool appendField(char* field, size_t cap, int* used, const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(field + *used, cap - (size_t)*used, fmt, ap);
  va_end(ap);
  if (n < 0 || (size_t)(*used + n) >= cap) return false;
  *used += n;
  return true;
}

// "[disabled ]<drop|forward> <predicates>" — one rule in `filter add` syntax,
// the readable form shared by `filter get` and `filter list`. Appends to the
// builder and returns true when the whole body fit. Otherwise it stops at the
// first predicate field that would not fit, appends ".." at that field
// boundary, and returns false.
static bool formatRuleBody(FilterRules& filter, const FilterRule* r, CliBuf& buf) {
  // State and action first: enabled is the default and stays silent, and an
  // abbreviated line must still say what the rule does.
  buf.add("%s%s", r->enabled ? "" : "disabled ",
          r->action == FILTER_ACT_DROP ? "drop" : "forward");
  // Straight after the action, so a long rule cut short still says it is not applied.
  if (r->rssi.flags && !filter.canMatchRssi()) buf.add(" unsupported");

  char field[FILTER_PRED_FIELD_MAX];

  const uint16_t type_all = ruleTypeMask(r);
  if (type_all) {
    int n = 0;
    if (!appendField(field, sizeof(field), &n, " type=")) return abbreviateRuleBody(buf);
    const char* sep = "";
    for (unsigned i = 0; i < FILTER_TYPE_NAME_COUNT; i++) {
      if (type_all & (1 << FILTER_TYPE_NAMES[i].type)) {
        if (!appendField(field, sizeof(field), &n, "%s%s", sep, FILTER_TYPE_NAMES[i].name)) {
          return abbreviateRuleBody(buf);
        }
        sep = ",";
      }
    }
    if (!addField(buf, field)) return abbreviateRuleBody(buf);
  }
  if (r->route_mask) {
    snprintf(field, sizeof(field), " route=%s", (r->route_mask & FILTER_ROUTE_FLOOD) ? "flood" : "direct");
    if (!addField(buf, field)) return abbreviateRuleBody(buf);
  }
  char ivs[24];
  if (r->hops.flags) {
    formatInterval(r->hops, ivs, sizeof(ivs), IV_UNSIGNED);
    snprintf(field, sizeof(field), " hops=%s", ivs);
    if (!addField(buf, field)) return abbreviateRuleBody(buf);
  }
  if (r->len.flags) {
    formatInterval(r->len, ivs, sizeof(ivs), IV_UNSIGNED);
    snprintf(field, sizeof(field), " len=%s", ivs);
    if (!addField(buf, field)) return abbreviateRuleBody(buf);
  }
  if (r->snr.flags) {
    formatInterval(r->snr, ivs, sizeof(ivs), IV_SNR_DB);
    snprintf(field, sizeof(field), " snr=%s", ivs);
    if (!addField(buf, field)) return abbreviateRuleBody(buf);
  }
  if (r->path.count) {
    int n = 0;
    if (!appendField(field, sizeof(field), &n, " path=%s", (r->path.pos & FILTER_PATH_FIRST) ? "^" : "")) {
      return abbreviateRuleBody(buf);
    }
    for (int e = 0; e < r->path.count; e++) {
      if (!appendField(field, sizeof(field), &n, "%s", e ? ">" : "")) return abbreviateRuleBody(buf);
      for (int b = 0; b < r->path.len[e]; b++) {
        if (!appendField(field, sizeof(field), &n, "%02X", r->path.bytes[e][b])) {
          return abbreviateRuleBody(buf);
        }
      }
    }
    if (!appendField(field, sizeof(field), &n, "%s", (r->path.pos & FILTER_PATH_LAST) ? "$" : "")) {
      return abbreviateRuleBody(buf);
    }
    if (!addField(buf, field)) return abbreviateRuleBody(buf);
  }
  if (r->hash_size_mask) {
    int n = 0;
    if (!appendField(field, sizeof(field), &n, " hsize=")) return abbreviateRuleBody(buf);
    const char* sep = "";
    for (int s = 1; s <= 4; s++) {
      if (r->hash_size_mask & (1 << (s - 1))) {
        if (!appendField(field, sizeof(field), &n, "%s%d", sep, s)) return abbreviateRuleBody(buf);
        sep = ",";
      }
    }
    if (!addField(buf, field)) return abbreviateRuleBody(buf);
  }
  if (r->chan_flags & FILTER_CHANFLG_MASK_SET) {
    // quote the whole value when a referenced name contains a space: nextToken
    // keeps it one token and the comma list still splits the names apart.
    // Names can no longer contain a comma, so the list stays unambiguous.
    bool quote = false;
    for (int c = 0; c < filter.getNumChannels(); c++) {
      if ((r->chan_mask & (1u << c)) && strchr(filter.getChannel(c)->name, ' ')) quote = true;
    }
    int n = 0;
    if (!appendField(field, sizeof(field), &n, " chan=%s", quote ? "\"" : "")) {
      return abbreviateRuleBody(buf);
    }
    const char* sep = "";
    for (int c = 0; c < filter.getNumChannels(); c++) {
      if (r->chan_mask & (1u << c)) {
        if (!appendField(field, sizeof(field), &n, "%s%s", sep, filter.getChannel(c)->name)) {
          return abbreviateRuleBody(buf);
        }
        sep = ",";
      }
    }
    if (!appendField(field, sizeof(field), &n, "%s", quote ? "\"" : "")) return abbreviateRuleBody(buf);
    if (!addField(buf, field)) return abbreviateRuleBody(buf);
  }
  if (r->chan_flags & FILTER_CHANFLG_HASH_SET) {
    snprintf(field, sizeof(field), " chanhash=%02X", r->chan_hash);
    if (!addField(buf, field)) return abbreviateRuleBody(buf);
  }
  if (r->ext & FILTER_EXT_PEER) {
    static const char* const PEER_KEY[] = { "src", "dst", "peer" };
    int n = 0;   // at most 6 + FILTER_PEER_MAX * 9 chars: always fits `field`
    appendField(field, sizeof(field), &n, " %s=", PEER_KEY[(r->ext & FILTER_EXT_PEER) - 1]);
    for (uint8_t i = 0; i < r->peer_n; i++) {
      if (i) appendField(field, sizeof(field), &n, ",");
      for (uint8_t b = 0; b < r->peer[i][0]; b++) appendField(field, sizeof(field), &n, "%02X", r->peer[i][1 + b]);
    }
    if (!addField(buf, field)) return abbreviateRuleBody(buf);
  }
  if (r->rssi.flags) {
    formatInterval(r->rssi, ivs, sizeof(ivs), IV_DBM);
    snprintf(field, sizeof(field), " rssi=%s", ivs);
    if (!addField(buf, field)) return abbreviateRuleBody(buf);
  }
  if (r->regions[0]) {
    snprintf(field, sizeof(field), " region=%s", r->regions);
    if (!addField(buf, field)) return abbreviateRuleBody(buf);
  }
  if (r->sender[0]) {
    snprintf(field, sizeof(field), strchr(r->sender, ' ') ? " %s=\"%s\"" : " %s=%s",
             (r->ext & FILTER_EXT_SRCNAME) ? "srcname" : "sender", r->sender);
    if (!addField(buf, field)) return abbreviateRuleBody(buf);
  }
  if (r->text[0]) {
    if (strchr(r->text, ' ')) snprintf(field, sizeof(field), " text=\"%s\"", r->text);
    else snprintf(field, sizeof(field), " text=%s", r->text);
    if (!addField(buf, field)) return abbreviateRuleBody(buf);
  }
  if ((r->match_flags & FILTER_MATCH_NOCASE) && !addField(buf, " case=any")) return abbreviateRuleBody(buf);
  if (r->prob) {
    snprintf(field, sizeof(field), " prob=%u", r->prob);
    if (!addField(buf, field)) return abbreviateRuleBody(buf);
  }
  if (r->throttle) {
    snprintf(field, sizeof(field), " throttle=%u", r->throttle);
    if (!addField(buf, field)) return abbreviateRuleBody(buf);
  }
  return true;
}

// The per-rule counter tail (`filter get` only), appended after the body.
static void formatRuleStats(const FilterRule* r, CliBuf& buf) {
  buf.add("hits=%lu", (unsigned long)r->hits);
  if (r->throttle) buf.add(" pass=%lu", (unsigned long)r->throttle_pass);
  buf.add(" air=%lus", (unsigned long)(r->air_ms / 1000));
}

// One `filter list` line: "<idx>: " + the rule body, bounded so the whole line
// fits `entry_sz` (NUL included). Returns formatRuleBody()'s result (false =
// the body was cut at a field boundary with "..").
static bool formatListEntry(FilterRules& filter, int idx, char* entry, size_t entry_sz) {
  int pfx = snprintf(entry, entry_sz, "%d: ", idx);
  CliBuf buf(entry + pfx, entry_sz - (size_t)pfx);
  return formatRuleBody(filter, filter.getRule(idx), buf);
}

// List rules from `start`, one "<idx>: <body>" line each. A page that runs out
// of room ends with a standalone "..." line: run `filter list <last-index + 1>`
// to continue. A single rule too large for a page is shown abbreviated at a
// field boundary with "..", never a partial value, so the walk always advances.
static void cliList(FilterRules& filter, int start, char* reply) {
  const int n = filter.getNumRules();
  if (n == 0) { strcpy(reply, "no rules"); return; }
  if (start >= n) {
    strcpy(reply, cliErrRange);
    return;
  }

  char entry[CLI_REPLY_MAX];
  CliBuf buf(reply, CLI_REPLY_MAX);
  int i = start;
  for (; i < n; i++) {
    int sep = (i > start) ? 1 : 0;
    // every entry must leave the marker line's room intact, so a cut-off page
    // can always name where to resume
    int cap = buf.remain() - sep - FILTER_LIST_MARKER;   // chars this entry may use
    if (cap < 8) break;                            // not enough left for a line: cut here
    bool whole = formatListEntry(filter, i, entry, (size_t)cap + 1);   // cap chars + NUL
    if (!whole && i != start) break;   // needs a full line, and the page is not empty
    buf.add("%s%s", sep ? "\n" : "", entry);
    if (!whole) { i++; break; }   // an oversized first rule: show the ".." cut, then stop
  }
  if (i < n) buf.add("\n...");
}

static void cliGet(FilterRules& filter, int idx, char* reply) {
  if (idx < 0 || idx >= filter.getNumRules()) { strcpy(reply, cliErrNotFound); return; }
  auto r = filter.getRule(idx);
  CliBuf buf(reply, CLI_REPLY_MAX);
  formatRuleBody(filter, r, buf);
  if (buf.remain() > 0) {
    buf.addStr(" ");
    formatRuleStats(r, buf);
  }
}

static void cliStats(FilterRules& filter, char* reply) {
  CliBuf buf(reply, CLI_REPLY_MAX);
  // globals first, per-rule hits last: if the reply truncates, hits detail
  // (recoverable via `get N`) is sacrificed before the summary counters
  buf.add("lim:%lu abort:%lu air:%lus:%u%%; hits:",
          (unsigned long)filter.getLimiterDrops(), (unsigned long)filter.getBudgetAborts(),
          (unsigned long)(filter.getAirSavedMs() / 1000), filter.getAirSavedPercent());
  for (int i = 0; i < filter.getNumRules(); i++) {
    buf.add(" %d:%lu", i, (unsigned long)filter.getRule(i)->hits);
  }
}

// Parse a decimal rule index in 0..max_idx. A token with non-digits is
// Err - value; a decimal number outside the range returns `past_reply`.
static bool cliRuleIdxMax(char* arg, int max_idx, int& idx, const char* past_reply, char* reply) {
  long v;
  if (!allDigits(arg)) { strcpy(reply, cliErrValue); return false; }
  if (!parseIntRange(arg, 0, max_idx, &v)) { strcpy(reply, past_reply); return false; }
  idx = (int)v;
  return true;
}

static bool cliRuleIdx(FilterRules& filter, char* arg, int& idx, char* reply) {
  return cliRuleIdxMax(arg, filter.getNumRules() - 1, idx, cliErrNotFound, reply);
}

static void cliInsert(FilterRules& filter, RegionMap* regions, CliCursor& args, char* reply) {
  int idx;
  if (!cliRuleIdxMax(args.next(), filter.getNumRules(), idx, cliErrRange, reply)) return;
  int at;
  if (!parseNewRule(filter, regions, args, reply, at)) return;
  filter.moveRule(at, idx);   // append then move: existing rules keep their state
  snprintf(reply, CLI_REPLY_MAX, "OK - rule %d inserted", idx);
}

static void cliReplace(FilterRules& filter, RegionMap* regions, CliCursor& args, char* reply) {
  int idx;
  if (!cliRuleIdx(filter, args.next(), idx, reply)) return;
  FilterRule candidate;
  initRule(candidate);
  if (!parseRule(filter, &candidate, regions, args, reply)) return;
  *filter.getRule(idx) = candidate;
  filter.markDirty();
  snprintf(reply, CLI_REPLY_MAX, "OK - rule %d replaced", idx);
}

void filterCLI(FilterRules& filter, const char* command, char* reply, RegionMap* regions) {
  // An oversized command is refused whole rather than acted on as a prefix, and
  // unbalanced quotes are an error rather than a silent misparse. Both are
  // checked before anything is touched.
  char scratch[MAX_PACKET_PAYLOAD + 1];
  if (!cliPrepare(command, scratch, sizeof(scratch), reply)) return;
  CliCursor args(scratch);
  char* cmd = args.next();
  bool on = false;

  if (cmd == NULL) {
    cliStatus(filter, reply);
  } else if (cliOnOff(cmd, on)) {
    if (!args.noExtra(reply, cliErrUsage)) return;
    filter.setEnabled(on);
    snprintf(reply, CLI_REPLY_MAX, "OK - filter %s", on ? "on" : "off");
  } else if (strcmp(cmd, "chan") == 0) {
    char* sub = args.next();
    if (sub == NULL || strcmp(sub, "list") == 0) {
      char* tok = args.next();
      int start = 0;
      if (tok != NULL) {
        long v;
        if (!parseIntRange(tok, 0, FILTER_MAX_CHANNELS - 1, &v)) {
          strcpy(reply, cliErrRange);
          return;
        }
        start = (int)v;
      }
      if (!args.noExtra(reply, cliErrUsage)) return;
      cliChanList(filter, start, reply);
    } else if (strcmp(sub, "add") == 0) {
      cliChanAdd(filter, args, reply);
    } else if (strcmp(sub, "del") == 0) {
      cliChanDel(filter, args, reply);
    } else {
      strcpy(reply, cliErrUsage);
    }
  } else if (strcmp(cmd, "add") == 0) {
    cliAdd(filter, regions, args, reply);
  } else if (strcmp(cmd, "insert") == 0) {
    cliInsert(filter, regions, args, reply);
  } else if (strcmp(cmd, "replace") == 0) {
    cliReplace(filter, regions, args, reply);
  } else if (strcmp(cmd, "list") == 0) {
    char* tok = args.next();
    int start = 0;
    if (tok != NULL) {
      long v;
      if (!parseIntRange(tok, 0, FILTER_MAX_RULES - 1, &v)) {
        strcpy(reply, cliErrUsage);
        return;
      }
      start = (int)v;
    }
    if (!args.noExtra(reply, cliErrUsage)) return;
    cliList(filter, start, reply);
  } else if (strcmp(cmd, "get") == 0) {
    int idx;
    if (cliRuleIdx(filter, args.next(), idx, reply)) {
      if (!args.noExtra(reply, cliErrUsage)) return;
      cliGet(filter, idx, reply);
    }
  } else if (strcmp(cmd, "enable") == 0 || strcmp(cmd, "disable") == 0) {
    const bool enable = (strcmp(cmd, "enable") == 0);
    char* tok = args.next();
    if (tok != NULL && strcmp(tok, "all") == 0) {
      // Enable every rule and the rules switch. Disabling all rules is just
      // `filter off`, which keeps each rule's own flag for the next `on`.
      if (!enable) { strcpy(reply, cliErrUsage); return; }
      if (!args.noExtra(reply, cliErrUsage)) return;
      for (int i = 0; i < filter.getNumRules(); i++) {
        filter.getRule(i)->enabled = true;
      }
      filter.setEnabled(true);
      filter.markDirty();
      strcpy(reply, "OK - all rules enabled");
    } else {
      int idx;
      if (cliRuleIdx(filter, tok, idx, reply)) {
        if (!args.noExtra(reply, cliErrUsage)) return;
        filter.getRule(idx)->enabled = enable;
        filter.markDirty();
        snprintf(reply, CLI_REPLY_MAX, "OK - rule %d %s", idx, enable ? "enabled" : "disabled");
      }
    }
  } else if (strcmp(cmd, "move") == 0) {
    int from, to;
    if (cliRuleIdx(filter, args.next(), from, reply) &&
        cliRuleIdx(filter, args.next(), to, reply)) {
      if (!args.noExtra(reply, cliErrUsage)) return;
      if (from == to) {
        strcpy(reply, cliErrValue);   // no-op move is rejected
      } else {
        filter.moveRule(from, to);
        snprintf(reply, CLI_REPLY_MAX, "OK - rule %d moved to %d", from, to);
      }
    }
  } else if (strcmp(cmd, "del") == 0) {
    int idx;
    if (cliRuleIdx(filter, args.next(), idx, reply)) {
      if (!args.noExtra(reply, cliErrUsage)) return;
      filter.delRule(idx);
      snprintf(reply, CLI_REPLY_MAX, "OK - rule %d deleted", idx);
    }
  } else if (strcmp(cmd, "clear") == 0) {
    if (!args.noExtra(reply, cliErrUsage)) return;
    filter.clearRules();
    strcpy(reply, "OK - rules cleared (chans kept)");
  } else if (strcmp(cmd, "ratelimit") == 0) {
    char* sub = args.next();
    if (sub == NULL) {
      snprintf(reply, CLI_REPLY_MAX, "ratelimit advert %uh; cache %d", filter.getAdvertRatelimit(),
              filter.getAdvertCacheCount());
    } else if (strcmp(sub, "advert") == 0) {
      long v;
      if (!parseIntRange(args.next(), 0, FILTER_ADVERT_HOURS_MAX, &v)) {
        strcpy(reply, cliErrRange);
      } else if (!args.noExtra(reply, cliErrUsage)) {
        return;
      } else {
        filter.setAdvertRatelimit((uint16_t)v);
        snprintf(reply, CLI_REPLY_MAX, "OK - advert ratelimit %ldh", v);
      }
    } else if (strcmp(sub, "clear") == 0) {
      if (!args.noExtra(reply, cliErrUsage)) return;
      filter.clearAdvertCache();
      strcpy(reply, "OK - advert cache cleared");
    } else {
      strcpy(reply, cliErrUsage);
    }
  } else if (strcmp(cmd, "stats") == 0) {
    char* sub = args.next();
    if (sub == NULL) {
      cliStats(filter, reply);
    } else if (strcmp(sub, "reset") == 0) {
      if (!args.noExtra(reply, cliErrUsage)) return;
      // counters only: the advert history and every rule's rate budget survive,
      // so a stats reset can never hand a throttled rule a free pass
      filter.resetStats();
      strcpy(reply, "OK - filter stats reset");
    } else {
      strcpy(reply, cliErrUsage);
    }
  } else if (strcmp(cmd, "pause") == 0) {
    cliForwardingPause(filter, args, reply);
  } else if (strcmp(cmd, "spam") == 0) {
    cliSpam(filter, args, reply);
  } else if (strcmp(cmd, "flow") == 0) {
    filter.flowGuard().command(args.rest(), reply, filter.uptimeSeconds());
  } else {
    strcpy(reply, cliErrUsage);
  }
}