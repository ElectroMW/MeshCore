// SpamScorer.h: behaviour-based flood scoring for decrypted group text.
//
// A tiny fixed-size model ("System One": one forward pass, typed output, no
// generation) scores each decrypted Public/#hashtag message 0..100 for how
// much it looks like flooding: identity rotation, bursts through one first-hop
// repeater, near-identical text repeated. It never judges what a message says,
// only how it is being sent.
//
// State has a fixed size: an event ring of recent messages (11 B each) and a
// two-generation Bloom filter of sender-name hashes (SPAM_BLOOM_K bits per
// name, double hashed from one 32-bit hash). It lives on the heap and is only
// allocated while the scorer is in use, so a node with the scorer off spends a
// few dozen bytes on it. If the allocation fails the scorer fails open: it
// scores 0 and drops nothing. The built-in weights are read from flash.
// Feature extraction is bit-exact with ml/spamref.py, which generated the
// training features, so the model sees on-air exactly what it was trained on.
//
// The repeater can only score what it can decrypt: Public, and #hashtag
// channels in the filter's channel store. Private channels and DMs pass
// through unscored.
#ifndef _SPAM_SCORER_H
#define _SPAM_SCORER_H

#include <stdint.h>
#include <stddef.h>
#include "BloomRing.h"

#ifndef SPAM_RING
  #define SPAM_RING 512              // event ring entries, 11 B each
#endif
#ifndef SPAM_BLOOM_BITS
  #define SPAM_BLOOM_BITS 32768      // per generation; two generations
#endif
#define SPAM_BLOOM_K       3
#define SPAM_LEARN_BURST   1         // once another new name came via a hub this hour, new names there are not learned
#define SPAM_TICK_S        4         // ring time unit: u16 ticks wrap every ~72 h
#define SPAM_WORD_MIN      3         // letters in a word for the word-set fingerprint
#define SPAM_WORDS_MIN     4         // words before the word-set fingerprint is used
#define SPAM_FLAGGED_MAX   16        // recently flagged senders whose replies are held
#define SPAM_CONV_MAX      128       // convicted lines remembered (32-bit word-set fingerprint + expiry)
#define SPAM_CONV_S        (7UL * 86400UL)
#define SPAM_CONV_FLOOD    10        // one sender's copies of a line in the body window that convict it...
#define SPAM_CONV_FLOOD_NAMES 2      // ...once this many names posted it: the flooder and one more
#define SPAM_CONV_NAMES    3         // distinct names posting a line in the window that convict it...
#define SPAM_CONV_NEW      3         // ...when this many of those names posted it as new names, and they are
                                     // most of the names: a line regulars share is no campaign
#define SPAM_LEARN_LINES   3         // a new name in a burst is learned after all once it sent this many different lines...
#define SPAM_LEARN_SPAN_S  600       // ...over at least this long: visitors chat, throwaway names do not stay...
#define SPAM_LEARN_RATE    6         // ...and with fewer than this many messages in the hour: a person, not a sender in bursts
#define SPAM_SELF_BURST    2         // the flood rule needs this many messages from the name in SPAM_W_HUB_S: a burst, not a schedule
#define SPAM_LEARN_HOUR    16        // new names learned in an hour, all hubs and channels together (twice that for names that stay)
#define SPAM_CONV_SPREAD_S 300       // either way, only once its copies in the window span this long
#define SPAM_CONV_FLOOR    100       // a convicted line scores at least this: spam on sight, from any name
#define SPAM_LINE_NAMES_CAP 8        // distinct other names counted per line
#define SPAM_FAST_S        20        // a name resending its own sentence within this is a fast resend
#define SPAM_FAST_W_S      3600      // fast resends by one name are counted over this window, across lines
#define SPAM_FAST_FLOOR    5         // fast resends in the hour that make a repeat of the same line spam on sight
#define SPAM_SELF_FLOOR    10        // one name's copies of a line in the body window that make the next spam on sight
#define SPAM_RATE_FLOOR    15        // one name's messages in SPAM_W_HUB_S that make the next spam on sight...
#ifndef SPAM_RATE_SCORE
  #define SPAM_RATE_SCORE  50        // ...when the model scores it this or more
#endif
#define SPAM_DENSE_REP     4         // copies of its own line past which a known name in a burst is the model's to judge
#define SPAM_FOLD_MAX      192       // text bytes folded for look-alikes; longer text (never on air) is used as it came
#define SPAM_NEAR_BITS     2         // word-map bits two sentences may differ in and still be near copies
#define SPAM_RAND_MIN      8         // length of a random-looking name
#define SPAM_RAND_MAX      12
#define SPAM_HUB_RAND_FLOOR 2        // new random-looking names via one hub in the hour: this one is spam on sight
// One line, for the rules below: a near copy of a sentence (mentions of people who
// have not just posted are stripped first), or the same letter skeleton.
#define SPAM_SKEL_MIN      8         // skeleton letters before the skeleton identifies a line
#define SPAM_LINE_POSTERS  8         // most recent other names posting a line that are told apart
#define SPAM_CAMP_NEW      4         // new names posting one line within the hour, and more of them than
                                     // established names: the next new name with it is spam on sight
#define SPAM_CAMP_REP      3         // other names that each posted a line twice or more...
#define SPAM_CAMP_RATE     6         // ...with this many copies from other names in SPAM_W_HUB_S: a name
                                     // posting it again is spam on sight (borrowed or aged names)
#define SPAM_VOUCH_BITS    6         // word-map bits of a line long enough to tell a relay of it from chance
#define SPAM_VOUCH_ECHO    3         // established names each relaying a line once vouch for its first poster...
#define SPAM_VOUCH_S       SPAM_W_BODY_S   // ...for this long: while the relays are still in the window...
#define SPAM_VOUCH_MSGS    24        // ...and this many messages the model or a repeat rule would hold
#define SPAM_VOUCH_MAX     4         // first posters vouched for at once
#define SPAM_VISIT_S       120       // a new name back after this long with another line of its own is a visitor
#define SPAM_CROWD_MIN     5         // visitors' messages via a hub in the hour before a first-time name there passes...
#define SPAM_CROWD_SHARE   5         // ...when they are one in this many of the new names' messages there
#define SPAM_PASS_SCORE    25        // the most a message scores that the model alone may not hold
#define SPAM_WEEK_W        1024      // line-week sketch: 2 rows of 4-bit counters (1 KB)
#define SPAM_WEEK_HALF_S   302400UL  // every counter is halved every 3.5 days, so a line fades over about a week
// Slow repeats: one name posting one sentence (same words, same digits) again
// and again over days, the link or notice an advert account keeps coming back
// with. Counted like the line-week count, per name and line; a second sketch
// counts everything the name sent, so a line is held against a name only when
// it is a good part of all that name says. RAM only, 1.5 KB.
#define SPAM_OWN_W         1024      // per name and line: 2 rows of 4-bit counters (1 KB)
#define SPAM_SENT_W        256       // per name, every message: 2 rows of 8-bit counters (512 B)
#define SPAM_SLOW_REP      5         // copies by this name in about a week that make the next one a slow repeat...
#define SPAM_SLOW_SHARE    8         // ...when the line is one in this many, or more, of the name's messages...
#ifndef SPAM_SLOW_SCORE
  #define SPAM_SLOW_SCORE  50        // ...and the model scores it this or more
#endif
#ifndef SPAM_RAND_SCORE
  #define SPAM_RAND_SCORE  50        // a lone new generated-looking name is spam on sight when the model scores it this or more
#endif
#ifndef SPAM_SLOW_DENSE
  #define SPAM_SLOW_DENSE  5         // ...and it sent fewer copies than this in the body window: more is a schedule (a bot's banner) or a flood, which other rules judge
#endif
#define SPAM_RAND_ODD      2         // odd signs that make a lone name generated-looking, whatever its class changes
#define SPAM_CONV_VERSION  2         // 2: copies seen since conviction ride in the top byte of "seconds left"
#define SPAM_CONV_BYTES    (2 + SPAM_CONV_MAX * 8)   // version, 0, then {fp u32, seconds left u24, hits u8}
#define SPAM_FLAGGED_S     1800      // how long a flagged sender's replies are held
#define SPAM_BLOOM_ROTATE_S (7UL * 86400UL)
#define SPAM_W_HUB_S       600
#define SPAM_W_HOUR_S      3600
#define SPAM_W_BODY_S      (6UL * 3600UL)
#define SPAM_GAP_CAP_S     3600
#define SPAM_NAMES_CAP     32
#define SPAM_NUM_FEATURES  30

// Name memory across reboots. The model leans on "never seen this sender name"
// (the rotating-name campaigns), so an empty memory after a reboot makes every
// regular look new. The filter saves the Bloom filter (SPAM_NAMES_BYTES) to
// flash and restores it at boot; with nothing restored, the scorer still
// scores and flags but does not drop for SPAM_WARMUP_S. A memory saved before
// its warm-up ended says how many minutes were left, and a node restoring it
// warms up for that long: a memory an hour old is not a warm one.
#define SPAM_NAMES_HDR     6         // version, current generation, u24 s until rotation, u8 warm-up minutes left
#define SPAM_NAMES_VERSION 2         // 2: 32-bit name hash, K bits per name
#define SPAM_NAMES_BYTES   (2 * SPAM_BLOOM_BITS / 8)
#ifndef SPAM_WARMUP_S
  #define SPAM_WARMUP_S    3600UL
#endif

#define SPAM_MODE_OFF      0
#define SPAM_MODE_SHADOW   1   // score and count, never drop
#define SPAM_MODE_DROP     2

// Mode a node starts in when no saved spam config exists. A build can set
// -D SPAM_DEFAULT_MODE=1 to ship in shadow mode; a saved config always wins.
#ifndef SPAM_DEFAULT_MODE
  #define SPAM_DEFAULT_MODE SPAM_MODE_OFF
#endif

// Update package for a model sent over LoRa (ModelSync), little endian:
//   'S' 'M' fmt kind=1 featset hidden nfeat 0 | version u32
//   W1Q int8[hidden*nfeat] | W1S f32[nfeat] | W2Q int8[hidden] | W2S f32 | B1 f32[hidden] | B2 f32
// followed, outside this layout, by the owner's Ed25519 signature.
// Format 2: every float must be finite and no larger than SPAM_PKG_MAX_ABS, or
// the package is refused. Format 1 packages (feature sets before 9) are refused.
#define SPAM_PKG_FMT   2
#define SPAM_PKG_MAX_ABS 1.0e6f
#define SPAM_PKG_HDR   12
#define SPAM_PKG_BYTES (SPAM_PKG_HDR + 16 * SPAM_NUM_FEATURES + 4 * SPAM_NUM_FEATURES + 16 + 4 + 4 * 16 + 4)

class SpamScorer {
  struct Event {
    uint16_t t;      // SPAM_TICK_S ticks; a live entry is never older than 2 * SPAM_W_BODY_S
    uint16_t hub;    // first-hop byte << 8 | channel hash
    uint16_t name;   // fnv1a16(sender)
    uint16_t body;   // bodyHash(text): word-set or character fingerprint
  };
  struct Flagged { uint32_t name; uint32_t until_s; };
  struct Vouch { uint32_t until_s; uint16_t name; uint8_t shape, left; };   // the first poster: name hash and shapeByte()
  // What the rules need beyond the model's inputs, from the last observe().
  struct Rules {
    uint8_t camp_new, camp_est, camp_rep, camp_rate;   // other names posting this line: see SPAM_CAMP_*
    bool self_any;        // ...or any in the window
    bool fast;            // this message is itself a fast resend
    bool visitor;         // a new name in conversation: only a rule can hold it
    bool burst;           // score(): this name sent SPAM_SELF_BURST messages or more in SPAM_W_HUB_S before this one
    bool slow;            // a slow repeat (SPAM_SLOW_REP, SPAM_SLOW_SHARE)
    int8_t vouch;         // this name's slot in vouch[], -1 = none
  };
  // Everything learned from traffic. On the heap, allocated on first use.
  struct State {
    Event ring[SPAM_RING];
    uint16_t sigs[SPAM_RING];                  // near-duplicate signature of a sentence, 0 = none
    uint16_t sigs2[SPAM_RING];                 // a second word map from other hash bits, for the rules
    uint16_t skels[SPAM_RING];                 // letter skeleton of the text, 0 = none
    uint8_t ment_bits[(SPAM_RING + 7) / 8];   // the text had a mention: its signature is for the rules, not the model
    uint8_t ret_bits[(SPAM_RING + 7) / 8];    // a new name back with another line of its own (a visitor in conversation)
    uint8_t new_bits[(SPAM_RING + 7) / 8];
    uint8_t fast_bits[(SPAM_RING + 7) / 8];   // the event was a fast resend of a sentence (fast_rep)
    uint8_t shapes[SPAM_RING];                 // shapeByte(sender) per event
    // Line-week sketch: how often a sentence (no mentions) was seen over about a
    // week, any name. Count-min, 2 rows of 4-bit saturating counters. RAM only.
    uint8_t week[2][SPAM_WEEK_W / 2];
    uint8_t own[2][SPAM_OWN_W / 2];            // the same per name and line (words and digits): slow repeats
    uint8_t sent[2][SPAM_SENT_W];              // messages per name over the same week
    BloomRing<2, SPAM_BLOOM_BITS / 8, SPAM_BLOOM_K> names;   // generations of sender-name hashes
    // Convicted lines: pushed by several names over time; any name posting one
    // later is marked. Days, not hours: kept across ring clears and saved by the
    // filter (convRecord/convSet), as seconds left (uptime restarts).
    uint32_t conv_fp[SPAM_CONV_MAX], conv_until[SPAM_CONV_MAX];
    uint8_t conv_hits[SPAM_CONV_MAX];          // copies seen since conviction: the weakest line is replaced first
    // Senders flagged in the last SPAM_FLAGGED_S: replies that mention them
    // (@[name], e.g. bots answering a flood) are held too. RAM only.
    Flagged recent[SPAM_FLAGGED_MAX];
    // First posters of a line that established names relayed: an emergency call
    // repeated by its sender is not a flood. RAM only.
    Vouch vouch[SPAM_VOUCH_MAX];
    Rules rules;
    uint32_t week_at;    // next halving of the line-week sketch
    uint32_t rotate_at;
    uint32_t last_s;     // time of the last message: a long gap clears the ring
    uint32_t warm_until;
    uint32_t learn_at;   // start of the hour learn_n counts
    uint16_t head, used;
    uint8_t cur, recent_next;
    uint8_t learn_n;     // new names learned since learn_at
    uint8_t warm_owed;   // minutes of warm-up the restored memory still needed when it was saved
    bool week_set, rotate_set, last_set;
    bool names_loaded;   // memory restored from flash since the last reset
    bool warm_set;
    bool restore_asked;  // the filter was told to load the saved names and lines
  };
  // A model received as a package: the only weights ever kept in RAM.
  struct Weights {
    int8_t w1q[16][SPAM_NUM_FEATURES];
    float w1s[SPAM_NUM_FEATURES];
    int8_t w2q[16];
    float w2s, b1[16], b2;
  };
  State* st;
  Weights* own;        // NULL: the built-in model, read from flash
  uint32_t model_version;
  uint32_t scored, flagged;
  uint8_t mode;
  uint8_t threshold;   // 0..100
  bool warming;
  bool floored;        // the last score() was raised by a spam-on-sight rule

  State* state();      // allocate on first use; NULL when there is no memory
  void release();
  bool bloomTest(uint32_t h, uint32_t now_s);
  void bloomSet(uint32_t h);
  void weekClock(uint32_t now_s);     // halve the line-week sketch when due
  uint8_t lineWeek(uint32_t w32, uint8_t (*rows)[SPAM_WEEK_W / 2] = NULL);   // count so far, then add this copy (rows: the per-name sketch)

public:
  SpamScorer();
  SpamScorer(const SpamScorer& o);
  SpamScorer& operator=(const SpamScorer& o);
  ~SpamScorer() { release(); }
  void reset();   // forget all history (counters kept)
  bool hasState() const { return st != NULL; }
  static size_t stateBytes() { return sizeof(State); }   // heap held while the scorer is in use
  // True once per allocated state: the filter should now load the saved names
  // and convicted lines into it (at boot, or after the scorer was switched on).
  bool takeRestore();

  // Feature extraction only, for tests and parity checks against spamref.py.
  // Records the message, so call it exactly once per message.
  void observe(uint32_t now_s, uint8_t first_hop, uint8_t chash, uint8_t hops, uint16_t payload_len,
               const char* sender, size_t sender_len, const char* text, size_t text_len,
               float out[SPAM_NUM_FEATURES]);

  // Observe one decrypted group text and return its flood score, 0..100.
  uint8_t score(uint32_t now_s, uint8_t first_hop, uint8_t chash, uint8_t hops, uint16_t payload_len,
                const char* sender, size_t sender_len, const char* text, size_t text_len);

  // True when the operator's mode says this score should be dropped.
  // Never while warming up: a cold name memory makes regulars look new.
  bool shouldDrop(uint8_t s) const { return mode == SPAM_MODE_DROP && s >= threshold && !warming; }
  bool flags(uint8_t s) const { return mode != SPAM_MODE_OFF && s >= threshold; }

  // True when the text mentions (@[name]) a sender flagged in the last
  // SPAM_FLAGGED_S. The replying account is not marked: a bot answering a
  // flood is doing its job; only the echo of the flood is held.
  bool mentionsFlagged(uint32_t now_s, const char* text, size_t text_len) const;
  bool shouldDropReply() const { return mode == SPAM_MODE_DROP && !warming; }

  uint8_t getMode() const { return mode; }
  // Off frees the learned state: the names and lines the filter saves are
  // loaded again when the scorer is switched back on (takeRestore()).
  void setMode(uint8_t m);
  uint8_t getThreshold() const { return threshold; }
  void setThreshold(uint8_t t) { threshold = t > 100 ? 100 : t; }
  uint32_t getScored() const { return scored; }
  uint32_t getFlagged() const { return flagged; }
  bool lastFloored() const { return floored; }   // for the drop log: a rule, not the model, said spam
  void resetCounters() { scored = flagged = 0; }

  // Name memory persistence (no filesystem here; the filter does the I/O).
  void namesHeader(uint32_t now_s, uint8_t out[SPAM_NAMES_HDR]) const;
  const uint8_t* namesData() const { return st ? st->names.data() : NULL; }
  uint8_t* namesBuffer() { return state() ? st->names.data() : NULL; }   // NULL: no memory, nothing to fill
  static bool namesHeaderValid(const uint8_t hdr[SPAM_NAMES_HDR]);
  // After namesBuffer() was filled: adopt it, or forget it if the header is bad.
  bool namesRestored(uint32_t now_s, const uint8_t hdr[SPAM_NAMES_HDR]);
  bool isUnfamiliarName(const char* sender, uint32_t now_s);
  bool isWarming() const { return warming; }
  bool namesLoaded() const { return st && st->names_loaded; }
  uint32_t warmRemaining(uint32_t now_s) const {
    if (!st || !st->warm_set) return namesLoaded() ? st->warm_owed * 60UL : SPAM_WARMUP_S;   // nothing scored yet
    return now_s < st->warm_until ? st->warm_until - now_s : 0;
  }

  // Model: the built-in one, or an update package (layout above, without its
  // signature, which the caller has already checked). A package of another
  // format, feature set or shape, or holding a value that is not a finite
  // number in range, is refused and the current model is kept.
  void useBuiltinModel();
  bool useModelPackage(const uint8_t* pkg, size_t len);
  static bool packageFits(const uint8_t* pkg, size_t len);     // format, shape and feature set only
  static bool packageValues(const uint8_t* pkg, size_t len);   // packageFits() and every float usable
  static uint8_t featureSet();   // the feature set this firmware computes (SpamModel.h)
  static uint32_t builtinVersion();
  static uint32_t packageVersion(const uint8_t* pkg) { return pkg[8] | pkg[9] << 8 | pkg[10] << 16 | (uint32_t)pkg[11] << 24; }
  uint32_t modelVersion() const { return model_version; }
  bool modelBuiltin() const { return own == NULL; }

  static uint32_t fnv1a32(const uint8_t* data, size_t len);
  static uint16_t fnv1a16(const uint8_t* data, size_t len);
  static uint16_t bodyHash(const char* text, size_t len);
  // The 32-bit word-set sum behind bodyHash(); false for text under SPAM_WORDS_MIN words.
  // sig (optional): the near-duplicate signature, a 16-bit map with one bit set
  // per word (0 for text that is no sentence). A sentence with a word or two
  // changed differs in at most SPAM_NEAR_BITS bits; unrelated ones rarely do.
  static bool words32(const char* text, size_t len, uint32_t* out, uint16_t* sig = NULL);
  // What the rules compare lines by, every @[name] mention left out: the
  // signature, a second word map from other hash bits, and the letter
  // skeleton: a hash of the letters that have no common look-alike in another
  // script (b d f g h k l m n q r t u v w z), 0 under SPAM_SKEL_MIN of them.
  // Look-alike letters, zero-width characters, digits, case and spacing do not
  // change the skeleton.
  static void lineIds(const char* text, size_t len, uint16_t ids[3]);
  // A random-looking name: one token of SPAM_RAND_MIN..SPAM_RAND_MAX printable
  // ASCII bytes, not all hex digits (default names are key prefixes), and either
  // no lowercase and only letters, digits and odd symbols, or letters and 2+
  // digits changing class 3+ times. strict 1 (the on-sight rule): capitals alone
  // are not enough. strict 2 (a lone new name, SPAM_RAND_SCORE): no lowercase,
  // any ASCII or Latin-1 sign, and SPAM_RAND_ODD odd signs or a class change at
  // every second character with no sign or several (one sign: a callsign's suffix).
  static bool randomName(const char* s, size_t n, uint8_t strict = 0);
  // Look-alike folding (see SpamScorer.cpp): writes at most n bytes to out and returns how many.
  static size_t fold(const char* in, size_t n, char* out);
  // Convicted-line memory for saving: header then SPAM_CONV_MAX 8-byte records.
  void convHeader(uint8_t hdr[2]) const { hdr[0] = SPAM_CONV_VERSION; hdr[1] = 0; }
  void convRecord(uint32_t now_s, int k, uint8_t rec[8]) const;
  static bool convHeaderValid(const uint8_t hdr[2]) { return hdr[0] == SPAM_CONV_VERSION && hdr[1] == 0; }
  void convSet(uint32_t now_s, int k, const uint8_t rec[8]);
  uint16_t convCount(uint32_t now_s) const;
};

#endif
