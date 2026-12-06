// SpamScorer.h: behaviour-based flood scoring for decrypted group text.
//
// A tiny fixed-size model ("System One": one forward pass, typed output, no
// generation) scores each decrypted Public/#hashtag message 0..100 for how
// much it looks like flooding: identity rotation, bursts through one first-hop
// repeater, near-identical text repeated. It never judges what a message says,
// only how it is being sent.
//
// State is fixed at build time: an event ring of recent messages (8 B each)
// and a two-generation Bloom filter of sender-name hashes. Feature extraction
// is bit-exact with ml/spamref.py, which generated the training features, so
// the model sees on-air exactly what it was trained on.
//
// The repeater can only score what it can decrypt: Public, and #hashtag
// channels in the filter's channel store. Private channels and DMs pass
// through unscored.
#ifndef _SPAM_SCORER_H
#define _SPAM_SCORER_H

#include <stdint.h>
#include <stddef.h>

#ifndef SPAM_RING
  #define SPAM_RING 512              // event ring entries, 8 B each
#endif
#ifndef SPAM_BLOOM_BITS
  #define SPAM_BLOOM_BITS 8192       // per generation; two generations
#endif
#define SPAM_TICK_S        4         // ring time unit: u16 ticks wrap every ~72 h
#define SPAM_BLOOM_ROTATE_S (7UL * 86400UL)
#define SPAM_W_HUB_S       600
#define SPAM_W_HOUR_S      3600
#define SPAM_W_BODY_S      (6UL * 3600UL)
#define SPAM_GAP_CAP_S     3600
#define SPAM_NAMES_CAP     32
#define SPAM_NUM_FEATURES  17

#define SPAM_MODE_OFF      0
#define SPAM_MODE_SHADOW   1   // score and count, never drop
#define SPAM_MODE_DROP     2

class SpamScorer {
  struct Event {
    uint16_t t;      // SPAM_TICK_S ticks
    uint16_t hub;    // first-hop byte << 8 | channel hash
    uint16_t name;   // fnv1a16(sender)
    uint16_t body;   // fnv1a16(normalised text)
  };
  Event ring[SPAM_RING];
  uint8_t new_bits[(SPAM_RING + 7) / 8];
  uint16_t head, used;
  uint8_t bloom[2][SPAM_BLOOM_BITS / 8];
  uint8_t cur;
  bool rotate_set;
  uint32_t rotate_at;

  uint8_t mode;
  uint8_t threshold;   // 0..100
  uint32_t scored, flagged;

  bool bloomTestSet(uint16_t h, uint32_t now_s);
  void record(uint16_t t, uint16_t hub, uint16_t name, uint16_t body, bool is_new);

public:
  SpamScorer();
  void reset();   // forget all history (counters kept)

  // Feature extraction only, for tests and parity checks against spamref.py.
  // Records the message, so call it exactly once per message.
  void observe(uint32_t now_s, uint8_t first_hop, uint8_t chash, uint8_t hops, uint16_t payload_len,
               const char* sender, size_t sender_len, const char* text, size_t text_len,
               float out[SPAM_NUM_FEATURES]);

  // Observe one decrypted group text and return its flood score, 0..100.
  uint8_t score(uint32_t now_s, uint8_t first_hop, uint8_t chash, uint8_t hops, uint16_t payload_len,
                const char* sender, size_t sender_len, const char* text, size_t text_len);

  // True when the operator's mode says this score should be dropped.
  bool shouldDrop(uint8_t s) const { return mode == SPAM_MODE_DROP && s >= threshold; }
  bool flags(uint8_t s) const { return mode != SPAM_MODE_OFF && s >= threshold; }

  uint8_t getMode() const { return mode; }
  void setMode(uint8_t m) { mode = m <= SPAM_MODE_DROP ? m : SPAM_MODE_OFF; }
  uint8_t getThreshold() const { return threshold; }
  void setThreshold(uint8_t t) { threshold = t > 100 ? 100 : t; }
  uint32_t getScored() const { return scored; }
  uint32_t getFlagged() const { return flagged; }
  void resetCounters() { scored = flagged = 0; }

  static uint16_t fnv1a16(const uint8_t* data, size_t len);
  static uint16_t bodyHash(const char* text, size_t len);
};

#endif
