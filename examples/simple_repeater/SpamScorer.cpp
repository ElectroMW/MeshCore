// SpamScorer.cpp: see SpamScorer.h for the design overview. Every feature here
// must stay bit-exact with ml/spamref.py; test_spam_scorer replays its vectors.

#include "SpamScorer.h"
#include "SpamModel.h"
#include <math.h>
#include <string.h>

uint16_t SpamScorer::fnv1a16(const uint8_t* data, size_t len) {
  uint32_t h = 0x811C9DC5u;
  for (size_t i = 0; i < len; i++) {
    h ^= data[i];
    h *= 0x01000193u;
  }
  return (uint16_t)((h >> 16) ^ h);
}

// Lowercase letters, digits folded to '#', everything else dropped: the flood
// campaigns vary case, punctuation and counters to dodge exact-match rules.
uint16_t SpamScorer::bodyHash(const char* text, size_t len) {
  uint32_t h = 0x811C9DC5u;
  for (size_t i = 0; i < len; i++) {
    uint8_t b = (uint8_t)text[i];
    if (b >= 'A' && b <= 'Z') b += 32;
    else if (b >= '0' && b <= '9') b = '#';
    else if (!(b >= 'a' && b <= 'z')) continue;
    h ^= b;
    h *= 0x01000193u;
  }
  return (uint16_t)((h >> 16) ^ h);
}

SpamScorer::SpamScorer() : mode(SPAM_DEFAULT_MODE <= SPAM_MODE_DROP ? SPAM_DEFAULT_MODE : SPAM_MODE_OFF), threshold(90), scored(0), flagged(0) {
  reset();
}

void SpamScorer::reset() {
  memset(ring, 0, sizeof(ring));
  memset(new_bits, 0, sizeof(new_bits));
  memset(bloom, 0, sizeof(bloom));
  head = used = 0;
  cur = 0;
  rotate_set = false;
  rotate_at = 0;
  names_loaded = false;   // forgotten history is a cold start again
  warm_set = warming = false;
  warm_until = 0;
}

void SpamScorer::namesHeader(uint32_t now_s, uint8_t out[SPAM_NAMES_HDR]) const {
  const uint32_t left = rotate_set ? (rotate_at > now_s ? rotate_at - now_s : 0) : SPAM_BLOOM_ROTATE_S;
  out[0] = SPAM_NAMES_VERSION;
  out[1] = cur;
  out[2] = (uint8_t)left; out[3] = (uint8_t)(left >> 8); out[4] = (uint8_t)(left >> 16); out[5] = (uint8_t)(left >> 24);
}

bool SpamScorer::namesHeaderValid(const uint8_t hdr[SPAM_NAMES_HDR]) {
  const uint32_t left = hdr[2] | (uint32_t)hdr[3] << 8 | (uint32_t)hdr[4] << 16 | (uint32_t)hdr[5] << 24;
  return hdr[0] == SPAM_NAMES_VERSION && hdr[1] <= 1 && left <= SPAM_BLOOM_ROTATE_S;
}

bool SpamScorer::namesRestored(uint32_t now_s, const uint8_t hdr[SPAM_NAMES_HDR]) {
  if (!namesHeaderValid(hdr)) {
    memset(bloom, 0, sizeof(bloom));
    return false;
  }
  cur = hdr[1];
  rotate_at = now_s + (hdr[2] | (uint32_t)hdr[3] << 8 | (uint32_t)hdr[4] << 16 | (uint32_t)hdr[5] << 24);
  rotate_set = true;
  names_loaded = true;
  if (warm_set) warm_until = now_s;   // restored after scoring began: warm from now
  return true;
}

bool SpamScorer::bloomTestSet(uint16_t h, uint32_t now_s) {
  if (!rotate_set) {
    rotate_at = now_s + SPAM_BLOOM_ROTATE_S;
    rotate_set = true;
  }
  if (now_s >= rotate_at) {   // age out names weekly instead of saturating
    cur ^= 1;
    memset(bloom[cur], 0, sizeof(bloom[cur]));
    rotate_at = now_s + SPAM_BLOOM_ROTATE_S;
  }
  const uint16_t i = h % SPAM_BLOOM_BITS;
  const uint16_t j = (uint16_t)(h * 0x9E37u) % SPAM_BLOOM_BITS;
  bool seen = false;
  for (int g = 0; g < 2; g++) {
    if ((bloom[g][i >> 3] >> (i & 7) & 1) && (bloom[g][j >> 3] >> (j & 7) & 1)) seen = true;
  }
  bloom[cur][i >> 3] |= (uint8_t)(1 << (i & 7));
  bloom[cur][j >> 3] |= (uint8_t)(1 << (j & 7));
  return seen;
}

void SpamScorer::record(uint16_t t, uint16_t hub, uint16_t name, uint16_t body, bool is_new) {
  ring[head].t = t;
  ring[head].hub = hub;
  ring[head].name = name;
  ring[head].body = body;
  if (is_new) new_bits[head >> 3] |= (uint8_t)(1 << (head & 7));
  else new_bits[head >> 3] &= (uint8_t)~(1 << (head & 7));
  head = (uint16_t)((head + 1) % SPAM_RING);
  if (used < SPAM_RING) used++;
}

void SpamScorer::observe(uint32_t now_s, uint8_t first_hop, uint8_t chash, uint8_t hops, uint16_t payload_len,
                         const char* sender, size_t sender_len, const char* text, size_t text_len,
                         float out[SPAM_NUM_FEATURES]) {
  const uint16_t now_tick = (uint16_t)(now_s / SPAM_TICK_S);
  const uint16_t hub = (uint16_t)((first_hop << 8) | chash);
  const uint16_t nh = fnv1a16((const uint8_t*)sender, sender_len);
  const uint16_t bh = bodyHash(text, text_len);
  const bool is_new = !bloomTestSet(nh, now_s);

  uint32_t n_ch = 0, new1h = 0, hub1h = 0, body_rep = 0, gap = SPAM_GAP_CAP_S;
  uint16_t names[SPAM_NAMES_CAP];
  int n_names = 0;
  for (uint16_t k = 0; k < used; k++) {
    const uint16_t idx = (uint16_t)((head + SPAM_RING - 1 - k) % SPAM_RING);
    const uint32_t age = (uint32_t)(uint16_t)(now_tick - ring[idx].t) * SPAM_TICK_S;
    if (age > SPAM_W_BODY_S) break;   // ring is in time order: nothing older matters
    if (ring[idx].body == bh) body_rep++;
    if (age <= SPAM_W_HOUR_S && ring[idx].hub == hub) {
      hub1h++;
      new1h += (new_bits[idx >> 3] >> (idx & 7)) & 1;
      if (gap == SPAM_GAP_CAP_S) gap = age < SPAM_GAP_CAP_S ? age : SPAM_GAP_CAP_S;
    }
    if (age <= SPAM_W_HUB_S) {
      if ((ring[idx].hub & 0xFF) == chash) n_ch++;
      if (ring[idx].hub == hub && n_names < SPAM_NAMES_CAP) {
        bool dup = false;
        for (int q = 0; q < n_names; q++) dup |= names[q] == ring[idx].name;
        if (!dup) names[n_names++] = ring[idx].name;
      }
    }
  }
  if (n_names < SPAM_NAMES_CAP) {
    bool dup = false;
    for (int q = 0; q < n_names; q++) dup |= names[q] == nh;
    if (!dup) n_names++;
  }

  uint32_t up = 0, low = 0, dig = 0, sym = 0, sp = 0;
  for (size_t i = 0; i < sender_len; i++) {
    const uint8_t b = (uint8_t)sender[i];
    if (b >= 'A' && b <= 'Z') up++;
    else if (b >= 'a' && b <= 'z') low++;
    else if (b >= '0' && b <= '9') dig++;
    else if (b == ' ') sp++;
    else sym++;
  }
  bool url = false;
  for (size_t i = 0; i + 4 <= text_len && !url; i++) url = memcmp(&text[i], "http", 4) == 0;

  // Order and transforms match spamref.FEATURES and the training script.
  out[0] = log1pf((float)n_ch);
  out[1] = log1pf((float)gap);
  out[2] = (float)payload_len;
  out[3] = (float)hops;
  out[4] = (float)sender_len;
  out[5] = (float)up;
  out[6] = (float)low;
  out[7] = (float)dig;
  out[8] = (float)sym;
  out[9] = (float)sp;
  out[10] = is_new ? 1.0f : 0.0f;
  out[11] = (float)n_names;
  out[12] = log1pf((float)body_rep);
  out[13] = (float)text_len;
  out[14] = url ? 1.0f : 0.0f;
  out[15] = (float)new1h;
  out[16] = hub1h ? (float)new1h / (float)hub1h : 0.0f;

  record(now_tick, hub, nh, bh, is_new);
}

uint8_t SpamScorer::score(uint32_t now_s, uint8_t first_hop, uint8_t chash, uint8_t hops, uint16_t payload_len,
                          const char* sender, size_t sender_len, const char* text, size_t text_len) {
  if (!warm_set) {   // first message since boot or reset: is the name memory warm?
    warm_until = names_loaded ? now_s : now_s + SPAM_WARMUP_S;
    warm_set = true;
  }
  warming = now_s < warm_until;
  float x[SPAM_NUM_FEATURES];
  observe(now_s, first_hop, chash, hops, payload_len, sender, sender_len, text, text_len, x);

  // 17 -> SPAM_HIDDEN ReLU -> 1 sigmoid. Input scaling is folded into W1/B1.
  float z = SPAM_B2;
  for (int h = 0; h < SPAM_HIDDEN; h++) {
    float a = SPAM_B1[h];
    for (int f = 0; f < SPAM_NUM_FEATURES; f++) a += SPAM_W1[h][f] * x[f];
    if (a > 0) z += SPAM_W2[h] * a;
  }
  const float p = 1.0f / (1.0f + expf(-z));
  const uint8_t s = (uint8_t)(p * 100.0f + 0.5f);
  scored++;
  if (flags(s)) flagged++;
  return s;
}
