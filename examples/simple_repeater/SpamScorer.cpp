// SpamScorer.cpp: see SpamScorer.h for the design overview. Every feature here
// must stay bit-exact with ml/spamref.py; test_spam_scorer replays its vectors.

#include "SpamScorer.h"
#include "SpamModel.h"

// Scored once per decrypted group message: size matters here, speed does not.
#if defined(__GNUC__) && !defined(__clang__)
  #pragma GCC optimize ("Os")
#endif
#include <math.h>
#include <stdlib.h>
#include <string.h>

static_assert(SPAM_HIDDEN == 16, "the model is sized for 16 hidden units");
static_assert(sizeof(SPAM_W1S) / sizeof(SPAM_W1S[0]) == SPAM_NUM_FEATURES, "SpamModel.h is for another feature count");

uint32_t SpamScorer::fnv1a32(const uint8_t* data, size_t len) {
  uint32_t h = 0x811C9DC5u;
  for (size_t i = 0; i < len; i++) {
    h ^= data[i];
    h *= 0x01000193u;
  }
  return h;
}

uint16_t SpamScorer::fnv1a16(const uint8_t* data, size_t len) {
  const uint32_t h = fnv1a32(data, len);
  return (uint16_t)((h >> 16) ^ h);
}

// ASCII punctuation regular names rarely use but generated throwaway names do
// ('-', '_', '.', '(', ')', '/', '\'', '!', '&', '@' are common in real names).
static bool oddSymbol(uint8_t b) {
  return b && strchr(":,%$=<>#*+|?\\\";[]{}~^`", b) != NULL;
}

static bool isLetter(uint8_t b) { return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z'); }
static bool isDigit(uint8_t b) { return b >= '0' && b <= '9'; }

// The repeated-text fingerprint. With SPAM_WORDS_MIN or more words (ASCII
// letter runs of SPAM_WORD_MIN+ letters, lowercased): an order-free sum of each
// word's FNV-1a hash. Digits, symbols, emoji and punctuation only separate words,
// so prefix counters, decorations and reordered sentences all fold together
// without the words ever being interpreted. A leading @[name] mention stays in,
// so a bot's replies to different people stay apart.
// Shorter text: lowercase letters, digits folded to '#', other ASCII dropped,
// non-ASCII kept, so emoji-only and non-Latin text do not all share one value.
// One pass for words32() and lineIds(). strip: leave out every @[name] mention.
// Returns the word count; map and skel are 0 when the text has too little.
#define SPAM_SKEL_LETTERS 0x027B3CEAu   // b d f g h k l m n q r t u v w z, bit 0 = 'a'
static uint16_t scanText(const char* text, size_t len, bool strip, uint32_t* total_out, uint16_t* map_out,
                         uint16_t* map2_out, uint16_t* skel_out) {
  uint32_t total = 0, h = 0x811C9DC5u, sk = 0x811C9DC5u;
  uint16_t words = 0, run = 0, map = 0, map2 = 0, skn = 0;
  for (size_t i = 0; i <= len; i++) {
    uint8_t b = i < len ? (uint8_t)text[i] : ' ';
    if (strip && b == '@' && i + 1 < len && text[i + 1] == '[') {
      const char* end = (const char*)memchr(text + i, ']', len - i);
      if (end) { i = (size_t)(end - text); b = ' '; }
    }
    if (isLetter(b)) {
      b |= 0x20;
      h ^= b;
      h *= 0x01000193u;
      run++;
      if (SPAM_SKEL_LETTERS >> (b - 'a') & 1) {
        sk ^= b;
        sk *= 0x01000193u;
        skn++;
      }
      continue;
    }
    if (run >= SPAM_WORD_MIN) {
      total += h;
      words++;
      map |= (uint16_t)(1u << (h >> 28));
      map2 |= (uint16_t)(1u << (h >> 20 & 15));
    }
    h = 0x811C9DC5u;
    run = 0;
  }
  if (total_out) *total_out = total;
  if (map_out) *map_out = words >= SPAM_WORDS_MIN ? map : 0;
  if (map2_out) *map2_out = map2;
  if (skel_out) *skel_out = skn >= SPAM_SKEL_MIN ? (uint16_t)(((sk >> 16) ^ sk) | 1) : 0;
  return words;
}

bool SpamScorer::words32(const char* text, size_t len, uint32_t* out, uint16_t* sig) {
  return scanText(text, len, false, out, sig, NULL, NULL) >= SPAM_WORDS_MIN;
}

void SpamScorer::lineIds(const char* text, size_t len, uint16_t ids[3]) {
  scanText(text, len, true, NULL, &ids[0], &ids[1], &ids[2]);
}

uint16_t SpamScorer::bodyHash(const char* text, size_t len) {
  uint32_t total;
  if (words32(text, len, &total)) return (uint16_t)((total >> 16) ^ total);
  uint32_t h = 0x811C9DC5u;
  for (size_t i = 0; i < len; i++) {
    uint8_t b = (uint8_t)text[i];
    if (b >= 0x80) { }
    else if (b >= 'A' && b <= 'Z') b += 32;
    else if (isDigit(b)) b = '#';
    else if (!(b >= 'a' && b <= 'z')) continue;
    h ^= b;
    h *= 0x01000193u;
  }
  return (uint16_t)((h >> 16) ^ h);
}

bool SpamScorer::randomName(const char* s, size_t n, uint8_t strict) {
  if (n < SPAM_RAND_MIN || n > SPAM_RAND_MAX) return false;
  size_t low = 0, dig = 0, odd = 0, sym = 0, hexd = 0, trans = 0;
  int prev = -1;
  for (size_t i = 0; i < n; i++) {
    const uint8_t b = (uint8_t)s[i];
    if (b <= 0x20 || (b >= 0x7F && (strict < 2 || b >= 0xC4))) return false;   // a lone name may hold Latin-1 signs, nothing wider
    const bool d = isDigit(b);
    const int c = isLetter(b) ? 0 : d ? 1 : 2;
    if (c == 2 && strict < 2 && !oddSymbol(b)) return false;   // '-', '_', '.' and the like: a chosen name
    if (prev >= 0 && c != prev) trans++;
    prev = c;
    low += b >= 'a' && b <= 'z';
    dig += d;
    sym += c == 2;
    odd += c == 2 && (b >= 0xC0 || oddSymbol(b));
    hexd += d || ((b & 0xDF) >= 'A' && (b & 0xDF) <= 'F');
  }
  if (hexd == n) return false;
  // A lone new name: SPAM_RAND_ODD odd signs, or a class change at every second
  // character. A model name with a serial changes less often, and a callsign
  // with a suffix has exactly one sign (M0ABC-10), which is never enough.
  if (strict > 1) return !low && (odd >= SPAM_RAND_ODD || (2 * trans >= n && sym != 1));
  // strict (the spam-on-sight rule): capitals alone are a callsign or a shouted
  // name (IGGYMONSTER, ROBBIE1977), not a generated one
  if (low == 0) return !strict || odd > 0 || (dig > 0 && trans >= 2);
  return odd == 0 && trans >= 3 && dig >= 2;
}

// Look-alikes folded to ASCII before a text is hashed or counted, so an ad
// spelt with Cyrillic or Greek letters, fullwidth forms, zero-width characters
// or combining marks is the same line as the plain one. A Cyrillic or Greek letter is folded only inside a word that also has
// an ASCII letter: text in those scripts is left exactly as it is. Zero-width
// joiner and variation selectors stay (emoji use them). Pairs: code point low
// byte (Cyrillic U+04xx; Greek as U+0370 + x), ASCII.
static const char FOLD_CYR[] = "\x05S\x06I\x08J\x10" "A\x12" "B\x15" "E\x1AK\x1CM\x1DH\x1EO\x20P\x21" "C\x22T\x23Y\x25X"
                               "\x30" "a\x35" "e\x3Ak\x3Eo\x40p\x41" "c\x43y\x45x\x55s\x56i\x58j\xBBh\xC0I\xCFl";
static const char FOLD_GRK[] = "\x21" "A\x22" "B\x25" "E\x26Z\x27H\x29I\x2AK\x2CM\x2DN\x2FO\x31P\x34T\x35Y\x37X"
                               "\x41" "a\x49i\x4Ak\x4Dv\x4Fo\x51p\x55u\x82" "c\x83j";
size_t SpamScorer::fold(const char* in, size_t n, char* out) {
  size_t o = 0, tok_end = 0;
  bool mixed = false;
  for (size_t i = 0; i < n; i++) {
    const uint8_t b = (uint8_t)in[i];
    if (i >= tok_end) {   // a new word: does it hold an ASCII letter?
      mixed = false;
      for (tok_end = i; tok_end < n && ((uint8_t)in[tok_end] >= 0x80 || isLetter((uint8_t)in[tok_end])); tok_end++)
        mixed |= isLetter((uint8_t)in[tok_end]);
      if (tok_end == i) tok_end = i + 1;
    }
    const uint8_t b1 = i + 1 < n ? (uint8_t)in[i + 1] : 0, b2 = i + 2 < n ? (uint8_t)in[i + 2] : 0;
    if (b >= 0xC2 && b <= 0xDF && (b1 & 0xC0) == 0x80) {
      const uint16_t cp = (uint16_t)((b & 0x1F) << 6 | (b1 & 0x3F));
      char to = 0;
      if (cp == 0xAD || (cp >= 0x300 && cp < 0x370 && o && isLetter((uint8_t)out[o - 1]))) { i++; continue; }   // soft hyphen, a mark on a letter
      if (mixed && cp >= 0x370 && cp < 0x500)
        for (const char* t = cp >= 0x400 ? FOLD_CYR : FOLD_GRK; *t; t += 2)
          if ((uint8_t)*t == (uint8_t)(cp >= 0x400 ? cp : cp - 0x370)) to = t[1];
      if (to) { out[o++] = to; i++; continue; }
    } else if (b == 0xE2 && ((b1 == 0x80 && (b2 == 0x8B || b2 == 0x8C)) || (b1 == 0x81 && b2 == 0xA0))) { i += 2; continue; }   // zero width
    else if (b == 0xEF && b1 == 0xBB && b2 == 0xBF) { i += 2; continue; }
    else if (b == 0xEF && ((b1 == 0xBC && b2 >= 0x81 && b2 <= 0xBF) || (b1 == 0xBD && b2 >= 0x80 && b2 <= 0x9E))) {   // fullwidth forms
      out[o++] = (char)(b1 == 0xBC ? b2 - 0x60 : b2 - 0x20);
      i += 2;
      continue;
    }
    out[o++] = (char)b;
  }
  return o;
}

SpamScorer::SpamScorer()
    : st(NULL), own(NULL), scored(0), flagged(0),
      mode(SPAM_DEFAULT_MODE <= SPAM_MODE_DROP ? SPAM_DEFAULT_MODE : SPAM_MODE_OFF), threshold(90),
      warming(false), floored(false) {
  useBuiltinModel();
  if (mode != SPAM_MODE_OFF) state();
}

SpamScorer::SpamScorer(const SpamScorer& o) : st(NULL), own(NULL) { *this = o; }

SpamScorer& SpamScorer::operator=(const SpamScorer& o) {
  if (this == &o) return *this;
  useBuiltinModel();
  release();
  if (o.st && state()) memcpy(st, o.st, sizeof(State));
  if (o.own && (own = (Weights*)malloc(sizeof(Weights))) != NULL) memcpy(own, o.own, sizeof(Weights));
  model_version = own ? o.model_version : SPAM_MODEL_VERSION;
  scored = o.scored;
  flagged = o.flagged;
  mode = o.mode;
  threshold = o.threshold;
  warming = o.warming;
  floored = o.floored;
  return *this;
}

SpamScorer::State* SpamScorer::state() {
  if (!st) {
    st = (State*)malloc(sizeof(State));
    if (st) memset(st, 0, sizeof(State));
  }
  return st;
}

void SpamScorer::release() {
  free(st);
  st = NULL;
  warming = false;
}

void SpamScorer::setMode(uint8_t m) {
  mode = m <= SPAM_MODE_DROP ? m : SPAM_MODE_OFF;
  if (mode == SPAM_MODE_OFF) release();
  else state();
}

bool SpamScorer::takeRestore() {
  if (!st || st->restore_asked) return false;
  st->restore_asked = true;
  return true;
}

void SpamScorer::reset() {
  if (!st) return;
  const bool asked = st->restore_asked;   // forgotten on purpose: nothing is loaded back
  memset(st, 0, sizeof(State));
  st->restore_asked = asked;
  warming = false;
}

void SpamScorer::useBuiltinModel() {
  free(own);
  own = NULL;
  model_version = SPAM_MODEL_VERSION;
}

static float rdf(const uint8_t* p) {
  float v;
  memcpy(&v, p, 4);   // little endian on every supported target
  return v;
}

uint8_t SpamScorer::featureSet() { return SPAM_MODEL_FEATSET; }
uint32_t SpamScorer::builtinVersion() { return SPAM_MODEL_VERSION; }

bool SpamScorer::packageFits(const uint8_t* pkg, size_t len) {
  return len == SPAM_PKG_BYTES && pkg[0] == 'S' && pkg[1] == 'M' && pkg[2] == SPAM_PKG_FMT && pkg[3] == 1
         && pkg[4] == SPAM_MODEL_FEATSET && pkg[5] == 16 && pkg[6] == SPAM_NUM_FEATURES;
}

// Package floats: W1S, then (after W2Q) W2S, B1 and B2. NaN fails both comparisons.
#define SPAM_PKG_W1S (SPAM_PKG_HDR + 16 * SPAM_NUM_FEATURES)
#define SPAM_PKG_W2Q (SPAM_PKG_W1S + 4 * SPAM_NUM_FEATURES)
bool SpamScorer::packageValues(const uint8_t* pkg, size_t len) {
  if (!packageFits(pkg, len)) return false;
  for (size_t off = SPAM_PKG_W1S; off < SPAM_PKG_BYTES; off += 4) {
    if (off == SPAM_PKG_W2Q) off += 16;
    const float v = rdf(pkg + off);
    if (!(v >= -SPAM_PKG_MAX_ABS && v <= SPAM_PKG_MAX_ABS)) return false;
  }
  return true;
}

bool SpamScorer::useModelPackage(const uint8_t* pkg, size_t len) {
  if (!packageValues(pkg, len)) return false;
  Weights* w = own ? own : (Weights*)malloc(sizeof(Weights));
  if (!w) return false;
  memcpy(w->w1q, pkg + SPAM_PKG_HDR, sizeof(w->w1q));
  memcpy(w->w1s, pkg + SPAM_PKG_W1S, sizeof(w->w1s));
  memcpy(w->w2q, pkg + SPAM_PKG_W2Q, sizeof(w->w2q));
  const uint8_t* rest = pkg + SPAM_PKG_W2Q + 16;
  w->w2s = rdf(rest);
  memcpy(w->b1, rest + 4, sizeof(w->b1));
  w->b2 = rdf(rest + 4 + 64);
  own = w;
  model_version = packageVersion(pkg);
  return true;
}

void SpamScorer::namesHeader(uint32_t now_s, uint8_t out[SPAM_NAMES_HDR]) const {
  const uint32_t left = st && st->rotate_set ? (st->rotate_at > now_s ? st->rotate_at - now_s : 0) : SPAM_BLOOM_ROTATE_S;
  out[0] = SPAM_NAMES_VERSION;
  out[1] = st ? st->cur : 0;
  const uint32_t owed = (warmRemaining(now_s) + 59) / 60;   // 0 once the memory has had its SPAM_WARMUP_S
  out[2] = (uint8_t)left; out[3] = (uint8_t)(left >> 8); out[4] = (uint8_t)(left >> 16); out[5] = (uint8_t)(owed > 255 ? 255 : owed);
}

bool SpamScorer::namesHeaderValid(const uint8_t hdr[SPAM_NAMES_HDR]) {
  const uint32_t left = hdr[2] | (uint32_t)hdr[3] << 8 | (uint32_t)hdr[4] << 16;
  return hdr[0] == SPAM_NAMES_VERSION && hdr[1] <= 1 && left <= SPAM_BLOOM_ROTATE_S && hdr[5] * 60UL <= SPAM_WARMUP_S + 59;
}

bool SpamScorer::namesRestored(uint32_t now_s, const uint8_t hdr[SPAM_NAMES_HDR]) {
  if (!st) return false;   // namesBuffer() found no memory
  if (!namesHeaderValid(hdr)) {
    st->names.clearAll();
    return false;
  }
  st->cur = hdr[1];
  st->rotate_at = now_s + (hdr[2] | (uint32_t)hdr[3] << 8 | (uint32_t)hdr[4] << 16);
  st->rotate_set = true;
  st->names_loaded = true;
  st->warm_owed = hdr[5];
  if (st->warm_set) st->warm_until = now_s + hdr[5] * 60UL;   // restored after scoring began: as warm as it was saved
  return true;
}

// SPAM_BLOOM_K positions by double hashing: a from the low bits, b from the high.
static void nameOffsets(uint32_t h, uint32_t nbits, uint32_t off[SPAM_BLOOM_K]) {
  const uint32_t step = ((h >> 16) | (h << 16)) * 0x9E3779B1u | 1u;
  for (uint32_t k = 0; k < SPAM_BLOOM_K; k++) off[k] = (h + k * step) % nbits;
}

bool SpamScorer::bloomTest(uint32_t h, uint32_t now_s) {
  if (!st->rotate_set) {
    st->rotate_at = now_s + SPAM_BLOOM_ROTATE_S;
    st->rotate_set = true;
  }
  if (now_s >= st->rotate_at) {   // age out names weekly instead of saturating
    st->cur ^= 1;
    st->names.clear(st->cur);
    st->rotate_at = now_s + SPAM_BLOOM_ROTATE_S;
  }
  uint32_t off[SPAM_BLOOM_K];
  nameOffsets(h, SPAM_BLOOM_BITS, off);
  return st->names.testAny(off);
}

void SpamScorer::bloomSet(uint32_t h) {
  uint32_t off[SPAM_BLOOM_K];
  nameOffsets(h, SPAM_BLOOM_BITS, off);
  st->names.set(st->cur, off);
}

// Name length (to 31), any lowercase ASCII letter, any byte that is not an ASCII
// letter or digit: throwaway names from one generator share a shape. The top bit
// marks a random-looking name.
#define SPAM_SHAPE_RAND 0x80
static uint8_t shapeByte(const char* s, size_t n) {
  bool low = false, sym = false;
  for (size_t i = 0; i < n; i++) {
    const uint8_t b = (uint8_t)s[i];
    low |= b >= 'a' && b <= 'z';
    sym |= !(isLetter(b) || isDigit(b));
  }
  return (uint8_t)((n < 31 ? n : 31) | (low ? 0x20 : 0) | (sym ? 0x40 : 0) | (SpamScorer::randomName(s, n) ? SPAM_SHAPE_RAND : 0));
}

void SpamScorer::weekClock(uint32_t now_s) {
  if (!st->week_set) { st->week_at = now_s + SPAM_WEEK_HALF_S; st->week_set = true; }
  if (now_s >= st->week_at) {   // halve every counter: both nibbles of each byte
    for (int r = 0; r < 2; r++)
      for (int i = 0; i < SPAM_WEEK_W / 2; i++) st->week[r][i] = (uint8_t)((st->week[r][i] >> 1) & 0x77);
    for (auto& row : st->own)
      for (auto& value : row) value = (uint8_t)((value >> 1) & 0x77);
    for (auto& row : st->sent)
      for (auto& value : row) value >>= 1;
    st->week_at = now_s + SPAM_WEEK_HALF_S;
  }
}

static_assert(SPAM_OWN_W == SPAM_WEEK_W, "lineWeek() indexes both sketches alike");
uint8_t SpamScorer::lineWeek(uint32_t w32, uint8_t (*rows)[SPAM_WEEK_W / 2]) {
  if (!rows) rows = st->week;
  const uint32_t ix[2] = { w32 % SPAM_WEEK_W, (uint32_t)(((uint64_t)w32 * 0x9E3779B1u) >> 12) % SPAM_WEEK_W };
  uint8_t c = 15;
  for (int r = 0; r < 2; r++) {
    uint8_t& b = rows[r][ix[r] >> 1];
    const int sh = (ix[r] & 1) * 4;
    const uint8_t v = (uint8_t)((b >> sh) & 0x0F);
    if (v < c) c = v;
    if (v < 15) b = (uint8_t)((b & ~(0x0F << sh)) | ((v + 1) << sh));
  }
  return c;
}

static bool bit(const uint8_t* bits, uint16_t i) { return (bits[i >> 3] >> (i & 7)) & 1; }
// What is known of another name posting the current line (observe()).
enum { POST_NEW = 1, POST_HOUR = 2, POST_ONCE = 4, POST_TWICE = 8, POST_RELAY = 16 };   // as a new name, within the hour, copies, word for word
static void setBit(uint8_t* bits, uint16_t i, bool v) {
  if (v) bits[i >> 3] |= (uint8_t)(1 << (i & 7));
  else bits[i >> 3] &= (uint8_t)~(1 << (i & 7));
}

void SpamScorer::observe(uint32_t now_s, uint8_t first_hop, uint8_t chash, uint8_t hops, uint16_t payload_len,
                         const char* sender, size_t sender_len, const char* text, size_t text_len,
                         float out[SPAM_NUM_FEATURES]) {
  // Look-alikes in the text are folded first (see fold()). The name is taken
  // as sent: folded, a name dressed up to look like a regular's would inherit
  // that regular's standing; left alone it is a new name, like any other.
  char buf[SPAM_FOLD_MAX];
  bool high = false;
  for (size_t i = 0; i < text_len; i++) high |= (uint8_t)text[i] >= 0x80;
  if (high && text_len <= sizeof(buf)) {   // plain ASCII, the usual case, is used as it came
    text_len = fold(text, text_len, buf);
    text = buf;
  }
  if (!state()) {   // no memory: nothing is known about this message
    memset(out, 0, SPAM_NUM_FEATURES * sizeof(float));
    return;
  }
  Event* ring = st->ring;
  if (st->last_set && (now_s < st->last_s || now_s - st->last_s > SPAM_W_BODY_S)) st->used = 0;   // nothing recent left
  st->last_s = now_s;
  st->last_set = true;
  const uint16_t now_tick = (uint16_t)(now_s / SPAM_TICK_S);
  const uint16_t hub = (uint16_t)((first_hop << 8) | chash);
  const uint32_t h32 = fnv1a32((const uint8_t*)sender, sender_len);
  const uint16_t nh = (uint16_t)((h32 >> 16) ^ h32);
  const uint16_t bh = bodyHash(text, text_len);
  const bool is_new = sender_len == 0 || !bloomTest(h32, now_s);   // a missing name is never familiar

  // Texts with a mention are left out of the line-week sketch and have no
  // near-duplicate signature for the model, so bots answering people with a
  // template stay out. The rules compare lines with the mentions stripped
  // (lsig, skel), unless the first one names someone who posted on this channel
  // in the last SPAM_W_HOUR_S: an answer, which is left alone as before.
  const char* at = NULL;   // the first mentioned name
  for (size_t i = 0; i + 2 <= text_len && !at; i++)
    if (text[i] == '@' && text[i + 1] == '[') at = text + i + 2;
  const bool mention = at != NULL;
  const char* at_end = at ? (const char*)memchr(at, ']', (size_t)(text + text_len - at)) : NULL;
  const uint16_t asked = at_end ? fnv1a16((const uint8_t*)at, (size_t)(at_end - at)) : 0;
  bool answer = false;
  uint32_t w32;
  uint16_t sig, lsig, lsig2, skel;
  const bool sentence = scanText(text, text_len, false, &w32, &sig, &lsig2, &skel) >= SPAM_WORDS_MIN;
  lsig = sig;
  if (mention) {
    sig = 0;
    scanText(text, text_len, true, NULL, &lsig, &lsig2, &skel);
  }
  const bool long_line = __builtin_popcount(lsig) >= SPAM_VOUCH_BITS;
  Rules& rl = st->rules;
  memset(&rl, 0, sizeof(rl));
  uint16_t post_name[SPAM_LINE_POSTERS];   // most recent other names that posted this line
  uint8_t post_flags[SPAM_LINE_POSTERS];
  int n_post = 0;
  uint16_t first_poster = 0;               // who posted it first in the window
  uint8_t first_shape = 0;
  // Other names that posted it, one bit per name: established ones in the
  // window, new ones in the hour. Counted over every copy, not only the
  // posters told apart above, so a line regulars posted first stays theirs.
  uint32_t est_names = 0, new_names = 0;
  uint32_t hub_ret = 0;                    // returning visitors' messages via this hub in the hour

  uint32_t n_ch = 0, new1h = 0, new_other = 0, hub1h = 0, body_rep = 0, self_rep = 0, gap = SPAM_GAP_CAP_S;
  uint16_t line_names[SPAM_LINE_NAMES_CAP];   // distinct other names that sent this line in the window
  bool line_fresh[SPAM_LINE_NAMES_CAP];       // ...and whether each posted it as a new name
  bool self_fresh = is_new;
  int n_line_names = 0;
  uint32_t line_span = 0;                 // age of the oldest copy of this line in the window
  uint32_t self_age = UINT32_MAX;         // age of this name's latest copy of this line
  uint32_t fast_prev = 0;                 // this name's fast resends in SPAM_FAST_W_S, any line
  uint32_t name600 = 0, name1h = 0;       // this name's messages in SPAM_W_HUB_S / SPAM_W_HOUR_S, any line or hub
  uint32_t self_near = 0, near_new = 0;   // this signature: this name's in the hour, other new names' in the window
  const uint8_t shape = shapeByte(sender, sender_len);
  uint32_t hub_shape = 0, hub_rand = 0;   // other new names via this hub in the hour: of this shape, random-looking
  uint16_t names[SPAM_NAMES_CAP];
  int n_names = 0;
  uint16_t own_line[SPAM_LEARN_LINES - 1];   // this name's earlier lines other than this one
  int own_lines = 0;
  uint32_t own_span = 0;                     // age of this name's oldest message in the window
  for (uint16_t k = 0; k < st->used; k++) {
    const uint16_t idx = (uint16_t)((st->head + SPAM_RING - 1 - k) % SPAM_RING);
    const uint32_t age = (uint32_t)(uint16_t)(now_tick - ring[idx].t) * SPAM_TICK_S;
    if (age > SPAM_W_BODY_S) {   // ring is in time order: nothing older matters, now or later.
      st->used = k;              // Dropping it here keeps every live entry far inside one wrap of the ticks.
      break;
    }
    const bool same_name = ring[idx].name == nh, was_new = bit(st->new_bits, idx);
    const int d1 = lsig && st->sigs[idx] ? __builtin_popcount(st->sigs[idx] ^ lsig) : 99;
    const int d2 = __builtin_popcount(st->sigs2[idx] ^ lsig2);
    if (d1 <= SPAM_NEAR_BITS && sig && !bit(st->ment_bits, idx)) {   // the model's counts: sentences without a mention
      if (same_name) self_near += age <= SPAM_W_HOUR_S;
      else near_new += was_new;
    }
    // The rules' counts need both word maps to agree: one map alone matches
    // one unrelated sentence in a few hundred.
    if ((d1 <= SPAM_NEAR_BITS && d2 <= SPAM_NEAR_BITS) || (skel && st->skels[idx] == skel)) {
      if (same_name) rl.self_any = true;
      else {
        if (age <= SPAM_W_HUB_S && rl.camp_rate < 255) rl.camp_rate++;
        int q = 0;
        while (q < n_post && post_name[q] != ring[idx].name) q++;
        if (q == n_post && n_post < SPAM_LINE_POSTERS) {
          post_name[n_post] = ring[idx].name;
          post_flags[n_post++] = age <= SPAM_W_HOUR_S ? POST_HOUR : 0;
        }
        if (!was_new) est_names |= 1u << (ring[idx].name & 31);
        else if (age <= SPAM_W_HOUR_S) new_names |= 1u << (ring[idx].name & 31);
        const bool relay = long_line && d1 <= 1 && d2 <= 1;   // word for word, or a word more or less
        if (relay) { first_poster = ring[idx].name; first_shape = st->shapes[idx]; }
        if (q < n_post)
          post_flags[q] |= (was_new ? POST_NEW : 0) | ((post_flags[q] & POST_ONCE) ? POST_TWICE : POST_ONCE) | (relay ? POST_RELAY : 0);
      }
    }
    if (at_end && !same_name && age <= SPAM_W_HOUR_S && ring[idx].name == asked && (ring[idx].hub & 0xFF) == chash) answer = true;
    if (ring[idx].body == bh) {
      body_rep++;
      line_span = age;
      if (same_name) {   // the same name reposting this line
        self_rep++;
        self_fresh |= was_new;
        if (self_age == UINT32_MAX) self_age = age;
      } else {
        int q = 0;
        while (q < n_line_names && line_names[q] != ring[idx].name) q++;
        if (q < n_line_names) line_fresh[q] |= was_new;
        else if (n_line_names < SPAM_LINE_NAMES_CAP) {
          line_names[n_line_names] = ring[idx].name;
          line_fresh[n_line_names++] = was_new;
        }
      }
    }
    if (same_name) {
      own_span = age;
      if (ring[idx].body != bh && own_lines < SPAM_LEARN_LINES - 1) {
        bool dup = false;
        for (int q = 0; q < own_lines; q++) dup |= own_line[q] == ring[idx].body;
        if (!dup) own_line[own_lines++] = ring[idx].body;
      }
    }
    if (age <= SPAM_FAST_W_S && same_name) fast_prev += bit(st->fast_bits, idx);
    if (age <= SPAM_W_HOUR_S && same_name) {
      name1h++;
      if (age <= SPAM_W_HUB_S) name600++;
    }
    if (age <= SPAM_W_HOUR_S && ring[idx].hub == hub) {
      hub1h++;
      new1h += was_new;
      if (was_new && !same_name) {   // a regular's own posts never block learning them
        new_other++;
        hub_ret += bit(st->ret_bits, idx);
        hub_shape += ((st->shapes[idx] ^ shape) & ~SPAM_SHAPE_RAND) == 0;
        hub_rand += (st->shapes[idx] & SPAM_SHAPE_RAND) != 0;
      }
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
  // Learn the name unless it is missing or arrived in a burst of new names
  // through its hub: throwaway names from a campaign must stay "new".
  // A name that stays (several different lines over ten minutes and more) is
  // a visitor, not a throwaway, and is learned whatever came with it.
  const bool stayed = own_lines >= SPAM_LEARN_LINES - 1 && own_span >= SPAM_LEARN_SPAN_S && name1h < SPAM_LEARN_RATE;
  // And only so many new names are learned in an hour, whatever hub they came
  // through (the first hop is the sender's to choose): a spray of throwaway
  // names cannot fill the memory until every name looks familiar. Names that
  // stay have room of their own; a known name is refreshed whenever it posts.
  if (now_s - st->learn_at >= SPAM_W_HOUR_S) { st->learn_at = now_s; st->learn_n = 0; }
  if (sender_len && (stayed || !(is_new && new_other >= SPAM_LEARN_BURST))
      && (!is_new || st->learn_n < (stayed ? 2 * SPAM_LEARN_HOUR : SPAM_LEARN_HOUR))) {
    st->learn_n += is_new;
    bloomSet(h32);
  }

  uint32_t up = 0, low = 0, dig = 0, sym = 0, sp = 0, odd = 0, trans = 0;
  int prev = -1;
  for (size_t i = 0; i < sender_len; i++) {
    const uint8_t b = (uint8_t)sender[i];
    odd += oddSymbol(b);
    if (b == ' ') prev = -1;   // letter/digit/symbol class changes within each word
    else {
      const int c = isLetter(b) ? 0 : isDigit(b) ? 1 : 2;
      if (prev >= 0 && c != prev) trans++;
      prev = c;
    }
    if (b >= 'A' && b <= 'Z') up++;
    else if (b >= 'a' && b <= 'z') low++;
    else if (isDigit(b)) dig++;
    else if (b == ' ') sp++;
    else sym++;
  }

  // The rules' view of this line. An answer has none.
  if (answer) {
    lsig = lsig2 = skel = 0;
    n_post = 0;
    rl.self_any = false;
    rl.camp_rate = 0;
    est_names = new_names = 0;
  }
  int echo = 0;   // established names that posted the line once, after its first poster
  for (int q = 0; q < n_post; q++) {
    const uint8_t f = post_flags[q];
    if (f & POST_TWICE) rl.camp_rep++;
    if (!(f & POST_NEW)) echo += (f & (POST_TWICE | POST_RELAY)) == POST_RELAY && post_name[q] != first_poster;
    else if (f & POST_HOUR) rl.camp_new++;
  }
  // The posters told apart are counted exactly; past them the bits count on.
  rl.camp_est = (uint8_t)__builtin_popcount(est_names);
  if (__builtin_popcount(new_names) > rl.camp_new) rl.camp_new = (uint8_t)__builtin_popcount(new_names);
  // Vouching: this established name is the SPAM_VOUCH_ECHO-th to relay the line.
  rl.vouch = -1;
  bool vouched = !(!is_new && !rl.self_any && echo >= SPAM_VOUCH_ECHO - 1);   // true: nothing to add
  // A vouch is for a name: its 16-bit hash and its shape (length and
  // character classes), so a throwaway name sharing the hash rarely shares it.
  // It is not tied to the relayed line: the caller's updates must pass too.
  int slot = 0;   // for a new vouch: an expired one, else the one with the least left to give
  for (int k = 0; k < SPAM_VOUCH_MAX; k++) {
    const Vouch& v = st->vouch[k];
    const bool live = v.until_s > now_s;
    if ((live ? v.left : 0) < (st->vouch[slot].until_s > now_s ? st->vouch[slot].left : 0)) slot = k;
    if (!live) continue;
    if (v.name == nh && v.shape == shape) rl.vouch = (int8_t)k;
    vouched |= v.name == first_poster && v.shape == first_shape;
  }
  if (!vouched) {
    Vouch& v = st->vouch[slot];
    v.until_s = now_s + SPAM_VOUCH_S;
    v.name = first_poster;
    v.shape = first_shape;
    v.left = SPAM_VOUCH_MSGS;
  }
  // A visitor in conversation: a new name whose line nobody posted before, at
  // a human rate, and either back after SPAM_VISIT_S with another line of its
  // own, or the first message of a name arriving where such visitors sent one
  // in SPAM_CROWD_SHARE or more of the new names' messages. Throwaway names do
  // not come back.
  const bool chat = is_new && odd == 0 && self_rep == 0 && n_line_names < 2 && !rl.self_any && n_post < 2 && name1h < SPAM_LEARN_RATE;
  const bool back = chat && own_lines > 0 && own_span >= SPAM_VISIT_S;
  rl.visitor = back || (chat && own_lines == 0 && hub_ret >= SPAM_CROWD_MIN && SPAM_CROWD_SHARE * hub_ret >= new_other);

  // Convicted-line memory: was this line convicted before (any name)? Then
  // convict it now if this message completes a several-name push or a flood.
  // Both need distinct senders and time: one burst of throwaway posts, or one
  // account alone, cannot convict a line for everyone. A new line takes an
  // empty or expired slot, else that of the line seen least since its
  // conviction (the oldest of those), so junk cannot push out lines in use.
  bool line_conv = false;
  if (sentence) {
    int hit = -1;
    for (int k = 0; k < SPAM_CONV_MAX && hit < 0; k++)
      if (st->conv_fp[k] == w32 && st->conv_until[k] > now_s) hit = k;
    if (hit >= 0) {
      line_conv = true;
      if (st->conv_hits[hit] < 255) st->conv_hits[hit]++;
    }
    const int line_n = n_line_names + 1;
    int fresh = self_fresh ? 1 : 0;   // names that posted this line as new names
    for (int q = 0; q < n_line_names; q++) fresh += line_fresh[q];
    if (line_span >= SPAM_CONV_SPREAD_S && ((self_rep >= SPAM_CONV_FLOOD && line_n >= SPAM_CONV_FLOOD_NAMES && rl.vouch < 0)
                                            || (line_n >= SPAM_CONV_NAMES && fresh >= SPAM_CONV_NEW && 2 * fresh > line_n && fresh > rl.camp_est))) {
      if (hit < 0) {
        uint32_t best = UINT32_MAX, best_until = 0;
        for (int q = 0; q < SPAM_CONV_MAX; q++) {
          const bool live = st->conv_until[q] > now_s;
          const uint32_t rank = live ? 1u + st->conv_hits[q] : 0, until = live ? st->conv_until[q] : 0;
          if (hit < 0 || rank < best || (rank == best && until < best_until)) { hit = q; best = rank; best_until = until; }
        }
        st->conv_hits[hit] = 0;
      }
      st->conv_fp[hit] = w32;
      st->conv_until[hit] = now_s + SPAM_CONV_S;
    }
  }

  weekClock(now_s);
  const uint8_t line_week = sentence && !mention ? lineWeek(w32) : 0;
  // Slow repeats. The name is its letters only, so a name respelt with dots or
  // signs keeps its counts; the line is its words and its digits, so a bot's
  // template (new numbers every time) never adds up. A name in a burst adds
  // nothing: the flood rules have it, and it cannot fill the sketch.
  uint32_t who = 0x811C9DC5u, dg = 0;
  for (size_t i = 0; i < sender_len; i++)
    if (isLetter((uint8_t)sender[i])) who = (who ^ ((uint8_t)sender[i] | 0x20)) * 0x01000193u;
  for (size_t i = 0; i < text_len; i++)
    if (isDigit((uint8_t)text[i])) dg = dg * 31 + (uint8_t)text[i];
  uint8_t sent = 255;
  for (int r = 0; r < 2; r++) {
    uint8_t& c = st->sent[r][(r ? who >> 16 : who) % SPAM_SENT_W];
    if (c < sent) sent = c;
    if (c < 255) c++;
  }
  if (sentence && !mention && name1h < SPAM_LEARN_RATE) {
    const uint8_t own = lineWeek(who ^ w32 ^ (dg * 0x9E3779B1u), st->own);
    rl.slow = own >= SPAM_SLOW_REP && SPAM_SLOW_SHARE * own >= sent;
  }

  // Fast resend: this name sent this sentence again within SPAM_FAST_S. Short
  // text (tests, bot commands) never counts; replies do, so an @[name] prefix is
  // no way round it.
  const bool is_fast = sentence && self_age <= SPAM_FAST_S;
  rl.fast = is_fast;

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
  out[17] = (float)odd;
  out[18] = (float)trans;
  out[19] = log1pf((float)self_rep);
  out[20] = line_conv ? 1.0f : 0.0f;
  // Only on a repeat: resends sent under a regular's name must not mark their own new lines.
  out[21] = self_rep ? log1pf((float)(fast_prev + (is_fast ? 1 : 0))) : 0.0f;
  out[22] = log1pf((float)name600);
  out[23] = log1pf((float)name1h);
  out[24] = log1pf((float)line_week);
  out[25] = is_new ? log1pf((float)hub_shape) : 0.0f;
  // A lone new random-looking name shows 1; each other one via its hub this hour adds one.
  out[26] = is_new && (shape & SPAM_SHAPE_RAND) ? log1pf((float)(1 + hub_rand)) : 0.0f;
  out[27] = log1pf((float)(n_line_names + 1));
  out[28] = log1pf((float)self_near);
  out[29] = log1pf((float)near_new);

  const uint16_t head = st->head;
  ring[head].t = now_tick;
  ring[head].hub = hub;
  ring[head].name = nh;
  ring[head].body = bh;
  st->sigs[head] = lsig;
  st->sigs2[head] = lsig2;
  st->skels[head] = skel;
  st->shapes[head] = shape;
  setBit(st->new_bits, head, is_new);
  setBit(st->fast_bits, head, is_fast);
  setBit(st->ment_bits, head, mention);
  setBit(st->ret_bits, head, back);
  st->head = (uint16_t)((head + 1) % SPAM_RING);
  if (st->used < SPAM_RING) st->used++;
}

// x holds log1p of a count: true when the count is n or more. Half a step of
// margin, so the last bit of two log1pf() results never decides it.
static bool atLeast(float x, float n) { return x > log1pf(n - 0.5f); }

uint8_t SpamScorer::score(uint32_t now_s, uint8_t first_hop, uint8_t chash, uint8_t hops, uint16_t payload_len,
                          const char* sender, size_t sender_len, const char* text, size_t text_len) {
  floored = false;
  if (!state()) return 0;   // no memory: fail open
  if (!st->warm_set) {   // first message since boot or reset: is the name memory warm?
    st->warm_until = now_s + warmRemaining(now_s);
    st->warm_set = true;
  }
  warming = now_s < st->warm_until;
  float x[SPAM_NUM_FEATURES];
  observe(now_s, first_hop, chash, hops, payload_len, sender, sender_len, text, text_len, x);

  // SPAM_NUM_FEATURES -> SPAM_HIDDEN ReLU -> 1 sigmoid. Input scaling is folded
  // into W1/B1; the 8-bit weights are used as stored (flash, or a package's copy).
  const int8_t (*w1q)[SPAM_NUM_FEATURES] = own ? (const int8_t (*)[SPAM_NUM_FEATURES])own->w1q : SPAM_W1Q;
  const float* w1s = own ? own->w1s : SPAM_W1S;
  const int8_t* w2q = own ? own->w2q : SPAM_W2Q;
  const float* b1 = own ? own->b1 : SPAM_B1;
  const float w2s = own ? own->w2s : SPAM_W2S;
  float xs[SPAM_NUM_FEATURES];
  for (int f = 0; f < SPAM_NUM_FEATURES; f++) xs[f] = x[f] * w1s[f];
  float z = own ? own->b2 : SPAM_B2;
  for (int h = 0; h < 16; h++) {
    float a = b1[h];
    for (int f = 0; f < SPAM_NUM_FEATURES; f++) a += (float)w1q[h][f] * xs[f];
    if (a > 0) z += (float)w2q[h] * w2s * a;
  }
  const float p = 1.0f / (1.0f + expf(-z));
  uint8_t s = p >= 0.0f ? (uint8_t)(p * 100.0f + 0.5f) : 0;   // p is 0..1; a NaN (never from a checked model) scores 0
  // Spam on sight (spamref.floor_applies): a convicted line from a new name or
  // from a name reposting it itself, so a familiar name using a common line once
  // (a relayed emergency, a net check-in) is never silenced by it;
  // SPAM_SELF_FLOOR copies of a sentence by one name that is in a burst (past
  // SPAM_SELF_BURST messages in ten minutes; line_week counts sentence copies, so
  // radio tests like "test" never are, and a bot on a schedule is no burst); a name with
  // SPAM_FAST_FLOOR fast resends repeating this same line (a regular's own new
  // lines are never floored by resends sent under their name); or a name sending
  // SPAM_RATE_FLOOR messages in ten minutes when the model too finds the message
  // doubtful (SPAM_RATE_SCORE): people in a lively chat reach that rate.
  // (A rule for SPAM_DENSE_REP near copies at 8 messages in ten minutes was
  // removed: on ten months of traffic it held bots answering with a template
  // and people repeating themselves three times as often as floods.)
  const Rules& r = st->rules;
  const bool is_new = x[10] > 0.5f, self_rep = x[19] > 0.5f;
  const bool burst = atLeast(x[22], SPAM_SELF_BURST);   // this name's third message in SPAM_W_HUB_S, or a later one
  st->rules.burst = burst;
  const bool conv = x[20] > 0.5f && (is_new || self_rep);
  // x[26] is above 0 only for a new random-looking name: the second one via a
  // hub in the hour, or one posting a near copy of another new name's sentence.
  // ...or, when the model too finds the message doubtful, a lone new name that
  // looks generated (strict 2). Replies to that one are not held: one message
  // is thin evidence against whoever answers it.
  const bool alone = is_new && s >= SPAM_RAND_SCORE && randomName(sender, sender_len, 2);
  const bool rand1 = (atLeast(x[26], SPAM_HUB_RAND_FLOOR) || (x[26] > 0.0f && x[29] > 0.0f)) && randomName(sender, sender_len, 1);
  const bool rand = rand1 || alone;
  // Campaigns: a line that new names are posting, or that several names keep
  // posting. A roll call or a relayed emergency is neither: its names are
  // mostly established and post it once.
  const bool camp = ((is_new || r.self_any) && r.camp_new >= SPAM_CAMP_NEW && r.camp_new > r.camp_est)
                    || (r.self_any && r.camp_rep >= SPAM_CAMP_REP && r.camp_rate >= SPAM_CAMP_RATE);
  const bool fast = atLeast(x[21], SPAM_FAST_FLOOR) && self_rep;
  const bool rate = atLeast(x[22], SPAM_RATE_FLOOR) && s >= SPAM_RATE_SCORE;
  floored = conv || rand || camp || rate || (fast && r.fast);
  if (!floored) {
    // One name repeating itself. A first poster that established names relayed
    // is let off this and the model, SPAM_VOUCH_MSGS times.
    const bool repeat = fast || (atLeast(x[19], SPAM_SELF_FLOOR) && x[24] > 0.0f && burst) || (r.slow && s >= SPAM_SLOW_SCORE && !atLeast(x[19], SPAM_SLOW_DENSE));
    Vouch* v = r.vouch >= 0 && st->vouch[r.vouch].left ? &st->vouch[r.vouch] : NULL;
    // The model alone does not hold a visitor; nor a name the repeater knows
    // repeating a line nobody else sends, unless it is in a burst and past
    // SPAM_DENSE_REP copies (a bot on a schedule, a call for help said again:
    // the repeat rules above decide those); nor a new name's first copy of a
    // line more established names than new ones posted (a net check-in).
    bool pass = r.visitor || (!is_new && self_rep && !atLeast(x[27], 2) && !(burst && atLeast(x[19], SPAM_DENSE_REP + 1)))
                || (is_new && !r.self_any && r.camp_est >= SPAM_CAMP_NEW && r.camp_est > r.camp_new);
    if (v && (repeat || s > SPAM_PASS_SCORE)) {
      v->left--;
      pass = true;
    } else if (repeat) floored = true;
    if (pass && !floored && s > SPAM_PASS_SCORE) s = SPAM_PASS_SCORE;
  }
  if (floored && s < SPAM_CONV_FLOOR) s = SPAM_CONV_FLOOR;
  scored++;
  if (flags(s)) {
    flagged++;
    if (sender_len && is_new && floored && (rand1 || !alone)) {   // hold replies to a new sender a rule flagged, for a while (a
                                             // familiar name can be borrowed to get replies to it held, and
                                             // the model's own call is not sure enough to silence an answer)
      st->recent[st->recent_next].name = fnv1a32((const uint8_t*)sender, sender_len);
      st->recent[st->recent_next].until_s = now_s + SPAM_FLAGGED_S;
      st->recent_next = (uint8_t)((st->recent_next + 1) % SPAM_FLAGGED_MAX);
    }
  }
  return s;
}

// Saved record: fingerprint, seconds left (24 bits: a week fits), copies seen since conviction.
void SpamScorer::convRecord(uint32_t now_s, int k, uint8_t rec[8]) const {
  const bool live = st && st->conv_until[k] > now_s;
  const uint32_t fp = st ? st->conv_fp[k] : 0, left = live ? st->conv_until[k] - now_s : 0;
  for (int i = 0; i < 4; i++) { rec[i] = (uint8_t)(fp >> (8 * i)); rec[4 + i] = (uint8_t)(left >> (8 * i)); }
  rec[7] = live ? st->conv_hits[k] : 0;
}

void SpamScorer::convSet(uint32_t now_s, int k, const uint8_t rec[8]) {
  if (!state()) return;
  uint32_t fp = 0, left = 0;
  for (int i = 0; i < 4; i++) fp |= (uint32_t)rec[i] << (8 * i);
  for (int i = 0; i < 3; i++) left |= (uint32_t)rec[4 + i] << (8 * i);
  st->conv_fp[k] = fp;
  st->conv_until[k] = (left && left <= SPAM_CONV_S) ? now_s + left : 0;   // expired or implausible: empty
  st->conv_hits[k] = rec[7];
}

uint16_t SpamScorer::convCount(uint32_t now_s) const {
  uint16_t n = 0;
  for (int k = 0; st && k < SPAM_CONV_MAX; k++) n += st->conv_until[k] > now_s;
  return n;
}

bool SpamScorer::mentionsFlagged(uint32_t now_s, const char* text, size_t text_len) const {
  for (size_t i = 0; st && st->rules.burst && i + 2 < text_len; i++) {
    if (text[i] != '@' || text[i + 1] != '[') continue;
    size_t j = i + 2;
    while (j < text_len && text[j] != ']') j++;
    if (j >= text_len) return false;
    const uint32_t h = fnv1a32((const uint8_t*)text + i + 2, j - i - 2);
    for (int k = 0; k < SPAM_FLAGGED_MAX; k++) {
      if (st->recent[k].until_s && st->recent[k].name == h && (int32_t)(st->recent[k].until_s - now_s) > 0) return true;
    }
    i = j;
  }
  return false;
}

bool SpamScorer::isUnfamiliarName(const char* sender, uint32_t now_s) {
  return *sender && st && !warmRemaining(now_s) &&
         !bloomTest(fnv1a32((const uint8_t*)sender, strlen(sender)), now_s);
}
