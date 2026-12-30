#include "ChannelSpam.h"
#ifdef WITH_CHANNEL_SPAM

#include <stdio.h>
#include <string.h>

ChannelSpam::ChannelSpam()
    : mode(CSPAM_OFF), hidden(0), marked(0), clock_last_ms(0), clock_wraps(0), last_head(0), last_used(0) {
  scorer.setMode(SPAM_MODE_OFF);
  memset(last, 0, sizeof(last));
}

void ChannelSpam::setMode(uint8_t m) {
  if (m > CSPAM_HIDE) m = CSPAM_OFF;   // an unknown mode never filters
  mode = m;
  // The scorer runs in its drop mode whenever the companion filters: its
  // shouldDrop() then carries the threshold and the warm-up for mark and hide alike.
  scorer.setMode(m == CSPAM_OFF ? SPAM_MODE_OFF : SPAM_MODE_DROP);
}

uint32_t ChannelSpam::nowS(uint32_t now_ms) {
  if (now_ms < clock_last_ms) clock_wraps++;   // millis() wrapped (every 49.7 days)
  clock_last_ms = now_ms;
  return (uint32_t)((((uint64_t)clock_wraps << 32) | now_ms) / 1000);
}

void ChannelSpam::splitBody(const char* body, char* sender, size_t sender_sz, char* text, size_t text_sz) {
  sender[0] = 0;
  text[0] = 0;
  const size_t n = strlen(body);
  // Split on the first ": ", falling back to a bare ':' ("Alice:hi"), as the
  // repeaters do, so both score the same message from the same inputs.
  const char* colon = NULL;
  for (size_t i = 0; i + 1 < n; i++) {
    if (body[i] == ':' && body[i + 1] == ' ') { colon = &body[i]; break; }
  }
  if (!colon) colon = strchr(body, ':');
  if (!colon) {
    size_t cpy = n < text_sz - 1 ? n : text_sz - 1;
    memcpy(text, body, cpy);
    text[cpy] = 0;
    return;
  }
  size_t slen = (size_t)(colon - body);
  while (slen > 0 && (body[slen - 1] == ' ' || body[slen - 1] == '\t')) slen--;
  size_t cpy = slen < sender_sz - 1 ? slen : sender_sz - 1;
  memcpy(sender, body, cpy);
  sender[cpy] = 0;
  const char* tp = colon + 1;
  while (*tp == ' ' || *tp == '\t' || *tp == '\r' || *tp == '\n') tp++;
  const size_t tlen = strlen(tp);
  cpy = tlen < text_sz - 1 ? tlen : text_sz - 1;
  memcpy(text, tp, cpy);
  text[cpy] = 0;
}

bool ChannelSpam::scores(const uint8_t* secret, const char* channel_name) {
  static const uint8_t PUBLIC_KEY[16] = { 0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a,
                                          0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd, 0x72 };
  return channel_name[0] == '#' || memcmp(secret, PUBLIC_KEY, sizeof(PUBLIC_KEY)) == 0;
}

uint8_t ChannelSpam::check(uint32_t now_ms, uint8_t first_hop, uint8_t chash, uint8_t hops, uint16_t payload_len,
                           uint8_t chan_idx, const char* body) {
  if (mode == CSPAM_OFF) return CSPAM_PASS;
  const uint32_t now_s = nowS(now_ms);
  char sender[64], text[200];
  splitBody(body, sender, sizeof(sender), text, sizeof(text));
  const size_t text_len = strlen(text);
  const uint8_t s = scorer.score(now_s, first_hop, chash, hops, payload_len, sender, strlen(sender), text, text_len);
  bool spam = scorer.shouldDrop(s);
  // A reply to a sender just flagged (a bot answering the flood) is the
  // flood's echo, held with it as the repeaters hold it.
  if (!spam && !scorer.flags(s) && scorer.mentionsFlagged(now_s, text, text_len) && scorer.shouldDropReply()) spam = true;
  if (!spam) return CSPAM_PASS;
  if (mode == CSPAM_HIDE) {
    hidden++;
    remember(now_s, s, chan_idx, sender, text);
    return CSPAM_HELD;
  }
  marked++;
  return CSPAM_TAG;
}

size_t ChannelSpam::tagBody(const char* body, char* out, size_t out_sz) {
  const size_t n = strlen(body), tag = strlen(SPAM_TAG);
  if (n + tag + 1 > out_sz) return 0;
  // after "<sender>: " when there is one, so apps still show who sent it
  const char* colon = strstr(body, ": ");
  size_t head = colon ? (size_t)(colon - body) + 2 : 0;
  memcpy(out, body, head);
  memcpy(out + head, SPAM_TAG, tag);
  memcpy(out + head + tag, body + head, n - head + 1);
  return n + tag;
}

void ChannelSpam::remember(uint32_t now_s, uint8_t score, uint8_t chan_idx, const char* sender, const char* text) {
  ChannelSpamHidden& h = last[last_head];
  h.t_s = now_s;
  h.score = score;
  h.chan_idx = chan_idx;
  strncpy(h.sender, sender, CSPAM_SENDER_MAX);
  h.sender[CSPAM_SENDER_MAX] = 0;
  strncpy(h.text, text, CSPAM_TEXT_MAX);
  h.text[CSPAM_TEXT_MAX] = 0;
  last_head = (last_head + 1) % CSPAM_LAST;
  if (last_used < CSPAM_LAST) last_used++;
}

static void fmtAge(char* out, size_t len, uint32_t s) {
  if (s < 120) snprintf(out, len, "%lus", (unsigned long)s);
  else if (s < 7200) snprintf(out, len, "%lum", (unsigned long)(s / 60));
  else snprintf(out, len, "%luh", (unsigned long)(s / 3600));
}

void ChannelSpam::formatStatus(char* out, size_t len, uint32_t now_ms) {
  static const char* const names[] = { "off", "mark", "hide" };
  const uint32_t now_s = nowS(now_ms);
  int w = snprintf(out, len, "spam %s; threshold %u; scored %lu flagged %lu %s %lu", names[mode],
                   (unsigned)scorer.getThreshold(), (unsigned long)scorer.getScored(),
                   (unsigned long)scorer.getFlagged(), mode == CSPAM_MARK ? "marked" : "hidden",
                   (unsigned long)(mode == CSPAM_MARK ? marked : hidden));
  if (mode == CSPAM_OFF || w <= 0 || (size_t)w >= len) return;
  const uint32_t warm = scorer.warmRemaining(now_s);
  if (warm > 0) {
    snprintf(out + w, len - w, "; warming up %lum (nothing %s yet)", (unsigned long)((warm + 59) / 60),
             mode == CSPAM_MARK ? "marked" : "hidden");
  } else {
    snprintf(out + w, len - w, "; ready");
  }
}

void ChannelSpam::formatLast(char* out, size_t len, uint32_t now_ms, int skip) {
  const uint32_t now_s = nowS(now_ms);
  if (last_used == 0) {
    snprintf(out, len, "no hidden messages");
    return;
  }
  if (skip < 0) skip = 0;
  if (skip >= last_used) {
    snprintf(out, len, "only %d hidden", last_used);
    return;
  }
  size_t w = 0;
  out[0] = 0;
  for (int k = skip; k < last_used; k++) {
    const ChannelSpamHidden& h = last[(last_head - 1 - k + 2 * CSPAM_LAST) % CSPAM_LAST];
    char age[12], item[96];
    fmtAge(age, sizeof(age), now_s >= h.t_s ? now_s - h.t_s : 0);
    const int n = snprintf(item, sizeof(item), "%s%s ch%u %s: %s", k > skip ? " | " : "", age,
                           (unsigned)h.chan_idx, h.sender, h.text);
    if (n <= 0) break;
    const size_t need = (size_t)n + (k + 1 < last_used ? 9 : 0);   // room for " next=NN"
    if (w + need >= len) {
      if (k == skip) {   // the first one alone does not fit: cut its text
        snprintf(out, len, "%s", item);
        w = strlen(out);
        k++;
      }
      if (k < last_used) snprintf(out + w, len - w, " next=%d", k);
      return;
    }
    memcpy(out + w, item, (size_t)n + 1);
    w += (size_t)n;
  }
}

void ChannelSpam::resetCounters() {
  hidden = marked = 0;
  scorer.resetCounters();
  last_used = last_head = 0;
}

void ChannelSpam::cfgBytes(uint8_t out[CSPAM_CFG_BYTES]) const {
  out[0] = CSPAM_CFG_VERSION;
  out[1] = mode;
  out[2] = scorer.getThreshold();
}

bool ChannelSpam::cfgValid(const uint8_t* b, size_t len) {
  return len == CSPAM_CFG_BYTES && b[0] == CSPAM_CFG_VERSION && b[1] <= CSPAM_HIDE && b[2] <= 100;
}

void ChannelSpam::loadCfg(const uint8_t* b) {
  setMode(b[1]);
  setThreshold(b[2]);
}

#endif
