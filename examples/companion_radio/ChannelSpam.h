#pragma once

// ChannelSpam: the repeaters' spam scorer, run on a companion so its owner can
// choose not to see channel spam.
//
// Each Public or #hashtag channel message the companion receives is scored
// just before it is queued for the app. The owner picks what happens to spam:
//
//   off   nothing is scored (the default: nobody is filtered unless they ask)
//   mark  spam is delivered with SPAM_TAG in front of its text; a very long
//         message can lose its last few characters to it
//   hide  spam is held back; the last CSPAM_LAST are kept for `spam last`
//
// The scorer judges how a message is sent (rotating names, bursts through one
// repeater, a line pushed by many new names), never what it says. It warms up
// for SPAM_WARMUP_S (an hour) the first time it is switched on, learning the
// regulars before it marks or hides anything; its memory of names is saved, so
// a reboot does not start the warm-up again.
//
// This file holds no I/O: ChannelSpamService saves the settings and the scorer's
// memory from the main loop, never inside a command.
//
// The scorer is part of the repeater's filtering. In a branch without it, this
// filter isn't built, and the companion is as it was. By Dale Ruane.
// NO_CHANNEL_SPAM leaves it out on boards that have no room for it.

#if __has_include("../simple_repeater/SpamScorer.h") && !defined(NO_CHANNEL_SPAM)
#define WITH_CHANNEL_SPAM 1

#include <stdint.h>
#include <stddef.h>
#include "../simple_repeater/SpamScorer.h"

#define CSPAM_OFF   0
#define CSPAM_MARK  1
#define CSPAM_HIDE  2

#define CSPAM_PASS  0   // deliver as it came
#define CSPAM_TAG   1   // deliver with SPAM_TAG in front of the text
#define CSPAM_HELD  2   // do not deliver

#ifndef CSPAM_LAST
  #define CSPAM_LAST 16              // hidden messages kept for `spam last`
#endif
#define CSPAM_SENDER_MAX 20          // sender bytes kept per hidden message
#define CSPAM_TEXT_MAX   48          // text bytes kept per hidden message
#define SPAM_TAG "[spam] "

#define CSPAM_CFG_VERSION 1
#define CSPAM_CFG_BYTES   3          // version, mode, threshold

struct ChannelSpamHidden {
  uint32_t t_s;                      // ChannelSpam clock (uptime seconds)
  uint8_t score;
  uint8_t chan_idx;
  char sender[CSPAM_SENDER_MAX + 1];
  char text[CSPAM_TEXT_MAX + 1];
};

class ChannelSpam {
public:
  ChannelSpam();

  uint8_t getMode() const { return mode; }
  // Switches the scorer on (it learns in mark and hide alike) or off, which
  // frees its memory until it is switched on again.
  void setMode(uint8_t m);
  uint8_t getThreshold() const { return scorer.getThreshold(); }
  void setThreshold(uint8_t t) { scorer.setThreshold(t); }

  // Uptime in seconds from millis(), carried across the 49.7-day wrap.
  uint32_t nowS(uint32_t now_ms);

  // Public (by its well-known key) and #hashtag channels: what the model was
  // trained on. Private channels are their members' own and are never scored.
  static bool scores(const uint8_t* secret, const char* channel_name);

  // Judge one decrypted channel message. `body` is the on-air "<sender>: <text>"
  // form the companion receives; first_hop is the first repeater on a flood path
  // (0 for direct), chash the channel's on-air hash byte.
  uint8_t check(uint32_t now_ms, uint8_t first_hop, uint8_t chash, uint8_t hops, uint16_t payload_len,
                uint8_t chan_idx, const char* body);

  // The text to deliver for CSPAM_TAG: SPAM_TAG goes after "<sender>: ", so apps
  // still show who sent it. Returns the length written (0 if it did not fit).
  static size_t tagBody(const char* body, char* out, size_t out_sz);

  // Split "<sender>: <text>" as the repeaters do (CliUtil.h parseGroupText).
  static void splitBody(const char* body, char* sender, size_t sender_sz, char* text, size_t text_sz);

  void formatStatus(char* out, size_t len, uint32_t now_ms);
  // Newest first, skipping `skip`; ends with "next=N" when more did not fit.
  void formatLast(char* out, size_t len, uint32_t now_ms, int skip);
  void resetCounters();

  // Settings record for the companion to save (CSPAM_CFG_BYTES).
  void cfgBytes(uint8_t out[CSPAM_CFG_BYTES]) const;
  static bool cfgValid(const uint8_t* b, size_t len);
  void loadCfg(const uint8_t* b);

  SpamScorer& spamScorer() { return scorer; }
  uint32_t getHidden() const { return hidden; }
  uint32_t getMarked() const { return marked; }
  int lastCount() const { return last_used; }

private:
  SpamScorer scorer;
  uint8_t mode;
  uint32_t hidden, marked;
  uint32_t clock_last_ms, clock_wraps;
  ChannelSpamHidden last[CSPAM_LAST];
  int last_head, last_used;
  void remember(uint32_t now_s, uint8_t score, uint8_t chan_idx, const char* sender, const char* text);
};

#endif
