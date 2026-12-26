#pragma once

#include "SpamScorer.h"
#include <memory>
#include <new>

// Apply local settings and NOC leases to Dale's scorer. Allocate its working
// state only when the first eligible message arrives.
class FilterSpamScorer {
public:
  static constexpr uint8_t MODE_OFF = SPAM_MODE_OFF;
  static constexpr uint8_t MODE_SHADOW = SPAM_MODE_SHADOW;
  static constexpr uint8_t MODE_DROP = SPAM_MODE_DROP;

  static uint8_t defaultMode() { return SPAM_DEFAULT_MODE <= MODE_DROP ? SPAM_DEFAULT_MODE : MODE_OFF; }
  static uint8_t defaultThreshold() { return 90; }

  void resetAll() {
    _scorer.reset();
    _mode = defaultMode();
    _threshold = defaultThreshold();
    resetCounters();
  }

  void setMode(uint8_t mode) {
    _mode = mode <= MODE_DROP ? mode : MODE_OFF;
    if (_mode == MODE_OFF) _scorer.reset();
    else if (_scorer) _scorer->setMode(_mode);
  }
  uint8_t getMode() const { return _mode; }
  void setThreshold(uint8_t value) {
    _threshold = value > 100 ? 100 : value;
    if (_scorer) _scorer->setThreshold(_threshold);
  }
  uint8_t getThreshold() const { return _threshold; }

  uint8_t evaluate(uint32_t now, uint8_t firstHop, uint8_t channel, uint8_t hops, uint16_t payloadSize,
                   const char* sender, size_t senderSize, const char* text, size_t textSize) {
    if (_mode == MODE_OFF) return 0;
    if (!_scorer) {
      _scorer.reset(new (std::nothrow) SpamScorer);
      if (!_scorer) return 0;
      _scorer->setMode(_mode);
      _scorer->setThreshold(_threshold);
    }
    const uint8_t score = _scorer->score(now, firstHop, channel, hops, payloadSize,
                                         sender, senderSize, text, textSize);
    ++_scored;
    if (_scorer->flags(score)) ++_flagged;
    return score;
  }

  bool isUnfamiliarName(const char* sender, uint32_t now) {
    return _scorer && _scorer->isUnfamiliarName(sender, now);
  }

  bool shouldDrop(uint8_t score) const { return _scorer && _scorer->shouldDrop(score); }
  uint32_t warmRemainingSeconds(uint32_t now) const {
    return _scorer ? _scorer->warmRemaining(now) : SPAM_WARMUP_S;
  }
  uint32_t getScored() const { return _scored; }
  uint32_t getFlagged() const { return _flagged; }
  uint32_t getDropped() const { return _dropped; }
  void noteDropped() { ++_dropped; }
  void resetCounters() { _scored = _flagged = _dropped = 0; }

private:
  std::unique_ptr<SpamScorer> _scorer;
  uint8_t _mode = defaultMode();
  uint8_t _threshold = defaultThreshold();
  uint32_t _scored = 0, _flagged = 0, _dropped = 0;
};
