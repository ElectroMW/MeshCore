// TxPower.h: which transmit powers a node may use.

#pragma once

#include <stdint.h>

// The most `set tx` may ask for: the board's own limit, where it has one (an
// amplifier that more would damage), or the most any radio here does.
#ifdef MAX_LORA_TX_POWER
static constexpr int TX_POWER_MAX_DBM = MAX_LORA_TX_POWER;
#else
static constexpr int TX_POWER_MAX_DBM = 30;
#endif
static constexpr int TX_POWER_MIN_DBM = -20;   // below what any radio here does

// Sets the radio to a saved power, or to one that works if the radio or the
// board doesn't allow it. Returns the power set.
//
// `in_use` is what the radio sends at when it refuses the saved power: after a
// restart, the board's LORA_TX_POWER. A refused setting stays there. It is not
// moved to the nearest power the chip does, because with an amplifier that can
// be far more than the node has ever sent. Only if it is above the setting is
// the next lower power that works used instead.
template <class Radio>
int8_t usableTxPower(Radio& radio, int8_t saved, int8_t in_use) {
  // Saved before the board had its limit (stock allows 22): use the limit. The
  // driver refuses more, and `in_use` could be far below it. Above 22 no chip
  // here ever took the setting, so that must not become the limit.
  if (saved > TX_POWER_MAX_DBM && saved <= 22) saved = TX_POWER_MAX_DBM;

  radio.setTxPower(saved);
  const bool accepted = radio.lastTxPowerOk();
  if (accepted && saved <= TX_POWER_MAX_DBM) return saved;

  int dbm = !accepted && in_use < saved ? in_use : saved;
  if (dbm > TX_POWER_MAX_DBM) dbm = TX_POWER_MAX_DBM;
  for (; dbm >= TX_POWER_MIN_DBM; dbm--) {
    radio.setTxPower((int8_t)dbm);
    if (radio.lastTxPowerOk()) return (int8_t)dbm;
  }
  radio.setTxPower(in_use);
  if (radio.lastTxPowerOk()) return in_use;
  radio.setTxPower(saved);   // it refuses everything, so this says nothing about the setting
  return saved;
}
