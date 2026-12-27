// BatteryGate.h — suspend repeating below a configurable battery voltage, for
// the simple_repeater firmware. BatteryFeature.cpp connects it to the repeater.
//
// By Jason Huebert, from his MeshCore fork.
//
// The node samples its battery every 30 s from the main loop and, using a
// lower/upper threshold pair (hysteresis) plus debounce in both directions,
// suspends all packet forwarding while the battery is low. The node itself
// stays fully reachable: CLI replies and status responses are originated,
// never forwarded, and the node's own adverts continue.
//
// The suspended flag is RAM-only — recomputed from the live voltage after
// every boot — so a reboot mid-suspend can never leave the repeater off after
// the battery recovers. Only the thresholds (and enabled flag) persist, in the
// added features' settings file. A /batt_cfg from older firmware is read once.
//
// A reading too low for any board to be running on isn't a battery reading:
// the board has no battery sense, or it has failed. It never suspends, and it
// ends a suspension, so a fault can't leave a repeater off the air for good.
//
// Manual "set off" (_prefs.disable_fwd) is orthogonal and unaffected: the
// gate only controls its own suspension.
//
// CLI: "battery ..." commands, handled by batteryCLI() (see BatteryGate.cpp).

#ifndef _BATTERY_GATE_H
#define _BATTERY_GATE_H

#include <Arduino.h>
#include <Mesh.h>
#include <helpers/IdentityStore.h>   // FILESYSTEM typedef
#include "PersistUtil.h"

// accepted threshold range, in millivolts
#define BATT_MV_MIN  1
#define BATT_MV_MAX  10000

// below this, the board isn't measuring a battery at all (it reports 0 when it
// can't, and an open sense pin can float to a volt or two). No supported board
// runs below about 2.4 V: the ESP32's brown-out is 2.43 V, and every cell here is
// single Li-ion/LiPo whose protection cuts at 2.5 V or more (the code's own
// 0% point is 3.0 V, the nRF52 boot lock 3.3 V), so nothing real reads lower.
#define BATT_MV_READABLE  2000

class ForkWriter;
class ForkReader;

class BatteryGate {
  bool enabled;
  bool suspended;             // RAM-only; never persisted
  uint16_t suspend_mV;        // suspend when voltage falls below this
  uint16_t resume_mV;         // resume when voltage rises to this (hysteresis)
  uint8_t transition_count;   // consecutive readings qualifying for the opposite state
  uint32_t drops;             // packets gated while suspended (RAM-only)
  // One-shot state-change readout (RAM-only, never persisted): set at a
  // suspend/resume flip in sample() and consumed by takeStateChange(). One slot
  // suffices because loop() samples at most once per pass and the drain follows
  // immediately.
  bool change_pending;
  bool change_suspended;      // the state after the transition
  uint16_t change_mv;         // the reading that triggered it
  // Sampling schedule: an explicit "sample next loop" flag plus the time of the
  // last sample. A deadline stored as an absolute millis() value cannot tell a
  // wrapped deadline from an unarmed timer, and 0 as a sentinel conflates the
  // two. uint32_t (not unsigned long) so host tests model the MCU's 32-bit
  // millis() wrap.
  uint32_t last_sample_ms;
  bool sample_pending;
  bool fork_managed_ = false;
  LazySave save_flag;         // needs save, written back by loop()

public:
  bool forkWrite(ForkWriter& out);
  bool forkRead(ForkReader& in, uint32_t end, bool apply);
  void forkReset() { resetToDefaults(); save_flag.reset(); }
  bool forkDirty() const { return save_flag.isDirty(); }
  void forkClearDirty() { save_flag.clear(); }
  void setForkManaged(bool managed) { fork_managed_ = managed; }
  void forkImportLegacy(FILESYSTEM* fs);
  void forkRemoveLegacy(FILESYSTEM* fs);

  BatteryGate();

  void begin(FILESYSTEM* fs);                      // load persisted config
  void loop(FILESYSTEM* fs, mesh::MainBoard& board);  // periodic sample + lazy save

  bool isEnabled() const { return enabled; }
  bool isSuspended() const { return suspended; }
  uint16_t getSuspendMilliVolts() const { return suspend_mV; }
  uint16_t getResumeMilliVolts() const { return resume_mV; }
  uint32_t getDropCount() const { return drops; }

  // Take the pending suspend/resume transition, if any: writes the new state
  // and the reading that caused it to the out-params (either may be NULL),
  // consumes it, and returns true. Returns false when no transition is pending.
  // RAM-only; a reload or reset clears any pending event so it never alerts late.
  bool takeStateChange(bool* suspended_now, uint16_t* mv);

  // Packet-path hook: returns false when forwarding is suspended, counting the
  // gated packet. Reads the cached flag only — no ADC access on the packet path.
  bool checkForward() {
    if (suspended) { drops++; return false; }
    return true;
  }

  // gate on/off; disabling also lifts any current suspension
  void setEnabled(bool on);

  // set thresholds and enable the gate; false if invalid (resume must be
  // strictly greater than suspend). Applies on the next sample, which is
  // taken immediately on the following loop().
  bool setThresholds(uint16_t suspend, uint16_t resume);

  // take one reading and apply debounce + hysteresis
  void sample(mesh::MainBoard& board);

  void markDirty() { save_flag.markDirty(); }

  // persistence: thresholds and enabled flag only (never the suspended state)
  void load(FILESYSTEM* fs);
  bool save(FILESYSTEM* fs);

private:
  // state of a fresh node, and the baseline load() resets to before reading
  void resetToDefaults();
};

// CLI command handler: invoke with the command after "battery" (prefix
// removed). Replies must fit the 160-byte CLI reply buffer.
void batteryCLI(BatteryGate& gate, mesh::MainBoard& board, const char* command, char* reply);

#endif // _BATTERY_GATE_H
