// RepeaterFeatureList.cpp: which features are in this build, and in what order.
//
// The order matters: every hook in RepeaterFeature.h runs from top to bottom.
// Each feature adds its one line straight under its own heading and changes
// nothing else here, so branches that add different features merge cleanly.
// Leave the headings and the blank lines around them in place. The line is:
//
//   RepeaterFeature& exampleFeature(); features.add(exampleFeature());
//
// Order inside a heading:
// - Fleet management goes above the battery gate. The gate keeps messages from
//   everything below it while the battery is low, and that's when the owner
//   most needs fleet commands to get through.
//
// Network control's channel key is offered before the filter's keys. It used
// to come last unless forwarding was paused. That only matters when more
// channels share one tag byte than the four the mesh code will try.

#include "RepeaterFeatures.h"

#ifdef KEEP_STOCK_SETTINGS
  void addUnfinishedMove(RepeaterFeatures& features);   // StockSettingsEsp32.cpp
#endif

void addRepeaterFeatures(RepeaterFeatures& features) {

#ifdef KEEP_STOCK_SETTINGS
  // --- A move from stock that isn't finished: first, because it refuses some commands ---
  addUnfinishedMove(features);   // adds nothing on a normal start
#endif

  // --- Network control: first, so its messages get through whatever follows ---


  // --- Power, fleet management and dead-pair backoff: can stop a packet before the filter counts it ---


  // --- Relay protection: before any filtering that could delay or stop a relay ---


  // --- Packet filter ---


  // --- Dale's filtering ---


  // --- Mesh clock ---


  // --- Everything that must not see a packet the filter dropped ---


  // --- Dale's extras ---


  // --- Other features of this fork ---

}
