// RepeaterFeatureList.cpp: which features are in this build, and in what order.
//
// The order matters: every hook in RepeaterFeature.h runs from top to bottom.
// Each feature adds its one line straight under its own heading and changes
// nothing else here, so branches that add different features merge cleanly.
// Leave the headings and the blank lines around them in place. The line is:
//
//   RepeaterFeature& exampleFeature(); features.add(exampleFeature());

#include "RepeaterFeatures.h"

void addRepeaterFeatures(RepeaterFeatures& features) {

  // --- Network control: first, so its messages get through whatever follows ---


  // --- Power, fleet management and dead-pair backoff: can stop a packet before the filter counts it ---


  // --- Packet filter ---
  RepeaterFeature& filterFeature(); features.add(filterFeature());


  // --- Mesh clock ---


  // --- Everything that must not see a packet the filter dropped ---

}
