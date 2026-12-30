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
// The NOC's names feature (nocNamesFeature) is the one line outside its heading: it must be the
// last feature above the filter, so it stands just above the filter's heading.
//
// Network control's channel key is offered before the filter's keys. It used
// to come last unless forwarding was paused. That only matters when more
// channels share one tag byte than the four the mesh code will try.

#include "RepeaterFeatures.h"

void addRepeaterFeatures(RepeaterFeatures& features) {

  // --- Network control: first, so its messages get through whatever follows ---
  RepeaterFeature& nocFeature(); features.add(nocFeature());


  // --- Power, fleet management and dead-pair backoff: can stop a packet before the filter counts it ---
  RepeaterFeature& fleetFeature(); features.add(fleetFeature());
  RepeaterFeature& fleetBattery(); features.add(fleetBattery());
  RepeaterFeature& fleetRelay(); features.add(fleetRelay());
  RepeaterFeature& batteryFeature(); features.add(batteryFeature());
  RepeaterFeature& powerFeature(); features.add(powerFeature());
#if __has_include("FilterFeature.h")   // it works through the packet filter
  RepeaterFeature& deadPairFeature(); features.add(deadPairFeature());
#endif


  // --- Relay protection: before any filtering that could delay or stop a relay ---
  RepeaterFeature& relayProtection(); features.add(relayProtection());


  RepeaterFeature& nocNamesFeature(); features.add(nocNamesFeature());   // the NOC's: directly above the filter
  // --- Packet filter ---
  RepeaterFeature& filterFeature(); features.add(filterFeature());


  // --- Dale's filtering ---
  RepeaterFeature& trafficFeature(); features.add(trafficFeature());


  // --- Mesh clock ---
  RepeaterFeature& clockFeature(); features.add(clockFeature());


  // --- Everything that must not see a packet the filter dropped ---
  RepeaterFeature& botFeature(); features.add(botFeature());


  // --- Dale's extras ---
  RepeaterFeature& sysFeature(); features.add(sysFeature());
  RepeaterFeature& oldCopiesFeature(); features.add(oldCopiesFeature());
  RepeaterFeature& oldBbnSettings(); features.add(oldBbnSettings());   // below the features it sets


  // --- Other features of this fork ---
#ifdef WITH_MQTT_OBSERVER
  RepeaterFeature& observerFeature(); features.add(observerFeature());
#endif
  RepeaterFeature& hamFeature(); features.add(hamFeature());

  RepeaterFeature& identitySignFeature(); features.add(identitySignFeature());

}
