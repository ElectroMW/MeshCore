#pragma once

#include <stdio.h>
#include <initializer_list>

// Filter CLI arguments shared by the XIAO workload and the native rule test.
template <typename Apply>
bool loadBenchFilters(Apply apply) {
  for (const auto* setting : {"clear", "on", "ratelimit advert 24", "ratelimit clear", "spam drop"}) {
    if (!apply(setting)) return false;
  }

  char setting[96];
  for (unsigned i = 0; i < 8; ++i) {
    snprintf(setting, sizeof(setting), "chan add #bench%u", i);
    if (!apply(setting)) return false;
  }
  // Scan twenty nonmatching rules before reaching deliberate hits near the tail.
  for (unsigned i = 0; i < 20; ++i) {
    snprintf(setting, sizeof(setting), "add type=txt chan=Public sender=^Bench$ text=^never%02u", i);
    if (!apply(setting)) return false;
  }

  for (const auto* rule : {"add type=txt chan=Public sender=^DropName$",
                           "add type=txt chan=Public text=^BLOCK",
                           "add type=req route=flood hops=[20,*]",
                           "add type=txt chan=Public text=^PASS action=forward"}) {
    if (!apply(rule)) return false;
  }
  return true;
}
