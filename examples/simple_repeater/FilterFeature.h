// FilterFeature.h: how other code reaches the packet filter.
//
// Code that attaches to the filter (the NOC feed) includes this and calls
// filterRules() from its own feature's setup() or hooks, for example:
//
//   filterRules().setRuleSource(&mySource);
//   filterRules().allowAuthenticatedManagementForward(packet);
//   filterRules().setRssiSource(myFunction);   // BBN Brew: dead-pair backoff
//
// It never creates a FilterRules of its own: this is the one the repeater uses,
// and it is the one saved in the settings file.

#pragma once

#include "PacketFilter.h"
#include "RepeaterFeature.h"

RepeaterFeature& filterFeature();
FilterRules& filterRules();
