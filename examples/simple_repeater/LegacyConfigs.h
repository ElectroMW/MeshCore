// LegacyConfigs.h, one-time importers from the pre-unified per-feature
// stores (/filter_cfg, /batt_cfg, /fleet_cfg, /bot_cfg, /meshclock,
// /radio2_cfg, /ham_cfg, /mqtt_prefs).
// The original files are kept for rollback. Regular saves use /fork_cfg.

#pragma once

#include <Arduino.h>
#include <helpers/IdentityStore.h>

class FilterRules;
class BatteryGate;
class FleetManager;
class ChatBot;
class MeshClockSync;
class Radio2;
class HamMode;

// Import every legacy store that exists into the live objects (calling the
// old per-feature load()s, so .bak fallback and the filter/clock stepwise
// migrations apply unchanged). The MQTT observer config is loaded by
// MQTTObserver::begin() before ForkConfig::begin() runs, so it needs no
// importer here. FilterRules::begin() always runs so a fresh node gets the
// Public channel provision exactly as before.
void importLegacyConfigs(FILESYSTEM* fs, FilterRules& filter, BatteryGate& batt,
                         FleetManager& fleet, ChatBot& bot, MeshClockSync& clock,
                         Radio2& radio2, HamMode& ham);
