// BatteryFeature.h: for a feature that works with the battery gate.

#pragma once

#include <Mesh.h>

// Relays `exempt` answers true for go out even while repeating is suspended,
// and aren't counted as gated.
void setBatteryExemption(bool (*exempt)(const mesh::Packet* packet));

// Called once each time the gate suspends or resumes repeating, with the
// reading that caused it. Not called for an owner's own command.
void setBatteryAlert(void (*alert)(bool suspended, uint16_t mV));
