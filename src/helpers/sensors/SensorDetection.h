#pragma once

#include <stdint.h>

template <typename Wire>
bool hasTIManufacturerID(Wire& wire, uint8_t addr) {
  wire.beginTransmission(addr);
  wire.write(0xFE);
  if (wire.endTransmission() != 0 || wire.requestFrom(addr, (uint8_t)2) != 2) return false;
  const int high = wire.read();
  const int low = wire.read();
  return high == 0x54 && low == 0x49;
}

inline bool bsecProbeSucceeded(int deviceStatus, int libraryStatus) {
  // BME68X_OK and BSEC_OK are both zero.
  return deviceStatus == 0 && libraryStatus == 0;
}
