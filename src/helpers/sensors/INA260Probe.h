#pragma once

#include <stdint.h>

// INA219 has no identity register. Check for an INA260 before using the
// INA219 driver, which would otherwise accept any device that ACKs.
template <typename Wire>
bool isINA260(Wire& wire, uint8_t address) {
  auto matchesRegister = [&](uint8_t reg, uint16_t expected, uint16_t mask) {
    wire.beginTransmission(address);
    wire.write(reg);
    if (wire.endTransmission(false) != 0 || wire.requestFrom(address, uint8_t{2}) != 2) {
      return false;
    }
    const int high = wire.read();
    const int low = wire.read();
    return high >= 0 && low >= 0 && (((high << 8) | low) & mask) == expected;
  };

  return matchesRegister(0xfe, 0x5449, 0xffff) &&
         matchesRegister(0xff, 0x2270, 0xfff0);  // Ignore the die revision.
}
