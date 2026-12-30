#pragma once

#include <stdint.h>

// The register also holds unrelated bits. Leave it untouched if reading fails.
template <typename ReadRegister, typename WriteRegister>
void applySX1262AgcPatch(ReadRegister read, WriteRegister write) {
  constexpr uint16_t reg = 0x08B5;
  uint8_t value;
  if (read(reg, &value, 1) != 0) return;
  value |= 0x01;
  write(reg, &value, 1);
}
