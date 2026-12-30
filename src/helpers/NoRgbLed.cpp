// The ESP32 framework's digitalWrite() can also light an RGB LED on a made-up pin
// number, so every build carries the driver for one: about 10 KB. NO_RGB_LED is for
// boards that have no such LED. With this in its place, the linker leaves it out.
#if defined(ESP32) && defined(NO_RGB_LED)

#include <Arduino.h>

void neopixelWrite(uint8_t pin, uint8_t red_val, uint8_t green_val, uint8_t blue_val) { }

#endif
