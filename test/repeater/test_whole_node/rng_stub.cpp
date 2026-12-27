// The Crypto library's own random numbers. The repeater never uses them.
#include <Arduino.h>
#include <RNG.h>
RNGClass::RNGClass() {}
RNGClass::~RNGClass() {}
void RNGClass::rand(uint8_t* data, size_t len) { while (len--) *data++ = (uint8_t)::random(256); }
RNGClass RNG;
