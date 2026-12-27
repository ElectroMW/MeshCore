// The parts of the Crypto library that the repeater uses. Left to PlatformIO, all of
// it would be built, and the rest needs a real chip.
#include <Arduino.h>
#include <AES128.cpp>
#include <AESCommon.cpp>
#include <BigNumberUtil.cpp>
#include <BlockCipher.cpp>
#include <Crypto.cpp>
#include <Curve25519.cpp>
#include <Ed25519.cpp>
#include <Hash.cpp>
#include <SHA256.cpp>
#include <SHA512.cpp>

// Its own random numbers. The repeater never uses them.
#include <RNG.h>
RNGClass::RNGClass() {}
RNGClass::~RNGClass() {}
void RNGClass::rand(uint8_t* data, size_t len) { while (len--) *data++ = (uint8_t)::random(256); }
RNGClass RNG;
