#pragma once
// The real SHA-256, in place of the one in test/mocks: channel tags, channel keys and message
// checks have to come out as on the air. Tests only.
#include <stddef.h>
#include <stdint.h>
#include <string.h>

// How many keys were tried on a message.
inline uint32_t& hmacCount() {
  static uint32_t n = 0;
  return n;
}

class SHA256 {
  uint32_t _h[8];
  uint8_t _block[64];
  uint64_t _size;
  static uint32_t rotate(uint32_t x, int n) { return x >> n | x << (32 - n); }
  void block() {
    static const uint32_t k[64] = {
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
    uint32_t w[64], v[8];
    for (int i = 0; i < 16; i++) {
      w[i] = uint32_t(_block[4 * i]) << 24 | uint32_t(_block[4 * i + 1]) << 16 | uint32_t(_block[4 * i + 2]) << 8 | _block[4 * i + 3];
    }
    for (int i = 16; i < 64; i++) {
      w[i] = w[i - 16] + (rotate(w[i - 15], 7) ^ rotate(w[i - 15], 18) ^ w[i - 15] >> 3) + w[i - 7] +
             (rotate(w[i - 2], 17) ^ rotate(w[i - 2], 19) ^ w[i - 2] >> 10);
    }
    memcpy(v, _h, sizeof(v));
    for (int i = 0; i < 64; i++) {
      const uint32_t a = v[7] + (rotate(v[4], 6) ^ rotate(v[4], 11) ^ rotate(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + k[i] + w[i];
      const uint32_t b = (rotate(v[0], 2) ^ rotate(v[0], 13) ^ rotate(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
      memmove(v + 1, v, 7 * sizeof(v[0]));
      v[4] += a;
      v[0] = a + b;
    }
    for (int i = 0; i < 8; i++) _h[i] += v[i];
  }
  void pad(const uint8_t* key, size_t size, uint8_t with) {
    uint8_t padded[64] = {};
    memcpy(padded, key, size);   // no key here is longer than a block
    for (uint8_t& b : padded) b ^= with;
    reset();
    update(padded, sizeof(padded));
  }
public:
  SHA256() { reset(); }
  void reset() {
    static const uint32_t start[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(_h, start, sizeof(_h));
    _size = 0;
  }
  void update(const void* data, size_t size) {
    for (size_t i = 0; i < size; i++) {
      _block[_size++ % 64] = static_cast<const uint8_t*>(data)[i];
      if (_size % 64 == 0) block();
    }
  }
  void finalize(void* hash, size_t size) {
    const uint64_t bits = _size * 8;
    const uint8_t one = 0x80, zero = 0;
    update(&one, 1);
    while (_size % 64 != 56) update(&zero, 1);
    for (int i = 7; i >= 0; i--) { const uint8_t b = bits >> (8 * i); update(&b, 1); }
    for (size_t i = 0; i < size && i < 32; i++) static_cast<uint8_t*>(hash)[i] = _h[i / 4] >> (24 - 8 * (i % 4));
  }
  void resetHMAC(const void* key, size_t size) { pad(static_cast<const uint8_t*>(key), size, 0x36); }
  void finalizeHMAC(const void* key, size_t size, void* hash, size_t hashSize) {
    hmacCount()++;
    uint8_t inner[32];
    finalize(inner, sizeof(inner));
    pad(static_cast<const uint8_t*>(key), size, 0x5C);
    update(inner, sizeof(inner));
    finalize(hash, hashSize);
  }
};
