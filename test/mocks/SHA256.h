#pragma once

#include <stdint.h>
#include <stddef.h>

// Mock SHA256 for native testing — deterministic but not cryptographic.
// finalize() writes real (non-garbage) output so calculatePacketHash() produces
// distinguishable results for packets with different payloads.
#include <string.h>

// Test-only instrumentation: number of finalize() calls, so a test can assert
// that a decision path did (or did not) hash a packet. An inline function
// holding the counter gives every native environment one shared instance
// without needing a definition in each build.
inline uint32_t& mockShaFinalizeCount() {
  static uint32_t n = 0;
  return n;
}

class SHA256 {
  uint8_t _state[32];
  size_t _len;
  uint32_t _mac = 2166136261u;
public:
  SHA256() : _len(0) { memset(_state, 0, sizeof(_state)); }

  void update(const void* data, size_t len) {
    const uint8_t* bytes = static_cast<const uint8_t*>(data);
    for (size_t i = 0; i < len; i++) {
      uint8_t b = bytes[i];
      _state[_len % 32] ^= b;
      _state[(_len + 1) % 32] += (uint8_t)((b >> 1) | (b << 7));
      _mac = (_mac ^ b) * 16777619u;
      _len++;
    }
  }

  void finalize(uint8_t* hash, size_t hashLen) {
    mockShaFinalizeCount()++;
    for (size_t i = 0; i < hashLen; i++) {
      hash[i] = _state[i % 32];
    }
  }

  // Not an HMAC either, but the result depends on every byte of the key and the
  // data. Not counted above.
  void resetHMAC(const uint8_t* key, size_t keyLen) {
    _mac = 2166136261u;
    update(key, keyLen);
  }
  void finalizeHMAC(const uint8_t* key, size_t keyLen, uint8_t* hash, size_t hashLen) {
    update(key, keyLen);
    for (size_t i = 0; i < hashLen; i++) hash[i] = (uint8_t)(_mac >> (8 * (i % 4)));
  }
};
