#pragma once
struct Ed25519 {   // for Identity.cpp. Nothing here checks a signature
  static bool verify(const uint8_t*, const uint8_t*, const void*, size_t) { return false; }
};
