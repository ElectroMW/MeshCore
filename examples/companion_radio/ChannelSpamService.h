#pragma once

// ChannelSpamService: the `spam` command, and ChannelSpam's files. Commands only
// change memory; service() does every file write, from the main loop.

#include "ChannelSpam.h"
#ifdef WITH_CHANNEL_SPAM

#include <Arduino.h>
#include <helpers/IdentityStore.h>   // FILESYSTEM

#define CSPAM_REPLY_MAX 157   // a 160-byte reply buffer, less the "xx|" an app may put first
#define CSPAM_SAVE_FIRST_S  3600UL    // the first save of what it learned, after switching on
#define CSPAM_SAVE_EVERY_S  86400UL   // then once a day, if it has scored anything since

class ChannelSpamService {
public:
  ChannelSpam spam;

  // `extra` is the companion's second filesystem, or NULL.
  void begin(FILESYSTEM* fs, FILESYSTEM* extra, uint32_t now_ms);
  void service(uint32_t now_ms);
  // `sub` is what follows "spam". `reply` holds CSPAM_REPLY_MAX bytes.
  void command(const char* sub, char* reply, uint32_t now_ms);

private:
  FILESYSTEM* _fs = NULL;
  FILESYSTEM* _extra = NULL;
  uint8_t _saved[CSPAM_CFG_BYTES];   // the settings on flash
  bool _off_pending = false;         // `spam off`: save the memory first, then free it
  uint32_t _cfg_try_s = 0, _cfg_wait_s = 0;
  uint32_t _memory_at_s = 0, _memory_mark = 0;

  void restore(uint32_t now_s);
  bool saveMemory(uint32_t now_s);
};

#endif
