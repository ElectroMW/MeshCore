// AdminRecovery.h: `admin prepare` and `admin confirm <code> <command>`.
//
// A repeater ignores an admin's message dated earlier than the last one, which stops recorded
// messages being replayed. It also locks an admin out after one message dated too far ahead. These
// two commands are answered whatever their date, so they need their own protection from replay:
//
// - `admin prepare` carries no command. Replayed, it can only ask for a code, which goes to the
//   admin encrypted. While a code is live, asking again gives that code with the time it has left:
//   it's never replaced, and never extended.
// - `admin confirm` runs its command only with that admin's live code, and uses the code up.
// - Every other answer is limited, so replays can't keep the repeater transmitting: a code is shown
//   MAX_SHOWN times in its life, and errors share one limit of their own. Two limits, because
//   replayed errors must not use up the answers an admin needs to get a code. Neither limit is
//   ever applied to a live code that comes with a command to run.
// - The key and the 16-byte cipher blocks are the same in both directions, so an answer must not
//   hold blocks that a confirm could be built from. It never starts with `admin confirm <code>`,
//   and the code never sits at the same place in a block as it does in a command. So a confirm must
//   have exactly one space before the code: more would move the code to where a reply has it.
//
// Codes are in RAM only and are counted in uptime, not clock time.

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <Utils.h>
#include "RateLimiter.h"

class AdminRecovery {
public:
  static constexpr size_t CODE_SIZE = 16;
  static constexpr int SLOTS = 8;              // admins with a code at the same time
  static constexpr uint64_t LIFETIME_MS = 120000;
  static constexpr uint8_t MAX_SHOWN = 4;      // answers holding the same code
  static constexpr uint16_t MAX_ERRORS = 4;    // in ERROR_SECS, all admins together
  static constexpr uint32_t ERROR_SECS = 120;

  // An app may put `xx|` in front of a command. The same rule as MyMesh::handleCommand().
  static size_t prefixLength(const char* text) { return strlen(text) > 4 && text[2] == '|' ? 3 : 0; }

  // True for the two commands, right or wrong: those are the only ones that may skip the date check.
  static bool isRecovery(const char* text) {
    text += prefixLength(text);
    return (strncmp(text, "admin prepare", 13) == 0 || strncmp(text, "admin confirm", 13) == 0) &&
           (text[13] == 0 || text[13] == ' ');
  }

  // Handles a text for which isRecovery() is true. `now` is uptime, `fresh` a code never used
  // before, and `busy` means a region load is open, which would swallow the command.
  // False: do nothing and send nothing, not even an acknowledgement.
  // True: `reply` is the answer, unless `run` is set: that is the command to run now, once.
  bool handle(const char* text, const uint8_t* owner, uint64_t now, const uint8_t (&fresh)[CODE_SIZE],
              bool busy, char* reply, const char*& run) {
    run = nullptr;
    const size_t prefix = prefixLength(text);
    const bool confirm = text[prefix + 6] == 'c';
    const char* arg = text + prefix + 13;
    if (confirm) {
      if (*arg) arg++;   // one space only, see above
    } else {
      arg = skipSpaces(arg);
    }
    Slot* slot = find(owner);

    const char* error = nullptr;
    if (confirm) {
      error = "Error: wrong or expired code. If you sent it before, check the setting. Send admin prepare";
      if (slot && holdsCode(*slot, arg)) {
        const char* command = skipSpaces(arg + 2 * CODE_SIZE);
        if (slot->used) {
          error = "Error: code already used. Its command ran once, not again: check the setting";
        } else if (!isLive(*slot, now)) {
          // as for a wrong code
        } else if (*command == 0) {
          error = "Error: add the command: admin confirm <code> <command>";
        } else if (!busy) {
          slot->used = true;
          run = command;
          return true;
        }
      }
    } else if (*arg) {
      error = "Error: send admin prepare alone, then admin confirm <code> <command>";
    }
    if (busy) error = "Error: finish region loading before admin recovery";

    if (!error && !slot) slot = freeSlot(now);
    if (!error && !slot) error = "Error: too many admins have a code, wait 2 minutes";

    memcpy(reply, text, prefix);
    reply += prefix;
    if (error) {
      if (!_errors.allow((uint32_t)(now / 1000))) return false;
      strcpy(reply, error);
      return true;
    }
    if (isLive(*slot, now)) {
      if (slot->shown >= MAX_SHOWN) return false;
    } else {
      memcpy(slot->owner, owner, sizeof(slot->owner));
      memcpy(slot->code, fresh, CODE_SIZE);
      slot->expires = now + LIFETIME_MS;
      slot->used = false;
      slot->shown = 0;
    }
    slot->shown++;
    char hex[2 * CODE_SIZE + 1];
    mesh::Utils::toHex(hex, slot->code, CODE_SIZE);
    // Changing the text before the code moves it in its cipher block: see the test.
    sprintf(reply, "Now send: admin confirm %s <command> (%u s left)", hex,
            (unsigned)((slot->expires - now + 999) / 1000));
    return true;
  }

private:
  struct Slot {
    uint8_t owner[PUB_KEY_SIZE];
    uint8_t code[CODE_SIZE];
    uint64_t expires;   // 0: never held a code
    bool used;
    uint8_t shown;
  };

  static const char* skipSpaces(const char* s) {
    while (*s == ' ') s++;
    return s;
  }

  static bool isLive(const Slot& slot, uint64_t now) { return !slot.used && now < slot.expires; }

  // Does `hex` start with this slot's code, followed by a space or the end?
  static bool holdsCode(const Slot& slot, const char* hex) {
    char copy[2 * CODE_SIZE + 1];
    size_t n = 0;
    while (n < 2 * CODE_SIZE && mesh::Utils::isHexChar(hex[n])) {
      copy[n] = hex[n];
      n++;
    }
    copy[n] = 0;
    uint8_t code[CODE_SIZE];
    return mesh::Utils::fromHex(code, CODE_SIZE, copy) && (hex[n] == 0 || hex[n] == ' ') &&
           memcmp(code, slot.code, CODE_SIZE) == 0;
  }

  Slot* find(const uint8_t* owner) {
    for (auto& slot : _slots) {
      if (slot.expires && memcmp(slot.owner, owner, sizeof(slot.owner)) == 0) return &slot;
    }
    return nullptr;
  }

  // The slot whose code ended longest ago, or an unused one. Never a live one.
  Slot* freeSlot(uint64_t now) {
    Slot* best = nullptr;
    for (auto& slot : _slots) {
      if (!isLive(slot, now) && (!best || slot.expires < best->expires)) best = &slot;
    }
    return best;
  }

  Slot _slots[SLOTS]{};
  RateLimiter _errors{MAX_ERRORS, ERROR_SECS};
};
