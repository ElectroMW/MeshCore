// Vectors that design 10a section 6.2 added or changed (card 10a-8b), asserted by
// TEST(NocVectors62, ...) in test_noc_targeting.cpp. Unlike vectors.h, an expectation can differ
// by build: Schema 1 is the jh1 host, Schema 2 and BBN Brew are jh2 (NOC_HOST_JH2). The fields are
// hand-written like those in vectors.h. "#far" has the one-byte tag B8.
#pragma once

struct Vector62 {
  const char* name;
  uint8_t kind;           // the record type
  const char* fields;     // what follows the rule's number
  char jh1;               // schema-01 / noc_schema1. a: applied, l: the rule is left out, r: the whole part is refused
  char jh2;               // schema-02, noc_schema2 and bbn-brew
  const char* stored;     // a channel the owner adds first, or nullptr
  const char* sender;     // a message to try on `stored`, or nullptr: none
  const char* text;
  bool matches;           // the rule stops that message
};

static const Vector62 Vectors62[] = {
  {"9a 1E beside 02", 0xE0, "010101020161160501667265651E00", 'a', 'a', nullptr, nullptr, nullptr, false},
  {"9a 1E beside 03", 0xE0, "010101030161170403426F621E00", 'a', 'a', nullptr, nullptr, nullptr, false},
  {"let-through on a # channel not added", 0xE0, "0708237665632D6F6E6502045E416E6E0C0101", 'r', 'a', nullptr, nullptr, nullptr, false},
  {"block on a # channel not added", 0xE0, "0708237665632D6F6E6502045E416E6E", 'a', 'a', nullptr, nullptr, nullptr, false},
  {"let-through on a name without # not added", 0xE0, "07054C6F63616C02045E416E6E0C0101", 'r', 'r', nullptr, nullptr, nullptr, false},
  {"let-through on a built-in channel not added", 0xE0, "01010102045E416E6E0C0101", 'r', 'a', nullptr, nullptr, nullptr, false},
  {"let-through on a name without #, added", 0xE0, "07054C6F63616C02045E416E6E0C0101", 'a', 'a', "Local 00112233445566778899aabbccddeeff", nullptr, nullptr, false},
  {"let-through on a built-in channel, added", 0xE0, "01010102045E416E6E0C0101", 'a', 'a', "Public 8b3387e9c5cdea6ac9e5edbaa115cd72", nullptr, nullptr, false},
  {"block on a built-in channel not added", 0xE0, "01010102045E416E6E", 'a', 'a', nullptr, nullptr, nullptr, false},
  {"1E on 03, a class", 0xE0, "0601B803075B612D7A5D75791E00", 'l', 'a', nullptr, nullptr, nullptr, false},
  {"1E on 03, a class, with let-through", 0xE0, "0601B803075B612D7A5D75791E000C0101", 'r', 'a', nullptr, nullptr, nullptr, false},
  {"1E on 03, a backslash-A", 0xE0, "0601B803055C416275791E00", 'l', 'a', nullptr, nullptr, nullptr, false},
  {"1E on 03, a backslash-A, with let-through", 0xE0, "0601B803055C416275791E000C0101", 'r', 'a', nullptr, nullptr, nullptr, false},
  {"1E on 03, 16 letters, too long for the class buffer", 0xE0, "0601B803106162636465666768696A6B6C6D6E6F701E00", 'l', 'a', nullptr, nullptr, nullptr, false},
  {"1E on 03, 16 letters, too long for the class buffer, with let-through", 0xE0, "0601B803106162636465666768696A6B6C6D6E6F701E000C0101", 'r', 'a', nullptr, nullptr, nullptr, false},
  {"1E on 02, a class", 0xE0, "0601B802075B612D7A5D6F741E00", 'l', 'a', nullptr, nullptr, nullptr, false},
  {"1E on 02, a backslash-A", 0xE0, "0601B802055C41626F741E00", 'l', 'a', nullptr, nullptr, nullptr, false},
  {"1E on 02, 8 letters, too long for the field", 0xE0, "0601B8020861626364656667681E00", 'l', 'a', nullptr, nullptr, nullptr, false},
  {"1E on 03, a capital in the pattern", 0xE0, "0601B803034275791E00", 'l', 'l', nullptr, nullptr, nullptr, false},
  {"1E on 03, lowercase, fits", 0xE0, "0601B80307627579206E6F771E00", 'a', 'a', "#far", "Ann", "please Buy Now", true},
  {"1E on 02, lowercase, fits", 0xE0, "0601B802045E626F741E00", 'a', 'a', "#far", "BOT-7", "hi", true},
  {"NK_TYPES", 0xE3, "0601B808026000", 'a', 'a', "#far", nullptr, nullptr, false},
  {"NK_ROUTE_FLOOD", 0xE3, "0E03000110080260001C0101", 'a', 'a', "#far", nullptr, nullptr, false},
  {"NK_ROUTE_DIRECT", 0xE3, "0802040004023C001C0102", 'a', 'a', "#far", nullptr, nullptr, false},
  {"NK_HOPS", 0xE0, "0601B805020103", 'a', 'a', "#far", nullptr, nullptr, false},
  {"NK_LEN", 0xE0, "0601B80F020150", 'a', 'a', "#far", nullptr, nullptr, false},
  {"NK_CHAN_TAG", 0xE0, "0601B8", 'a', 'a', "#far", nullptr, nullptr, false},
  {"NK_CHAN_STORED", 0xE0, "07042366617202045E416E6E", 'a', 'a', "#far", "Ann", "hello", true},
  {"NK_CHAN_UNSTORED", 0xE0, "0708237665632D6F6E6502045E416E6E0C0101", 'r', 'a', "#far", nullptr, nullptr, false},
  {"NK_SENDER_PATTERN", 0xE0, "0601B802045E416E6E", 'a', 'a', "#far", "Ann", "hello", true},
  {"NK_TEXT_PATTERN", 0xE0, "0601B80303627579", 'a', 'a', "#far", "Ann", "buy it", true},
  {"NK_PATTERN_NOCASE", 0xE0, "0601B803036275791E00", 'a', 'a', "#far", "Ann", "BUY it", true},
  {"NK_FIRST_REPEATER", 0xE3, "0E0300011008026000", 'a', 'a', "#far", nullptr, nullptr, false},
  {"NK_THROTTLE", 0xE0, "0601B804023C00", 'a', 'a', "#far", nullptr, nullptr, false},
  {"NK_LET_THROUGH", 0xE0, "0601B802045E416E6E0C0101", 'a', 'a', "#far", nullptr, nullptr, false},
  {"NK_NODE_LIST_NATIVE", 0xE3, "0802010013040102A1B2", 'a', 'a', "#far", nullptr, nullptr, false},
  {"NK_LOOKALIKE_NAME", 0xE0, "0601B81203426F62", 'l', 'a', "#far", nullptr, nullptr, false},
  {"NK_UNFAMILIAR", 0xE0, "0601B81500", 'l', 'a', "#far", nullptr, nullptr, false},
};
