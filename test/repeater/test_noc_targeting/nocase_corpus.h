#pragma once
// 1E on patterns (design 10a §3.2): the equivalence corpus. Each pattern is in the shape a
// publisher sends under 1E (lowercase), with the field it is sent in, whether Schema 1 accepts
// it, and texts in mixed capitals.
//
// Schema 1 (here): for each accepted pattern, Jason's matcher on the expanded pattern must agree
// with the pattern on the text in lowercase, and every refused one must be one of §3.2's Skip
// cases (named in `why`). The Schema 2 side, 9b's patternMatches(pattern, patternFold(text))
// from 32b813d6, runs on noc_schema2 in card 10a-6, against this same corpus.

struct NocaseCase {
  const char* pattern;
  uint8_t field;      // 2 sender, 3 text
  bool accepted;      // by Schema 1
  const char* why;    // the Skip case, for one that isn't
};

const NocaseCase NocaseCorpus[] = {
  {"spam", 3, true, ""},
  {"^buy now", 3, true, ""},
  {"free.*gift$", 3, true, ""},
  {"win|prize", 3, true, ""},
  {"a+b?c*", 3, true, ""},
  {"\\d+ coins", 3, true, ""},
  {"\\w\\s\\W\\S\\D", 3, true, ""},
  {"\\\\w", 3, true, ""},             // a literal backslash, then the letter w
  {"\\\\\\w", 3, true, ""},           // a literal backslash, then the class \w
  {"1\\.5 btc", 3, true, ""},
  {"\\|", 3, true, ""},
  {"^bot", 2, true, ""},
  {"x_ray", 2, true, ""},
  {"abcdefg", 2, true, ""},           // 7 letters: 28 bytes, the most a sender pattern holds
  {"abcdefghijklm", 3, true, ""},     // 13 letters in one alternative
  {"abcdefghijklm|abcdefghijklm", 3, false, "longer than the field"},
  {"abcdefgh", 2, false, "longer than the field"},
  {"abcdefghijklmn", 3, false, "over TinyRegex's 40-byte class buffer (patternValid on the result)"},
  {"abcdefghijkl12345678", 3, true, ""},   // 56 bytes, 12 classes: fits
  {"[a-z]+", 3, false, "a class"},
  {"[0-9]", 3, false, "a class"},
  {"\\bword", 3, false, "an escaped letter other than s S w W d D"},
  {"\\A", 3, false, "an escaped letter other than s S w W d D"},
  {"Spam", 3, false, "a capital"},
  {"spAm", 2, false, "a capital"},
};

const char* const NocaseTexts[] = {
  "spam", "SPAM", "Spam here", "sPaM", "buy now please", "BUY NOW", "Buy Now", "free GIFT", "Free gift!",
  "WIN", "a Prize", "AB", "abc", "ABCC", "100 COINS", "7 coins", "a b!c-", "A B!C-", "\\w", "\\W", "\\x",
  "1.5 BTC", "15 btc", "|", "BOT", "Bot ann", "X_RAY", "x_Ray", "ABCDEFG", "abcdefghijklm",
  "ABCDEFGHIJKLM", "word", "WORD", "A", "",
};
