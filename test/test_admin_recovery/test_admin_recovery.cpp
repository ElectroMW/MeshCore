#include <gtest/gtest.h>
#include <string>
#include <vector>
#include "../../examples/simple_repeater/AdminRecovery.h"

namespace {
constexpr uint64_t LIFE = AdminRecovery::LIFETIME_MS;

std::vector<uint8_t> key(uint8_t n) {   // two keys differ only in the last byte
  std::vector<uint8_t> k(PUB_KEY_SIZE, 1);
  k.back() = n;
  return k;
}

struct Answer {
  bool sent;           // false: silence, not even an acknowledgement
  std::string reply;
  std::string run;     // the command that ran, if any
};

// A repeater's side of it: a new code for every message, as MyMesh makes them.
struct Repeater {
  AdminRecovery recovery;
  uint64_t now = 1000;
  uint8_t next = 0;
  bool busy = false;
  std::vector<std::string> ran;

  Answer send(const std::string& text, uint8_t admin = 0) {
    EXPECT_TRUE(AdminRecovery::isRecovery(text.c_str())) << text;
    uint8_t fresh[AdminRecovery::CODE_SIZE] = {0xC0, ++next};
    char reply[200] = "";
    const char* run = nullptr;
    const bool sent = recovery.handle(text.c_str(), key(admin).data(), now, fresh, busy, reply, run);
    if (run) ran.push_back(run);
    return {sent, sent && !run ? reply : "", run ? run : ""};
  }
  void exhaust(const std::string& text, uint8_t admin = 0) {   // send it until there's no answer
    for (int i = 0; i < 100; i++)
      if (!send(text, admin).sent) return;
    ADD_FAILURE() << "always answered: " << text;
  }
  std::string code(uint8_t admin = 0) { return codeIn(send("admin prepare", admin).reply); }

  static std::string codeIn(const std::string& reply) {
    const size_t at = reply.find("admin confirm ");
    return at == std::string::npos ? "" : reply.substr(at + 14, 32);
  }
  static std::string confirm(const std::string& code, const std::string& command) {
    return "admin confirm " + code + " " + command;
  }
};

const std::string WRONG(32, 'A');
const char BAD_CODE[] =
    "Error: wrong or expired code. If you sent it before, check the setting. Send admin prepare";
const char USED[] = "Error: code already used. Its command ran once, not again: check the setting";
const char OLD_FORM[] = "Error: send admin prepare alone, then admin confirm <code> <command>";
const char NO_COMMAND[] = "Error: add the command: admin confirm <code> <command>";
}

TEST(AdminRecovery, OnlyTheTwoCommandsSkipTheDateCheck) {
  for (const char* yes : {"admin prepare", "admin prepare ", "admin prepare set tx 10", "admin confirm",
                          "admin confirm 00 ver", "ab|admin prepare", "ab|admin confirm 00 ver"})
    EXPECT_TRUE(AdminRecovery::isRecovery(yes)) << yes;
  for (const char* no : {"", "a", "ab|", "admin", "admin ", "admin preparex", "admin confirmed", "adminprepare",
                         "set tx 10", " admin prepare", "ab| admin prepare", "ab|cd|admin prepare",
                         "abc|admin prepare", "Admin prepare", "set name admin prepare"})
    EXPECT_FALSE(AdminRecovery::isRecovery(no)) << no;
}

TEST(AdminRecovery, PrepareGivesACodeThatRunsTheCommandInTheConfirm) {
  Repeater r;
  const Answer prepared = r.send("admin prepare");
  EXPECT_EQ(prepared.reply, "Now send: admin confirm C0010000000000000000000000000000 <command> (120 s left)");
  EXPECT_TRUE(r.ran.empty());
  EXPECT_EQ(r.send(Repeater::confirm(Repeater::codeIn(prepared.reply), "set tx 10")).run, "set tx 10");
}

TEST(AdminRecovery, AskingAgainGivesTheSameCodeAndTheTimeLeft) {
  Repeater r;
  const std::string code = r.code();
  r.now += 90001;
  const Answer again = r.send("admin prepare");
  EXPECT_EQ(Repeater::codeIn(again.reply), code);
  EXPECT_NE(again.reply.find("(30 s left)"), std::string::npos) << again.reply;
  r.now += LIFE - 90001 - 1;
  EXPECT_NE(r.send("admin prepare").reply.find("(1 s left)"), std::string::npos);
  // asking never extends it
  r.now += 1;
  EXPECT_EQ(r.send(Repeater::confirm(code, "ver")).reply, BAD_CODE);
  EXPECT_NE(r.code(), code);
  EXPECT_TRUE(r.ran.empty());
}

TEST(AdminRecovery, TheOldFormGetsAnErrorThatShowsTheNewOne) {
  Repeater r;
  EXPECT_EQ(r.send("admin prepare set tx 10").reply, OLD_FORM);
  EXPECT_EQ(r.send("admin prepare password secret").reply, OLD_FORM);   // and doesn't repeat it
  // An old-form message neither makes a code nor touches a live one.
  const std::string code = r.code();
  r.send("admin prepare set tx 10");
  EXPECT_EQ(r.send("admin confirm " + code).reply, NO_COMMAND);         // the old confirm
  EXPECT_TRUE(r.ran.empty());
  EXPECT_EQ(r.send(Repeater::confirm(code, "ver")).run, "ver");         // which didn't use it up
}

TEST(AdminRecovery, OneCodeRunsOneCommandOnce) {
  Repeater r;
  const std::string code = r.code();
  const std::string confirm = Repeater::confirm(code, "set tx 10");
  EXPECT_EQ(r.send(confirm).run, "set tx 10");
  EXPECT_EQ(r.send(confirm).reply, USED);                               // the reply was lost: a retry
  EXPECT_EQ(r.send(Repeater::confirm(code, "set tx 11")).reply, USED);  // or another command
  r.now += LIFE;
  EXPECT_EQ(r.send(confirm).reply, USED);
  EXPECT_EQ(r.ran.size(), 1u);
  EXPECT_NE(r.code(), code);                                            // a new one, straight away
  EXPECT_EQ(r.send(confirm).reply, BAD_CODE);                           // and the old one still runs nothing
  EXPECT_EQ(r.ran.size(), 1u);
}

// Someone who recorded every message can send them all again, at any time and in any order.
TEST(AdminRecovery, ReplaysRunNothingAndCannotCancelALiveCode) {
  Repeater r;
  std::vector<std::string> recorded = {"admin prepare", "admin prepare set tx 3", "admin confirm " + WRONG};
  for (int i = 0; i < 3; i++) {
    recorded.push_back(Repeater::confirm(r.code(), "set tx 3"));
    r.send(recorded.back());
    r.now += LIFE;
  }
  recorded.push_back(Repeater::confirm(r.code(), "set tx 3"));          // one the repeater never heard
  r.now += LIFE;
  const size_t ran = r.ran.size();
  for (int step = 0; step < 50; step++) {
    const std::string code = r.code();
    for (int i = 0; i < 20; i++) {
      for (const auto& message : recorded) r.send(message);
      r.now += 5000;
    }
    EXPECT_EQ(r.ran.size(), ran + step) << step;
    ASSERT_EQ(r.send(Repeater::confirm(code, "ver")).run, "ver") << step;
    r.now += LIFE;
  }
}

TEST(AdminRecovery, ReplaysCannotKeepItTransmitting) {
  Repeater r;
  const std::string used = Repeater::confirm(r.code(), "ver");
  r.send(used);
  int sent = 0;
  const uint64_t end = r.now + 10 * LIFE;
  for (; r.now < end; r.now += 1000)
    for (const std::string& m : {std::string("admin prepare"), std::string("admin prepare set tx 3"), used,
                                 std::string("admin confirm"), Repeater::confirm(WRONG, "ver")})
      sent += r.send(m).sent;
  EXPECT_LE(sent, 11 * (AdminRecovery::MAX_SHOWN + AdminRecovery::MAX_ERRORS));
  EXPECT_GE(sent, 10);
}

TEST(AdminRecovery, TheLimitsNeverStopACorrectCode) {
  Repeater r;
  const std::string code = r.code();
  r.exhaust("admin prepare");
  r.exhaust(Repeater::confirm(WRONG, "ver"));
  EXPECT_FALSE(r.send("admin confirm " + code).sent);                   // no command: an error like any other
  const Answer good = r.send(Repeater::confirm(code, "ver"));
  EXPECT_TRUE(good.sent);
  EXPECT_EQ(good.run, "ver");
}

TEST(AdminRecovery, ReplayedErrorsDoNotStopAnAdminGettingACode) {
  Repeater r;
  r.exhaust(Repeater::confirm(WRONG, "ver"));
  EXPECT_NE(r.code(), "");
  r.exhaust("admin prepare", 0);                            // one admin's prepares, replayed
  EXPECT_NE(r.code(1), "");                                             // leave the others' alone
}

// The key is the same in both directions and each 16-byte block is encrypted by itself, so blocks of
// a reply can be reused in a command. A block of the code must never line up with one of a confirm.
TEST(AdminRecovery, AReplyIsNoUseForBuildingAConfirm) {
  const size_t header = 5;                                              // timestamp and flags, before the text
  std::vector<std::string> replies;
  for (const std::string prefix : {"", "ab|"}) {
    Repeater r;
    for (uint64_t t : {0, 21000, 100000}) {                             // 3, 2 and 1 digits of time left
      r.now = 1000 + t + (t == 100000 ? 15000 : 0);
      replies.push_back(r.send(prefix + "admin prepare").reply);
    }
    const std::string code = Repeater::codeIn(replies.back());
    ASSERT_EQ(code.size(), 32u);
    for (const std::string& m : {"admin prepare x", "admin confirm", "admin confirm 00"})
      replies.push_back(r.send(prefix + m).reply);
    r.send(prefix + Repeater::confirm(code, "ver"));
    replies.push_back(r.send(prefix + Repeater::confirm(code, "ver")).reply);
  }
  for (const std::string& reply : replies) {
    ASSERT_NE(reply, "");
    EXPECT_FALSE(AdminRecovery::isRecovery(reply.c_str())) << reply;
    const std::string code = Repeater::codeIn(reply);
    if (code.empty() || code[0] == '<') continue;
    for (const std::string prefix : {"", "ab|"}) {
      const size_t in_command = header + prefix.size() + 14;
      EXPECT_NE((header + reply.find(code)) % 16, in_command % 16) << reply;
    }
  }
}

// More spaces would move the code to another place in its cipher block: with 14, to where a reply to
// `ab|admin prepare` has it. So only the one exact form is accepted.
TEST(AdminRecovery, OnlyOneSpaceIsAcceptedBeforeTheCode) {
  for (const std::string prefix : {"", "ab|"}) {
    for (int spaces = 2; spaces <= 32; spaces++) {
      const std::string gap(spaces, ' ');
      Repeater r;
      const std::string code = r.code();
      EXPECT_EQ(r.send(prefix + "admin confirm" + gap + code + " ver").reply, prefix + BAD_CODE) << spaces;
      EXPECT_TRUE(r.ran.empty()) << spaces;
      // Anywhere earlier, it isn't one of the two commands, so the date check applies.
      for (const std::string& text : {gap.substr(1) + prefix + "admin confirm " + code + " ver",
                                      prefix + gap.substr(1) + "admin confirm " + code + " ver",
                                      prefix + "admin" + gap + "confirm " + code + " ver"})
        EXPECT_FALSE(AdminRecovery::isRecovery(text.c_str())) << text;
      EXPECT_EQ(r.send(prefix + Repeater::confirm(code, "ver")).run, "ver") << spaces;   // still live
    }
  }
}

TEST(AdminRecovery, AcceptsAnAppsPrefixAndReflectsIt) {
  Repeater r;
  const Answer prepared = r.send("7f|admin prepare");
  EXPECT_EQ(prepared.reply.substr(0, 27), "7f|Now send: admin confirm ");
  const std::string code = Repeater::codeIn(prepared.reply);
  EXPECT_EQ(r.send("80|admin confirm " + WRONG + " ver").reply, std::string("80|") + BAD_CODE);
  EXPECT_EQ(r.send("81|" + Repeater::confirm(code, "ver")).run, "ver");
}

TEST(AdminRecovery, ACodeIsOnlyForTheAdminWhoAsked) {
  Repeater r;
  const std::string first = r.code(0), second = r.code(1);
  EXPECT_NE(first, second);
  EXPECT_EQ(r.send(Repeater::confirm(first, "ver"), 1).reply, BAD_CODE);
  EXPECT_EQ(r.send(Repeater::confirm(first, "ver"), 2).reply, BAD_CODE);
  EXPECT_EQ(r.send(Repeater::confirm(second, "ver"), 1).run, "ver");
  EXPECT_EQ(r.send(Repeater::confirm(first, "clock"), 0).run, "clock");
}

TEST(AdminRecovery, WrongCodesNeitherRunNorUseUpTheRightOne) {
  Repeater r;
  const std::string code = r.code();
  for (size_t i = 0; i < code.size(); i++) {
    std::string wrong = code;
    wrong[i] = wrong[i] == '0' ? '1' : '0';
    r.send(Repeater::confirm(wrong, "ver"));
  }
  for (const std::string& bad : {code.substr(1), code + "0", code + "x", "x" + code, std::string(32, 'z'),
                                 std::string(32, '0'), code.substr(0, 31) + " "})
    r.send(Repeater::confirm(bad, "ver"));
  EXPECT_TRUE(r.ran.empty());
  EXPECT_EQ(r.send(Repeater::confirm(code, "ver")).run, "ver");
}

TEST(AdminRecovery, TheLongestCommandArrivesWhole) {
  Repeater r;
  const std::string command(113, 'c');                                  // 160 characters with the rest
  const std::string text = Repeater::confirm(r.code(), command);
  EXPECT_EQ(text.size(), 160u);
  EXPECT_EQ(r.send(text).run, command);
}

TEST(AdminRecovery, AnOpenRegionLoadRunsNothingAndKeepsTheCode) {
  Repeater r;
  const std::string code = r.code();
  r.busy = true;
  EXPECT_EQ(r.send(Repeater::confirm(code, "ver")).reply, "Error: finish region loading before admin recovery");
  EXPECT_EQ(r.code(), "");
  r.exhaust(Repeater::confirm(code, "ver"));                // limited: the code isn't used up
  r.busy = false;
  EXPECT_EQ(r.send(Repeater::confirm(code, "ver")).run, "ver");
  EXPECT_EQ(r.ran.size(), 1u);
}

TEST(AdminRecovery, MoreAdminsThanSlotsNeverCancelALiveCode) {
  Repeater r;
  std::vector<std::string> codes;
  for (int i = 0; i < AdminRecovery::SLOTS; i++) codes.push_back(r.code(i));
  EXPECT_EQ(r.send("admin prepare", 100).reply, "Error: too many admins have a code, wait 2 minutes");
  for (int i = 0; i < AdminRecovery::SLOTS; i++) EXPECT_EQ(r.send(Repeater::confirm(codes[i], "ver"), i).run, "ver");
  EXPECT_NE(r.code(100), "");
}

TEST(AdminRecovery, ARestartForgetsEveryCode) {
  Repeater before, after;
  const std::string code = before.code();
  EXPECT_EQ(after.send(Repeater::confirm(code, "ver")).reply, BAD_CODE);
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
