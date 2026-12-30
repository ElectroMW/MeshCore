// The chat bot as the repeater sees it, and settings from older firmware.

#include <gtest/gtest.h>
#include "ChatBot.h"
#include "FakeMesh.h"
#include "ForkConfig.h"

RepeaterFeature& botFeature();

struct BotFeatureTest : public ::testing::Test {
  NativeFS fs;
  ForkConfig store;
  MyMesh mesh;
  RepeaterFeature& bot = botFeature();
  char reply[160];

  void SetUp() override {
    g_mock_millis = 100000;
    bot.setup(mesh, store);
  }
  void start(NativeFS& from) {
    store.begin(&from);
    bot.begin(&from);
  }
  const char* run(const char* command) {
    char buf[160];
    strcpy(buf, command);
    strcpy(reply, "(not ours)");
    bot.handleCommand(0, buf, reply, nullptr, nullptr);
    return reply;
  }
  void ask(const char* text) {
    ChatBot same;   // works out the channel's tag and key
    same.setChannel("#bottest");
    mesh::GroupChannel chan;
    memset(&chan, 0, sizeof(chan));
    chan.hash[0] = same.getChanHash();
    memcpy(chan.secret, same.getPsk(), 32);
    uint8_t data[MAX_PACKET_PAYLOAD] = { 0 };
    strcpy((char*)data + 5, text);
    mesh::Packet packet;
    packet.path_len = 0;
    EXPECT_TRUE(bot.onGroupData(&packet, PAYLOAD_TYPE_GRP_TXT, chan, data, 5 + strlen(text)));
  }
};

TEST_F(BotFeatureTest, OffUntilTheOwnerTurnsItOn) {
  start(fs);
  EXPECT_STREQ(run("bot"), "bot: off, name (node), chan (none)");
  EXPECT_STREQ(run("bother"), "(not ours)");
  ask("sam: ping");
  EXPECT_TRUE(mesh.sent.empty());
}

TEST_F(BotFeatureTest, AnswersInTheNodesNameOnTheSameScope) {
  start(fs);
  run("bot chan #bottest");
  run("bot on");
  mesh.scope.scope = mesh::REPLY_SCOPE_REQUEST;
  ask("sam: ping");
  EXPECT_EQ(mesh.sent, (std::vector<std::string>{"hill: @[sam]"}));
  EXPECT_EQ(mesh.sent_on, mesh::REPLY_SCOPE_REQUEST);
  EXPECT_EQ(mesh.sent_delay, (unsigned long)BOT_REPLY_DELAY_MIN_MS);
  EXPECT_EQ(mesh.sent_hash_size, 2);
}

// ChatBot::save() is BBN Brew's own, unchanged since 0.3.2.
TEST_F(BotFeatureTest, ReadsTheOldSettingsFileOnce) {
  NativeFS old;
  ChatBot writer;
  writer.setName("Rover");
  writer.setChannel("#bottest");
  writer.setEnabled(true);
  ASSERT_TRUE(writer.save(&old));
  ASSERT_EQ(old.files["/bot_cfg"].size(), 58u);

  start(old);
  EXPECT_FALSE(old.exists("/bot_cfg"));
  start(old);   // from the shared file from then on
  char want[60];
  snprintf(want, sizeof(want), "bot: on, name Rover, chan h=%02X", writer.getChanHash());
  EXPECT_STREQ(run("bot"), want);
}
