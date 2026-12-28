// BotFeature.cpp: connects the chat bot (ChatBot.h) to the repeater.

#include "ChatBot.h"
#include "CliUtil.h"

#ifndef BOT_FEATURE_HOST_HEADER
  #define BOT_FEATURE_HOST_HEADER "MyMesh.h"
#endif
#include BOT_FEATURE_HOST_HEADER

class BotFeature : public RepeaterFeature {
  MyMesh* _mesh = NULL;
  ChatBot _bot;

  // An ordinary flooded group text, on the scope the question came in on.
  static bool send(void* ctx, const uint8_t* secret, uint8_t chan_hash, uint32_t delay_ms,
                   const char* text, size_t text_len) {
    MyMesh* mesh = (MyMesh*)ctx;
    mesh::GroupChannel chan;
    memset(&chan, 0, sizeof(chan));
    chan.hash[0] = chan_hash;
    memcpy(chan.secret, secret, sizeof(chan.secret));
    uint8_t msg[BOT_REPLY_BUF];
    uint32_t ts = mesh->getRTCClock()->getCurrentTime();
    memcpy(msg, &ts, 4);
    msg[4] = 0;   // TXT_TYPE_PLAIN
    if (text_len > BOT_TEXT_MAX) text_len = BOT_TEXT_MAX;
    memcpy(msg + 5, text, text_len);
    msg[5 + text_len] = 0;
    mesh::Packet* pkt = mesh->createGroupDatagram(PAYLOAD_TYPE_GRP_TXT, chan, msg, 5 + text_len);
    if (!pkt) return false;
    mesh->sendFloodReplyOn(mesh->replyScopeForRecv(), pkt, delay_ms, mesh->getNodePrefs()->path_hash_mode + 1);
    return true;
  }

  static uint32_t jitter(void* ctx) {
    return ((MyMesh*)ctx)->getRNG()->nextInt(BOT_REPLY_DELAY_MIN_MS, BOT_REPLY_DELAY_MAX_MS);
  }

public:
  void setup(MyMesh& mesh, ForkConfig& store) override {
    _mesh = &mesh;
    store.addFeature(FORK_FIELD_BOT, _bot);
  }
  void begin(FILESYSTEM* fs) override { _bot.begin(fs, _mesh, send, jitter); }
  void loop(FILESYSTEM* fs) override { _bot.loop(fs); }

  int addChannels(const uint8_t* hash, mesh::GroupChannel channels[], int max_matches, int count) override {
    return count + _bot.appendChannelByHash(hash, channels, max_matches, count);
  }

  int savedKeys(uint8_t tag, mesh::GroupChannel channels[], int max, int count) const override {
    return count + _bot.savedKeys(tag, channels, max, count);
  }

  bool onGroupData(mesh::Packet* packet, uint8_t type, const mesh::GroupChannel& channel,
                   uint8_t* data, size_t len) override {
    _bot.onGroupData(packet, type, channel, data, len, NULL, _mesh->getNodeName());
    return true;
  }

  bool handleCommand(uint32_t, char* command, char* reply, const ClientInfo*, Stream*) override {
    const char* sub = cliCommandValue(command, "bot");
    if (!sub) return false;
    botCLI(_bot, sub, reply);
    return true;
  }
};

RepeaterFeature& botFeature() { static BotFeature f; return f; }
