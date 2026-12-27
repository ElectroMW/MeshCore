// TrafficFeature.cpp: Dale Ruane's airtime control (`qos`) and request limits
// (`req`), wired into the repeater, and the settings of these two and of the
// flow guard, which works inside the packet filter (`filter flow`).
//
// The host header is MyMesh.h in the firmware; the unit tests name a small fake
// with -DFILTER_FEATURE_HOST_HEADER so that this very file is built and run.
#ifndef FILTER_FEATURE_HOST_HEADER
  #define FILTER_FEATURE_HOST_HEADER "MyMesh.h"
#endif
#include FILTER_FEATURE_HOST_HEADER
#include "CliUtil.h"
#include "FilterFeature.h"
#include "ForkConfig.h"
#include "QosShadow.h"
#include "RequestScorer.h"

#define FORK_FIELD_TRAFFIC 0x8010   // our group in the settings file

static const char QOS_USAGE[] = "Err - usage: qos [shadow|active|off|feat|reset]";
static const char REQ_USAGE[] = "Err - usage: req [shadow|drop|off|last|reset|threshold N|budget N]";
static const char NO_MEMORY[] = "Err - not enough memory, still off";
static const char* const QOS_MODES[] = { "off", "shadow", "active" };
static const char* const REQ_MODES[] = { "off", "shadow", "drop" };

class TrafficFeature : public RepeaterFeature, public ForkNoLegacy {
  MyMesh* _mesh = NULL;
  LazySave _save;
  // The owner's settings. The working state, 2 to 5 KB each, exists only while on.
  uint8_t _qos_mode = QOS_DEFAULT_MODE, _req_mode = REQ_DEFAULT_MODE, _req_threshold = 90;
  uint16_t _req_budget = REQ_BUDGET_PER_HOUR;
  std::unique_ptr<QosShadow> _qos;
  std::unique_ptr<RequestScorer> _req;

  // Bring the working state in line with the settings. False: no memory for it.
  bool apply() {
    if (_qos_mode == QOS_MODE_OFF) _qos.reset();
    else if (!_qos) _qos.reset(new (std::nothrow) QosShadow);
    if (_qos) _qos->setMode(_qos_mode);
    if (_req_mode == REQ_MODE_OFF) _req.reset();
    else if (!_req) _req.reset(new (std::nothrow) RequestScorer);
    if (_req) {
      _req->setMode(_req_mode);
      _req->setThreshold(_req_threshold);
      _req->setBudget(_req_budget);
    }
    return (_qos_mode == QOS_MODE_OFF || _qos) && (_req_mode == REQ_MODE_OFF || _req);
  }

  static QosClass classOf(const mesh::Packet* p) {
    const uint8_t t = p->getPayloadType();
    return t == PAYLOAD_TYPE_ADVERT ? QOS_CLASS_ADVERT
         : (t == PAYLOAD_TYPE_REQ || t == PAYLOAD_TYPE_ANON_REQ) ? QOS_CLASS_REQUEST : QOS_CLASS_HUMAN;
  }
  static uint32_t keyOf(const mesh::Packet* p) {
    uint8_t h[MAX_HASH_SIZE];
    p->calculatePacketHash(h);
    uint32_t key;
    memcpy(&key, h, sizeof(key));
    return key;
  }
  // A flood relay of someone else's packet carries our hash last in its path.
  bool isRelay(const mesh::Packet* p) const {
    const uint8_t n = p->getPathHashCount(), sz = p->getPathHashSize();
    return p->isRouteFlood() && n >= 1 && _mesh->self_id.isHashMatch(&p->path[(n - 1) * sz], sz);
  }

  // Flooded requests are scored and charged to their sender's budget; replies
  // (RESPONSE / PATH) are remembered so a request that gets answered is not
  // mistaken for a retry loop. Each unique flood passes here once.
  bool requestRefused(const mesh::Packet* p) {
    const uint8_t t = p->getPayloadType();
    const uint32_t now_s = filterRules().uptimeSeconds();   // not millis(): it starts again after 49.7 days
    if ((t == PAYLOAD_TYPE_RESPONSE || t == PAYLOAD_TYPE_PATH) && p->payload_len >= 2) {
      _req->reply(now_s, p->payload[0], p->payload[1]);
      return false;
    }
    const bool anon = t == PAYLOAD_TYPE_ANON_REQ;
    if (t != PAYLOAD_TYPE_REQ && !anon) return false;
    if (p->payload_len < (anon ? 33 : 2)) return false;
    return _req->check(now_s, &p->payload[1], anon ? 8 : 1, p->payload[0], p->getPathHashCount(),
                       p->payload_len, anon, _qos && _qos_mode == QOS_MODE_ACTIVE ? _qos->getLevel() : 0);   // shadow only counts
  }

  void qosCommand(char* sub, char* reply) {
    if (!sub) {
      if (_qos) _qos->formatStatus(reply, CLI_REPLY_MAX, millis());
      else strcpy(reply, _qos_mode == QOS_MODE_OFF ? "qos off" : "qos not running: not enough memory");
    } else if (strcmp(sub, "feat") == 0) {
      if (_qos) _qos->formatFeatures(reply, CLI_REPLY_MAX);
      else strcpy(reply, "qos off");
    } else if (strcmp(sub, "reset") == 0) {
      if (_qos) _qos->reset();
      strcpy(reply, "OK - qos counters reset");
    } else {
      for (uint8_t m = 0; m < 3; m++) if (strcmp(sub, QOS_MODES[m]) == 0) { setMode(_qos_mode, m, "qos", sub, reply); return; }
      strcpy(reply, QOS_USAGE);
    }
  }

  void setMode(uint8_t& mode, uint8_t wanted, const char* what, const char* word, char* reply) {
    const uint8_t before = mode;
    mode = wanted;
    if (!apply() && before == 0) {
      mode = 0;
      apply();
      strcpy(reply, NO_MEMORY);
      return;
    }
    _save.markDirty();
    snprintf(reply, CLI_REPLY_MAX, "OK - %s %s", what, word);
  }

  void reqCommand(char* sub, char* value, char* reply) {
    const bool threshold = sub && strcmp(sub, "threshold") == 0;
    if (!sub) {
      if (_req) _req->formatStatus(reply, CLI_REPLY_MAX);
      else snprintf(reply, CLI_REPLY_MAX, "req %s; threshold %u; budget %u/h",
                    _req_mode == REQ_MODE_OFF ? "off" : "not running: not enough memory", _req_threshold, _req_budget);
    } else if (threshold || strcmp(sub, "budget") == 0) {
      long v;
      if (!parseIntRange(value, 0, threshold ? 100 : 1000, &v)) { strcpy(reply, REQ_USAGE); return; }
      if (threshold) _req_threshold = (uint8_t)v; else _req_budget = (uint16_t)v;
      apply();
      _save.markDirty();
      snprintf(reply, CLI_REPLY_MAX, "OK - req %s %ld", sub, v);
    } else if (strcmp(sub, "last") == 0) {
      if (_req) _req->formatLast(reply, CLI_REPLY_MAX, filterRules().uptimeSeconds());
      else strcpy(reply, "req off");
    } else if (strcmp(sub, "reset") == 0) {
      if (_req) _req->reset();
      strcpy(reply, "OK - req history and counters reset");
    } else {
      for (uint8_t m = 0; m < 3; m++) if (strcmp(sub, REQ_MODES[m]) == 0) { setMode(_req_mode, m, "req", sub, reply); return; }
      strcpy(reply, REQ_USAGE);
    }
  }

  // Everything on one line: spam scored/flagged/dropped, requests
  // scored/flagged/over budget/dropped, then airtime control.
  void monitor(char* reply) {
    FilterRules& filter = filterRules();
    CliBuf out(reply, CLI_REPLY_MAX);
    char part[CLI_REPLY_MAX];
    out.add("spam %s %lu/%lu/%lu | ", REQ_MODES[filter.spamScorer().getMode()], (unsigned long)filter.getSpamScored(),
            (unsigned long)filter.getSpamFlagged(), (unsigned long)filter.getSpamDrops());
    if (_req) _req->formatBrief(part, sizeof(part)); else strcpy(part, "req off");
    out.add("%s | ", part);
    if (_qos) _qos->formatBrief(part, sizeof(part), millis()); else strcpy(part, "qos off");
    out.addStr(part);
  }

public:
  void setup(MyMesh& mesh, ForkConfig& store) override { _mesh = &mesh; store.addFeature(FORK_FIELD_TRAFFIC, *this); }
  void begin(FILESYSTEM*) override { apply(); }
  void loop(FILESYSTEM*) override {
    if (_qos) _qos->tick(millis());   // ladder level and time at each level
    if (filterRules().flowGuard().takeDirty()) _save.markDirty();   // a `filter flow` edit
  }

  bool handleCommand(uint32_t, char* command, char* reply, const ClientInfo*, Stream*) override {
    const char* rest = cliCommandValue(command, "qos");
    const bool qos = rest != NULL;
    if (!rest) rest = cliCommandValue(command, "req");
    if (!rest) {
      if (strcmp(command, "monitor") != 0) return false;
      monitor(reply);
      return true;
    }
    char scratch[48];
    if (!cliPrepare(rest, scratch, sizeof(scratch), reply)) return true;
    CliCursor args(scratch);
    char* sub = args.next();
    char* value = !qos && sub && (strcmp(sub, "threshold") == 0 || strcmp(sub, "budget") == 0) ? args.next() : NULL;
    if (!args.noExtra(reply, qos ? QOS_USAGE : REQ_USAGE)) return true;
    if (qos) qosCommand(sub, reply); else reqCommand(sub, value, reply);
    return true;
  }

  // Requests over their limits, then, at level 2, adverts and requests from far away.
  bool allowForward(const mesh::Packet* p) override {
    if (!p->isRouteFlood() || (!_req && !_qos) || _mesh->relayProtected(p)) return true;
    if (_req && requestRefused(p)) return false;
    return !_qos || !_qos->forwardDrop(millis(), classOf(p), p->getPathHashCount(), _mesh->getEstAirtimeFor(p));
  }
  uint8_t relayDelayFactor(const mesh::Packet* p) override {
    if (!_qos || !isRelay(p) || _mesh->relayProtected(p)) return 1;
    return _qos->delayMult(millis(), classOf(p), p->getPathHashCount() - 1);
  }
  // The last word on a queued relay: when it's busy, one that nobody needs is dropped.
  bool beforeTransmit(mesh::Packet* p) override {
    if (!_qos || !isRelay(p) || _mesh->relayProtected(p)) return true;
    const uint8_t n = p->getPathHashCount();
    return !_qos->onRelay(millis(), keyOf(p), n - 1, classOf(p), p->payload_len + n, _mesh->getEstAirtimeFor(p));
  }
  void onHeard(const mesh::Packet* p, int len) override {
    if (!_qos) return;
    const uint8_t n = p->getPathHashCount();
    _qos->onRx(millis(), keyOf(p), p->isRouteFlood(), n, n > 0 ? p->path[(n - 1) * p->getPathHashSize()] : 0,
               p->getSNR(), _mesh->getEstAirtimeFor(p));
  }
  void onSent(const mesh::Packet* p, int len) override { if (_qos) _qos->onTx(millis(), _mesh->getEstAirtimeFor(p)); }

  // Settings: 1 flow guard (FlowGuard::configEncode), 2 airtime control mode,
  // 3 request limits mode, 4 threshold, 5 budget per hour.
  bool forkWrite(ForkWriter& out) {
    uint8_t flow[FLOW_CFG_MAX];
    const size_t n = filterRules().flowGuard().configEncode(flow, sizeof(flow));
    return n > 0 && out.bytesf(1, flow, n) && out.u8f(2, _qos_mode) && out.u8f(3, _req_mode) &&
           out.u8f(4, _req_threshold) && out.u16f(5, _req_budget);
  }
  bool forkRead(ForkReader& in, uint32_t end, bool apply_it) {
    uint8_t flow[FLOW_CFG_MAX];
    size_t flow_len = 0;
    uint8_t qos = QOS_DEFAULT_MODE, req = REQ_DEFAULT_MODE, threshold = 90;
    uint16_t budget = REQ_BUDGET_PER_HOUR;
    bool invalid = false;
    uint16_t id, len;
    while (in.nextField(end, id, len)) {
      switch (id) {
        case 1:
          if (!in.bytesValue(len, flow, sizeof(flow), invalid)) return false;
          flow_len = invalid ? 0 : len;
          break;
        case 2: if (!in.u8Value(len, qos)) return false; break;
        case 3: if (!in.u8Value(len, req)) return false; break;
        case 4: if (!in.u8Value(len, threshold)) return false; break;
        case 5: if (!in.u16Value(len, budget)) return false; break;
        default: if (!in.skip(len)) return false; break;
      }
    }
    if (in.failed() || invalid || qos > QOS_MODE_ACTIVE || req > REQ_MODE_DROP || threshold > 100 || budget > 1000 ||
        (flow_len && !FlowGuard::configValid(flow, flow_len))) return false;
    if (apply_it) {
      if (flow_len) filterRules().flowGuard().configDecode(flow, flow_len);
      _qos_mode = qos; _req_mode = req; _req_threshold = threshold; _req_budget = budget;
      apply();
    }
    return true;
  }
  void forkReset() {
    static const uint8_t defaults[] = { 'F', 'G' };   // no fields: every setting at its default
    filterRules().flowGuard().configDecode(defaults, sizeof(defaults));
    _qos_mode = QOS_DEFAULT_MODE; _req_mode = REQ_DEFAULT_MODE; _req_threshold = 90; _req_budget = REQ_BUDGET_PER_HOUR;
    _save.reset();
    apply();
  }
  bool forkDirty() const { return _save.isDirty(); }
  void forkClearDirty() { _save.reset(); }
  void setForkManaged(bool) { }
};

RepeaterFeature& trafficFeature() { static TrafficFeature f; return f; }
