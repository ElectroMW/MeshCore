// SysFeature.cpp: `sys` tells an admin how much memory is free and how busy the
// main loop is. It only reads counters: it writes nothing, and it shows numbers
// only, never a setting or a key. By Dale Ruane, from his spam-integration.

#ifndef SYS_FEATURE_HOST_HEADER
  #define SYS_FEATURE_HOST_HEADER "MyMesh.h"
#endif
#include SYS_FEATURE_HOST_HEADER
#include "CliUtil.h"
#include "SysStats.h"
#include "CpuProfile.h"

#if !defined(NRF52_PLATFORM)
extern unsigned long POWERSAVING_FIRSTSLEEP_SECS;   // main.cpp: no sleep before this
#endif

class SysFeature : public RepeaterFeature {
  MyMesh* _mesh = NULL;
  SysStats _stats;
  bool _in_pass = false;

  // Will main.cpp sleep when this pass ends? The same test as there.
  bool willSleep() const {
    if (!_mesh->getNodePrefs()->powersaving_enabled || _mesh->hasPendingWork()) return false;
#if defined(NRF52_PLATFORM)
    return true;
#else
    return _mesh->millisHasNowPassed(POWERSAVING_FIRSTSLEEP_SECS * 1000);
#endif
  }

  void reply(char* out) const {
    CliBuf b(out, CLI_REPLY_MAX);
#if defined(NRF52_PLATFORM)
    b.add("heap %d free of %d; stack %u free; ", dbgHeapTotal() - dbgHeapUsed(), dbgHeapTotal(),
          (unsigned)(uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t)));
#elif defined(ESP32) || defined(SYS_TEST_ESP32)
    b.add("heap %u free (min %u) of %u; stack %u free; ", (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMinFreeHeap(),
          (unsigned)ESP.getHeapSize(), (unsigned)uxTaskGetStackHighWaterMark(NULL));   // bytes on ESP32
#endif
    const uint32_t now = micros();
    const unsigned m = _stats.minutePerMille(now), t = _stats.bootPerMille(now);
    b.add("cpu %u.%u%% 1m, %u.%u%% boot; loop max %lums", m / 10, m % 10, t / 10, t % 10,
          (unsigned long)((_stats.maxPassUs() + 500) / 1000));
  }

#ifdef CPU_PROFILE
  // CPU hunt (card 10a-7d). Every reply is kept under CLI_REPLY_MAX: CliBuf cuts it.
  static void entry(CliBuf& b, const char* tag, const cpuprof::Bucket& k) {
    b.add(" %s %luus/%lu", tag, (unsigned long)k.us, (unsigned long)k.n);
  }

  // `sys rate`: the loop's pass rate, as the cpu figure sees it.
  void rateReply(char* out) const {
    CliBuf b(out, CLI_REPLY_MAX);
    const uint32_t passes = _stats.last_passes ? _stats.last_passes : _stats.win_passes;
    const uint32_t elapsed = _stats.last_passes ? _stats.last_elapsed : (uint32_t)(micros() - _stats.win_start);
    const unsigned m = _stats.minutePerMille(micros());
    b.add("peak %lu/s last %lu in %lums mean %luus cpu %u.%u%%%s", (unsigned long)_stats.peak_rate,
          (unsigned long)passes, (unsigned long)(elapsed / 1000),
          (unsigned long)(passes ? elapsed / passes : 0), m / 10, m % 10, _stats.last_passes ? "" : " (partial)");
  }

  // Ranks the features of one kind by time, biggest first, into `order`; returns how many ran.
  static int rank(const cpuprof::Bucket* k, int* order) {
    int n = 0;
    for (int i = 0; i < cpuprof::MAXF; i++) {
      if (!k[i].n) continue;
      int j = n++;
      while (j > 0 && k[order[j - 1]].us < k[i].us) { order[j] = order[j - 1]; j--; }
      order[j] = i;
    }
    return n;
  }

  // Three features of one kind, from rank `skip`: " #idx us/count".
  static void top3(CliBuf& b, const cpuprof::Bucket* k, int skip) {
    int order[cpuprof::MAXF];
    const int n = rank(k, order);
    for (int r = skip; r < skip + 3 && r < n; r++) {
      char tag[8];
      snprintf(tag, sizeof(tag), "#%d", order[r]);
      entry(b, tag, k[order[r]]);
    }
    if (skip >= n) b.addStr(" -");
  }

  // `sys prof [page]`, `sys prof cmd`, `sys prof filter [page]`.
  void profReply(const char* arg, char* out) const {
    CliBuf b(out, CLI_REPLY_MAX);
    const cpuprof::State& st = cpuprof::state();
    const cpuprof::Window& w = st.have_last ? st.last : st.cur;
    const unsigned secs = st.have_last ? (unsigned)((st.last_us + 500000UL) / 1000000UL) : (unsigned)((micros() - st.start) / 1000000UL);
    const char* tail = st.have_last ? "" : "~";   // ~ : the first window is not over yet
    if (strncmp(arg, "filter", 6) == 0) {
      int page = atoi(arg + 6);
      if (page < 1 || page > 3) page = 1;
      b.add("f%d %s%us", page, tail, secs);
      if (page == 1) {
        entry(b, "loop", w.p[cpuprof::P_FL_LOOP]);
        entry(b, "lrnd", w.p[cpuprof::P_FL_LEARNED]);
        entry(b, "pkt", w.p[cpuprof::P_FL_CHECKPKT]);
        entry(b, "cont", w.p[cpuprof::P_FL_CONTENT]);
      } else if (page == 2) {   // inside pkt
        entry(b, "man", w.p[cpuprof::P_FL_MANUAL]);
        entry(b, "src", w.p[cpuprof::P_FL_SOURCE]);
        entry(b, "unst", w.p[cpuprof::P_FL_UNSTORED]);
      } else {
        entry(b, "read", w.p[cpuprof::P_NOC_READ]);
        entry(b, "gtxt", w.p[cpuprof::P_NOC_GTEXT]);
        entry(b, "part", w.p[cpuprof::P_NOC_PARTCHK]);
        entry(b, "advt", w.p[cpuprof::P_NOC_ADVERT]);
        entry(b, "chk", w.p[cpuprof::P_NOC_CHECK]);
        entry(b, "may", w.p[cpuprof::P_NOC_MAY]);
      }
      return;
    }
    if (strcmp(arg, "cmd") == 0) {
      b.add("cmd %s%us", tail, secs);
      top3(b, w.f[cpuprof::K_CMD], 0);
      return;
    }
    int page = atoi(arg);
    if (page < 1) page = 1;
    b.add("p%d %s%us loop", page, tail, secs);
    top3(b, w.f[cpuprof::K_LOOP], (page - 1) * 3);
    b.addStr(" | pkt");
    top3(b, w.f[cpuprof::K_PKT], (page - 1) * 3);
  }
#endif

public:
  void setup(MyMesh& mesh, ForkConfig& store) override { _mesh = &mesh; }

  // A pass that ends in sleep is measured to the end of the mesh's work. Any
  // other runs until the next one starts, which counts the console, sensors and
  // display too.
  void beforeLoop(FILESYSTEM* fs) override {
    const uint32_t now = micros();
    if (_in_pass) _stats.end(now, false);
    _stats.begin(now);
    _in_pass = true;
  }
  void loop(FILESYSTEM* fs) override {
    if (!willSleep()) return;
    _stats.end(micros(), true);
    _in_pass = false;
  }

  bool handleCommand(uint32_t sender_timestamp, char* command, char* out,
                     const ClientInfo* client, Stream* usb) override {
#ifdef CPU_PROFILE
    if (strcmp(command, "sys rate") == 0) { rateReply(out); return true; }
    if (strncmp(command, "sys prof", 8) == 0 && (command[8] == 0 || command[8] == ' ')) {
      profReply(command[8] ? command + 9 : "", out);
      return true;
    }
#endif
    if (strcmp(command, "sys") != 0) return false;
    reply(out);
    return true;
  }
};

RepeaterFeature& sysFeature() {
  static SysFeature feature;
  return feature;
}
