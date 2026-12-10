// QosShadow.cpp: see QosShadow.h. Feature definitions match the simulator's
// Node.relay_features (meshcore-qos, Meshtasticator-ctl) that trained QosModel.h.
#include "QosShadow.h"
#include <stdio.h>
#include <string.h>

QosShadow::QosShadow() : mode(QOS_DEFAULT_MODE <= QOS_MODE_ACTIVE ? QOS_DEFAULT_MODE : QOS_MODE_OFF) {
  reset();
}

void QosShadow::reset() {
  memset(copies, 0, sizeof(copies));
  copies_head = 0;
  memset(bucket_ms, 0, sizeof(bucket_ms));
  memset(bucket_epoch, 0, sizeof(bucket_epoch));
  memset(relay_seen, 0, sizeof(relay_seen));
  t_sweep = 0;
  level = 0;
  hi1_set = hi2_set = low_set = tick_set = false;
  t_hi1 = t_hi2 = t_low = t_tick = 0;
  memset(level_ms, 0, sizeof(level_ms));
  relays = nofeat = would_cancel = would_cancel_any = 0;
  would_delay = drop_advert = drop_request = 0;
  tx_air_ms = saved_air_ms = 0;
  memset(feat_sum, 0, sizeof(feat_sum));
}

void QosShadow::addAir(uint32_t now_ms, uint32_t air_ms) {
  const uint32_t epoch = now_ms / QOS_BUCKET_MS;
  const int b = epoch % QOS_BUCKETS;
  if (bucket_epoch[b] != epoch) {
    bucket_epoch[b] = epoch;
    bucket_ms[b] = 0;
  }
  bucket_ms[b] += air_ms;
}

float QosShadow::busy(uint32_t now_ms) const {
  const uint32_t epoch = now_ms / QOS_BUCKET_MS;
  uint32_t sum = 0;
  for (int b = 0; b < QOS_BUCKETS; b++) {
    if (epoch - bucket_epoch[b] < QOS_BUCKETS) sum += bucket_ms[b];
  }
  const float f = (float)sum / (float)(QOS_BUCKETS * QOS_BUCKET_MS);
  return f > 1.0f ? 1.0f : f;
}

QosShadow::Copies* QosShadow::find(uint32_t key, uint32_t now_ms) {
  for (int i = 0; i < QOS_COPIES; i++) {
    if (copies[i].key == key && copies[i].n > 0 && now_ms - copies[i].t_first < QOS_COPY_TTL_MS) return &copies[i];
  }
  return NULL;
}

static inline uint16_t stamp(uint32_t now_ms) { return (uint16_t)(now_ms / 1000) + 1; }   // 0 = never

uint8_t QosShadow::degree(uint32_t now_ms) const {
  const uint16_t now_s = stamp(now_ms);
  int c = 0;
  for (int i = 0; i < 256; i++) {
    if (relay_seen[i] != 0 && (uint16_t)(now_s - relay_seen[i]) < QOS_NBR_WINDOW_S) c++;
  }
  return c > 255 ? 255 : (uint8_t)c;
}

void QosShadow::onRx(uint32_t now_ms, uint32_t key, bool flood, uint8_t hops, uint8_t last_hop, float snr,
                     uint32_t air_ms) {
  if (mode == QOS_MODE_OFF) return;
  addAir(now_ms, air_ms);
  if (!flood) return;
  if (hops > 0) {
    const uint16_t s = stamp(now_ms);
    relay_seen[last_hop] = s ? s : 1;
  }
  if (key == 0) key = 1;   // 0 marks an empty slot
  Copies* c = find(key, now_ms);
  if (c == NULL) {
    c = &copies[copies_head];
    copies_head = (copies_head + 1) % QOS_COPIES;
    c->key = key;
    c->t_first = now_ms;
    c->snr_first = c->snr_max = c->snr_min = snr;
    c->snr_sum = 0;
    c->n = 0;
    c->hops_first = hops;
    c->closer = 0;
  } else {
    if (snr > c->snr_max) c->snr_max = snr;
    if (snr < c->snr_min) c->snr_min = snr;
    if (hops > c->hops_first && c->closer < 255) c->closer++;   // a relay further along than us
  }
  c->snr_sum += snr;
  if (c->n < 255) c->n++;
}

void QosShadow::onTx(uint32_t now_ms, uint32_t air_ms) {
  if (mode == QOS_MODE_OFF) return;
  addAir(now_ms, air_ms);
  tx_air_ms += air_ms;
}

void QosShadow::tick(uint32_t now_ms) {
  if (mode == QOS_MODE_OFF) return;
  if (now_ms - t_sweep >= 60000) {   // forget relays not heard for 30 min
    t_sweep = now_ms;
    const uint16_t now_s = stamp(now_ms);
    for (int i = 0; i < 256; i++) {
      if (relay_seen[i] != 0 && (uint16_t)(now_s - relay_seen[i]) >= QOS_NBR_WINDOW_S) relay_seen[i] = 0;
    }
  }
  if (tick_set) level_ms[level] += now_ms - t_tick;
  t_tick = now_ms;
  tick_set = true;

  const float b = busy(now_ms);
  if (b >= QOS_BUSY1) { if (!hi1_set) { hi1_set = true; t_hi1 = now_ms; } } else hi1_set = false;
  if (b >= QOS_BUSY2) { if (!hi2_set) { hi2_set = true; t_hi2 = now_ms; } } else hi2_set = false;
  if (b < QOS_BUSY_DOWN) { if (!low_set) { low_set = true; t_low = now_ms; } } else low_set = false;

  if (level < 2 && hi2_set && now_ms - t_hi2 >= QOS_HOLD2_MS) {
    level = 2;
  } else if (level < 1 && hi1_set && now_ms - t_hi1 >= QOS_HOLD1_MS) {
    level = 1;
  }
  if (level > 0 && low_set && now_ms - t_low >= QOS_DOWN_MS) {
    level--;
    t_low = now_ms;
  }
}

float QosShadow::logit(const float x[QOS_NUM_FEATURES]) {
  float z = QOS_B;
  for (int i = 0; i < QOS_NUM_FEATURES; i++) z += QOS_W[i] * x[i];
  return z;
}

bool QosShadow::forwardDrop(uint32_t now_ms, QosClass cls, uint8_t hops_before, uint32_t air_ms) {
  if (mode == QOS_MODE_OFF) return false;
  tick(now_ms);
  if (level < 2) return false;
  bool drop = false;
  if (cls == QOS_CLASS_ADVERT && hops_before >= QOS_ADVERT_DROP_HOPS) { drop_advert++; drop = true; }
  if (cls == QOS_CLASS_REQUEST && hops_before >= QOS_REQ_DROP_HOPS) { drop_request++; drop = true; }
  if (!drop) return false;
  if (mode == QOS_MODE_ACTIVE) relays++;   // a dropped relay never reaches onRelay()
  saved_air_ms += air_ms;
  return mode == QOS_MODE_ACTIVE;
}

uint8_t QosShadow::delayMult(uint32_t now_ms, QosClass cls, uint8_t hops_before) {
  if (mode == QOS_MODE_OFF) return 1;
  tick(now_ms);
  if (level < 1 || (cls == QOS_CLASS_HUMAN && hops_before < QOS_FAR_HOPS)) return 1;   // local humans never wait
  would_delay++;
  return mode == QOS_MODE_ACTIVE ? QOS_DELAY_MULT : 1;
}

bool QosShadow::onRelay(uint32_t now_ms, uint32_t key, uint8_t hops_before, QosClass cls, uint16_t len,
                        uint32_t air_ms) {
  (void)hops_before;
  (void)cls;
  if (mode == QOS_MODE_OFF) return false;
  tick(now_ms);
  relays++;

  // learned policy
  if (key == 0) key = 1;
  const Copies* c = find(key, now_ms);
  bool cancel = false;
  if (c == NULL) {
    nofeat++;
  } else {
    const float b = busy(now_ms);
    const float x[QOS_NUM_FEATURES] = {
      (float)c->hops_first, (float)c->n, c->snr_first, c->snr_max, c->snr_min, c->snr_sum / c->n,
      (float)(now_ms - c->t_first) / 1000.0f, (float)c->closer, (float)degree(now_ms), b, (float)len
    };
    for (int i = 0; i < QOS_NUM_FEATURES; i++) feat_sum[i] += x[i];
    if (logit(x) < QOS_CUT) {
      would_cancel_any++;
      if (b >= QOS_POLICY_BUSY) { would_cancel++; cancel = true; }
    }
  }
  if (cancel) saved_air_ms += air_ms;
  return cancel && mode == QOS_MODE_ACTIVE;
}

void QosShadow::formatStatus(char* out, size_t len, uint32_t now_ms) const {
  static const char* const names[] = { "off", "shadow", "active" };
  const uint32_t tot = level_ms[0] + level_ms[1] + level_ms[2];
  const float d = tot ? 100.0f / tot : 0.0f;
  snprintf(out, len, "qos %s; L%u busy %u%%; L0/1/2 %u/%u/%u%%; relays %lu; cancel %lu (%lu); "
           "delay %lu; drop adv %lu req %lu; save %u%%",
           names[mode], level, (unsigned)(busy(now_ms) * 100.0f + 0.5f),
           (unsigned)(level_ms[0] * d + 0.5f), (unsigned)(level_ms[1] * d + 0.5f), (unsigned)(level_ms[2] * d + 0.5f),
           (unsigned long)relays, (unsigned long)would_cancel, (unsigned long)would_cancel_any,
           (unsigned long)would_delay, (unsigned long)drop_advert, (unsigned long)drop_request,
           (unsigned)(tx_air_ms ? (saved_air_ms * 100.0f / tx_air_ms + 0.5f) : 0));
}

void QosShadow::formatBrief(char* out, size_t len, uint32_t now_ms) const {
  if (mode == QOS_MODE_OFF) {
    snprintf(out, len, "qos off");
    return;
  }
  const uint32_t tot = level_ms[0] + level_ms[1] + level_ms[2];
  const float d = tot ? 100.0f / tot : 0.0f;
  snprintf(out, len, "qos L%u busy %u%% L1/2 %u/%u%% relays %lu cancel %lu(%lu) delay %lu drop %lu/%lu save %u%% nbrs %u",
           level, (unsigned)(busy(now_ms) * 100.0f + 0.5f),
           (unsigned)(level_ms[1] * d + 0.5f), (unsigned)(level_ms[2] * d + 0.5f),
           (unsigned long)relays, (unsigned long)would_cancel, (unsigned long)would_cancel_any,
           (unsigned long)would_delay, (unsigned long)drop_advert, (unsigned long)drop_request,
           (unsigned)(tx_air_ms ? (saved_air_ms * 100.0f / tx_air_ms + 0.5f) : 0), degree(now_ms));
}

void QosShadow::formatFeatures(char* out, size_t len) const {
  const uint32_t n = relays > nofeat ? relays - nofeat : 0;
  if (n == 0) {
    snprintf(out, len, "qos feat: no relays scored");
    return;
  }
  float a[QOS_NUM_FEATURES];
  for (int i = 0; i < QOS_NUM_FEATURES; i++) a[i] = feat_sum[i] / n;
  snprintf(out, len, "avg hops %.1f copies %.1f snr %.1f/%.1f/%.1f/%.1f wait %.1fs closer %.1f nbrs %.1f busy %.0f%% len %.0f; n %lu",
           a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9] * 100.0f, a[10], (unsigned long)n);
}
