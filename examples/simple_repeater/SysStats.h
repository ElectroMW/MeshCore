#pragma once

#include <stdint.h>

// Loop-task load for the `sys` command, by Dale Ruane. SysFeature.cpp brackets
// each pass of the main loop, sleep excluded, with begin()/end(); the command
// reads the result from the same task, so nothing needs locking.
//
// Two measures, and cpu() picks the one that means something:
// - awake: time inside passes over wall time. When most passes end in a sleep
//   (powersaving), this is how busy the CPU is.
// - load: otherwise the loop spins and never sleeps, and even an idle pass
//   costs tens of microseconds of polling, finer than micros() splits on nRF52.
//   Work shows instead as fewer passes: load is how far the pass rate fell
//   below the best one-second rate seen since boot.
#define SYS_WINDOW_US 60000000UL   // the "last minute" window

struct SysStats {
  uint32_t pass_start = 0, win_start = 0, sec_start = 0;
  bool started = false;
  uint32_t sec_passes = 0, peak_rate = 0;   // passes this second; best passes per second
  uint32_t win_passes = 0, win_slept = 0, win_max = 0;
  uint64_t win_awake = 0;
  uint64_t boot_passes = 0, boot_slept = 0, boot_awake = 0, boot_total = 0;
  uint32_t last_passes = 0, last_slept = 0, last_max = 0, last_elapsed = 0;
  uint64_t last_awake = 0;

  void begin(uint32_t now_us) {
    pass_start = now_us;
    if (!started) { win_start = sec_start = now_us; started = true; }
  }

  // sleeps: the loop will sleep after this pass
  void end(uint32_t now_us, bool sleeps) {
    const uint32_t d = now_us - pass_start;   // unsigned: survives the micros() wrap
    win_awake += d;
    win_passes++;
    if (sleeps) win_slept++;
    sec_passes++;
    if (d > win_max) win_max = d;
    const uint32_t sec = now_us - sec_start;
    if (sec >= 1000000UL) {
      const uint32_t rate = (uint32_t)((uint64_t)sec_passes * 1000000UL / sec);
      if (rate > peak_rate) peak_rate = rate;
      sec_passes = 0;
      sec_start = now_us;
    }
    const uint32_t elapsed = now_us - win_start;
    if (elapsed >= SYS_WINDOW_US) {
      last_passes = win_passes;
      last_slept = win_slept;
      last_awake = win_awake;
      last_elapsed = elapsed;
      last_max = win_max;
      boot_passes += win_passes;
      boot_slept += win_slept;
      boot_awake += win_awake;
      boot_total += elapsed;
      win_passes = win_slept = win_max = 0;
      win_awake = 0;
      win_start = now_us;
    }
  }

  // Busy per mille over a span: awake share, or the load when the loop spins.
  uint16_t cpu(uint64_t passes, uint64_t slept, uint64_t awake_us, uint64_t elapsed_us) const {
    if (!elapsed_us) return 0;
    if (slept * 2 >= passes || !peak_rate) {
      const uint64_t awake_pm = awake_us * 1000 / elapsed_us;
      return (uint16_t)(awake_pm > 1000 ? 1000 : awake_pm);
    }
    // The passes the loop would have made at its best rate, then the share it
    // got. Multiplying the passes by 10^9 first overflowed 64 bits after two days
    // of spinning, and made the boot figure read 100%.
    const uint64_t best = elapsed_us * peak_rate / 1000000ULL;
    if (!best) return 0;
    const uint64_t got_pm = passes * 1000ULL / best;
    return got_pm >= 1000 ? 0 : (uint16_t)(1000 - got_pm);
  }

  // The last full minute, or the running one before the first completes.
  uint16_t minutePerMille(uint32_t now_us) const {
    if (last_elapsed) return cpu(last_passes, last_slept, last_awake, last_elapsed);
    return cpu(win_passes, win_slept, win_awake, (uint32_t)(now_us - win_start));
  }
  // Since boot, the running window included.
  uint16_t bootPerMille(uint32_t now_us) const {
    return cpu(boot_passes + win_passes, boot_slept + win_slept, boot_awake + win_awake,
               boot_total + (uint32_t)(now_us - win_start));
  }
  // Average awake time per pass in microseconds, sleep excluded; 0 with no passes.
  // Unlike cpu(), it falls when the firmware does less work per pass.
  static uint32_t avgUs(uint64_t passes, uint64_t awake_us) {
    if (!passes) return 0;
    const uint64_t a = awake_us / passes;
    return a > 0xFFFFFFFFULL ? 0xFFFFFFFFUL : (uint32_t)a;
  }
  uint32_t minuteAvgUs() const {
    if (last_elapsed) return avgUs(last_passes, last_awake);
    return avgUs(win_passes, win_awake);
  }
  uint32_t bootAvgUs() const { return avgUs(boot_passes + win_passes, boot_awake + win_awake); }
  uint32_t maxPassUs() const { return last_max > win_max ? last_max : win_max; }
};
