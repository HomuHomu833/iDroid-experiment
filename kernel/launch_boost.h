// SPDX-License-Identifier: GPL-3.0-or-later

// Cold-launch fast-core placement for an iOS app's main thread.
//
// During cold launch (dyld image loading, static initializers, UIKit setup,
// and first-frame encoding), an app's main thread is single-threaded and
// CPU-bound before ADPF has accumulated frame history. On heterogeneous
// big.LITTLE / Prime+big SoCs, placing only the launching main thread on the
// fast-core cluster for a short bounded window avoids scheduling cold-launch
// work on slower cores while keeping child threads and forked processes free
// to use the full allowed CPU mask.
#pragma once

#include <sched.h>
#include <time.h>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string_view>

#include "cpu_topo.h"
#include "home_cores.h"
#include "log.h"

namespace idroid::launch_boost {

constexpr int64_t kLimitMs = 1500;
constexpr int64_t kLimitNs = kLimitMs * 1000000LL;

struct Seams {
  int64_t (*now_ns)() = nullptr;
  int (*getaffinity)(pid_t pid, size_t size, cpu_set_t* mask) = nullptr;
  int (*setaffinity)(pid_t pid, size_t size, const cpu_set_t* mask) = nullptr;
};

inline int64_t monotonic_ns() {
  struct timespec ts {};
  clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
  return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
}

inline int sys_getaffinity(pid_t pid, size_t size, cpu_set_t* mask) {
  return sched_getaffinity(pid, size, mask);
}

inline int sys_setaffinity(pid_t pid, size_t size, const cpu_set_t* mask) {
  return sched_setaffinity(pid, size, mask);
}

inline Seams& seams() {
  static Seams s{&monotonic_ns, &sys_getaffinity, &sys_setaffinity};
  return s;
}

// True for user-facing foreground .app bundles spawned as iOS apps, excluding
// extensions (.appex), framework helpers, background UI/widget services, and
// persistent system UI shells.
inline bool should_boost(const char* path, bool app) {
  if (!app || !path || !*path) return false;
  const std::string_view gp(path);
  if (gp.find(".app/") == std::string_view::npos || gp.find(".appex/") != std::string_view::npos)
    return false;
  if (gp.starts_with("/System/Library/CoreServices/") ||
      gp.starts_with("/System/Library/PrivateFrameworks/") ||
      gp.starts_with("/System/Library/Frameworks/"))
    return false;
  const size_t slash = gp.rfind('/');
  const std::string_view base = slash == std::string_view::npos ? gp : gp.substr(slash + 1);
  if (base.starts_with("WidgetRenderer_") || base.ends_with("UIService") ||
      base.ends_with("ViewService"))
    return false;
  static constexpr std::string_view kExcluded[] = {
      "SpringBoard",          "PosterBoard", "InputUI",   "Spotlight",
      "Carousel",             "PineBoard",   "SystemVoiceAssistant",
  };
  for (std::string_view name : kExcluded)
    if (base == name) return false;
  return true;
}

struct State {
  cpu_set_t saved{};
  cpu_set_t fast{};
  int64_t deadline_ns = 0;
  bool active = false;
  bool placed = false;  // false while temporarily suspended across clone/fork
};

inline thread_local State tls_state;

inline bool active() { return tls_state.active; }

inline void restore_mask(State& st, bool log_error) {
  if (!st.placed) return;
  const Seams& s = seams();
  cpu_set_t current{};
  // Respect an intervening cpuset or affinity change from Android/cgroups.
  if (s.getaffinity(0, sizeof current, &current) != 0 || CPU_EQUAL(&current, &st.fast)) {
    if (s.setaffinity(0, sizeof st.saved, &st.saved) != 0 && log_error)
      logf("launch-boost: cannot restore affinity (errno %d)", errno);
  }
  st.placed = false;
}

inline bool begin_with(const cpu_topo::Info& topo, int64_t limit_ns = kLimitNs) {
  State& st = tls_state;
  if (st.active) {
    restore_mask(st, false);
    st.active = false;
    st.deadline_ns = 0;
  }
  const Seams& s = seams();
  cpu_set_t allowed{};
  if (s.getaffinity(0, sizeof allowed, &allowed) != 0) return false;
  cpu_set_t fast{};
  if (!home_cores::choose(topo, allowed, &fast)) return false;
  if (s.setaffinity(0, sizeof fast, &fast) != 0) return false;
  st.saved = allowed;
  st.fast = fast;
  st.deadline_ns = s.now_ns() + limit_ns;
  st.active = true;
  st.placed = true;
  return true;
}

inline bool begin(const char* path, bool app) {
  if (!should_boost(path, app)) return false;
  return begin_with(cpu_topo::info());
}

inline void end() {
  State& st = tls_state;
  if (!st.active) return;
  restore_mask(st, true);
  st.active = false;
  st.deadline_ns = 0;
}

inline void tick() {
  State& st = tls_state;
  if (!st.active) return;
  if (seams().now_ns() >= st.deadline_ns) end();
}

// Children inherit the creator's CPU affinity. Temporarily restore the saved
// mask around pthread_create()/fork() so worker threads and spawned children
// keep the full CPU set, then re-apply on the launching parent thread if its
// window is still open. In a fork() child, call after_fork(true) before the
// guard goes out of scope so the child stays unboosted.
class CloneGuard {
 public:
  CloneGuard() {
    State& st = tls_state;
    if (!st.active || !st.placed) return;
    const Seams& s = seams();
    cpu_set_t current{};
    if (s.getaffinity(0, sizeof current, &current) == 0 && !CPU_EQUAL(&current, &st.fast)) {
      // External cpuset change superseded our placement: end cleanly without touching affinity.
      st.placed = false;
      st.active = false;
      st.deadline_ns = 0;
      return;
    }
    if (s.setaffinity(0, sizeof st.saved, &st.saved) == 0) {
      st.placed = false;
      reapply_ = true;
    }
  }

  CloneGuard(const CloneGuard&) = delete;
  CloneGuard& operator=(const CloneGuard&) = delete;

  void after_fork(bool is_child) {
    if (!is_child) return;
    reapply_ = false;
    tls_state.active = false;
    tls_state.placed = false;
    tls_state.deadline_ns = 0;
  }

  ~CloneGuard() {
    if (!reapply_) return;
    State& st = tls_state;
    if (!st.active) return;
    const Seams& s = seams();
    if (s.now_ns() >= st.deadline_ns) {
      st.active = false;
      st.deadline_ns = 0;
      return;
    }
    if (s.setaffinity(0, sizeof st.fast, &st.fast) == 0) {
      st.placed = true;
    } else {
      st.active = false;
      st.deadline_ns = 0;
    }
  }

 private:
  bool reapply_ = false;
};

}  // namespace idroid::launch_boost
