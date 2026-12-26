// SPDX-License-Identifier: GPL-3.0-or-later

// The big.LITTLE placement of the host's frame threads: a thread that wakes for every frame gets
// render priority, and on a heterogeneous CPU the performance cores. The ADPF session those
// threads report their frames to is FrameHint's (frame_hint.hpp), which keeps the process's one
// session and times each frame from the compositor's swap to the window's picture.
//
// The P set is read from the CPU's cpufreq policies: the CPUs of the policies whose top frequency
// is not within a twentieth of the slowest cluster's are the performance cores, and they are the
// ones the frame threads are pinned to. Two things about that reading decide whether the
// placement happens at all, and both are silent when they go wrong (the first version of this
// logged nothing):
//
// - The policies name their CPUs from `related_cpus`, which lists every CPU of the cluster, not
//   only the ones that are online now. A mask with an offline CPU is not the end of the world on
//   its own (the kernel intersects it with what may run), but it is the wrong mask to log, and it
//   is the whole mask that is refused when nothing of it may run (EINVAL, e.g. Android gives an
//   app a cpuset). So the plan is the policies' CPUs, intersected with the CPUs that are online
//   and with the process's allowed CPUs (the union of live threads' affinity masks in
//   /proc/self/task, falling back to /proc/self/status's Cpus_allowed_list, because
//   /proc/self/status reflects only the thread-group leader's affinity).
// - A "P set" of every CPU is no placement: pinning to all of them is a no-op with the cost of
//   two syscalls a thread and a mask that goes stale as the CPU goes offline. A symmetric CPU has
//   no P set at all, and neither has a CPU whose one faster cluster is offline.
//
// FrameHint classifies the library, translator and display threads by their kernel names.
// The host also places its client threads, which carry requests from guest processes.
//
// A Snapdragon 8s Gen 4 (SM8735: 1x Cortex-X4 at 3.21 GHz, 3x A720 at 3.0, 2x A720 at 2.8, 2x
// A720 at 2.02) has four policies, 2.02 to 3.21 GHz, so its P set is six of its eight cores: the
// two slowest A720s are left to the guest's own work. This is the layout the phone in
// docs/gpu/soc-cpu-placement.md has, where the numbers a run prints are read from.
#pragma once
#include "frame_hint.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <iterator>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

// One cpufreq policy: the highest frequency its CPUs reach (kHz), and the CPUs it names.
struct GpuPolicy {
  long max_khz = 0;
  std::vector<int> cpus;
};

// The plan a CPU's policies and the CPUs that may run give: the performance cores, and one line
// saying how they were read, for the log.
struct GpuPlan {
  bool has_p_cores = false;
  std::vector<int> cpus;
  long min_khz = 0;
  long max_khz = 0;
  std::string why;
};

// "0-3,5,7" (sysfs's Cpus_allowed_list and online) as the CPUs it names. An empty list for
// nothing it can read.
inline std::vector<int> gpu_parse_cpulist(const char* text) {
  std::vector<int> cpus;
  const char* p = text;
  while (p && *p) {
    while (*p == ' ' || *p == ',' || *p == '\t' || *p == '\n' || *p == '\r') ++p;
    if (!*p) break;
    char* end = nullptr;
    long a = strtol(p, &end, 10);
    if (end == p) break;
    p = end;
    long b = a;
    if (*p == '-') {
      b = strtol(p + 1, &end, 10);
      if (end == p + 1) break;
      p = end;
    }
    for (long c = a; c <= b; ++c) cpus.push_back(static_cast<int>(c));
  }
  return cpus;
}

// The CPUs of `cpuset` that are online now. A cpuset is a mask, not a promise: the kernel keeps
// the bit of a CPU that has since gone offline, and a mask naming an offline CPU is not the mask
// to pin onto (it is refused whole when nothing of it may run). Either list alone when the other
// is empty, which is what a host that could not read one of them has.
inline std::vector<int> gpu_online(const std::vector<int>& cpuset,
                                   const std::vector<int>& online) {
  if (cpuset.empty()) return online;
  if (online.empty()) return cpuset;
  std::unordered_set<int> up(online.begin(), online.end());
  std::vector<int> both;
  for (int c : cpuset)
    if (up.count(c)) both.push_back(c);
  return both;
}

// Process-wide allowed CPUs: the union of per-thread affinity masks across the process's threads,
// intersected with the currently online CPUs. Linux clamps every thread's mask on cpuset changes,
// while vendor schedulers/PowerHAL can narrow only the thread-group leader (/proc/self/status)
// to one core.
inline std::vector<int> gpu_process_allowed(const std::vector<std::vector<int>>& thread_masks,
                                            const std::vector<int>& online) {
  std::vector<int> cpus;
  for (const std::vector<int>& mask : thread_masks)
    cpus.insert(cpus.end(), mask.begin(), mask.end());
  std::sort(cpus.begin(), cpus.end());
  cpus.erase(std::unique(cpus.begin(), cpus.end()), cpus.end());
  return gpu_online(cpus, online);
}

// The plan from the CPU's hardware policies (`policies`) and the CPUs a thread of this process may
// run on (`allowed`, usually the online CPUs of its cpuset). Efficiency clusters and the 4-core
// hardware P-core floor are evaluated against the full hardware policies before intersecting with
// `allowed`, so heterogeneous SoCs keep their P set when Android excludes efficiency cores or
// takes one prime core offline on a 4-P-core SoC (while still requiring at least 3 live P cores).
inline GpuPlan gpu_plan(const std::vector<GpuPolicy>& policies, const std::vector<int>& allowed) {
  GpuPlan plan;
  std::vector<GpuPolicy> valid;
  std::unordered_set<int> hw_cpus;
  for (const GpuPolicy& p : policies) {
    if (p.max_khz <= 0 || p.cpus.empty()) continue;
    valid.push_back(p);
    for (int c : p.cpus) hw_cpus.insert(c);
  }
  std::unordered_set<int> may_run(allowed.begin(), allowed.end());
  std::vector<GpuPolicy> live;
  std::unordered_set<int> live_cpus;
  for (const GpuPolicy& p : valid) {
    GpuPolicy q{p.max_khz, {}};
    for (int c : p.cpus)
      if (may_run.count(c)) {
        q.cpus.push_back(c);
        live_cpus.insert(c);
      }
    if (q.cpus.empty()) continue;
    live.push_back(std::move(q));
  }
  const size_t total = live_cpus.size();
  char line[256];
  if (live.empty()) {
    // Nothing of the policies may run: a container or a VM whose CPU reports no cpufreq, an
    // app whose cpuset shares no CPU with them, or a host that could not read them at all.
    snprintf(line, sizeof line, "none (%s)", valid.empty()
                 ? "no cpufreq policy to read: a virtual CPU, or a kernel without cpufreq"
                 : "no cluster of the policies may run in this process's cpuset");
    plan.why = line;
    return plan;
  }
  if (valid.size() == 1) {
    snprintf(line, sizeof line, "none (one cluster that may run now: %zu CPUs at %ld kHz)",
             total, live[0].max_khz);
    plan.why = line;
    return plan;
  }
  long hw_min_khz = 0, hw_max_khz = 0;
  for (const GpuPolicy& p : valid) {
    if (!hw_min_khz || p.max_khz < hw_min_khz) hw_min_khz = p.max_khz;
    if (p.max_khz > hw_max_khz) hw_max_khz = p.max_khz;
  }
  plan.min_khz = hw_min_khz;
  plan.max_khz = hw_max_khz;
  // Two speeds within a tenth of each other: a symmetric CPU, whose threads all run as fast
  // anywhere. (A tenth is the widest spread a cluster's own cores have, the turbo bins of one
  // design.)
  if (hw_max_khz <= hw_min_khz + hw_min_khz / 10) {
    snprintf(line, sizeof line, "none (a symmetric CPU: %zu CPUs at %ld kHz)", total, hw_min_khz);
    plan.why = line;
    return plan;
  }
  // Classify efficiency clusters against the full hardware topology: clusters within a twentieth
  // of the hardware minimum are efficiency cores, and the remaining hardware clusters form the
  // hardware performance-core set before intersecting with `allowed`.
  std::unordered_set<int> hw_p_set;
  for (const GpuPolicy& p : valid) {
    if (p.max_khz <= hw_min_khz + hw_min_khz / 20) continue;
    for (int c : p.cpus) hw_p_set.insert(c);
  }
  std::unordered_set<int> p_set;
  for (int c : hw_p_set)
    if (may_run.count(c)) p_set.insert(c);
  if (p_set.empty() && live.size() == 1) {
    snprintf(line, sizeof line, "none (one cluster that may run now: %zu CPUs at %ld kHz)",
             live[0].cpus.size(), live[0].max_khz);
    plan.why = line;
    return plan;
  }
  // Hardware topology floor: chips built with fewer than four performance cores (such as 2P+6E
  // or 3P+5E layouts) stay unpinned so frame threads do not contend on two or three fast cores.
  if (hw_p_set.size() < 4) {
    snprintf(line, sizeof line, "none (the P set is %zu of %zu CPUs: fewer than four)",
             hw_p_set.size(), hw_cpus.size());
    plan.why = line;
    return plan;
  }
  // Live floor: on a 4+-P-core SoC, tolerate a single excluded or hotplugged-offline prime core
  // (leaving at least three live P cores), but stop pinning if fewer than three live P cores
  // remain so frame threads do not oversubscribe one or two cores.
  if (p_set.size() < 3) {
    snprintf(line, sizeof line, "none (the live P set is %zu of %zu CPUs: fewer than three)",
             p_set.size(), total);
    plan.why = line;
    return plan;
  }
  plan.cpus.assign(p_set.begin(), p_set.end());
  std::sort(plan.cpus.begin(), plan.cpus.end());
  plan.has_p_cores = true;
  snprintf(line, sizeof line, "the P set is %zu of the %zu CPUs that may run (%ld to %ld MHz)",
           plan.cpus.size(), total, hw_min_khz / 1000, hw_max_khz / 1000);
  plan.why = line;
  return plan;
}

// The big.LITTLE placement of this process's render and display threads.
class GpuPerf {
 public:
  // A thread of this process, by the name the kernel gives it (its comm).
  using Thread = FrameHint::Thread;

  // What the platform gives and a test does not: the CPU's policies, the CPUs this process may
  // run on (either via `allowed` directly, or via `online_cpus` + incremental `for_each_task_tid`
  // + `get_cpus` with `status_cpus` fallback), this process's threads, the two calls that place
  // one, and a clock.
  struct Seams {
    std::vector<GpuPolicy> (*policies)() = nullptr;
    std::vector<int> (*allowed)() = nullptr;
    std::vector<int> (*online_cpus)() = nullptr;
    void (*for_each_task_tid)(bool (*visit)(int32_t tid, void* ctx), void* ctx) = nullptr;
    std::vector<int> (*status_cpus)() = nullptr;
    std::vector<Thread> (*threads)() = nullptr;
    int (*set_nice)(int32_t tid, int nice_val) = nullptr;                  // 0 and its errno follow a success
    int (*set_cpus)(int32_t tid, const std::vector<int>& cpus) = nullptr;  // the same
    int (*get_cpus)(int32_t tid, std::vector<int>* cpus) = nullptr;        // optional: 0 on success
    std::chrono::steady_clock::time_point (*now)() = nullptr;
  };

  // `say` writes a line of the host's log.
  explicit GpuPerf(void (*say)(const char* fmt, ...)) : say_(say) { defaults(); }
  // A test's: the CPU and the process as `seams` gives them.
  GpuPerf(void (*say)(const char* fmt, ...), const Seams& seams) : say_(say), seams_(seams) {}

  // The plan, once: logs how the CPU's clusters were read, or why there is no placement.
  void init() {
    std::lock_guard<std::mutex> hold(lock_);
    plan_locked();
  }

  // Whether a placement is planned at all.
  bool has_p_cores() const { return plan_.has_p_cores; }
  const std::vector<int>& p_cpus() const { return plan_.cpus; }
  const std::vector<int>& allowed_cpus() const { return last_allowed_; }
  bool has_pending_scan() const { return pending_scan_.load(std::memory_order_relaxed); }
  // Which of a placement's two calls a thread refused, and with what errno.
  struct Refusal {
    bool refused = false;
    bool affinity = false;  // the pin; otherwise the render priority
    int error = 0;
  };

  // Whether the thread took the whole placement: a process Android has restricted to another CPU
  // set can refuse the affinity, and a refusal is retried by the next scan. `refused` says which
  // call said no, when one did.
  bool boost_tid(int32_t tid, int nice_val, bool pin_p, Refusal* refused = nullptr) {
    std::lock_guard<std::mutex> hold(lock_);
    plan_locked(allowed_cache_fresh_locked());
    return boost_tid_locked(tid, nice_val, pin_p, refused, nullptr);
  }

  // A queue can outlive several generations of ring and lane workers. Ask the listener
  // to pick up late workers while frames are flowing, even without another QueueCreate.
  // A slow animation still needs placement. Use the measured swap-to-draw time to
  // tell it apart from cheap updates at the same cadence on an idle Home Screen.
  bool refresh_due(int64_t actual_ns) {
    using namespace std::chrono;
    const auto now = duration_cast<nanoseconds>(seams_.now().time_since_epoch()).count();
    const auto last = last_frame_ns_.exchange(now, std::memory_order_relaxed);
    const bool deferred = has_pending_scan();
    if (!deferred && (last < 0 || now <= last)) return false;
    const bool fast = deferred || FrameHint::active_interval(now - last);
    if (!fast && !FrameHint::busy_frame(now - last, actual_ns)) return false;
    // Choose the interval on each draw so a slow scan never delays a faster animation.
    const auto interval = fast ? kScanInterval : kSlowScanInterval;
    int64_t previous = last_refresh_ns_.load(std::memory_order_relaxed);
    return now - previous >= duration_cast<nanoseconds>(interval).count() &&
           last_refresh_ns_.compare_exchange_strong(previous, now, std::memory_order_relaxed);
  }

  // Each thread of this process whose work is a frame's. QueueCreate bursts call this often: a
  // full scan waits 500 ms after the last (the first always scans, and an allowed-CPU change
  // triggers an immediate rescan), and a throttled call records a pending scan flag so the next
  // eligible trigger completes it. A boosted thread whose affinity drifted from the active P set
  // (e.g. after an Android background-to-foreground cpuset reset) is re-pinned.
  void apply_placement(FrameHint* hint = nullptr) {
    std::unique_lock<std::mutex> hold(lock_, std::try_to_lock);
    if (!hold) {
      pending_scan_.store(true, std::memory_order_relaxed);
      return;
    }
    const auto now = seams_.now();
    const bool in_cooldown =
        placed_at_.time_since_epoch().count() && now - placed_at_ < kScanInterval;
    const bool allowed_changed = plan_locked(in_cooldown);
    if (!allowed_changed && in_cooldown) {
      pending_scan_.store(true, std::memory_order_relaxed);
      return;
    }
    placed_at_ = now;
    last_refresh_ns_.store(std::chrono::duration_cast<std::chrono::nanoseconds>(
        now.time_since_epoch()).count(), std::memory_order_relaxed);
    pending_scan_.store(false, std::memory_order_relaxed);
    std::unordered_set<int32_t> live;
    auto threads = seams_.threads();
    for (const Thread& t : threads) {
      live.insert(t.tid);
      if (is_frame_thread(t.comm)) {
        background_.erase(t.tid);
        bg_refused_.erase(t.tid);
        reconcile_managed_comm_locked(t.tid, t.comm);
        auto it = boosted_.find(t.tid);
        if (it != boosted_.end() && it->second == t.comm && affinity_intact_locked(t.tid)) continue;
        Refusal refused;
        if (boost_tid_locked(t.tid, -8, true, &refused, &t.comm)) {
          boosted_[t.tid] = t.comm;
        } else if (refused.refused) {
          note_refusal(t.tid, t.comm, refused);
        }
      } else {
        boosted_.erase(t.tid);
        managed_affinity_.erase(t.tid);
        if (is_compile_thread(t.comm)) {
          auto it = background_.find(t.tid);
          if (it != background_.end() && it->second == t.comm) continue;
          if (seams_.set_nice(t.tid, kCompileNice) == 0) {
            background_[t.tid] = t.comm;
            bg_refused_.erase(t.tid);
          } else {
            int err = errno;
            auto rit = bg_refused_.find(t.tid);
            if (rit == bg_refused_.end() || rit->second != t.comm) {
              bg_refused_[t.tid] = t.comm;
              say_("the CPU placement: the background priority for %s (%d) on tid %d was refused; "
                   "the next scan tries it again",
                   t.comm.c_str(), err, static_cast<int>(t.tid));
            }
          }
        } else {
          background_.erase(t.tid);
          bg_refused_.erase(t.tid);
        }
      }
    }
    for (auto it = boosted_.begin(); it != boosted_.end();)
      if (live.count(it->first)) ++it; else it = boosted_.erase(it);
    for (auto it = managed_affinity_.begin(); it != managed_affinity_.end();)
      if (live.count(it->first)) ++it; else it = managed_affinity_.erase(it);
    for (auto it = background_.begin(); it != background_.end();)
      if (live.count(it->first)) ++it; else it = background_.erase(it);
    for (auto it = bg_refused_.begin(); it != bg_refused_.end();)
      if (live.count(it->first)) ++it; else it = bg_refused_.erase(it);
    if (hint) hint->offer_threads(std::move(threads));
  }

  // Places one named frame thread now and records it as apply_placement() does, independent of
  // the full scan's 500 ms wait. gpu-service calls this once it has its name: a startup scan
  // that raced with that rename may have skipped it and spent the scan window, and a later
  // QueueCreate would otherwise be the next chance to place it.
  bool place_thread(int32_t tid, const std::string& comm) {
    std::lock_guard<std::mutex> hold(lock_);
    plan_locked(allowed_cache_fresh_locked());
    background_.erase(tid);
    bg_refused_.erase(tid);
    reconcile_managed_comm_locked(tid, comm);
    auto it = boosted_.find(tid);
    if (it != boosted_.end() && it->second == comm && affinity_intact_locked(tid)) return true;
    Refusal refused;
    if (boost_tid_locked(tid, -8, true, &refused, &comm)) {
      boosted_[tid] = comm;
      return true;
    }
    if (refused.refused) note_refusal(tid, comm, refused);
    return false;
  }

  // On-demand shader compile workers (rvg-compile-*) answer synchronous pipeline-create calls
  // that block foreground iOS app main threads on cold start and app launch. Keep them at normal
  // priority (nice 0, unpinned) so frame threads (-8) and guest UI threads (-4) still take
  // precedence, while background daemons (nice 0) and WALT do not starve synchronous compiles.
  // True background precompile (reims-vgpu.precompile) lowers itself to nice +10 separately.
  static constexpr int kCompileNice = 0;

  // Whether `comm` is a thread whose work is a frame's: listed by name, because Linux truncates a
  // thread's comm to 15 bytes, and the background compile pool shares the window thread's prefix.
  static bool is_frame_thread(const std::string& comm) {
    const auto kind = FrameHint::classify_comm(comm.c_str());
    return kind == FrameHint::ThreadKind::kWindow || kind == FrameHint::ThreadKind::kFrame ||
           kind == FrameHint::ThreadKind::kVgpu || comm.compare(0, 11, "gpu-client-") == 0;
  }

  // Whether `comm` is a shader compile pool thread: kept at kCompileNice (nice 0) without P-core
  // pinning so frame threads (-8) and guest UI (-4) preempt it without starving synchronous
  // foreground pipeline creation behind nice 0 background daemons.
  // Match only the post-rename `rvg-compile-` prefix; `reims-vgpu.grap` is shared by frame
  // workers (control, ring, queue, lane, surface) before their `rvg-*` rename and stays untouched.
  static bool is_compile_thread(const std::string& comm) {
    return comm.compare(0, 12, "rvg-compile-") == 0;
  }

  const GpuPlan& plan() const { return plan_; }

  // The CPUs this process's threads may run on: the union of live threads' affinity masks from
  // /proc/self/task intersected with /sys/devices/system/cpu/online (falling back to
  // /proc/self/status's Cpus_allowed_list if /proc/self/task cannot be read). /proc/self/status
  // reports only the thread-group leader's (tid == pid) affinity, which a vendor scheduler or
  // PowerHAL boost targeting the PID can temporarily narrow to a single core while the rest of
  // the process keeps the full cpuset. Because Linux clamps every thread's mask on cpuset
  // changes, taking the union reflects real cpuset narrowing while ignoring single-thread pins on
  // the thread-group leader, and stops once all online CPUs are covered.
  static std::vector<int> self_allowed() {
    std::vector<int> online = sys_online_cpus();
    normalize_cpus(online);

    struct Probe {
      const pid_t pid = getpid();
      cpu_set_t online_mask{};
      bool all_online_fit = false;
      cpu_set_t union_mask{};
      bool saw_thread = false;
    } probe;
    CPU_ZERO(&probe.online_mask);
    CPU_ZERO(&probe.union_mask);
    probe.all_online_fit = !online.empty();
    for (int c : online) {
      if (c < 0 || c >= CPU_SETSIZE) {
        probe.all_online_fit = false;
        continue;
      }
      CPU_SET(c, &probe.online_mask);
    }

    sys_for_each_task_tid(
        [](int32_t tid, void* raw) -> bool {
          auto* p = static_cast<Probe*>(raw);
          if (syscall(SYS_tgkill, p->pid, static_cast<pid_t>(tid), 0) != 0) return true;
          cpu_set_t mask;
          CPU_ZERO(&mask);
          if (sched_getaffinity(static_cast<pid_t>(tid), sizeof mask, &mask) != 0) return true;
          p->saw_thread = true;
          CPU_OR(&p->union_mask, &p->union_mask, &mask);
          if (p->all_online_fit) {
            cpu_set_t covered;
            CPU_AND(&covered, &p->union_mask, &p->online_mask);
            if (CPU_EQUAL(&covered, &p->online_mask)) return false;
          }
          return true;
        },
        &probe);

    std::vector<std::vector<int>> thread_masks;
    if (probe.saw_thread) {
      std::vector<int> merged;
      for (int c = 0; c < CPU_SETSIZE; ++c)
        if (CPU_ISSET(c, &probe.union_mask)) merged.push_back(c);
      thread_masks.push_back(std::move(merged));
    } else {
      std::vector<int> status = read_status_cpus();
      if (!status.empty()) thread_masks.push_back(std::move(status));
    }
    return gpu_process_allowed(thread_masks, online);
  }

 private:
  // One refusal line under lock, at most three for each of the two calls. They count their
  // refusals apart, so a thread whose render priority its process's ceiling refuses does not spend
  // the lines the affinity's refusal needs.
  void note_refusal(int32_t tid, const std::string& comm, const Refusal& refused) {
    int& seen = refused.affinity ? affinity_refusals_ : nice_refusals_;
    if (seen >= 3) return;
    ++seen;
    say_("the CPU placement: %s for %s (%d) on tid %d was refused; the next scan tries it again",
         refused.affinity ? "the affinity" : "the render priority", comm.c_str(), refused.error,
         static_cast<int>(tid));
  }

  static void normalize_cpus(std::vector<int>& cpus) {
    std::sort(cpus.begin(), cpus.end());
    cpus.erase(std::unique(cpus.begin(), cpus.end()), cpus.end());
  }

  // Connection workers start as gpu-client-* and rename themselves in place to display-link-rx on
  // the display socket's first swap.
  static bool is_same_thread_rename(const std::string& from, const std::string& to) {
    return from.compare(0, 11, "gpu-client-") == 0 && to == "display-link-rx";
  }

  void reconcile_managed_comm_locked(int32_t tid, const std::string& comm) {
    auto it = managed_affinity_.find(tid);
    if (it == managed_affinity_.end()) return;
    if (it->second.comm.empty() || is_same_thread_rename(it->second.comm, comm)) {
      it->second.comm = comm;
      return;
    }
    if (it->second.comm != comm) managed_affinity_.erase(it);
  }

  bool boost_tid_locked(int32_t tid, int nice_val, bool pin_p, Refusal* refused,
                        const std::string* comm) {
    const bool pin = pin_p && plan_.has_p_cores;
    const bool restore =
        pin_p && !plan_.has_p_cores && !last_allowed_.empty() && !affinity_intact_locked(tid);
    Refusal r;
    if (seams_.set_nice(tid, nice_val) != 0) {
      r.refused = true;
      r.error = errno;
    }
    if (pin || restore) {
      const std::vector<int>& cpus = pin ? plan_.cpus : last_allowed_;
      if (seams_.set_cpus(tid, cpus) != 0) {
        // Both refused: the affinity is the one worth naming.
        r.refused = true;
        r.affinity = true;
        r.error = errno;
      } else {
        auto& entry = managed_affinity_[tid];
        entry.cpus = cpus;
        if (comm) entry.comm = *comm;
      }
    }
    if (refused) *refused = r;
    return !r.refused;
  }

  // Whether a thread already holds the target affinity mask, or has never had its affinity
  // narrowed by GpuPerf when placement is disabled.
  bool affinity_intact_locked(int32_t tid) const {
    if (!plan_.has_p_cores) {
      auto it = managed_affinity_.find(tid);
      if (it == managed_affinity_.end() || last_allowed_.empty()) return true;
      if (it->second.cpus != last_allowed_) return false;
      if (!seams_.get_cpus) return true;
      std::vector<int> current;
      if (seams_.get_cpus(tid, &current) != 0) return true;
      normalize_cpus(current);
      return current == last_allowed_;
    }
    if (!seams_.get_cpus) {
      auto it = managed_affinity_.find(tid);
      return it != managed_affinity_.end() && it->second.cpus == plan_.cpus;
    }
    std::vector<int> current;
    if (seams_.get_cpus(tid, &current) != 0) return false;
    normalize_cpus(current);
    return current == plan_.cpus;
  }

  // Retain hardware cpufreq policies observed while their CPUs were online. Linux returns -EBUSY
  // on cpuinfo_max_freq when the sole CPU of a single-CPU policy (such as a prime core) is
  // hotplugged offline, which would otherwise drop that cluster from sysfs_policies(). A policy
  // already offline before startup cannot be observed from sysfs until it comes online.
  void merge_policies_locked(const std::vector<GpuPolicy>& fresh) {
    for (GpuPolicy incoming : fresh) {
      if (incoming.max_khz <= 0 || incoming.cpus.empty()) continue;
      normalize_cpus(incoming.cpus);
      bool matched = false;
      for (GpuPolicy& existing : observed_policies_) {
        if (existing.cpus == incoming.cpus) {
          if (incoming.max_khz > existing.max_khz) existing.max_khz = incoming.max_khz;
          matched = true;
          break;
        }
      }
      if (matched) continue;
      std::unordered_set<int> in_set(incoming.cpus.begin(), incoming.cpus.end());
      for (auto it = observed_policies_.begin(); it != observed_policies_.end();) {
        bool overlaps = false;
        for (int c : it->cpus) {
          if (in_set.count(c)) {
            overlaps = true;
            break;
          }
        }
        if (!overlaps) {
          ++it;
          continue;
        }
        if (it->max_khz == incoming.max_khz) {
          for (int c : it->cpus) in_set.insert(c);
          it = observed_policies_.erase(it);
        } else {
          it->cpus.erase(std::remove_if(it->cpus.begin(), it->cpus.end(),
                                        [&](int c) { return in_set.count(c) != 0; }),
                         it->cpus.end());
          if (it->cpus.empty())
            it = observed_policies_.erase(it);
          else
            ++it;
        }
      }
      incoming.cpus.assign(in_set.begin(), in_set.end());
      std::sort(incoming.cpus.begin(), incoming.cpus.end());
      observed_policies_.push_back(std::move(incoming));
    }
  }

  bool allowed_cache_fresh_locked() const {
    if (!planned_ || !allowed_cached_ || !has_allowed_scan_at_ || !seams_.now) return false;
    const auto elapsed = seams_.now() - allowed_scanned_at_;
    return elapsed >= std::chrono::steady_clock::duration::zero() && elapsed < kScanInterval;
  }

  // Compute the process-allowed CPU union incrementally across live threads, stopping directory
  // enumeration as soon as all online CPUs are covered. Retain a minimal set of witness TIDs
  // (preferring unpinned threads not in managed_affinity_) so cooldown calls verify stability in
  // O(1) without re-enumerating /proc/self/task on restricted cpusets; widening confined to a
  // non-witness thread is picked up on the next full scan once the cooldown expires.
  std::vector<int> scan_allowed_locked(const std::vector<int>& online) {
    struct ScanState {
      GpuPerf* self;
      const std::vector<int>* online;
      std::vector<int> union_cpus;
      std::vector<AllowedWitness> next_witnesses;
      std::vector<int> mask;
      std::vector<int> effective;
      std::vector<int> merged;
      bool saw_any_cpu = false;
    } state{this, &online, {}, {}, {}, {}, {}, false};

    if (seams_.for_each_task_tid && seams_.get_cpus) {
      seams_.for_each_task_tid(
          [](int32_t tid, void* raw) -> bool {
            auto* st = static_cast<ScanState*>(raw);
            st->mask.clear();
            if (st->self->seams_.get_cpus(tid, &st->mask) != 0) return true;
            normalize_cpus(st->mask);
            if (st->mask.empty()) return true;
            st->saw_any_cpu = true;

            st->effective.clear();
            if (st->online->empty()) {
              st->effective = st->mask;
            } else {
              std::set_intersection(st->mask.begin(), st->mask.end(), st->online->begin(),
                                    st->online->end(), std::back_inserter(st->effective));
            }
            if (st->effective.empty()) return true;

            st->merged.clear();
            std::set_union(st->union_cpus.begin(), st->union_cpus.end(), st->effective.begin(),
                           st->effective.end(), std::back_inserter(st->merged));
            const bool adds_new = st->merged.size() > st->union_cpus.size();
            const bool is_managed = st->self->managed_affinity_.count(tid) != 0;

            if (adds_new) {
              st->union_cpus.swap(st->merged);
              if (st->effective == st->union_cpus) {
                st->next_witnesses.clear();
                st->next_witnesses.push_back({tid, st->mask});
              } else {
                st->next_witnesses.push_back({tid, st->mask});
              }
            } else if (!is_managed && st->effective == st->union_cpus &&
                       (st->next_witnesses.size() > 1 ||
                        (!st->next_witnesses.empty() &&
                         st->self->managed_affinity_.count(st->next_witnesses[0].tid) != 0))) {
              st->next_witnesses.clear();
              st->next_witnesses.push_back({tid, st->mask});
            }

            return st->online->empty() || st->union_cpus != *st->online;
          },
          &state);
    }

    if (!state.saw_any_cpu) {
      std::vector<int> status = seams_.status_cpus ? seams_.status_cpus() : std::vector<int>{};
      state.union_cpus = gpu_process_allowed(
          status.empty() ? std::vector<std::vector<int>>{}
                         : std::vector<std::vector<int>>{std::move(status)},
          online);
    }

    cached_online_ = online;
    witnesses_ = std::move(state.next_witnesses);
    allowed_cached_ = !witnesses_.empty();
    has_allowed_scan_at_ = seams_.now != nullptr;
    if (has_allowed_scan_at_) allowed_scanned_at_ = seams_.now();
    return state.union_cpus;
  }

  std::vector<int> read_allowed_locked(bool allow_cache) {
    if (seams_.allowed) return seams_.allowed();
    std::vector<int> online = seams_.online_cpus ? seams_.online_cpus() : std::vector<int>{};
    normalize_cpus(online);
    if (planned_ && allow_cache && allowed_cached_ && !witnesses_.empty() && seams_.get_cpus &&
        online == cached_online_) {
      bool stable = true;
      std::vector<int> current;
      for (const AllowedWitness& w : witnesses_) {
        current.clear();
        if (seams_.get_cpus(w.tid, &current) != 0) {
          stable = false;
          break;
        }
        normalize_cpus(current);
        if (current != w.cpus) {
          stable = false;
          break;
        }
      }
      if (stable) return last_allowed_;
    }
    return scan_allowed_locked(online);
  }

  // Dynamically evaluate the plan whenever `allowed` changes (or on first call). Returns true
  // when `allowed` changed after an existing plan (requiring affinity repair).
  bool plan_locked(bool allow_cache = false) {
    std::vector<int> allowed = read_allowed_locked(allow_cache);
    normalize_cpus(allowed);
    if (planned_ && allowed == last_allowed_) return false;
    const bool was_planned = planned_;
    planned_ = true;
    last_allowed_ = std::move(allowed);
    if (was_planned) {
      boosted_.clear();
      placed_at_ = {};
    }
    merge_policies_locked(seams_.policies());
    GpuPlan next = gpu_plan(observed_policies_, last_allowed_);
    const bool changed = !was_planned || next.has_p_cores != plan_.has_p_cores ||
                         next.cpus != plan_.cpus || next.why != plan_.why;
    plan_ = std::move(next);
    if (changed) {
      if (!plan_.has_p_cores) {
        say_("the CPU placement: %s", plan_.why.c_str());
      } else {
        std::string cpus = format_cpus(plan_.cpus);
        say_("the CPU placement: %s; the frame threads get nice -8 on cpu %s", plan_.why.c_str(),
             cpus.c_str());
      }
    }
    return was_planned;
  }

  void defaults() {
    seams_.policies = &GpuPerf::sysfs_policies;
    seams_.online_cpus = &GpuPerf::sys_online_cpus;
    seams_.for_each_task_tid = &GpuPerf::sys_for_each_task_tid;
    seams_.status_cpus = &GpuPerf::read_status_cpus;
    seams_.threads = &GpuPerf::self_threads;
    seams_.set_nice = &GpuPerf::sys_set_nice;
    seams_.set_cpus = &GpuPerf::sys_set_cpus;
    seams_.get_cpus = &GpuPerf::sys_get_cpus;
    seams_.now = &GpuPerf::steady_now;
  }

  // "0-2,5" from the CPUs, for the log.
  static std::string format_cpus(const std::vector<int>& cpus) {
    std::string out;
    size_t i = 0;
    while (i < cpus.size()) {
      size_t j = i;
      while (j + 1 < cpus.size() && cpus[j + 1] == cpus[j] + 1) ++j;
      char part[32];
      if (i == j)
        snprintf(part, sizeof part, "%d", cpus[i]);
      else
        snprintf(part, sizeof part, "%d-%d", cpus[i], cpus[j]);
      if (!out.empty()) out += ",";
      out += part;
      i = j + 1;
    }
    return out;
  }

  // A number sysfs holds, or 0.
  static long read_number(const char* path) {
    FILE* f = fopen(path, "r");
    if (!f) return 0;
    long v = 0;
    if (fscanf(f, "%ld", &v) != 1) v = 0;
    fclose(f);
    return v;
  }

  static std::string read_text(const char* path) {
    std::string text;
    FILE* f = fopen(path, "r");
    if (!f) return text;
    char buf[256];
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = '\0';
    text = buf;
    return text;
  }

  // The CPU's cpufreq policies: each policy's top frequency and the CPUs it names.
  static std::vector<GpuPolicy> sysfs_policies() {
    std::vector<GpuPolicy> policies;
    DIR* d = opendir("/sys/devices/system/cpu/cpufreq");
    if (!d) return policies;
    while (dirent* e = readdir(d)) {
      if (strncmp(e->d_name, "policy", 6) != 0) continue;
      char path[256];
      snprintf(path, sizeof path, "/sys/devices/system/cpu/cpufreq/%.32s/cpuinfo_max_freq",
               e->d_name);
      long khz = read_number(path);
      if (khz <= 0) continue;
      snprintf(path, sizeof path, "/sys/devices/system/cpu/cpufreq/%.32s/related_cpus", e->d_name);
      std::string cpus = read_text(path);
      if (cpus.empty()) continue;
      GpuPolicy p;
      p.max_khz = khz;
      p.cpus = gpu_parse_cpulist(cpus.c_str());
      if (p.cpus.empty()) continue;
      policies.push_back(std::move(p));
    }
    closedir(d);
    return policies;
  }

  static std::vector<int> sys_online_cpus() {
    std::string text = read_text("/sys/devices/system/cpu/online");
    return gpu_parse_cpulist(text.c_str());
  }

  static void sys_for_each_task_tid(bool (*visit)(int32_t tid, void* ctx), void* ctx) {
    DIR* d = opendir("/proc/self/task");
    if (!d) return;
    while (dirent* e = readdir(d)) {
      if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
      char* end = nullptr;
      long tid = strtol(e->d_name, &end, 10);
      if (!end || *end != '\0' || tid <= 0 || tid > INT32_MAX) continue;
      if (!visit(static_cast<int32_t>(tid), ctx)) break;
    }
    closedir(d);
  }

  static std::vector<int> read_status_cpus() {
    std::vector<int> cpus;
    FILE* f = fopen("/proc/self/status", "r");
    if (f) {
      char line[512];
      while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "Cpus_allowed_list:", 18) != 0) continue;
        cpus = gpu_parse_cpulist(line + 18);
        break;
      }
      fclose(f);
    }
    return cpus;
  }

  // This process's threads, by TID, comm and CPU ticks.
  static std::vector<Thread> self_threads() {
    std::vector<Thread> threads;
    DIR* d = opendir("/proc/self/task");
    if (!d) return threads;
    while (dirent* e = readdir(d)) {
      if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
      Thread t;
      t.tid = static_cast<int32_t>(atoi(e->d_name));
      if (FrameHint::read_proc_stat(t.tid, &t.comm, &t.ticks)) {
        t.has_ticks = true;
      } else {
        char path[96];
        snprintf(path, sizeof path, "/proc/self/task/%.12s/comm", e->d_name);
        t.comm = read_text(path);
        while (!t.comm.empty() && (t.comm.back() == '\n' || t.comm.back() == '\r')) t.comm.pop_back();
      }
      threads.push_back(std::move(t));
    }
    closedir(d);
    return threads;
  }

  static int sys_set_nice(int32_t tid, int nice_val) {
    return setpriority(PRIO_PROCESS, static_cast<id_t>(tid), nice_val);
  }

  static int sys_set_cpus(int32_t tid, const std::vector<int>& cpus) {
    cpu_set_t mask;
    CPU_ZERO(&mask);
    for (int c : cpus) {
      if (c < 0 || c >= CPU_SETSIZE) continue;
      CPU_SET(c, &mask);
    }
    if (CPU_COUNT(&mask) == 0) {
      errno = EINVAL;
      return -1;
    }
    return sched_setaffinity(tid, sizeof mask, &mask);
  }

  static int sys_get_cpus(int32_t tid, std::vector<int>* cpus) {
    if (tid > 0 && syscall(SYS_tgkill, getpid(), static_cast<pid_t>(tid), 0) != 0) return -1;
    cpu_set_t mask;
    CPU_ZERO(&mask);
    if (sched_getaffinity(tid, sizeof mask, &mask) != 0) return -1;
    cpus->clear();
    for (int c = 0; c < CPU_SETSIZE; ++c)
      if (CPU_ISSET(c, &mask)) cpus->push_back(c);
    return 0;
  }

  static std::chrono::steady_clock::time_point steady_now() { return std::chrono::steady_clock::now(); }

  void (*say_)(const char* fmt, ...) = nullptr;
  Seams seams_{};
  std::mutex lock_;  // one look at /proc at a time
  GpuPlan plan_{};
  struct AllowedWitness {
    int32_t tid = 0;
    std::vector<int> cpus;
  };
  bool planned_ = false;
  std::vector<int> last_allowed_;  // under lock: sorted allowed CPUs from the last plan
  // Under lock: cached online CPUs and witness TIDs from the last full allowed-CPU scan so
  // restricted cpusets (where union != online) do not re-walk /proc/self/task during cooldown.
  bool allowed_cached_ = false;
  bool has_allowed_scan_at_ = false;
  std::vector<int> cached_online_;
  std::vector<AllowedWitness> witnesses_;
  std::chrono::steady_clock::time_point allowed_scanned_at_{};
  // Under lock: hardware policies merged across replans so hotplugged-offline single-CPU policies
  // stay in the known topology.
  std::vector<GpuPolicy> observed_policies_;
  std::atomic<bool> pending_scan_{false};
  int nice_refusals_ = 0;      // under lock: what a refusal of each call has said, three times each
  int affinity_refusals_ = 0;
  // Under lock: each thread already given render priority, by the name it had: a thread whose TID
  // the kernel gives to another is not mistaken for the one that had it.
  std::unordered_map<int32_t, std::string> boosted_;
  // Under lock: each background compile thread already given kCompileNice, by name.
  std::unordered_map<int32_t, std::string> background_;
  // Under lock: each background compile thread whose refusal has already been logged, by name.
  std::unordered_map<int32_t, std::string> bg_refused_;
  struct ManagedAffinity {
    std::vector<int> cpus;
    std::string comm;
  };
  // Under lock: tids whose affinity GpuPerf has explicitly set, with the last applied mask and
  // thread comm so staged CPU online transitions refresh restored masks while recycled tids are
  // dropped.
  std::unordered_map<int32_t, ManagedAffinity> managed_affinity_;
  static constexpr auto kScanInterval = std::chrono::milliseconds(500);
  static constexpr auto kSlowScanInterval = std::chrono::seconds(2);
  std::atomic<int64_t> last_frame_ns_{-1}, last_refresh_ns_{0};
  std::chrono::steady_clock::time_point placed_at_{};  // under lock: the last full scan
};
