// SPDX-License-Identifier: GPL-3.0-or-later

#include "mig.h"

#include "statusmem.h"

#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/sysinfo.h>
#include <sys/uio.h>
#include <unistd.h>
#include <time.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <mutex>
#include <vector>

#include "identity.h"
#include "log.h"
#include "maps_reader.h"
#include "path.h"
#include "vm.h"
#include "threads.h"
#include "ipc.h"
#include "kcdata.h"
#include "proc.h"
#include "memobj.h"
#include "iokit.h"
#include "isa_compat.h"
#include "signals.h"
#include "trap.h"
#include "gen/mig_names.inc"

namespace idroid { extern char g_exe_path[1024]; }

namespace idroid::mig {
namespace {


constexpr int32_t KERN_SUCCESS = 0;
constexpr int32_t KERN_INVALID_ARGUMENT = 4;
constexpr int32_t KERN_FAILURE = 5;
constexpr int32_t KERN_NOT_SUPPORTED = 46;
constexpr int32_t MIG_BAD_ID = -303;

constexpr uint32_t MACH_MSGH_BITS_COMPLEX = 0x80000000u;
constexpr uint32_t MACH_MSG_TYPE_MOVE_SEND = 17;
constexpr uint32_t MACH_MSG_TYPE_MOVE_SEND_ONCE = 18;
constexpr uint32_t MACH_MSG_TYPE_COPY_SEND = 19;
constexpr uint32_t MACH_MSG_PORT_DESCRIPTOR = 0;

const char* routine_name(uint32_t id) {
  for (const auto& m : gen::kMigNames)
    if (m.id == id) return m.name;
  return "?";
}

template <typename T>
T arg(const Request& rq, uint32_t off) {  // offset into the inline data (after NDR)
  T v{};
  // A request too short for the field reads as zero: never a byte past what was sent.
  if (off <= rq.data_size && rq.data_size - off >= sizeof v) memcpy(&v, rq.data + off, sizeof v);
  return v;
}

// Reply writer. Simple: header, NDR, RetCode, data. Complex: header, descriptor count,
// descriptors, NDR, data (no RetCode).
class Reply {
 public:
  Reply(const Request& rq, uint8_t* out, uint32_t cap) : rq_(rq), out_(out), cap_(cap) {}

  MethodReply method_buffer() const {
    constexpr uint32_t prefix = 24 + 8 + 4;  // header, NDR, RetCode
    if (cap_ < prefix) return {};
    return {out_ + prefix, cap_ - prefix};
  }

  // Simple reply carrying ret and the given payload.
  uint32_t simple(int32_t ret, const void* data = nullptr, uint32_t len = 0) {
    begin_simple(ret);
    if (len) put(data, len);
    return finish();
  }

  // Complex reply with one OOL ports descriptor (names in this task, disposition) and
  // payload after the NDR record.
  uint32_t ool_ports(const uint32_t* names, uint32_t count, uint32_t disposition, const void* data,
                     uint32_t len) {
    header(true);
    uint32_t one = 1;
    put(&one, 4);
    uint64_t addr = reinterpret_cast<uint64_t>(names);
    uint8_t d[16] = {};
    memcpy(d, &addr, 8);
    d[8] = 0;            // deallocate
    d[9] = 1;            // copy: virtual copy
    d[10] = static_cast<uint8_t>(disposition);
    d[11] = 2;           // MACH_MSG_OOL_PORTS_DESCRIPTOR
    memcpy(d + 12, &count, 4);
    put(d, 16);
    put_ndr();
    if (len) put(data, len);
    return finish();
  }

  uint32_t spec(const ReplySpec& sp) {
    bool complex = sp.ret == 0 && (!sp.ports.empty() || sp.has_ool);
    if (!complex && sp.ret == 0 && sp.method.written) {
      // The method already serialized its final result after this prefix.
      begin_simple(sp.ret);
      size_ += sp.method.written;
      return finish();
    }
    if (!complex) return simple(sp.ret, sp.payload.data(), static_cast<uint32_t>(sp.payload.size()));
    header(true);
    uint32_t count = static_cast<uint32_t>(sp.ports.size()) + (sp.has_ool ? 1 : 0) + (sp.has_ool2 ? 1 : 0);
    put(&count, 4);
    for (uint32_t name : sp.ports) {
      uint32_t pad1 = 0, bits = (sp.port_disposition << 16);
      put(&name, 4);
      put(&pad1, 4);
      put(&bits, 4);
    }
    if (sp.has_ool) {
      uint64_t addr = reinterpret_cast<uint64_t>(sp.ool);
      uint8_t d[16] = {};
      memcpy(d, &addr, 8);
      d[9] = 0;   // physical copy
      d[11] = 1;  // MACH_MSG_OOL_DESCRIPTOR
      memcpy(d + 12, &sp.ool_len, 4);
      put(d, 16);
    }
    if (sp.has_ool2) {
      uint64_t addr = reinterpret_cast<uint64_t>(sp.ool2);
      uint8_t d[16] = {};
      memcpy(d, &addr, 8);
      d[11] = 1;  // MACH_MSG_OOL_DESCRIPTOR, physical copy
      memcpy(d + 12, &sp.ool2_len, 4);
      put(d, 16);
    }
    if (!sp.payload.empty()) {
      put_ndr();
      put(sp.payload.data(), static_cast<uint32_t>(sp.payload.size()));
    }
    return finish();
  }

  uint32_t kext_history(const char* response, uint32_t len) {
    header(true);
    const uint32_t count = 2;
    put(&count, 4);
    uint8_t descriptor[16] = {};
    const uint64_t address = reinterpret_cast<uint64_t>(response);
    memcpy(descriptor, &address, 8);
    descriptor[11] = 1;  // MACH_MSG_OOL_DESCRIPTOR
    memcpy(descriptor + 12, &len, 4);
    put(descriptor, sizeof descriptor);
    memset(descriptor, 0, sizeof descriptor);
    descriptor[11] = 1;  // Empty log output.
    put(descriptor, sizeof descriptor);
    put_ndr();
    const uint32_t payload[] = {len, 0, KERN_SUCCESS};
    put(payload, sizeof payload);
    return finish();
  }

  // Complex reply with `count` empty out-of-line arrays, then NDR and payload (their counts).
  uint32_t empty_ools(uint32_t count, const void* data, uint32_t len) {
    header(true);
    put(&count, 4);
    for (uint32_t i = 0; i < count; ++i) {
      uint8_t d[16] = {};
      d[11] = 1;  // MACH_MSG_OOL_DESCRIPTOR: no address, no bytes
      put(d, 16);
    }
    put_ndr();
    put(data, len);
    return finish();
  }

  // Complex reply with port descriptors, then payload.
  uint32_t ports(const uint32_t* names, const uint32_t* dispositions, uint32_t n,
                 const void* data = nullptr, uint32_t len = 0) {
    header(true);
    put(&n, 4);
    for (uint32_t i = 0; i < n; ++i) {
      uint32_t name = names[i], pad1 = 0;
      uint32_t bits = (dispositions[i] << 16) | (MACH_MSG_PORT_DESCRIPTOR << 24);
      put(&name, 4);
      put(&pad1, 4);
      put(&bits, 4);
    }
    // MIG puts an NDR record after the descriptors only when inline data follows.
    if (len) {
      put_ndr();
      put(data, len);
    }
    return finish();
  }

 private:
  void begin_simple(int32_t ret) {
    header(false);
    put_ndr();
    put(&ret, 4);
  }
  void header(bool complex) {
    size_ = 24;
    complex_ = complex;
  }
  void put(const void* p, uint32_t n) {
    if (size_ + n <= cap_) memcpy(out_ + size_, p, n);
    size_ += n;
  }
  void put_ndr() {
    static const uint8_t kNdr[8] = {0, 0, 0, 0, 1, 0, 0, 0};
    put(kNdr, 8);
  }
  uint32_t finish() {
    // Received header: remote = null, local = the reply port, id = request + 100.
    uint32_t bits = (MACH_MSG_TYPE_MOVE_SEND_ONCE << 8) | (complex_ ? MACH_MSGH_BITS_COMPLEX : 0);
    uint32_t h[6] = {bits, size_, 0, rq_.local, 0, rq_.id + 100};
    if (cap_ >= 24) memcpy(out_, h, 24);
    // Minimal trailer (format 0, size 8) after the message.
    uint32_t trailer[2] = {0, 8};
    if (size_ + 8 <= cap_) memcpy(out_ + size_, trailer, 8);
    return size_;
  }
  const Request& rq_;
  uint8_t* out_;
  uint32_t cap_;
  uint32_t size_ = 0;
  bool complex_ = false;
};

int ncpu() {
  static const int cached = [] {
    long n = sysconf(_SC_NPROCESSORS_CONF);
    return n > 0 ? static_cast<int>(n) : 1;
  }();
  return cached;
}

// mach/processor_info.h and mach/machine.h: four cumulative natural_t
// counters per processor, in user, system, idle, nice order.
struct CpuIdleTrack {
  bool init = false;
  bool was_offline = false;
  uint64_t prev_elapsed = 0;
  uint64_t prev_raw_idle = 0;
  uint64_t prev_raw_usage = 0;
  uint64_t virtual_idle = 0;  // idle credited ahead of deferred cpuidle residency
  uint64_t excess_idle = 0;   // confirmed cpuidle residency carried over past one dt window
  uint64_t credited_busy = 0;  // busy time observed since baseline that excess_idle may reclaim
  uint64_t acc_busy = 0;
  uint64_t acc_idle = 0;
};
std::mutex g_cpuidle_mu;
std::vector<CpuIdleTrack> g_cpuidle_track;

void processor_load(uint32_t* ticks, int count) {
  if (FILE* stat = fopen("/proc/stat", "re")) {
    char line[512];
    while (fgets(line, sizeof line, stat)) {
      int cpu;
      unsigned long long user, nice, system, idle, wait, irq, soft;
      if (sscanf(line, "cpu%d %llu %llu %llu %llu %llu %llu %llu", &cpu, &user, &nice,
                 &system, &idle, &wait, &irq, &soft) != 8 || cpu < 0 || cpu >= count) continue;
      auto* row = ticks + cpu * 4;
      row[0] = user;
      row[1] = system + irq + soft;
      row[2] = idle + wait;
      row[3] = nice;
    }
    fclose(stat);
    return;
  }
  // Android apps often cannot read /proc/stat. cpuidle exposes aggregate
  // idle residency in microseconds, but only commits a core's current sleep
  // duration when that core exits idle (NO_HZ_IDLE). While a core stays
  // continuously asleep, raw idle time stays frozen and (elapsed - idle)
  // falsely grows at 100% of wall-clock time.
  auto read_u64 = [](const char* path, uint64_t* out) -> bool {
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[64] = {};
    ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
    ::close(fd);
    if (n <= 0) return false;
    unsigned long long v = 0;
    if (sscanf(buf, "%llu", &v) != 1) return false;
    *out = static_cast<uint64_t>(v);
    return true;
  };
  auto read_cpuidle = [&](int cpu, uint64_t* idle_out, uint64_t* usage_out) -> bool {
    uint64_t idle = 0, usage = 0;
    int state = 0;
    for (;; ++state) {
      char path[128];
      snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/cpuidle/state%d/time", cpu, state);
      uint64_t us = 0;
      if (!read_u64(path, &us)) break;
      idle += us;
      snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/cpuidle/state%d/usage", cpu, state);
      uint64_t cnt = 0;
      if (read_u64(path, &cnt)) usage += cnt;
    }
    *idle_out = idle;
    *usage_out = usage;
    return state > 0;
  };
  auto cpu_is_offline = [&](int cpu) -> bool {
    char path[96];
    snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/online", cpu);
    uint64_t online = 1;
    return read_u64(path, &online) && online == 0;
  };
  auto cpu_at_min_freq = [&](int cpu) -> bool {
    char path[128];
    uint64_t cur = 0, min_f = 0, max_f = 0;
    snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_cur_freq", cpu);
    if (!read_u64(path, &cur)) return false;
    snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_min_freq", cpu);
    if (!read_u64(path, &min_f)) return false;
    snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq", cpu);
    if (!read_u64(path, &max_f) || max_f <= min_f) return false;
    return cur <= min_f + (max_f - min_f) / 10;
  };
  auto nudge_cpu = [](int cpu, int total_cpus) -> bool {
    if (cpu < 0 || total_cpus <= 0) return false;
    int set_cpus = std::max(total_cpus, cpu + 1);
    size_t sz = CPU_ALLOC_SIZE(set_cpus);
    cpu_set_t* orig = CPU_ALLOC(set_cpus);
    cpu_set_t* one = CPU_ALLOC(set_cpus);
    if (!orig || !one) {
      if (orig) CPU_FREE(orig);
      if (one) CPU_FREE(one);
      return false;
    }
    bool nudged = false;
    CPU_ZERO_S(sz, orig);
    if (sched_getaffinity(0, sz, orig) == 0 && CPU_ISSET_S(cpu, sz, orig)) {
      CPU_ZERO_S(sz, one);
      CPU_SET_S(cpu, sz, one);
      if (sched_setaffinity(0, sz, one) == 0) {
        sched_yield();
        sched_setaffinity(0, sz, orig);
        nudged = true;
      }
    }
    CPU_FREE(orig);
    CPU_FREE(one);
    return nudged;
  };

  std::lock_guard<std::mutex> lk(g_cpuidle_mu);
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  uint64_t elapsed =
      static_cast<uint64_t>(ts.tv_sec) * 1000000ull + static_cast<uint64_t>(ts.tv_nsec) / 1000;

  if (static_cast<int>(g_cpuidle_track.size()) != count) {
    g_cpuidle_track.assign(static_cast<size_t>(count), CpuIdleTrack{});
  }
  auto apply_confirmed_idle = [](CpuIdleTrack& tr, uint64_t dt, uint64_t d_raw) -> uint64_t {
    uint64_t avail_idle = tr.excess_idle + d_raw;
    if (avail_idle >= tr.virtual_idle) {
      avail_idle -= tr.virtual_idle;
      tr.virtual_idle = 0;
    } else {
      tr.virtual_idle -= avail_idle;
      avail_idle = 0;
    }
    if (avail_idle > dt) {
      // Carry over only confirmed residency bounded by busy time observed since the baseline
      // (so residency predating monitoring cannot hide subsequent CPU load).
      tr.excess_idle = std::min<uint64_t>({avail_idle - dt, tr.credited_busy, 10'000'000ull});
      tr.credited_busy -= tr.excess_idle;
      return dt;
    }
    tr.excess_idle = 0;
    return avail_idle;
  };
  for (int cpu = 0; cpu < count; ++cpu) {
    auto& tr = g_cpuidle_track[static_cast<size_t>(cpu)];
    if (cpu_is_offline(cpu)) {
      if (!tr.init) {
        tr.init = true;
        tr.was_offline = true;
        tr.prev_elapsed = elapsed;
        tr.acc_busy = 0;
        tr.acc_idle = elapsed;
      } else {
        uint64_t dt = elapsed >= tr.prev_elapsed ? (elapsed - tr.prev_elapsed) : 0;
        tr.acc_idle += dt;
        tr.was_offline = true;
        tr.prev_elapsed = elapsed;
      }
      ticks[cpu * 4] = static_cast<uint32_t>(tr.acc_busy / 10000);
      ticks[cpu * 4 + 2] = static_cast<uint32_t>(tr.acc_idle / 10000);
      continue;
    }
    uint64_t raw_idle = 0, raw_usage = 0;
    if (!read_cpuidle(cpu, &raw_idle, &raw_usage)) {
      if (tr.init) {
        ticks[cpu * 4] = static_cast<uint32_t>(tr.acc_busy / 10000);
        ticks[cpu * 4 + 2] = static_cast<uint32_t>(tr.acc_idle / 10000);
      }
      continue;
    }
    if (!tr.init) {
      tr.init = true;
      tr.was_offline = false;
      tr.prev_elapsed = elapsed;
      tr.prev_raw_idle = raw_idle;
      tr.prev_raw_usage = raw_usage;
      tr.virtual_idle = 0;
      tr.excess_idle = 0;
      tr.credited_busy = 0;
      tr.acc_busy = elapsed > raw_idle ? (elapsed - raw_idle) : 0;
      tr.acc_idle = raw_idle;
    } else if (tr.was_offline) {
      // Establish a fresh raw baseline after hotplug reactivation without creating virtual_idle debt.
      uint64_t dt = elapsed >= tr.prev_elapsed ? (elapsed - tr.prev_elapsed) : 0;
      tr.acc_idle += dt;
      tr.was_offline = false;
      tr.prev_elapsed = elapsed;
      tr.prev_raw_idle = raw_idle;
      tr.prev_raw_usage = raw_usage;
      tr.virtual_idle = 0;
      tr.excess_idle = 0;
      tr.credited_busy = 0;
    } else {
      uint64_t dt = elapsed >= tr.prev_elapsed ? (elapsed - tr.prev_elapsed) : 0;
      uint64_t net_idle = 0;
      if (dt > 0) {
        if (raw_idle == tr.prev_raw_idle && raw_usage == tr.prev_raw_usage) {
          if (cpu_at_min_freq(cpu)) {
            // Core's cluster is at minimum frequency: assume deep idle without waking it.
            net_idle = dt;
            if (tr.excess_idle >= dt) {
              tr.excess_idle -= dt;
            } else {
              tr.virtual_idle += (dt - tr.excess_idle);
              tr.excess_idle = 0;
            }
          } else {
            // Cluster frequency is elevated: briefly nudge this core to flush deferred cpuidle.
            if (nudge_cpu(cpu, count)) {
              read_cpuidle(cpu, &raw_idle, &raw_usage);
            }
            uint64_t d_raw = raw_idle >= tr.prev_raw_idle ? (raw_idle - tr.prev_raw_idle) : 0;
            net_idle = apply_confirmed_idle(tr, dt, d_raw);
          }
        } else {
          uint64_t d_raw = raw_idle >= tr.prev_raw_idle ? (raw_idle - tr.prev_raw_idle) : 0;
          net_idle = apply_confirmed_idle(tr, dt, d_raw);
        }
        tr.acc_idle += net_idle;
        tr.acc_busy += (dt - net_idle);
        tr.credited_busy += (dt - net_idle);
      }
      tr.prev_elapsed = elapsed;
      tr.prev_raw_idle = raw_idle;
      tr.prev_raw_usage = raw_usage;
    }
    ticks[cpu * 4] = static_cast<uint32_t>(tr.acc_busy / 10000);
    ticks[cpu * 4 + 2] = static_cast<uint32_t>(tr.acc_idle / 10000);
  }
}
uint64_t memsize() {
  static const uint64_t cached = [] {
    struct sysinfo si{};
    sysinfo(&si);
    return static_cast<uint64_t>(si.totalram) * si.mem_unit;
  }();
  return cached;
}

uint64_t host_page_size() {
  static const uint64_t cached = [] {
    long p = sysconf(_SC_PAGESIZE);
    return p > 0 ? static_cast<uint64_t>(p) : 4096ull;
  }();
  return cached;
}

// The self-query cache behind read_task_mem, at namespace scope so a fork can reset it. Self
// queries cache RSS, peak and the split for 50 ms keyed by host PID, so a guest polling its own
// footprint does not open procfs every time. One sample at a time: the counters are published
// and read under s_cache_lock, so a reply never mixes one sample's resident set with another
// sample's split. A thread that cannot take the lock reads procfs instead, or leaves the cache
// as it was; both are correct, only slower.
std::atomic<pid_t> s_cached_pid{0};
std::atomic<uint64_t> s_last_ms{0};
std::atomic<uint64_t> s_rss{0};
std::atomic<uint64_t> s_rss_peak{0};
std::atomic<uint64_t> s_anon{0};
std::atomic<uint64_t> s_file{0};
std::atomic<uint64_t> s_swap{0};
std::atomic<unsigned> s_split{0};  // which of RssAnon, RssFile, VmSwap were reported
std::atomic_flag s_cache_lock;

// A child that forked while a thread held the cache lock inherits the flag set and not the
// thread that would have cleared it: every later query would fail to take it and read procfs
// for the rest of its life. after_fork() clears it here and drops the parent's PID with it, so
// the child's first sample is its own.
void reset_task_mem_cache() {
  s_cache_lock.clear(std::memory_order_release);
  s_cached_pid.store(0, std::memory_order_relaxed);
  s_last_ms.store(0, std::memory_order_relaxed);
}

// Stack-only /proc/<pid>/status reader for RSS and peak RSS (VmHWM), paired with
// vm::mapped_bytes() for guest virtual_size (excluding vm::reserve_all()'s PROT_NONE
// reservation).
void read_task_mem(int32_t hpid, uint64_t* vsize_out, uint64_t* rss_out, uint64_t* rss_peak_out,
                   statusmem::Counts* counts_out = nullptr) {
  const pid_t self_pid = hpid <= 0 ? getpid() : 0;
  uint64_t now_ms = 0;
  if (hpid <= 0) {
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
    now_ms = static_cast<uint64_t>(ts.tv_sec) * 1000ull + static_cast<uint64_t>(ts.tv_nsec) / 1000000ull;
    if (!s_cache_lock.test_and_set(std::memory_order_acquire)) {
      uint64_t prev = s_last_ms.load(std::memory_order_relaxed);
      if (s_cached_pid.load(std::memory_order_relaxed) == self_pid && prev && now_ms - prev < 50) {
        uint64_t rss = s_rss.load(std::memory_order_relaxed);
        uint64_t peak = s_rss_peak.load(std::memory_order_relaxed);
        uint64_t vsize = vm::mapped_bytes();
        if (vsize < rss) vsize = rss;
        *vsize_out = vsize;
        *rss_out = rss;
        *rss_peak_out = peak;
        if (counts_out) {
          const unsigned split = s_split.load(std::memory_order_relaxed);
          statusmem::Counts c;
          c.resident = rss;
          c.peak = peak;
          c.anon = s_anon.load(std::memory_order_relaxed);
          c.file = s_file.load(std::memory_order_relaxed);
          c.swap = s_swap.load(std::memory_order_relaxed);
          c.have_anon = (split & 1u) != 0;
          c.have_file = (split & 2u) != 0;
          c.have_swap = (split & 4u) != 0;
          *counts_out = c;
        }
        s_cache_lock.clear(std::memory_order_release);
        return;
      }
      s_cache_lock.clear(std::memory_order_release);
    }
  }
  uint64_t host_vsize = 0, rss = 0, hwm = 0;
  statusmem::Counts counts;
  char path[48];
  if (hpid > 0) path::format_proc_pid(path, sizeof path, hpid, "/status");
  else memcpy(path, "/proc/self/status", 18);
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    // RssAnon, RssFile and VmSwap come after VmRSS, so the whole body is read, not its first
    // page.
    char buf[4096];
    size_t used = 0;
    while (used < sizeof buf - 1) {
      ssize_t n = read(fd, buf + used, sizeof buf - 1 - used);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) break;
      used += static_cast<size_t>(n);
    }
    close(fd);
    buf[used] = '\0';
    counts = statusmem::read(buf);
    host_vsize = counts.vsize;
    hwm = counts.peak;
    rss = counts.resident;
  }
  if (!rss) {
    if (hpid > 0) path::format_proc_pid(path, sizeof path, hpid, "/statm");
    else memcpy(path, "/proc/self/statm", 17);
    int sfd = open(path, O_RDONLY | O_CLOEXEC);
    if (sfd >= 0) {
      char buf[128];
      ssize_t n = read(sfd, buf, sizeof buf - 1);
      close(sfd);
      if (n > 0) {
        buf[n] = '\0';
        char* p = buf;
        auto parse_u64 = [&]() -> uint64_t {
          while (*p == ' ' || *p == '\t') ++p;
          uint64_t v = 0;
          while (*p >= '0' && *p <= '9') v = v * 10 + static_cast<uint64_t>(*p++ - '0');
          return v;
        };
        uint64_t s_vm = parse_u64();
        uint64_t s_rs = parse_u64();
        uint64_t pg = host_page_size();
        if (!host_vsize && s_vm) host_vsize = s_vm * pg;
        if (s_rs) rss = s_rs * pg;
      }
    }
  }
  uint64_t peak = hwm > rss ? hwm : rss;
  // A body that could not be read, or an RSS that only statm could recover, leaves no split:
  // the resident set is then taken as the task's own pages, as it was before there was a
  // split to report.
  counts.resident = rss;
  counts.peak = peak;
  uint64_t vsize = 0;
  if (hpid <= 0) {
    if (!s_cache_lock.test_and_set(std::memory_order_acquire)) {
      if (s_cached_pid.load(std::memory_order_relaxed) != self_pid) {
        s_rss_peak.store(peak, std::memory_order_relaxed);
      } else {
        uint64_t prev_peak = s_rss_peak.load(std::memory_order_relaxed);
        while (peak > prev_peak &&
               !s_rss_peak.compare_exchange_weak(prev_peak, peak, std::memory_order_relaxed)) {}
        if (prev_peak > peak) peak = prev_peak;
      }
      s_cached_pid.store(self_pid, std::memory_order_relaxed);
      s_rss.store(rss, std::memory_order_relaxed);
      s_anon.store(counts.anon, std::memory_order_relaxed);
      s_file.store(counts.file, std::memory_order_relaxed);
      s_swap.store(counts.swap, std::memory_order_relaxed);
      s_split.store((counts.have_anon ? 1u : 0u) | (counts.have_file ? 2u : 0u) |
                        (counts.have_swap ? 4u : 0u),
                    std::memory_order_relaxed);
      s_last_ms.store(now_ms, std::memory_order_relaxed);
      s_cache_lock.clear(std::memory_order_release);
    }
    vsize = vm::mapped_bytes();
    if (vsize < rss) vsize = rss;
  } else {
    // Exclude the PROT_NONE guest reservation from remote host VmSize.
    const uint64_t reserved = vm::guest_hi() - vm::reserved_lo();
    vsize = host_vsize > reserved ? host_vsize - reserved : rss;
    if (vsize < rss) vsize = rss;
  }
  if (counts_out) *counts_out = counts;
  *vsize_out = vsize;
  *rss_out = rss;
  *rss_peak_out = peak;
}

// HOST_VM_INFO64 reports counts in guest pages (16 KiB), even on 4 KiB hosts.
uint32_t vm_stats(int32_t* out, uint32_t cap, bool* have_occupancy = nullptr) {
  uint32_t v[40] = {};
  unsigned occupancy = 0;
  FILE* f = fopen("/proc/meminfo", "re");
  if (f) {
    char line[128], key[32];
    unsigned long long kb = 0;
    while (fgets(line, sizeof line, f)) {
      if (sscanf(line, "%31s %llu", key, &kb) != 2) continue;
      uint32_t pages = static_cast<uint32_t>(kb / 16);
      if (!strcmp(key, "MemFree:")) { v[0] = pages; occupancy |= 1; }
      else if (!strcmp(key, "Active:")) { v[1] = pages; occupancy |= 2; }
      else if (!strcmp(key, "Inactive:")) { v[2] = pages; occupancy |= 4; }
      else if (!strcmp(key, "Unevictable:") || !strcmp(key, "SUnreclaim:") ||
               !strcmp(key, "KernelStack:") || !strcmp(key, "PageTables:")) v[3] += pages;
      else if (!strcmp(key, "Active(file):") || !strcmp(key, "Inactive(file):")) v[34] += pages;
      else if (!strcmp(key, "Active(anon):") || !strcmp(key, "Inactive(anon):")) v[35] += pages;
    }
    fclose(f);
  }
  if (have_occupancy) *have_occupancy = occupancy == 7;
  uint32_t n = cap < 40 ? cap : 40;
  memcpy(out, v, n * 4);
  return n;
}

// HOST_VM_INFO is the legacy ABI of host_statistics.
// Its four occupancy counters agree with HOST_VM_INFO64 and use guest pages.
// Unlike that struct, its event counters use one natural_t word each. Linux
// has no equivalent for several Darwin-specific counters; report none rather
// than mislabeling Linux VM events or double-counting reclaimable memory.
uint32_t vm_stats_legacy(int32_t* out, uint32_t cap) {
  constexpr uint32_t kRev0 = 12, kRev1 = 14, kRev2 = 15;
  if (cap < kRev0) return 0;
  int32_t native[40];
  bool have_occupancy = false;
  vm_stats(native, 40, &have_occupancy);
  if (!have_occupancy) return 0;  // Do not advertise a successful all-zero snapshot.
  const uint32_t n = cap >= kRev2 ? kRev2 : cap >= kRev1 ? kRev1 : kRev0;
  memcpy(out, native, 4 * sizeof *out);
  memset(out + 4, 0, (n - 4) * sizeof *out);
  return n;
}

// HOST_VM_INFO64 has the same revision convention, but wider counters.
uint32_t vm_stats_revised64(int32_t* out, uint32_t cap) {
  constexpr uint32_t kRev0 = 24, kRev1 = 38, kRev2 = 40;
  if (cap < kRev0) return 0;
  int32_t snapshot[kRev2];
  bool have_occupancy = false;
  vm_stats(snapshot, kRev2, &have_occupancy);
  if (!have_occupancy) return 0;
  const uint32_t n = cap >= kRev2 ? kRev2 : cap >= kRev1 ? kRev1 : kRev0;
  memcpy(out, snapshot, n * sizeof *out);
  return n;
}

// XNU osfmk/kern/host.c host_info, as integer_t arrays: KERN_FAILURE where they do not fit in `cap`.
int host_info(int32_t flavor, int32_t* out, uint32_t cap, uint32_t* got) {
  auto answer = [&](const int32_t* v, uint32_t n) {
    if (cap < n) return KERN_FAILURE;
    if (v) memcpy(out, v, n * 4);
    else memset(out, 0, n * 4);
    *got = n;
    return KERN_SUCCESS;
  };
  switch (flavor) {
    case 1: {  // HOST_BASIC_INFO, of which HOST_BASIC_INFO_OLD_COUNT (5) will do
      int32_t v[12] = {ncpu(), ncpu(), static_cast<int32_t>(memsize() > 0x80000000ull ? 0x80000000u : memsize()),
                       0x0100000C, static_cast<int32_t>(identity::get().cpu_subtype), 0, ncpu(), ncpu(), ncpu(),
                       ncpu(), 0, 0};
      uint64_t mm = memsize();
      memcpy(&v[10], &mm, 8);
      return answer(v, cap < 5 || cap >= 12 ? 12 : 5);
    }
    case 3: {  // HOST_SCHED_INFO: min_timeout, min_quantum (ms)
      const int32_t v[2] = {1, 1};
      return answer(v, 2);
    }
    case 5: {  // HOST_PRIORITY_INFO: kernel, system, server, user, depress, idle, minimum, maximum
      const int32_t v[8] = {80, 80, 64, 31, 0, 0, 0, 79};
      return answer(v, 8);
    }
    case 7: case 8:  // HOST_SEMAPHORE_TRAPS, HOST_MACH_MSG_TRAP: there are, and that is all
      return answer(nullptr, 0);
    case 9:  // HOST_VM_PURGABLE: vm_purgeable_info, 17 pairs of a count and a size
      // shortcut: none counted, as purgeable memory is not queued here; count it if a tool asks.
      return answer(nullptr, 68);
    case 10:  // HOST_DEBUG_INFO_INTERNAL, a development kernel's
      return KERN_NOT_SUPPORTED;
    case 11:  // HOST_CAN_HAS_DEBUGGER
      return answer(nullptr, 1);
    case 12: {  // HOST_PREFERRED_USER_ARCH
      const int32_t v[2] = {0x0100000C, static_cast<int32_t>(identity::get().cpu_subtype)};
      return answer(v, 2);
    }
    default:  // HOST_RESOURCE_SIZES (4) too
      ILOG(kMissing, "host_info flavor %d: invalid", flavor);
      return KERN_INVALID_ARGUMENT;
  }
}

// XNU osfmk/kern/host.c host_statistics and, with `wide`, host_statistics64, whose numbers are their own.
int host_statistics(bool wide, int32_t flavor, int32_t* out, uint32_t cap, uint32_t* got) {
  switch (flavor) {
    case 1: {  // HOST_LOAD_INFO: avenrun and mach_factor of 5, 30 and 60 s, scaled by LOAD_SCALE (1000)
      if (cap < 6) return KERN_FAILURE;
      struct sysinfo si = {};
      sysinfo(&si);
      const int64_t cpus = ncpu();
      for (int i = 0; i < 3; ++i) {
        // shortcut: Linux's averages are of 1, 5 and 15 minutes; sample the load if one minds.
        const int64_t load = static_cast<int64_t>(si.loads[i]) * 1000 >> SI_LOAD_SHIFT;
        out[i] = static_cast<int32_t>(load);
        // compute_mach_factor: the processors left idle, or each thread's share of them.
        out[3 + i] = static_cast<int32_t>(load < cpus * 1000 ? cpus * 1000 - load : cpus * 1000000 / (load + 1000));
      }
      *got = 6;
      return KERN_SUCCESS;
    }
    case 2:  // HOST_VM_INFO
      *got = vm_stats_legacy(out, cap);
      return *got ? KERN_SUCCESS : KERN_FAILURE;
    case 3: {  // HOST_CPU_LOAD_INFO: every processor's user, system, idle and nice ticks
      if (cap < 4) return KERN_FAILURE;
      const int cpus = ncpu();
      std::vector<uint32_t> ticks(cpus * 4);
      processor_load(ticks.data(), cpus);
      uint32_t sum[4] = {};
      for (int i = 0; i < cpus * 4; ++i) sum[i % 4] += ticks[i];
      memcpy(out, sum, sizeof sum);
      *got = 4;
      return KERN_SUCCESS;
    }
    case 4:  // HOST_VM_INFO64
      if (!wide) return KERN_INVALID_ARGUMENT;
      *got = vm_stats_revised64(out, cap);
      return *got ? KERN_SUCCESS : KERN_FAILURE;
    case 5:    // HOST_EXTMOD_INFO64: six counts of one task changing another
    case 6: {  // HOST_EXPIRED_TASK_INFO: task_power_info, or _v2, of the tasks that are gone
      if (flavor == 5 && !wide) return KERN_INVALID_ARGUMENT;
      // shortcut: zero, as neither is counted; add up a task's times when it ends if a tool asks.
      const uint32_t n = flavor == 5 ? 12 : cap >= 26 ? 26 : 12;
      if (cap < n) return KERN_FAILURE;
      memset(out, 0, n * 4);
      *got = n;
      return KERN_SUCCESS;
    }
    case 7:  // HOST_VM_COMPRESSOR_Q_LENS, a development kernel's
      return wide ? KERN_NOT_SUPPORTED : KERN_INVALID_ARGUMENT;
    default:
      return KERN_INVALID_ARGUMENT;
  }
}

uint64_t limit_bytes_remaining_for_rss(uint64_t rss) {
  const uint64_t limit = task_limit_bytes();
  uint64_t remaining = limit > rss ? limit - rss : 0;
  const auto pressure = proc::memory_pressure();
  if (pressure.incomplete || pressure.level < 25) {
    uint64_t host_avail = 0;
    if (proc::host_mem_available_bytes(&host_avail) && host_avail < remaining) remaining = host_avail;
  }
  return remaining;
}

// The reservation is inherited, but the target executable can have a different
// __PAGEZERO from the querying process. Use the normal floor until it is mapped.
uint64_t task_min_address(int32_t pid) {
  if (vm::reserved_lo() == vm::kGuestLo) return vm::kGuestLo;
  if (pid <= 0 || pid == proc::self_pid()) return vm::guest_lo();
  proc::ExecImage image;
  if (!proc::image_of(pid, nullptr, 0, &image) || !image.min_address) return vm::kGuestLo;
  return image.min_address;
}

bool task_range_in_guest(int32_t pid, uint64_t addr, uint64_t size) {
  if (addr >= vm::kGuestLo) return vm::range_in_guest(addr, size);
  return vm::range_in_guest_from(addr, size, task_min_address(pid));
}

uint32_t task_info(int32_t pid, int32_t flavor, int32_t* out, uint32_t cap) {
  memset(out, 0, cap * 4);
  switch (flavor) {
    case 1: case 21: case 26: {  // TASK_ABSOLUTETIME_INFO, TASK_POWER_INFO[_V2]
      int hp = proc::host_pid_of(pid);
      if (hp <= 0) return 0;
      uint8_t counters[96] = {};
      trap::task_counters(hp, counters, false);
      uint32_t count = flavor == 1 ? 8 : flavor == 21 ? 12 : 26;
      if (count > cap) count = cap;
      memcpy(out, counters + 16, count < 4 ? count * 4 : 16);
      if (flavor == 1 && count >= 8)
        memcpy(out + 4, counters + 16, 16);  // threads_user, threads_system
      if (flavor == 26 && count >= 22) {
        uint64_t u = 0, s = 0;
        memcpy(&u, counters + 16, 8);
        memcpy(&s, counters + 24, 8);
        uint64_t energy = (u + s) * 40;  // nanojoules estimate
        memcpy(out + 20, &energy, 8);    // task_energy (arm64 offset 80)
      }
      return count;
    }
    case 2:  // TASK_EVENTS_INFO (osfmk/mach/task_info.h: 8 integer_t = 32 bytes)
      return cap < 8 ? cap : 8;
    case 7:   // TASK_KERNELMEMORY_INFO (osfmk/mach/task_info.h: 4 uint64_t = 8 words)
      return cap < 8 ? 0 : 8;
    case 16:  // TASK_AFFINITY_TAG_INFO (osfmk/mach/task_info.h: 4 integer_t = 16 bytes)
      return cap < 4 ? 0 : 4;
    case 3: {  // TASK_THREAD_TIMES_INFO (osfmk/mach/task_info.h: 4 integer_t = 16 bytes)
      rusage ru{};
      if (pid <= 0 || pid == proc::self_pid()) getrusage(RUSAGE_SELF, &ru);
      int32_t v[4] = {static_cast<int32_t>(ru.ru_utime.tv_sec), static_cast<int32_t>(ru.ru_utime.tv_usec),
                      static_cast<int32_t>(ru.ru_stime.tv_sec), static_cast<int32_t>(ru.ru_stime.tv_usec)};
      uint32_t n = cap < 4 ? cap : 4;
      memcpy(out, v, n * 4);
      return n;
    }
    case 4:    // TASK_BASIC_INFO_32 (8 integer_t = 32 bytes)
    case 5:    // TASK_BASIC_INFO_64 (legacy 64-bit, 10 integer_t = 40 bytes, pack(4))
    case 18: { // TASK_BASIC_INFO_64_2 (arm64 TASK_BASIC_INFO / TASK_BASIC_INFO_64, 10 integer_t = 40 bytes, pack(4))
      int32_t hpid = (pid > 0 && pid != proc::self_pid()) ? proc::host_pid_of(pid) : 0;
      uint64_t vsize = 0, rss = 0, rss_peak = 0;
      read_task_mem(hpid, &vsize, &rss, &rss_peak);
      rusage ru{};
      if (hpid <= 0) getrusage(RUSAGE_SELF, &ru);
      uint8_t raw[40] = {};
      uint32_t zero = 0, policy = 1;
      int32_t ut[2] = {static_cast<int32_t>(ru.ru_utime.tv_sec), static_cast<int32_t>(ru.ru_utime.tv_usec)};
      int32_t st[2] = {static_cast<int32_t>(ru.ru_stime.tv_sec), static_cast<int32_t>(ru.ru_stime.tv_usec)};
      if (flavor == 4) {
        uint32_t v32 = vsize > 0xffffffffull ? 0xffffffffu : static_cast<uint32_t>(vsize);
        uint32_t r32 = rss > 0xffffffffull ? 0xffffffffu : static_cast<uint32_t>(rss);
        memcpy(raw + 0, &zero, 4);
        memcpy(raw + 4, &v32, 4);
        memcpy(raw + 8, &r32, 4);
        memcpy(raw + 12, ut, 8);
        memcpy(raw + 20, st, 8);
        memcpy(raw + 28, &policy, 4);
        uint32_t n = cap < 8 ? cap : 8;
        memcpy(out, raw, n * 4);
        return n;
      }
      memcpy(raw + 0, &zero, 4);
      memcpy(raw + 4, &vsize, 8);
      memcpy(raw + 12, &rss, 8);
      memcpy(raw + 20, ut, 8);
      memcpy(raw + 28, st, 8);
      memcpy(raw + 36, &policy, 4);
      uint32_t n = cap < 10 ? cap : 10;
      memcpy(out, raw, n * 4);
      return n;
    }
    case 32:  // TASK_SECURITY_CONFIG_INFO (1 word; libplatform's os_security_config_get)
      if (cap < 1 || pid < 0) return 0;
      out[0] = static_cast<int32_t>(trap::security_config_of(pid));
      return 1;
    case 13: {  // TASK_SECURITY_TOKEN (2 words)
      if (cap < 2) return 0;
      proc::Cred cr{};
      if (pid < 0 || !proc::cred_of_pid(pid, &cr)) return 0;
      out[0] = static_cast<int32_t>(cr.euid);
      out[1] = static_cast<int32_t>(cr.egid);
      return 2;
    }
    case 14:  // TASK_SCHED_INFO (obsolete in XNU osfmk/kern/task.c -> KERN_INVALID_ARGUMENT)
      return 0;
    case 19: {  // TASK_EXTMOD_INFO: task_uuid followed by six 64-bit counters
      proc::ExecImage image;
      if (cap < 16 || !proc::image_of(pid, nullptr, 0, &image)) return 0;
      memcpy(out, image.uuid, sizeof image.uuid);
      return 16;
    }
    case 15: {  // TASK_AUDIT_TOKEN: auid euid egid ruid rgid pid asid pidversion
      if (cap < 8) return 0;
      proc::Cred cr{};
      if (pid < 0 || !proc::cred_of_pid(pid, &cr)) return 0;
      auto audit = trap::audit_identity_of_pid(pid);
      int32_t v[8] = {audit.auid, static_cast<int32_t>(cr.euid), static_cast<int32_t>(cr.egid),
                      static_cast<int32_t>(cr.ruid), static_cast<int32_t>(cr.rgid), pid, audit.asid, 1};
      memcpy(out, v, 32);
      return 8;
    }
    case 17: {  // TASK_DYLD_INFO (XNU osfmk/mach/task_info.h)
      // struct task_dyld_info:
      //   mach_vm_address_t all_image_info_addr;    // 8 bytes
      //   mach_vm_size_t    all_image_info_size;    // 8 bytes
      //   integer_t         all_image_info_format;  // 4 bytes (TASK_DYLD_ALL_IMAGE_INFO_64 = 1)
      // TASK_DYLD_INFO_COUNT is 5 natural_t words; legacy 4-word callers omit format.
      uint64_t addr = 0, size = 0;
      if (pid < 0 || !proc::dyld_info_of_pid(pid, &addr, &size)) return 0;
      if (cap < 4) return 0;
      memcpy(out, &addr, 8);
      memcpy(out + 2, &size, 8);
      if (cap == 4) return 4;
      int32_t format = 1;  // TASK_DYLD_ALL_IMAGE_INFO_64
      memcpy(out + 4, &format, 4);
      return 5;
    }
    case 25:  // TASK_WAIT_STATE_INFO (osfmk/mach/task_info.h: 2 u64 + 4 u32 = 8 words)
      return cap < 8 ? 0 : 8;
    case 20: {  // MACH_TASK_BASIC_INFO (12 integer_t = 48 bytes)
      int32_t hpid = (pid > 0 && pid != proc::self_pid()) ? proc::host_pid_of(pid) : 0;
      uint64_t vsize = 0, rss = 0, rss_peak = 0;
      read_task_mem(hpid, &vsize, &rss, &rss_peak);
      rusage ru{};
      if (hpid <= 0) getrusage(RUSAGE_SELF, &ru);
      uint8_t raw[48] = {};
      memcpy(raw + 0, &vsize, 8);
      memcpy(raw + 8, &rss, 8);
      memcpy(raw + 16, &rss_peak, 8);  // resident_size_max
      int32_t ut[2] = {static_cast<int32_t>(ru.ru_utime.tv_sec), static_cast<int32_t>(ru.ru_utime.tv_usec)};
      int32_t st[2] = {static_cast<int32_t>(ru.ru_stime.tv_sec), static_cast<int32_t>(ru.ru_stime.tv_usec)};
      memcpy(raw + 24, ut, 8);
      memcpy(raw + 32, st, 8);
      int32_t policy = 1;
      memcpy(raw + 40, &policy, 4);
      uint32_t n = cap < 12 ? cap : 12;
      memcpy(out, raw, n * 4);
      return n;
    }
    case 22: case 23: {  // TASK_VM_INFO[_PURGEABLE] (osfmk/mach/task_info.h, 93 words / 372 bytes, pack(4))
      int32_t hpid = (pid > 0 && pid != proc::self_pid()) ? proc::host_pid_of(pid) : 0;
      uint64_t vsize = 0, rss = 0, rss_peak = 0;
      statusmem::Counts mem{};
      read_task_mem(hpid, &vsize, &rss, &rss_peak, &mem);
      uint64_t remaining = limit_bytes_remaining_for_rss(rss);
      uint8_t raw[372] = {};
      auto put64 = [&](size_t off, uint64_t val) { memcpy(raw + off, &val, 8); };
      auto put32 = [&](size_t off, uint32_t val) { memcpy(raw + off, &val, 4); };
      put64(0, vsize);            // virtual_size
      put32(8, 256);              // region_count
      put32(12, vm::kPage);       // page_size
      put64(16, rss);             // resident_size
      put64(24, rss_peak);        // resident_size_peak
      // VmRSS is the whole resident set, the shared file pages in it too: the dyld cache is
      // resident in every process. Darwin reports those as external and counts only the
      // task's own pages, resident or swapped, as its footprint. Each peak is kept at or above
      // its own value: only the resident peak is tracked, so the split's peaks carry the value
      // it is at now.
      const uint64_t internal = statusmem::internal_bytes(mem);
      const uint64_t external = statusmem::external_bytes(mem);
      const uint64_t footprint = statusmem::footprint_bytes(mem);
      put64(48, internal);                                      // internal
      put64(56, statusmem::peak_at_least(rss_peak, internal));  // internal_peak
      put64(64, external);                                      // external
      put64(72, statusmem::peak_at_least(0, external));         // external_peak
      put64(144, footprint);                                    // phys_footprint
      put64(152, task_min_address(pid));  // min_address
      put64(160, vm::guest_hi()); // max_address
      put64(168, statusmem::peak_at_least(rss_peak, footprint));  // ledger_phys_footprint_peak
      put64(336, remaining);      // limit_bytes_remaining
      uint32_t n = cap < 93 ? cap : 93;
      memcpy(out, raw, n * 4);
      return n;
    }
    case 28: {  // TASK_FLAGS_INFO (1 word)
      if (cap < 1) return 0;
      out[0] = 0x3;  // TF_LP64 | TF_64B_DATA
      return 1;
    }
    case 33: {  // TASK_IPC_SPACE_POLICY_INFO (1 word): ipc_types.h's IPC_SPACE_POLICY_*, as ipc_policy_for_task
      if (cap < 1 || pid < 0) return 0;
      bool platform = false;
      const uint32_t config = trap::security_config_of(pid, &platform), restrictions = config >> 3 & 7;
      uint32_t policy = 0x1;  // DEFAULT
      if (platform) policy |= 0x4 | 0x402;  // PLATFORM, ENHANCED_V3
      if (restrictions) policy |= restrictions >= 3 ? 0x402 : restrictions == 2 ? 0x302 : 0x202;
      if (config & 1u << 7) policy |= 0x8;  // CONTAINED
      // shortcut: macOS's ENHANCED_V0 of a hardened runtime is left out; add it if one asks.
      out[0] = static_cast<int32_t>(policy);
      return 1;
    }
    default:
      ILOG(kMissing, "task_info flavor %d: invalid", flavor);
      return 0;
  }
}


// Count 16 KiB guest pages, even on a host using 4 KiB pages. A single
// resident subpage is enough. Recurse keeps its existing scan limit.
uint32_t resident_pages(uint64_t lo, uint64_t hi, uint64_t scan_limit) {
  long host_page = sysconf(_SC_PAGESIZE);
  if (host_page > 0 && vm::kPage >= static_cast<uint64_t>(host_page)) {
    uint64_t per = vm::kPage / static_cast<uint64_t>(host_page);
    uint64_t scan_lo = vm::round_down(lo);
    uint64_t scan_hi = vm::round_up(hi);
    if (scan_hi > scan_lo && scan_hi - scan_lo > scan_limit) scan_hi = scan_lo + scan_limit;
    uint32_t resident = 0;
    unsigned char vec[1024];
    uint64_t chunk_bytes = ((sizeof vec / per) * per) * static_cast<uint64_t>(host_page);
    for (uint64_t cur = scan_lo; cur < scan_hi; cur += chunk_bytes) {
      size_t len = static_cast<size_t>(std::min(chunk_bytes, scan_hi - cur));
      if (::mincore(reinterpret_cast<void*>(cur), len, vec) != 0) break;
      size_t hpages = len / static_cast<size_t>(host_page);
      for (size_t i = 0; i + per <= hpages; i += per) {
        bool in = false;
        for (uint64_t k = 0; k < per; ++k) in |= (vec[i + k] & 1) != 0;
        if (in) ++resident;
      }
    }
    return resident;
  }
  return 0;
}

}  // namespace

uint64_t task_limit_bytes() { return std::max<uint64_t>(memsize() / 2, 1536ull << 20); }

uint64_t self_limit_bytes_remaining() {
  uint64_t vsize = 0, rss = 0, rss_peak = 0;
  read_task_mem(0, &vsize, &rss, &rss_peak);
  return limit_bytes_remaining_for_rss(rss);
}

void show_dyld_notify(int task, uint32_t active) {
  // XNU osfmk/kern/task.c task_dyld_process_info_update_helper: notifyMachPorts[0] is
  // DYLD_PROCESS_INFO_NOTIFY_MAGIC while a port is registered (osfmk/kdp/kdp_dyld.h, its offset
  // in user64_dyld_all_image_infos). A failure to write goes unsaid there too.
  constexpr uint64_t kNotifyPorts = 200;
  uint64_t addr = 0, size = 0;
  const int32_t pid = ipc::pid_of_task(task);
  if (pid < 0 || !proc::dyld_info_of_pid(pid, &addr, &size) || !addr || size < kNotifyPorts + 4) return;
  uint32_t value = active ? 0x49414E46 : 0;
  struct iovec l{&value, 4}, rm{reinterpret_cast<void*>(addr + kNotifyPorts), 4};
  const int32_t hp = proc::host_pid_of(pid);
  if (hp > 0) process_vm_writev(hp, &l, 1, &rm, 1, 0);
}

bool parse(Request& rq) {
  if (rq.size < 24) return false;
  const uint8_t* p = rq.body;
  const uint8_t* end = p + (rq.size - 24);
  if (rq.bits & MACH_MSGH_BITS_COMPLEX) {
    if (end - p < 4) return false;
    uint32_t count;
    memcpy(&count, p, 4);
    p += 4;
    if (count > 64) return false;
    for (uint32_t i = 0; i < count; ++i) {
      if (end - p < 12) return false;
      uint8_t type = p[11];
      if (type == 0 /*port*/) {
        if (rq.nports < 8) {
          memcpy(&rq.ports[rq.nports], p, 4);
          rq.port_disps[rq.nports] = p[10];
          ++rq.nports;
        }
        p += 12;
      } else {
        if (end - p < 16) return false;
        p += 16;  // OOL, OOL ports, guarded port
      }
    }
  }
  rq.data = end - p >= 8 ? p + 8 : end;  // Skip NDR when the request has inline data.
  rq.data_size = static_cast<uint32_t>(end - rq.data);
  return true;
}

Kobj kobject(uint32_t name) { return ipc::kobject_of(name); }

// VM_PAGE_QUERY_* disposition of the caller's guest page at `page` (XNU osfmk/vm/vm_map.c
// vm_map_page_range_info_internal): 0 where nothing is mapped; PAGE_PRESENT when any host
// page of it is resident. shortcut: REF, DIRTY, PAGED_OUT and the code-signing bits are not
// known from mincore; upgrade from /proc/self/pagemap if a caller needs them.
static int32_t page_disposition(uint64_t page) {
  page = vm::round_down(page);
  if (!vm::range_in_guest(page, vm::kPage) || vm::is_free(page, vm::kPage)) return 0;
  const long host_page = sysconf(_SC_PAGESIZE);
  for (uint64_t at = page; at < page + vm::kPage; at += static_cast<uint64_t>(host_page)) {
    unsigned char v = 0;
    if (::mincore(reinterpret_cast<void*>(at), static_cast<size_t>(host_page), &v) == 0 && (v & 1))
      return 1;  // VM_PAGE_QUERY_PAGE_PRESENT
  }
  return 0;
}

uint64_t serve(trap::Ctx& c, Kobj kind, const Request& rq, uint8_t* out, uint32_t cap,
               uint32_t* out_size, uint64_t* reply_notifier) {
  Reply r(rq, out, cap);
  uint32_t& n = *out_size;
  auto resolve_task = [&]() -> int {
    if (kind == Kobj::kTask) return static_cast<int>(rq.kobj_data);
    if (kind == Kobj::kTaskInfo) {
      int32_t want_pid = static_cast<int32_t>(rq.kobj_data >> 32);
      int want_task = static_cast<int>(static_cast<uint32_t>(rq.kobj_data));
      return (want_pid > 0 && proc::task_of_pid(want_pid) == want_task &&
              ipc::pid_of_task(want_task) == want_pid)
                 ? want_task
                 : -1;
    }
    return -1;
  };
  // The task a routine acts on, and nothing else: the port's own task, or the task a task_info
  // port names. A port that is no task port still carries a number in kobj_data (an eventlink
  // end carries 0, a memory entry or fileport its own id), so a routine that read that field
  // raw acted on whichever task happened to have that slot.
  auto require_task = [&]() -> int {
    const int t = resolve_task();
    if (t < 0) n = r.simple(KERN_INVALID_ARGUMENT);
    return t;
  };
  if ((kind == Kobj::kTaskInfo && rq.id != gen::MIG_task_info_from_user &&
       rq.id != gen::MIG_mach_port_space_basic_info && rq.id != gen::MIG_mach_vm_region_recurse &&
       rq.id != gen::MIG_vm_region_recurse_64 && rq.id != gen::MIG_mach_task_is_self &&
       rq.id != gen::MIG_mach_vm_page_query && rq.id != gen::MIG_mach_vm_page_range_query &&
       rq.id != gen::MIG_vm_map_page_query && rq.id != gen::MIG_vm_region_recurse &&
       rq.id != gen::MIG_task_get_exception_ports_info && rq.id != gen::MIG_mach_vm_page_info &&
       rq.id != gen::MIG_task_purgable_info &&
       rq.id != gen::MIG_task_inspect && rq.id != gen::MIG_task_get_state &&
       rq.id != gen::MIG_mach_port_space_info_from_user &&
       rq.id != gen::MIG_task_dyld_process_info_notify_register &&
       rq.id != gen::MIG_task_dyld_process_info_notify_deregister &&
       rq.id != gen::MIG_task_get_mach_voucher && rq.id != gen::MIG_mach_voucher_debug_info &&
       rq.id != gen::MIG_mach_port_get_set_status_from_user && rq.id != gen::MIG_mach_port_kobject_from_user &&
       rq.id != gen::MIG_mach_port_kobject_description_from_user && rq.id != gen::MIG_mach_port_get_service_port_info &&
       rq.id != gen::MIG_mach_vm_deferred_reclamation_buffer_query) ||
      (kind == Kobj::kProcessorSet && rq.id != gen::MIG_processor_set_statistics &&
       rq.id != gen::MIG_processor_set_info && rq.id != gen::MIG_processor_set_tasks &&
       rq.id != gen::MIG_processor_set_tasks_with_flavor) ||
      (kind == Kobj::kProcessor && rq.id != gen::MIG_processor_info &&
       rq.id != gen::MIG_processor_get_assignment && rq.id != gen::MIG_processor_start_from_user &&
       rq.id != gen::MIG_processor_exit_from_user && rq.id != gen::MIG_processor_control &&
       rq.id != gen::MIG_processor_assign)) {
    n = r.simple(MIG_BAD_ID);
    return 0;
  }
  int32_t buf[128];
  // XNU osfmk/kern/ipc_tt.c & task.c: a restricted task_name port may only query basic
  // task_info flavors (not TASK_DYLD_INFO, special ports, VM ops, or task state changes).
  // mach_port_extract_right on one is KERN_INVALID_TASK, below, as XNU answers.
  if (kind == Kobj::kTaskName && rq.id != gen::MIG_task_info_from_user &&
      rq.id != gen::MIG_mach_port_extract_right && rq.id != gen::MIG_mach_task_is_self) {
    n = r.simple(KERN_INVALID_ARGUMENT);
    return 0;
  }
  switch (rq.id) {
    case gen::MIG_host_processor_sets: {
      if ((kind != Kobj::kHost && kind != Kobj::kHostPriv) ||
          (identity::ios() && proc::cred().euid != 0)) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      // A single processor set. Its name exposes only aggregate statistics.
      static thread_local uint32_t name;
      name = ipc::kobject_port(Kobj::kProcessorSet, 0);
      uint32_t one = 1;
      n = r.ool_ports(&name, one, MACH_MSG_TYPE_MOVE_SEND, &one, 4);
      return 0;
    }
    // XNU osfmk/kern/host.c, ipc_host.c, processor.c. The one processor set has a name port
    // (kobject data 0) and a control port (data 1): processor_set_default and
    // host_processor_sets give the name, host_processor_set_priv the control port, and only
    // the control port lists tasks. info and statistics take either.
    // XNU osfmk/kern/host.c, processor.c, arm/cpu_common.c: a port per processor
    // (kobject data: the CPU number), what host_processors gives to host_priv.
    case gen::MIG_host_processors: {
      if (kind != Kobj::kHostPriv) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      static thread_local std::vector<uint32_t> cpus;
      cpus.clear();
      for (int i = 0; i < ncpu(); ++i) cpus.push_back(ipc::kobject_port(Kobj::kProcessor, i));
      uint32_t count = static_cast<uint32_t>(cpus.size());
      n = r.ool_ports(cpus.data(), count, MACH_MSG_TYPE_MOVE_SEND, &count, 4);
      return 0;
    }
    case gen::MIG_processor_get_assignment: {  // -> the processor set's name port
      uint32_t name = ipc::kobject_port(Kobj::kProcessorSet, 0), disp = MACH_MSG_TYPE_MOVE_SEND;
      n = r.ports(&name, &disp, 1);
      return 0;
    }
    case gen::MIG_processor_info: {
      // (flavor, outCnt) -> host, info[outCnt]
      if (rq.data_size < 8) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      const int cpu = static_cast<int>(rq.kobj_data), cpus = ncpu();
      const int32_t flavor = arg<int32_t>(rq, 0);
      const uint32_t room = arg<uint32_t>(rq, 4);
      uint32_t info[20] = {}, cnt = 0;
      switch (flavor) {
        case 1:  // PROCESSOR_BASIC_INFO: cpu_type, cpu_subtype, running, slot_num, is_master
          info[0] = 0x0100000c; info[1] = 2; info[2] = 1; info[3] = cpu; info[4] = cpu == 0; cnt = 5;
          break;
        case 2: {  // PROCESSOR_CPU_LOAD_INFO: user, system, idle, nice ticks
          static thread_local std::vector<uint32_t> ticks;
          ticks.assign(cpus * 4, 0);
          processor_load(ticks.data(), cpus);
          if (cpu < cpus) memcpy(info, &ticks[cpu * 4], 16);
          cnt = 4;
          break;
        }
        // shortcut: the exception and interrupt counters are 0 (Linux keeps no per-CPU
        // counts of these kinds that user space can read); fill them if a tool shows them.
        case 3: cnt = 9; break;    // PROCESSOR_CPU_STAT
        case 4: cnt = 20; break;   // PROCESSOR_CPU_STAT64 (ten packed uint64)
        default: n = r.simple(5 /*KERN_FAILURE, as cpu_info answers*/); return 0;
      }
      if (room < cnt) {
        n = r.simple(5 /*KERN_FAILURE*/);
        return 0;
      }
      ReplySpec sp;
      sp.ports.push_back(ipc::kHostName);
      sp.port_disposition = MACH_MSG_TYPE_COPY_SEND;
      sp.u32(cnt);
      sp.append(info, cnt * 4);
      n = r.spec(sp);
      return 0;
    }
    case gen::MIG_processor_set_default: {
      if (kind != Kobj::kHost && kind != Kobj::kHostPriv) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint32_t name = ipc::kobject_port(Kobj::kProcessorSet, 0), disp = MACH_MSG_TYPE_MOVE_SEND;
      n = r.ports(&name, &disp, 1);
      return 0;
    }
    case gen::MIG_host_processor_set_priv: {
      uint64_t pdata = 0;
      if (kind != Kobj::kHostPriv || rq.nports < 1 ||
          ipc::kobject_of(rq.ports[0], &pdata) != Kobj::kProcessorSet) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint32_t name = ipc::kobject_port(Kobj::kProcessorSet, 1), disp = MACH_MSG_TYPE_MOVE_SEND;
      n = r.ports(&name, &disp, 1);
      return 0;
    }
    case gen::MIG_processor_set_tasks:
    case gen::MIG_processor_set_tasks_with_flavor: {
      // (pset[, flavor]) -> OOL ports of every live task, as the flavor's port. The
      // kernel's own task is left out, as on a SECURE_KERNEL (iOS).
      // shortcut: AMFI's proc_check_expose_task_with_flavor (closed) is not applied; the
      // ports are what task_for_pid and task_read_for_pid give here. Upgrade with them.
      const int32_t flavor = rq.id == gen::MIG_processor_set_tasks ? 0 : arg<int32_t>(rq, 0);
      if (rq.kobj_data != 1 || flavor < 0 || flavor > 3) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      static thread_local std::vector<std::pair<int, int32_t>> live;
      static thread_local std::vector<uint32_t> names;
      ipc::live_tasks(live);
      names.clear();
      for (const auto& [t, pid] : live) {
        uint32_t name = 0;
        if (flavor == 0) {  // TASK_FLAVOR_CONTROL
          name = ipc::task_port_name(t, pid);
        } else if (flavor == 3) {  // TASK_FLAVOR_NAME
          name = ipc::task_name_port_name(t, pid);
        } else {  // READ, INSPECT: the read port, as task_read_for_pid gives it
          name = ipc::kobject_port(Kobj::kTaskInfo, (static_cast<uint64_t>(static_cast<uint32_t>(pid)) << 32) |
                                                        static_cast<uint32_t>(t));
        }
        if (name) names.push_back(name);
      }
      uint32_t count = static_cast<uint32_t>(names.size());
      n = r.ool_ports(names.data(), count, MACH_MSG_TYPE_MOVE_SEND, &count, 4);
      return 0;
    }
    case gen::MIG_processor_set_info: {
      // (set_name, flavor, info_outCnt) -> host, info_out[info_outCnt]
      if (kind != Kobj::kProcessorSet || rq.data_size < 8) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      const int32_t flavor = arg<int32_t>(rq, 0);
      const uint32_t room = arg<uint32_t>(rq, 4);
      int32_t info[2] = {};
      uint32_t cnt = 1;
      constexpr int32_t kBasepriDefault = 31, kMaxpriKernel = 95;  // osfmk/kern/sched.h
      switch (flavor) {
        case 5: info[0] = ncpu(); info[1] = 1 /*POLICY_TIMESHARE*/; cnt = 2; break;  // BASIC_INFO
        case 3: info[0] = 1 | 2 | 4; break;  // ENABLED_POLICIES: TIMESHARE | RR | FIFO
        case 10: case 30: info[0] = kBasepriDefault; break;  // TIMESHARE_, FIFO_DEFAULT
        case 20: info[0] = kBasepriDefault; info[1] = 1; cnt = 2; break;  // RR_DEFAULT (quantum 1)
        case 11: case 21: case 31: info[0] = kMaxpriKernel; break;  // the _LIMITS
        default: n = r.simple(KERN_INVALID_ARGUMENT); return 0;
      }
      if (room < cnt) {
        n = r.simple(5 /*KERN_FAILURE*/);
        return 0;
      }
      ReplySpec sp;
      sp.ports.push_back(ipc::kHostName);
      sp.port_disposition = MACH_MSG_TYPE_COPY_SEND;
      sp.u32(cnt);
      sp.append(info, cnt * 4);
      n = r.spec(sp);
      return 0;
    }
    case gen::MIG_host_kernel_version: {
      // kernel_version_t: c_string[*:512], sent as offset, count (with the NUL), the bytes.
      if (kind != Kobj::kHost && kind != Kobj::kHostPriv) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      const char* v = trap::kernel_version();
      ReplySpec sp;
      const uint32_t len = static_cast<uint32_t>(strnlen(v, 511)) + 1;
      sp.u32(0);
      sp.u32(len);
      sp.append(v, len - 1);
      sp.append("", 1);
      sp.pad();
      n = r.spec(sp);
      return 0;
    }
    case gen::MIG_processor_set_statistics: {
      if (kind != Kobj::kProcessorSet || rq.data_size < 8 ||
          arg<int32_t>(rq, 0) != 4 || arg<uint32_t>(rq, 4) < 4) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      // osfmk/mach/processor_info.h: processor_set_load_info (count, task_count, thread_count, load_average, mach_factor).
      uint32_t load[5] = {4};
      ipc::processor_set_counts(load[1], load[2]);
      n = r.simple(KERN_SUCCESS, load, sizeof load);
      return 0;
    }
    case gen::MIG_mach_port_names: {
      // XNU osfmk/ipc/mach_port.c: (task) -> OOL names, OOL types, their counts. The task
      // control port is the space (ipc_space_t); another flavor converts to no space.
      int task = kind == Kobj::kTask ? resolve_task() : -1;
      static thread_local std::vector<uint32_t> names, types;
      if (task < 0 || !ipc::port_names(task, names, types)) {
        n = r.simple(16 /*KERN_INVALID_TASK*/);
        return 0;
      }
      ReplySpec sp;
      sp.has_ool = sp.has_ool2 = true;
      sp.ool = names.data();
      sp.ool_len = static_cast<uint32_t>(names.size() * 4);
      sp.ool2 = types.data();
      sp.ool2_len = static_cast<uint32_t>(types.size() * 4);
      sp.u32(static_cast<uint32_t>(names.size()));
      sp.u32(static_cast<uint32_t>(types.size()));
      n = r.spec(sp);
      return 0;
    }
    case gen::MIG_mach_port_space_basic_info: {
      if (kind != Kobj::kTask && kind != Kobj::kTaskInfo) {
        n = r.simple(MIG_BAD_ID);
        return 0;
      }
      int task = resolve_task();
      if (task < 0 || (task != ipc::current_task() && proc::cred().euid != 0)) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      // osfmk/mach_debug/ipc_info.h: ipc_info_space_basic_t (6 natural_t words).
      uint32_t info[6] = {};
      if (!ipc::port_space_basic_info(task, info[1], info[3])) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      n = r.simple(KERN_SUCCESS, info, sizeof info);
      return 0;
    }
    case gen::MIG_host_processor_info: {
      // mach_host.defs: one out-of-line array, then processor and word counts.
      if (rq.data_size < 4) { n = r.simple(KERN_INVALID_ARGUMENT); return 0; }
      int32_t flavor = arg<int32_t>(rq, 0);
      int count = ncpu();
      if (count <= 0 || (flavor != 1 && flavor != 2)) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      // The IPC layer copies the descriptor after serve() returns.
      static thread_local std::vector<uint32_t> words;
      if (flavor == 1) {  // PROCESSOR_BASIC_INFO
        words.clear();
        for (int i = 0; i < count; ++i)
          words.insert(words.end(), {0x0100000c, identity::get().cpu_subtype, 1, uint32_t(i), uint32_t(i == 0)});
      } else {  // PROCESSOR_CPU_LOAD_INFO
        words.assign(count * 4, 0);
        processor_load(words.data(), count);
      }
      ReplySpec sp;
      sp.has_ool = true;
      sp.ool = words.data();
      sp.ool_len = words.size() * sizeof(uint32_t);
      sp.u32(count);
      sp.u32(words.size());
      n = r.spec(sp);
      return 0;
    }
    case gen::MIG_host_priv_statistics:  // host.c: host_statistics, on the control port
      if (kind != Kobj::kHostPriv) {
        n = r.simple(22 /*KERN_INVALID_HOST*/);
        return 0;
      }
      [[fallthrough]];
    case gen::MIG_host_info: case gen::MIG_host_statistics64_from_user: case gen::MIG_host_statistics_from_user: {
      if ((rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.data_size != 8) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      int32_t flavor = arg<int32_t>(rq, 0);
      uint32_t cnt = arg<uint32_t>(rq, 4);
      if (cnt > 128) cnt = 128;
      uint32_t got = 0;
      const int kr = rq.id == gen::MIG_host_info
                         ? host_info(flavor, buf, cnt, &got)
                         : host_statistics(rq.id == gen::MIG_host_statistics64_from_user, flavor, buf, cnt, &got);
      if (kr) {
        n = r.simple(kr);
        return 0;
      }
      // reply: NDR, RetCode, count, data
      uint8_t payload[4 + 128 * 4];
      memcpy(payload, &got, 4);
      memcpy(payload + 4, buf, got * 4);
      n = r.simple(KERN_SUCCESS, payload, 4 + got * 4);
      return 0;
    }
    case gen::MIG_host_page_size: {
      uint64_t ps = 16384;
      n = r.simple(KERN_SUCCESS, &ps, 8);
      return 0;
    }
    case gen::MIG_kext_request: {
      // XNU host_priv.defs: one OOL request, then NDR, log flags and request byte count.
      // iDroid has no guest kernel extensions, so the read-only history is empty.
      if (!identity::mac() || (kind != Kobj::kHost && kind != Kobj::kHostPriv)) {
        n = r.simple(MIG_BAD_ID);
        return 0;
      }
      if (!(rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.size != 60 || rq.data_size != 8) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      uint32_t count = 0, len = 0;
      uint64_t address = 0;
      memcpy(&count, rq.body, 4);
      memcpy(&address, rq.body + 4, 8);
      memcpy(&len, rq.body + 16, 4);
      if (count != 1 || rq.body[15] != 1 || len != arg<uint32_t>(rq, 4) || !len || len > 4096) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      std::string request(len, '\0');
      if (!trap::copy_in(request.data(), address, len)) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      if (request.back() == '\0') request.pop_back();
      if (!iokit::is_kext_load_history_request(request)) {
        n = r.simple(KERN_NOT_SUPPORTED);
        return 0;
      }
      static constexpr char empty_history[] = "<set></set>";
      n = r.kext_history(empty_history, sizeof empty_history);
      return 0;
    }
    case gen::MIG_host_get_clock_service: {
      uint32_t name = ipc::kClockName, disp = MACH_MSG_TYPE_COPY_SEND;
      int32_t id = arg<int32_t>(rq, 0);
      if (id == 1 /* CALENDAR_CLOCK */) {
        name = ipc::calendar_clock_port();
        disp = MACH_MSG_TYPE_MOVE_SEND;
      }
      n = id == 0 || id == 1 ? r.ports(&name, &disp, 1) : r.simple(KERN_INVALID_ARGUMENT);
      return 0;
    }
    case gen::MIG_host_get_special_port_from_user: {
      // (node, which): a send right moved into the reply
      uint32_t name = 0, disp = MACH_MSG_TYPE_MOVE_SEND;
      int which = arg<int32_t>(rq, 4);
      int kr = 0;
      if (which == 3) name = ipc::io_main_port();  // HOST_IO_MAIN_PORT
      else kr = ipc::host_special_get(which, &name);
      n = kr ? r.simple(kr) : r.ports(&name, &disp, 1);
      return 0;
    }
    case gen::MIG_task_get_special_port_from_user: {
      // A send right is inserted into the caller's space and moved into the reply.
      const int target_task = require_task();
      if (target_task < 0) return 0;
      uint32_t name = 0, disp = MACH_MSG_TYPE_MOVE_SEND;
      int kr = ipc::special_port_get(target_task, arg<int32_t>(rq, 0), &name);
      ILOG(kTrap, "  task_get_special_port task %d which %d -> kr %d name %#x", target_task,
           arg<int32_t>(rq, 0), kr, name);
      n = kr ? r.simple(kr) : r.ports(&name, &disp, 1);
      return 0;
    }
    case gen::MIG_task_set_special_port_from_user: {
      // (which, special_port: port descriptor, COPY_SEND)
      const int target_task = require_task();
      if (target_task < 0) return 0;
      uint32_t name = rq.nports ? rq.ports[0] : 0;
      ILOG(kLoad, "task_set_special_port task %d which %d name %#x", target_task,
           arg<int32_t>(rq, 0), name);
      n = r.simple(ipc::special_port_set(target_task, arg<int32_t>(rq, 0), name));
      return 0;
    }
    case gen::MIG_task_threads_from_user: {
      // task_threads(task) -> act_list (an OOL array of send rights, one to each thread),
      // act_listCnt. Only this process's own threads are known, as for thread_suspend: another
      // task's get KERN_INVALID_ARGUMENT. An app that scans its own threads (by their names,
      // against a debugger or an injected library) does not check the result: with no routine
      // it went on with an array that was never filled in.
      if (kind != Kobj::kTask || static_cast<int>(rq.kobj_data) != ipc::current_task()) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      constexpr uint32_t kMaxThreads = 1024;
      static thread_local uint32_t names[kMaxThreads];
      static thread_local LiveThread live[kMaxThreads];
      uint32_t count = 0;
      uint32_t found = live_threads(live, kMaxThreads);
      for (uint32_t i = 0; i < found; ++i) {
        // A new send right each time, as XNU makes them; the reply moves them to the caller.
        uint32_t name = ipc::kobject_copyout_send(live[i].key, Kobj::kThread);
        if (name) names[count++] = name;
      }
      ILOG(kTrap, "  task_threads task %llu -> %u of %u threads", (unsigned long long)rq.kobj_data, count, found);
      n = r.ool_ports(names, count, MACH_MSG_TYPE_MOVE_SEND, &count, 4);
      return 0;
    }
    case gen::MIG_thread_create_running_from_user: {
      // (flavor, new_stateCnt, new_state[new_stateCnt]) -> child_act. A thread of no pthread,
      // started at the state given: Netflix's NFWebCrypto obfuscation runtime makes one to read
      // a socket option with and thread_terminate's it, and derives the key of its strings from
      // what was read. XNU takes ARM_THREAD_STATE64, or ARM_THREAD_STATE carrying it after its
      // arm_state_hdr; any other flavor or a short count is KERN_INVALID_ARGUMENT.
      if (kind != Kobj::kTask) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      if (static_cast<int>(rq.kobj_data) != ipc::current_task()) {
        ILOG(kMissing, "thread_create_running in another task");
        n = r.simple(5 /*KERN_FAILURE*/);
        return 0;
      }
      uint32_t flavor = rq.data_size >= 8 ? arg<uint32_t>(rq, 0) : 0;
      uint32_t count = rq.data_size >= 8 ? arg<uint32_t>(rq, 4) : 0;
      if (count > 1296 || rq.data_size < 8 + 4ull * count) {  // THREAD_STATE_MAX
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      constexpr uint32_t kWords = sizeof(threads::GuestState) / 4;  // ARM_THREAD_STATE64_COUNT
      uint32_t head = flavor == 1 ? 2 : 0;
      if ((flavor != 6 && flavor != 1) || count < head + kWords ||
          (head && (arg<uint32_t>(rq, 8) != 6 || arg<uint32_t>(rq, 12) != kWords))) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      threads::GuestState st;
      memcpy(&st, rq.data + 8 + 4 * head, sizeof st);
      uint32_t name = ipc::kobject_port(Kobj::kThread, 0);
      if (int err = threads::spawn_state(st, name)) {
        logf("ikernel: thread_create_running: %s", strerror(err));
        ipc::kobject_destroy(name);
        ipc::port_deallocate(name);
        n = r.simple(6 /*KERN_RESOURCE_SHORTAGE*/);
        return 0;
      }
      ILOG(kTrap, "  thread_create_running: port %#x pc %#llx sp %#llx", name,
           (unsigned long long)st.pc, (unsigned long long)st.sp);
      uint32_t disp = MACH_MSG_TYPE_MOVE_SEND;
      n = r.ports(&name, &disp, 1);
      return 0;
    }
    case gen::MIG_thread_create_from_user: {
      // -> child_act: a thread of no pthread, suspended once and with no registers yet, for
      // thread_set_state and thread_resume (XNU osfmk/kern/thread.c).
      if (kind != Kobj::kTask) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      if (static_cast<int>(rq.kobj_data) != ipc::current_task()) {
        ILOG(kMissing, "thread_create in another task");
        n = r.simple(5 /*KERN_FAILURE*/);
        return 0;
      }
      uint32_t name = ipc::kobject_port(Kobj::kThread, 0);
      if (int err = threads::spawn_state({}, name, true)) {
        logf("ikernel: thread_create: %s", strerror(err));
        ipc::kobject_destroy(name);
        ipc::port_deallocate(name);
        n = r.simple(6 /*KERN_RESOURCE_SHORTAGE*/);
        return 0;
      }
      uint32_t disp = MACH_MSG_TYPE_MOVE_SEND;
      n = r.ports(&name, &disp, 1);
      return 0;
    }
    case gen::MIG_task_dyld_process_info_notify_register:
    case gen::MIG_task_dyld_process_info_notify_deregister: {
      // register: (notify: make-send port); deregister: (the receive right's name).
      const bool add = rq.id == gen::MIG_task_dyld_process_info_notify_register;
      if (add ? rq.nports != 1 : rq.data_size < 4) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      const int task = resolve_task();
      const int32_t pid = kind == Kobj::kTask ? rq.kobj_pid : -1;
      uint32_t active = 0;
      const int kr = add ? ipc::dyld_notify_register(task, pid, rq.ports[0], &active)
                         : ipc::dyld_notify_deregister(task, pid, arg<uint32_t>(rq, 0), &active);
      if (kr != 15 && kr != 16 && kr != 17) show_dyld_notify(task, active);  // else nothing was looked at
      n = r.simple(kr);
      return 0;
    }
    case gen::MIG_task_register_hardened_exception_handler:
      // (new_exception_port, signed_pc_key, exceptions, behaviors, flavors). The key is only for
      // signed thread states, which there are none of here.
      if (rq.nports != 1 || rq.data_size < 16) n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
      else if (kind != Kobj::kTask) n = r.simple(KERN_INVALID_ARGUMENT);
      else
        n = r.simple(ipc::hardened_exception_register(static_cast<int>(rq.kobj_data), rq.kobj_pid, arg<uint32_t>(rq, 4),
                                                      arg<int32_t>(rq, 8), arg<int32_t>(rq, 12), rq.ports[0]));
      return 0;
    case gen::MIG_thread_adopt_exception_handler:  // (exc_port, exc_mask, behavior_mask, flavor_mask)
      if (rq.nports != 1 || rq.data_size < 12) n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
      else if (kind != Kobj::kThread) n = r.simple(KERN_INVALID_ARGUMENT);
      else
        n = r.simple(ipc::hardened_exception_adopt(rq.remote, arg<uint32_t>(rq, 0), arg<int32_t>(rq, 4),
                                                   arg<int32_t>(rq, 8), rq.ports[0]));
      return 0;
    case gen::MIG_task_map_kcdata_object_64:  // XNU osfmk/corpses/corpse.c: no kcdata objects here
    case gen::MIG_arcade_register_new_upcall:  // osfmk/kern/arcade.c: nor the arcade register port
      n = r.simple(KERN_INVALID_ARGUMENT);
      return 0;
    case gen::MIG_mach_task_is_self: {
      // XNU osfmk/kern/ipc_tt.c: any task port flavor (task_name_t) -> whether it names the
      // caller's task. libsyscall answers mach_task_self_ itself; libmalloc's zone
      // introspection asks for every other task port it is given.
      if ((rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.data_size != 0) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      int32_t is_self;
      if (kind == Kobj::kTask) {
        is_self = static_cast<int>(rq.kobj_data) == ipc::current_task();
      } else if (kind == Kobj::kTaskInfo) {
        is_self = resolve_task() >= 0 && resolve_task() == ipc::current_task();
      } else if (kind == Kobj::kTaskName) {
        is_self = rq.kobj_pid > 0 && rq.kobj_pid == proc::self_pid();
      } else {
        n = r.simple(KERN_INVALID_ARGUMENT);  // not a task port: TASK_NULL
        return 0;
      }
      n = r.simple(KERN_SUCCESS, &is_self, sizeof is_self);
      return 0;
    }
    case gen::MIG_task_info_from_user: {
      // task_info's simple request carries exactly flavor and output capacity after NDR.
      if ((rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.data_size != 8) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      if (kind != Kobj::kTask && kind != Kobj::kTaskName && kind != Kobj::kTaskInfo) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      int32_t flavor = arg<int32_t>(rq, 0);
      // XNU osfmk/kern/task.c: TASK_DYLD_INFO requires task-read/control, not task-name.
      if (flavor == 17 && kind == Kobj::kTaskName) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint32_t cnt = arg<uint32_t>(rq, 4);
      if (cnt > 128) cnt = 128;
      int32_t pid = rq.kobj_pid;
      if (kind == Kobj::kTaskInfo) {
        if (resolve_task() < 0) {
          n = r.simple(KERN_INVALID_ARGUMENT);
          return 0;
        }
        pid = static_cast<int32_t>(rq.kobj_data >> 32);
      }
      // TASK_TRACE_MEMORY_INFO is obsolete; TASK_VM_INFO_PURGEABLE_ACCOUNT, TASK_DEBUG_INFO_INTERNAL
      // and TASK_SUSPEND_{STATS,SOURCES}_INFO are a development kernel's.
      if (flavor == 24 || flavor == 27 || flavor == 29 || flavor == 30 || flavor == 31) {
        n = r.simple(KERN_NOT_SUPPORTED);
        return 0;
      }
      uint32_t got = task_info(pid, flavor, buf, cnt);
      if (!got) {  // the task is gone
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint8_t payload[4 + 128 * 4];
      memcpy(payload, &got, 4);
      memcpy(payload + 4, buf, got * 4);
      n = r.simple(KERN_SUCCESS, payload, 4 + got * 4);
      return 0;
    }
    case gen::MIG_mach_voucher_attr_command: {
      // (voucher) key, command, in_content[*], out_content size -> out_content[*].
      // The bank attribute's BANK_PERSONA_ID (3) returns the voucher's persona;
      // BANK_PERSONA_ADOPT_ANY (4) reports whether the caller may adopt arbitrary personas.
      if (kind != Kobj::kVoucher) break;
      uint32_t key = arg<uint32_t>(rq, 0), command = arg<uint32_t>(rq, 4), in_count = arg<uint32_t>(rq, 8);
      uint32_t out_cap = in_count <= 4096 ? arg<uint32_t>(rq, 12 + ((in_count + 3) & ~3u)) : 0;
      if (key != 3 || (command != 3 && command != 4) || out_cap < 4) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint32_t val = command == 3 ? static_cast<uint32_t>(rq.kobj_data) : 1u;
      uint32_t payload[2] = {4, val};
      n = r.simple(KERN_SUCCESS, payload, 8);
      return 0;
    }
    // XNU osfmk/ipc/ipc_voucher.c: (voucher, key, size) -> bytes[*:size]. The bank attribute is
    // the one a voucher has here; any other key has the default value, no bytes.
    case gen::MIG_mach_voucher_extract_attr_content:
    case gen::MIG__kernelrpc_mach_voucher_extract_attr_recipe:
    case gen::MIG_mach_voucher_extract_all_attr_recipes: {  // (voucher, size)
      constexpr uint32_t kBank = 3, kHeader = 16, kBankContent = 500;  // MACH_VOUCHER_BANK_CONTENT_SIZE
      const bool all = rq.id == gen::MIG_mach_voucher_extract_all_attr_recipes;
      const bool content = rq.id == gen::MIG_mach_voucher_extract_attr_content;
      if (kind != Kobj::kVoucher) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      if (rq.data_size < (all ? 4u : 8u)) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      const uint32_t key = all ? kBank : arg<uint32_t>(rq, 0);
      uint32_t size = arg<uint32_t>(rq, all ? 0 : 4);
      const uint32_t max = content ? 4096 : 5120;
      if (size > max) size = max;  // MIG bounds the reply array
      struct {
        uint32_t size;
        uint8_t bytes[kHeader + kBankContent];
      } out{};
      if (content && key == kBank && size && size < kBankContent) {
        n = r.simple(3 /*KERN_NO_SPACE*/);
        return 0;
      }
      if (key == kBank && (!content || size)) {
        // The content is what follows the recipe's header.
        out.size = content ? kHeader + kBankContent : size < sizeof out.bytes ? size : sizeof out.bytes;
        if (int kr = trap::bank_recipe(out.bytes, &out.size)) {
          n = r.simple(kr);
          return 0;
        }
        if (content) {
          out.size -= kHeader;
          memmove(out.bytes, out.bytes + kHeader, out.size);
        }
      }
      const uint32_t padded = (out.size + 3) & ~3u;
      memset(out.bytes + out.size, 0, padded - out.size);
      n = r.simple(KERN_SUCCESS, &out, 4 + padded);
      return 0;
    }
    case gen::MIG_mach_voucher_debug_info:
      n = r.simple(46 /*KERN_NOT_SUPPORTED*/);
      return 0;
    case gen::MIG_semaphore_destroy:
      // (task) semaphore: a port descriptor
      n = r.simple(rq.nports ? static_cast<int>(ipc::semaphore_destroy(rq.ports[0])) : KERN_INVALID_ARGUMENT);
      return 0;
    case gen::MIG_semaphore_create: {
      // policy, value
      // The new right is the caller's only one: hand it over (MOVE_SEND).
      // The policies are FIFO (0), LIFO (2), prepost (4) and the two together.
      int32_t policy = arg<int32_t>(rq, 0), value = arg<int32_t>(rq, 4);
      if (value < 0 || (policy & ~6)) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint32_t name = ipc::semaphore_create(value), disp = MACH_MSG_TYPE_MOVE_SEND;
      n = r.ports(&name, &disp, 1);
      return 0;
    }
    case gen::MIG_mach_eventlink_create: {
      // (task) option -> the two ends, two port descriptors. MELC_OPTION_WITH_COPYIN (2),
      // counts kept at addresses in the caller, is not supported (by XNU either).
      if (kind != Kobj::kTask || (arg<uint32_t>(rq, 0) & 2)) {
        n = r.simple(KERN_NOT_SUPPORTED);
        return 0;
      }
      uint32_t names[2], disp[2] = {MACH_MSG_TYPE_MOVE_SEND, MACH_MSG_TYPE_MOVE_SEND};
      ipc::eventlink_create(names);
      n = r.ports(names, disp, 2);
      return 0;
    }
    case gen::MIG_task_create_identity_token: {
      // (task) -> a token naming the task, which another process can pass back for a port
      // of it (Core Audio's converters bill shared memory to their client this way). The
      // pid with the task's index: a token outlives its task, whose slot is reused.
      const int t = static_cast<int>(rq.kobj_data);
      const int32_t pid = ipc::pid_of_task(t);
      if (kind != Kobj::kTask || pid < 0) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint32_t name = ipc::kobject_port(Kobj::kTaskIdentityToken, static_cast<uint64_t>(pid) << 32 | static_cast<uint32_t>(t)),
               disp = MACH_MSG_TYPE_MOVE_SEND;
      n = r.ports(&name, &disp, 1);
      return 0;
    }
    case gen::MIG_task_identity_token_get_task_port: {
      // (token) flavor -> the task's port: every flavor is the task port here, as
      // task_get_special_port has it.
      if (kind != Kobj::kTaskIdentityToken) break;
      const int t = static_cast<int>(static_cast<uint32_t>(rq.kobj_data));
      uint32_t name = ipc::task_port_name(t, static_cast<int32_t>(rq.kobj_data >> 32)), disp = MACH_MSG_TYPE_MOVE_SEND;
      n = name ? r.ports(&name, &disp, 1) : r.simple(KERN_INVALID_ARGUMENT);
      return 0;
    }
    case gen::MIG_mach_eventlink_destroy:
      if (kind != Kobj::kEventlink) break;
      n = r.simple(static_cast<int>(ipc::eventlink_destroy(rq.remote)));
      return 0;
    case gen::MIG_mach_eventlink_associate:
      // (eventlink) thread, the copyin addresses and masks (unsupported, as above), option:
      // MELA_OPTION_ASSOCIATE_ON_WAIT (1) associates whichever thread waits. Which thread
      // was named is not kept (a thread's port here can be made again), only that one was.
      if (kind != Kobj::kEventlink) break;
      n = r.simple(static_cast<int>(ipc::eventlink_associate(
          rq.remote, rq.size >= 84 && (arg<uint32_t>(rq, 32) & 1) ? ipc::kEventlinkOnWait : ipc::kEventlinkThread)));
      return 0;
    case gen::MIG_mach_eventlink_disassociate:
      if (kind != Kobj::kEventlink) break;
      n = r.simple(static_cast<int>(ipc::eventlink_associate(rq.remote, ipc::kEventlinkNoThread)));
      return 0;
    case gen::MIG_mach_vm_allocate: {
      // address, size, flags
      uint64_t addr = arg<uint64_t>(rq, 0);
      int kr = vm::map_anon(&addr, arg<uint64_t>(rq, 8), 0, arg<uint32_t>(rq, 16), 3);
      n = kr ? r.simple(kr) : r.simple(KERN_SUCCESS, &addr, 8);
      return 0;
    }
    case gen::MIG_mach_vm_deallocate:
      n = r.simple(vm::deallocate(arg<uint64_t>(rq, 0), arg<uint64_t>(rq, 8)));
      return 0;
    case gen::MIG_mach_vm_protect:
      // address, size, set_maximum, new_protection
      n = r.simple(arg<int32_t>(rq, 16) ? KERN_SUCCESS
                                        : vm::protect(arg<uint64_t>(rq, 0), arg<uint64_t>(rq, 8), arg<int32_t>(rq, 20) & 7));
      return 0;
    case gen::MIG_mach_ports_lookup: {
      // _kernelrpc_mach_ports_lookup3 (same id): three port descriptors
      const int target_task = require_task();
      if (target_task < 0) return 0;
      uint32_t names[3] = {0, 0, 0}, disp[3] = {MACH_MSG_TYPE_MOVE_SEND, MACH_MSG_TYPE_MOVE_SEND, MACH_MSG_TYPE_MOVE_SEND};
      for (int k = 0; k < 3; ++k) ipc::registered_get(target_task, k, &names[k]);
      n = r.ports(names, disp, 3);
      return 0;
    }
    case gen::MIG_host_get_io_main: {
      uint32_t name = ipc::io_main_port(), disp = MACH_MSG_TYPE_MOVE_SEND;
      n = r.ports(&name, &disp, 1);
      return 0;
    }
    case gen::MIG_host_get_exception_ports:
    case gen::MIG_task_get_exception_ports_from_user:
    case gen::MIG_thread_get_exception_ports_from_user:
    case gen::MIG_host_set_exception_ports:
    case gen::MIG_task_set_exception_ports:
    case gen::MIG_thread_set_exception_ports:
    case gen::MIG_host_swap_exception_ports:
    case gen::MIG_task_swap_exception_ports:
    case gen::MIG_thread_swap_exception_ports: {
      const bool is_get = rq.id == gen::MIG_host_get_exception_ports ||
                          rq.id == gen::MIG_task_get_exception_ports_from_user ||
                          rq.id == gen::MIG_thread_get_exception_ports_from_user;
      const bool is_swap = rq.id == gen::MIG_host_swap_exception_ports ||
                           rq.id == gen::MIG_task_swap_exception_ports ||
                           rq.id == gen::MIG_thread_swap_exception_ports;
      const bool is_host = rq.id == gen::MIG_host_get_exception_ports ||
                           rq.id == gen::MIG_host_set_exception_ports ||
                           rq.id == gen::MIG_host_swap_exception_ports;
      const bool is_task = rq.id == gen::MIG_task_get_exception_ports_from_user ||
                           rq.id == gen::MIG_task_set_exception_ports ||
                           rq.id == gen::MIG_task_swap_exception_ports;
      if (is_get) {
        if ((rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.size != 36 || rq.data_size != 4) {
          n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
          return 0;
        }
      } else {
        uint32_t dcnt = 0;
        if (rq.size >= 28) memcpy(&dcnt, rq.body, 4);
        if (!(rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.size != 60 || dcnt != 1 || rq.nports != 1 ||
            rq.data_size != 12) {
          n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
          return 0;
        }
      }
      if (is_host) {
        if ((kind != Kobj::kHost && kind != Kobj::kHostPriv) || proc::cred().euid != 0) {
          n = r.simple(KERN_INVALID_ARGUMENT);
          return 0;
        }
      } else if (is_task) {
        if (kind != Kobj::kTask) {
          n = r.simple(16 /*KERN_INVALID_TASK*/);
          return 0;
        }
      } else if (kind != Kobj::kThread) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      const ipc::ExcTarget target =
          is_host ? ipc::ExcTarget::kHost : (is_task ? ipc::ExcTarget::kTask : ipc::ExcTarget::kThread);
      const uint64_t tid = is_host ? 0 : (is_task ? rq.kobj_data : rq.remote);
      const uint32_t mask = arg<uint32_t>(rq, 0);
      if (!is_get && !is_swap) {
        n = r.simple(ipc::exception_ports_set(target, tid, rq.kobj_pid, mask, rq.ports[0],
                                              arg<int32_t>(rq, 4), arg<int32_t>(rq, 8)));
        return 0;
      }
      ipc::ExceptionPorts ep{};
      int kr = is_get ? ipc::exception_ports_get(target, tid, rq.kobj_pid, mask, &ep)
                      : ipc::exception_ports_swap(target, tid, rq.kobj_pid, mask, rq.ports[0],
                                                  arg<int32_t>(rq, 4), arg<int32_t>(rq, 8), &ep);
      if (kr) {
        n = r.simple(kr);
        return 0;
      }
      uint32_t disp[ipc::kMaxExceptionPorts];
      for (auto& x : disp) x = MACH_MSG_TYPE_MOVE_SEND;
      uint32_t payload[1 + 3 * ipc::kMaxExceptionPorts] = {};
      payload[0] = ep.count;
      if (ep.count) {
        memcpy(payload + 1, ep.masks, 4 * ep.count);
        memcpy(payload + 1 + ep.count, ep.behaviors, 4 * ep.count);
        memcpy(payload + 1 + 2 * ep.count, ep.flavors, 4 * ep.count);
      }
      n = r.ports(ep.ports, disp, ipc::kMaxExceptionPorts, payload, 4 * (1 + 3 * ep.count));
      return 0;
    }
    case gen::MIG_task_generate_corpse:
    case gen::MIG_task_map_corpse_info:
    case gen::MIG_task_map_corpse_info_64:
      // XNU osfmk/corpses/corpse.c: generate answers KERN_NOT_SUPPORTED when corpses are off
      // (the -no_corpses boot-arg), and map takes only a corpse, so with none it is
      // KERN_INVALID_ARGUMENT. shortcut: no corpses (a task's frozen copy for crash reports)
      // are made here; make them if ReportCrash-style tools are brought up.
      n = r.simple(kind == Kobj::kTask && rq.id == gen::MIG_task_generate_corpse ? 46 /*KERN_NOT_SUPPORTED*/
                                                                                : KERN_INVALID_ARGUMENT);
      return 0;
    case gen::MIG_task_get_exception_ports_info:
    case gen::MIG_thread_get_exception_ports_info: {
      // XNU osfmk/kern/ipc_tt.c: as *_get_exception_ports, from a read port too, but each
      // handler is an ipc_info_port {port id, receiver task id}, not a send right.
      // (port, mask) -> masks[], handlers_info[], behaviors[], flavors[], all SameCount.
      const bool is_task = rq.id == gen::MIG_task_get_exception_ports_info;
      if (rq.data_size != 4 || (is_task ? kind != Kobj::kTask && kind != Kobj::kTaskInfo : kind != Kobj::kThread)) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint64_t tid = rq.remote;
      int32_t pid = rq.kobj_pid;
      if (is_task) {
        tid = kind == Kobj::kTaskInfo ? (rq.kobj_data & 0xffffffffu) : rq.kobj_data;
        if (kind == Kobj::kTaskInfo) pid = static_cast<int32_t>(rq.kobj_data >> 32);
      }
      ipc::ExceptionPorts ep{};
      int kr = ipc::exception_ports_get(is_task ? ipc::ExcTarget::kTask : ipc::ExcTarget::kThread, tid, pid,
                                        arg<uint32_t>(rq, 0), &ep, true);
      if (kr) {
        n = r.simple(kr == 16 ? KERN_INVALID_ARGUMENT : kr);
        return 0;
      }
      // One count (SameCount), then the arrays packed at that length; a handler info is
      // two words.
      constexpr uint32_t kSlots = 14;  // EXC_TYPES_COUNT, osfmk/mach/arm/exception.h
      ReplySpec sp;
      const uint32_t c = ep.count < kSlots ? ep.count : kSlots;
      sp.u32(c);
      for (uint32_t i = 0; i < c; ++i) sp.u32(ep.masks[i]);
      for (uint32_t i = 0; i < c; ++i) { sp.u32(ep.ports[i]); sp.u32(ep.receivers[i]); }
      for (uint32_t i = 0; i < c; ++i) sp.u32(ep.behaviors[i]);
      for (uint32_t i = 0; i < c; ++i) sp.u32(ep.flavors[i]);
      n = r.spec(sp);
      return 0;
    }
    case gen::MIG_host_set_special_port_from_user:
      // (which, port descriptor)
      n = r.simple(ipc::host_special_set(arg<int32_t>(rq, 0), rq.nports ? rq.ports[0] : 0));
      return 0;
    case gen::MIG_mach_ports_register: {  // _kernelrpc_mach_ports_register3: three ports
      const int target_task = require_task();
      if (target_task < 0) return 0;
      for (uint32_t k = 0; k < 3 && k < rq.nports; ++k)
        ipc::registered_set(target_task, static_cast<int>(k), rq.ports[k]);
      n = r.simple(KERN_SUCCESS);
      return 0;
    }
    case gen::MIG_host_set_atm_diagnostic_flag:
      n = r.simple(KERN_SUCCESS);
      return 0;
    case 8000:  // task_restartable_ranges_register (objc_msgSend's ranges)
    case 8001:  // task_restartable_ranges_synchronize
      n = r.simple(KERN_SUCCESS);
      return 0;
    case gen::MIG_mach_port_is_connection_for_service: {
      // (connection_port, service_port) -> filter_policy_id: an XPC listener checks that
      // a new peer's port belongs to its service. Every connection does; no filter policy.
      uint64_t policy = 0;
      n = r.simple(KERN_SUCCESS, &policy, 8);
      return 0;
    }
    case gen::MIG_task_suspend:
    case gen::MIG_task_resume: {
      const int target_task = require_task();
      if (target_task < 0) return 0;
      n = r.simple(proc::task_suspend_resume(target_task, rq.id == gen::MIG_task_suspend));
      return 0;
    }
    case gen::MIG_mach_make_memory_entry:
    case gen::MIG__mach_make_memory_entry:
    case gen::MIG_mach_make_memory_entry_64: {
      // [parent port] size, offset, permission -> object_handle, size
      uint64_t size = arg<uint64_t>(rq, 0), offset = arg<uint64_t>(rq, 8);
      uint32_t perm = arg<uint32_t>(rq, 16), name = 0;
      int kr = memobj::make_entry(&size, offset, perm, rq.nports ? rq.ports[0] : 0, &name);
      if (kr) {
        n = r.simple(kr);
      } else {
        uint32_t disp = MACH_MSG_TYPE_MOVE_SEND;
        n = r.ports(&name, &disp, 1, &size, 8);
      }
      return 0;
    }
    case gen::MIG_mach_memory_entry_ownership_from_user: {
      // (memory entry) [owner] ledger_tag, ledger_flags: whose footprint the entry's pages count
      // in. Core Audio's MemorySample gives a client's sound (a system sound, the keyboard's
      // click) to the client's identity token this way before it maps it, and drops the sound
      // where the call fails. There are no ledgers here, so nothing moves; what XNU answers
      // (tests/abi/memory_entry_ownership.c), in its order: flags other than
      // VM_LEDGER_FLAGS_USER are refused; giving the pages to another task, the network tag
      // and the no-footprint flags need com.apple.private.memory.ownership_transfer (audiomxd
      // has it); then refused are tags outside VM_LEDGER_TAG_UNCHANGED..VM_LEDGER_TAG_MAX and
      // what is no entry or has no object of its own to give, and VM_LEDGER_TAG_NONE for one
      // that is not purgeable. An owner that is no task is none.
      const int32_t tag = arg<int32_t>(rq, 0), flags = arg<int32_t>(rq, 4);
      if (flags & ~3) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      const int me = ipc::current_task();
      uint64_t od = 0;
      const Kobj owner = rq.nports ? ipc::kobject_of(rq.ports[0], &od) : Kobj::kNone;
      const bool other = (owner == Kobj::kTask && static_cast<int>(od) != me) ||
                         (owner == Kobj::kTaskIdentityToken &&
                          (static_cast<int>(static_cast<uint32_t>(od)) != me ||
                           static_cast<int32_t>(od >> 32) != ipc::pid_of_task(me)));
      char value[16];
      if ((other || tag == 2 /*VM_LEDGER_TAG_NETWORK*/ || flags) &&
          !trap::entitlement(g_exe_path, "com.apple.private.memory.ownership_transfer", value, sizeof value)) {
        n = r.simple(8 /*KERN_NO_ACCESS*/);
        return 0;
      }
      const memobj::Ledger ledger =
          kind == Kobj::kMemEntry ? memobj::ledger_of(rq.kobj_data) : memobj::Ledger::kNone;
      const bool ok = tag >= -1 && tag <= 5 && ledger != memobj::Ledger::kNone &&
                      (tag != 0 || ledger == memobj::Ledger::kPurgeable);
      n = r.simple(ok ? KERN_SUCCESS : KERN_INVALID_ARGUMENT);
      return 0;
    }
    // Host routines (XNU osfmk/mach/mach_host.defs, host_priv.defs). A host_t argument takes
    // the host or the host control port, a host_priv_t only the control port: anything else
    // is HOST_NULL, which most answer KERN_INVALID_HOST (22).
    case gen::MIG_mach_memory_object_memory_entry:
    case gen::MIG_mach_memory_object_memory_entry_64: {
      // vm_memory_entry.c (host, internal, size, permission, pager) -> entry_handle: no pager
      // and internal is a new anonymous object; a pager names a VM object, and no port here
      // is one; no pager and external is no object either (KERN_INVALID_ARGUMENT).
      if (kind != Kobj::kHost && kind != Kobj::kHostPriv) {
        n = r.simple(22 /*KERN_INVALID_HOST*/);
        return 0;
      }
      const uint32_t internal = arg<uint32_t>(rq, 0), perm = arg<uint32_t>(rq, 12);
      uint64_t size = arg<uint64_t>(rq, 4);
      uint32_t name = 0;
      int kr = rq.nports && rq.ports[0] ? KERN_INVALID_ARGUMENT
               : !internal              ? KERN_INVALID_ARGUMENT
                                        : memobj::make_entry(&size, 0, (perm & 7) | 0x20000 /*MAP_MEM_NAMED_CREATE*/, 0, &name);
      uint32_t disp = MACH_MSG_TYPE_MOVE_SEND;
      n = kr ? r.simple(kr) : r.ports(&name, &disp, 1);
      return 0;
    }
    case gen::MIG_host_virtual_physical_table_info:  // vm_debug.c: no MACH_VM_DEBUG in a release kernel
      n = r.simple(5 /*KERN_FAILURE*/);
      return 0;
    case gen::MIG_host_lockgroup_info: {
      // lock_group.c (host) -> lockgroup_info array.
      // shortcut: ikernel's locks are no lock groups, so the list is empty; describe its
      // locks if a tool (lockstat) needs them.
      if (kind != Kobj::kHost && kind != Kobj::kHostPriv) {
        n = r.simple(22 /*KERN_INVALID_HOST*/);
        return 0;
      }
      const uint32_t none = 0;
      n = r.empty_ools(1, &none, 4);
      return 0;
    }
    case gen::MIG_mach_zone_info:
    case gen::MIG_mach_memory_info:
    case gen::MIG_mach_memory_info_redacted: {
      // zalloc.c mach_memory_info_internal: the host control port gives the full answer, the
      // host port the redacted one (mach_memory_info_redacted always); the full answer is the
      // superuser's (KERN_NO_ACCESS), and either needs com.apple.private.memoryinfo
      // (CONFIG_DEBUGGER_FOR_ZONE_INFO: KERN_DENIED).
      // shortcut: ikernel has no zones, so the arrays are empty; fill them from its heaps if
      // a tool reads them.
      if (kind != Kobj::kHost && kind != Kobj::kHostPriv) {
        n = r.simple(22 /*KERN_INVALID_HOST*/);
        return 0;
      }
      const bool redact = kind == Kobj::kHost || rq.id == gen::MIG_mach_memory_info_redacted;
      char value[16];
      if (!redact && proc::cred().euid != 0) {
        n = r.simple(8 /*KERN_NO_ACCESS*/);
        return 0;
      }
      if (!trap::entitlement(g_exe_path, "com.apple.private.memoryinfo", value, sizeof value)) {
        n = r.simple(53 /*KERN_DENIED*/);
        return 0;
      }
      const uint32_t counts[3] = {};
      const uint32_t arrays = rq.id == gen::MIG_mach_zone_info ? 2 : 3;
      n = r.empty_ools(arrays, counts, arrays * 4);
      return 0;
    }
    case gen::MIG_mach_zone_force_gc:  // zalloc.c: draining is DEBUG/DEVELOPMENT only
      n = r.simple(kind == Kobj::kHost || kind == Kobj::kHostPriv ? KERN_SUCCESS : 22 /*KERN_INVALID_HOST*/);
      return 0;
    case gen::MIG_mach_zone_info_for_zone:
    case gen::MIG_mach_zone_info_for_largest_zone:
      // zalloc.c (host_priv, ...): the control port, then CONFIG_DEBUGGER_FOR_ZONE_INFO
      // wants a debugger, which a release device has not: KERN_INVALID_HOST either way.
      n = r.simple(22 /*KERN_INVALID_HOST*/);
      return 0;
    case gen::MIG_mach_zone_get_zlog_zones:
    case gen::MIG_mach_zone_get_btlog_records:
      // zalloc.c: zone logging is DEBUG/DEVELOPMENT only (ZALLOC_ENABLE_LOGGING 0).
      n = r.simple(5 /*KERN_FAILURE*/);
      return 0;
    case gen::MIG__kernelrpc_host_create_mach_voucher: {
      // ipc_voucher.c host_create_mach_voucher (host, recipes[inline]) -> voucher: as the trap.
      if (kind != Kobj::kHost && kind != Kobj::kHostPriv) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      const uint32_t size = arg<uint32_t>(rq, 0);
      if (size > 5120 || size > rq.data_size - 4) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint32_t name = 0;
      const int kr = trap::create_voucher(rq.data + 4, size, &name);
      uint32_t disp = MACH_MSG_TYPE_MOVE_SEND;
      n = kr ? r.simple(kr) : r.ports(&name, &disp, 1);
      return 0;
    }
    // Skipped in the kernel's mach_host server (Libsyscall reads the commpage instead), and
    // subsystems the kernel does not serve at all (osfmk/mach/Makefile MIG_KSSRC has no
    // host_security or clock_priv server): no routine, MIG_BAD_ID.
    case gen::MIG_host_get_atm_diagnostic_flag:
    case gen::MIG_host_get_multiuser_config_flags:
    case gen::MIG_host_check_multiuser_mode:
    case gen::MIG_host_security_create_task_token:
    case gen::MIG_host_security_set_task_token:
    case gen::MIG_clock_set_time:
    case gen::MIG_clock_set_attributes:
      n = r.simple(MIG_BAD_ID);
      return 0;
    case gen::MIG_host_set_multiuser_config_flags:
      // host.c: macOS answers KERN_NOT_SUPPORTED; iOS takes the control port and writes the
      // flags to the commpage. shortcut: the commpage keeps no multiuser word here; keep it
      // when a guest reads it back.
      n = r.simple(identity::mac() ? KERN_NOT_SUPPORTED : kind == Kobj::kHostPriv ? KERN_SUCCESS : KERN_INVALID_ARGUMENT);
      return 0;
    case gen::MIG_host_get_boot_info: {
      // machine.c (host_priv) -> kernel_boot_info_t (c_string[*:4096]): the boot arguments,
      // as offset, count (with the NUL) and the bytes. There are none: kern.bootargs is empty.
      if (kind != Kobj::kHostPriv) {
        n = r.simple(22 /*KERN_INVALID_HOST*/);
        return 0;
      }
      const uint32_t info[3] = {0, 1, 0};
      n = r.simple(KERN_SUCCESS, info, sizeof info);
      return 0;
    }
    case gen::MIG_host_reboot:
      // machine.c (host_priv, options): halts or restarts the machine.
      // shortcut: the system ends only through launchd's reboot(2) here (bsd_misc.cpp), so
      // this asks nothing of the app and fails; route it there if a guest reboots this way.
      n = r.simple(kind == Kobj::kHostPriv ? 5 /*KERN_FAILURE*/ : 22 /*KERN_INVALID_HOST*/);
      return 0;
    case gen::MIG_host_default_memory_manager: {
      // memory_object.c (host_priv, default_manager in/out, cluster_size): a null manager asks
      // for the current one, which is none (the compressor is no memory manager port); only
      // the kernel may set one (KERN_NO_ACCESS).
      if (kind != Kobj::kHostPriv) {
        n = r.simple(22 /*KERN_INVALID_HOST*/);
        return 0;
      }
      if (rq.nports && rq.ports[0]) {
        n = r.simple(8 /*KERN_NO_ACCESS*/);
        return 0;
      }
      uint32_t none = 0, disp = MACH_MSG_TYPE_MOVE_SEND;
      n = r.ports(&none, &disp, 1);
      return 0;
    }
    case gen::MIG_vm_wire:
    case gen::MIG_mach_vm_wire: {
      // vm_user.c mach_vm_wire_external (host_priv, task, address, size, access): no access
      // unwires, any other wires (mlock: the pages stay resident). A range not mapped is
      // KERN_INVALID_ADDRESS.
      // shortcut: only the caller's own map; another task's is KERN_INVALID_ARGUMENT, and a
      // range past Android's lock limit is left unlocked, its pages swappable.
      if (kind != Kobj::kHostPriv) {
        n = r.simple(22 /*KERN_INVALID_HOST*/);
        return 0;
      }
      uint64_t od = 0;
      const Kobj task = rq.nports ? ipc::kobject_of(rq.ports[0], &od) : Kobj::kNone;
      if (task != Kobj::kTask) {
        n = r.simple(16 /*KERN_INVALID_TASK*/);
        return 0;
      }
      if (static_cast<int>(od) != ipc::current_task()) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      const uint64_t start = vm::round_down(arg<uint64_t>(rq, 0));
      const uint64_t end = vm::round_up(arg<uint64_t>(rq, 0) + arg<uint64_t>(rq, 8));
      const uint32_t access = arg<uint32_t>(rq, 16);
      if (end < start || (end > start && msync(reinterpret_cast<void*>(start), end - start, MS_ASYNC) != 0)) {
        n = r.simple(1 /*KERN_INVALID_ADDRESS*/);
        return 0;
      }
      if (end > start) {
        void* p = reinterpret_cast<void*>(start);
        access ? (void)mlock(p, end - start) : (void)munlock(p, end - start);
      }
      n = r.simple(KERN_SUCCESS);
      return 0;
    }
    case gen::MIG_host_set_UNDServer:
      // KUNCUserNotifications.c: CONFIG_USER_NOTIFICATION keeps the server as the host's
      // special port HOST_USER_NOTIFICATION_PORT (3 + HOST_MAX_SPECIAL_KERNEL_PORT, 10).
      n = r.simple(kind != Kobj::kHostPriv ? 22 /*KERN_INVALID_HOST*/
                                           : ipc::host_special_set(10, rq.nports ? rq.ports[0] : 0));
      return 0;
    case gen::MIG_host_get_UNDServer: {
      uint32_t name = 0, disp = MACH_MSG_TYPE_MOVE_SEND;
      const int kr = kind != Kobj::kHostPriv ? 22 /*KERN_INVALID_HOST*/ : ipc::host_special_get(10, &name);
      n = kr ? r.simple(kr) : r.ports(&name, &disp, 1);
      return 0;
    }
    case gen::MIG_clock_get_attributes: {
      // clock_oldops.c (clock, flavor, clock_attrCnt) -> clock_attr: one value; the system
      // clock's resolutions are all 10 ms, the calendar clock's are left unset (0).
      // CLOCK_GET_TIME_RES 1, CLOCK_ALARM_CURRES 3, MINRES 4, MAXRES 5; else KERN_INVALID_VALUE.
      const int32_t flavor = arg<int32_t>(rq, 0);
      const uint32_t count = arg<uint32_t>(rq, 4);
      if (count != 1) {
        n = r.simple(5 /*KERN_FAILURE*/);
        return 0;
      }
      if (flavor != 1 && (flavor < 3 || flavor > 5)) {
        n = r.simple(18 /*KERN_INVALID_VALUE*/);
        return 0;
      }
      const uint32_t out[2] = {1, rq.kobj_data == 1 /*CALENDAR_CLOCK*/ ? 0u : 10000000u};
      n = r.simple(KERN_SUCCESS, out, sizeof out);
      return 0;
    }
    case gen::MIG_processor_start_from_user:
    case gen::MIG_processor_exit_from_user:
      // processor.c sched_processor_start_user / exit_user: arm64 has no processor_exit
      // (enable_processor_exit is off without XNU_ENABLE_PROCESSOR_EXIT).
      n = r.simple(KERN_NOT_SUPPORTED);
      return 0;
    case gen::MIG_processor_control:  // arm cpu_common.c cpu_control
    case gen::MIG_processor_assign:   // machine.c
      n = r.simple(5 /*KERN_FAILURE*/);
      return 0;
    default:
      break;
  }
  if (rq.id >= 2800 && rq.id < 2900) {
    ReplySpec sp;
    if (rq.id == 2865 || rq.id == 2866) sp.method = r.method_buffer();
    if (iokit::serve(kind, rq, sp)) {
      *reply_notifier = sp.reply_notifier;
      n = r.spec(sp);
      return 0;
    }
  }
  switch (rq.id) {
    case gen::MIG_mach_vm_range_create:
      // malloc's own ranges in the right hole: nothing to reserve in a flat allocator,
      // fixed mappings into them succeed as long as they are free.
      n = r.simple(KERN_SUCCESS);
      return 0;
    case gen::MIG_mach_vm_deferred_reclamation_buffer_allocate: {
      // (target_task, out address, out sampling_period, len, max_len)
      if (kind != Kobj::kTask || static_cast<int>(rq.kobj_data) != ipc::current_task()) {
        n = r.simple(16 /*KERN_INVALID_TASK*/);
        return 0;
      }
      if (rq.data_size < 8) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint64_t out[2] = {};
      int kr = vm::reclaim_allocate(arg<uint32_t>(rq, 0), arg<uint32_t>(rq, 4), &out[0], &out[1]);
      if (!kr) {
        uint64_t raddr = 0, rsize = 0;
        vm::reclaim_query(&raddr, &rsize);
        ipc::set_reclaim_buffer(raddr, rsize);
      }
      n = kr ? r.simple(kr) : r.simple(KERN_SUCCESS, out, sizeof out);
      return 0;
    }
    case gen::MIG_mach_vm_deferred_reclamation_buffer_flush: {
      // (target_task, num_entries_to_reclaim, out bytes_reclaimed, out timestamp)
      if (kind != Kobj::kTask || static_cast<int>(rq.kobj_data) != ipc::current_task()) {
        n = r.simple(16 /*KERN_INVALID_TASK*/);
        return 0;
      }
      if (rq.data_size < 4) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint64_t out[2] = {};
      int kr = vm::reclaim_flush(arg<uint32_t>(rq, 0), &out[0], &out[1]);
      n = kr ? r.simple(kr) : r.simple(KERN_SUCCESS, out, sizeof out);
      return 0;
    }
    case gen::MIG_mach_vm_deferred_reclamation_buffer_resize: {
      // (target_task, new_len, out bytes_reclaimed, out timestamp)
      if (kind != Kobj::kTask || static_cast<int>(rq.kobj_data) != ipc::current_task()) {
        n = r.simple(16 /*KERN_INVALID_TASK*/);
        return 0;
      }
      if (rq.data_size < 4) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint64_t out[2] = {};
      int kr = vm::reclaim_resize(arg<uint32_t>(rq, 0), &out[0], &out[1]);
      n = kr ? r.simple(kr) : r.simple(KERN_SUCCESS, out, sizeof out);
      return 0;
    }
    case gen::MIG_mach_vm_deferred_reclamation_buffer_query: {
      // (target: task_read_t, out addr, out size)
      int target_task = resolve_task();
      if (target_task < 0) {
        n = r.simple(16 /*KERN_INVALID_TASK*/);
        return 0;
      }
      uint64_t out[2] = {};
      if (!ipc::get_reclaim_buffer(target_task, &out[0], &out[1])) {
        n = r.simple(16 /*KERN_INVALID_TASK*/);
        return 0;
      }
      n = r.simple(KERN_SUCCESS, out, sizeof out);
      return 0;
    }
    case gen::MIG_vm_inherit:
    case gen::MIG_vm_behavior_set:
    case gen::MIG_mach_vm_inherit:
    case gen::MIG_mach_vm_behavior_set:
      n = r.simple(KERN_SUCCESS);
      return 0;
    case gen::MIG_vm_map:
    case gen::MIG_vm_map_64:
    case gen::MIG_mach_vm_map: {
      // [object port] address, size, mask, flags, offset, copy, cur, max, inheritance
      uint64_t addr = arg<uint64_t>(rq, 0);
      uint64_t size = arg<uint64_t>(rq, 8), mask = arg<uint64_t>(rq, 16);
      uint32_t flags = arg<uint32_t>(rq, 24);
      int32_t cur = arg<int32_t>(rq, 40);
      const int target_task = require_task();
      if (target_task < 0) return 0;
      if (rq.nports && rq.ports[0]) {
        uint64_t idx = 0;
        if (ipc::kobject_of(rq.ports[0], &idx) != Kobj::kMemEntry) {
          ILOG(kMissing, "mach_vm_map of object %#x (not a memory entry)", rq.ports[0]);
          n = r.simple(KERN_INVALID_ARGUMENT);
          return 0;
        }
        // More than the entry gives, now or at most, is refused (tests/abi/memory_entry_prot).
        // Chromium maps a read-only entry writable and CHECKs that this fails. The
        // protections are worked out in XNU's order (vm_sanitize_cur_and_max_prots, then
        // vm_map_enter_mem_object): a current one beyond the maximum is cut to it (the
        // sanitizer's compatibility rewrite); an executable one is readable too (arm64);
        // each marked VM_PROT_IS_MASK is cut to what the entry gives; then both are checked.
        // What is left is mapped as it is, no access included (kExactProt): a mask can
        // leave nothing, and nothing must not become the mapping helpers' default.
        const int given = memobj::entry_prot(idx);
        const int32_t max = arg<int32_t>(rq, 44);
        int want_max = max & 7;
        int want_cur = cur & 7 & want_max;
        if (want_cur & 4 /*VM_PROT_EXECUTE*/) want_cur |= 1 /*VM_PROT_READ*/;
        if (max & 0x40 /*VM_PROT_IS_MASK*/) want_max &= given;
        if (cur & 0x40 /*VM_PROT_IS_MASK*/) want_cur &= given;
        if ((want_cur | want_max) & ~given) {
          n = r.simple(17 /*KERN_INVALID_RIGHT*/);
          return 0;
        }
        want_cur |= memobj::kExactProt;
        idx = memobj::entry_index(idx);
        int kr = (target_task != ipc::current_task())
                     ? memobj::map_entry_remote(target_task, idx, &addr, size, mask, flags,
                                                arg<uint64_t>(rq, 28), arg<int32_t>(rq, 36) != 0, want_cur)
                     : memobj::map_entry(idx, &addr, size, mask, flags, arg<uint64_t>(rq, 28),
                                         arg<int32_t>(rq, 36) != 0, want_cur);
        n = kr ? r.simple(kr) : r.simple(KERN_SUCCESS, &addr, 8);
        return 0;
      }
      if (target_task != ipc::current_task()) {
        uint64_t msz = size;
        uint32_t mport = 0;
        int kr = memobj::make_entry(&msz, 0, static_cast<uint32_t>(cur & 7) | 0x020000u /*NAMED_CREATE*/, 0, &mport);
        if (!kr) {
          uint64_t idx = 0;
          if (ipc::kobject_of(mport, &idx) == Kobj::kMemEntry)
            kr = memobj::map_entry_remote(target_task, memobj::entry_index(idx), &addr, size, mask, flags,
                                          0, false, cur & 7);
          else
            kr = KERN_INVALID_ARGUMENT;
          ipc::port_deallocate(mport);
        }
        n = kr ? r.simple(kr) : r.simple(KERN_SUCCESS, &addr, 8);
        return 0;
      }
      int kr = vm::map_anon(&addr, size, mask, flags, cur & 7);
      n = kr ? r.simple(kr) : r.simple(KERN_SUCCESS, &addr, 8);
      return 0;
    }
    case gen::MIG_vm_remap:
    case gen::MIG_mach_vm_remap:
    case gen::MIG_vm_remap_new:
    case gen::MIG_mach_vm_remap_new: {
      // XNU MIG interface: osfmk/mach/vm_map.defs (3832) / osfmk/mach/mach_vm.defs (4821),
      // flags mask VM_FLAGS_USER_REMAP from osfmk/mach/vm_statistics.h.
      // [src_task port] target_address, size, mask, flags, src_address, copy,
      // [cur_protection, max_protection,] inheritance
      // -> target_address, cur_protection, max_protection
      const bool is_new = rq.id == gen::MIG_mach_vm_remap_new || rq.id == gen::MIG_vm_remap_new;
      if (is_new) {
        uint32_t dcnt = 0;
        if (rq.size >= 28) memcpy(&dcnt, rq.body, 4);
        if (!(rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.size != 100 || dcnt != 1 || rq.nports != 1 ||
            rq.data_size != 52) {
          n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
          return 0;
        }
        if (kind != Kobj::kTask) {
          n = r.simple(16 /*KERN_INVALID_TASK*/);
          return 0;
        }
      }
      uint64_t addr = arg<uint64_t>(rq, 0), size = arg<uint64_t>(rq, 8), mask = arg<uint64_t>(rq, 16);
      uint32_t flags = arg<uint32_t>(rq, 24);
      uint64_t src = arg<uint64_t>(rq, 28);
      bool copy = arg<int32_t>(rq, 36) != 0;
      int cur = 0, max = 0;
      const int target_task = require_task();
      if (target_task < 0) return 0;
      if (is_new) {
        // VM_FLAGS_USER_REMAP: FIXED(0) | ANYWHERE(1) | RANDOM_ADDR(8) | RESILIENT_CODESIGN(0x20) |
        // RESILIENT_MEDIA(0x40) | OVERWRITE(0x4000) | RETURN_DATA_ADDR(0x100000).
        constexpr uint32_t kVmFlagsUserRemap = 0x00104069u;
        if (flags & ~kVmFlagsUserRemap) {
          n = r.simple(KERN_INVALID_ARGUMENT);
          return 0;
        }
        cur = arg<int32_t>(rq, 40);
        max = arg<int32_t>(rq, 44);
        uint32_t inherit = arg<uint32_t>(rq, 48);
        if ((cur & ~7) || (max & ~7) || (cur & ~max) || inherit > 2) {
          n = r.simple(KERN_INVALID_ARGUMENT);
          return 0;
        }
        if ((max & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)) {
          n = r.simple(2 /*KERN_PROTECTION_FAILURE*/);
          return 0;
        }
        uint64_t src_kdata = 0;
        Kobj src_kind = rq.ports[0] ? ipc::kobject_of(rq.ports[0], &src_kdata) : Kobj::kNone;
        const bool src_read_ok = copy || max == PROT_READ || max == PROT_NONE;
        const int self_task = ipc::current_task();
        const int32_t self_pid = ipc::pid_of_task(self_task);
        const bool src_is_self =
            (src_kind == Kobj::kTask && static_cast<int>(src_kdata) == self_task) ||
            (src_read_ok && src_kind == Kobj::kTaskInfo &&
             static_cast<int>(static_cast<uint32_t>(src_kdata)) == self_task &&
             static_cast<int32_t>(src_kdata >> 32) == self_pid);
        if (!src_is_self) {
          n = r.simple(KERN_INVALID_ARGUMENT);
          return 0;
        }
        if (target_task < 0 || rq.kobj_pid <= 0 || ipc::pid_of_task(target_task) != rq.kobj_pid) {
          n = r.simple(16 /*KERN_INVALID_TASK*/);
          return 0;
        }
      }
      int kr = (target_task != ipc::current_task())
                   ? memobj::remap_remote(target_task, &addr, size, mask, flags, src, copy, &cur,
                                          &max, is_new)
                   : memobj::remap(&addr, size, mask, flags, src, copy, &cur, &max, is_new);
      if (!kr && cur == 5 /* read + execute */ && target_task == ipc::current_task())
        isa_compat::note_copy(src, addr, size);
      if (kr) {
        n = r.simple(kr);
      } else {
        uint8_t out8[16];
        memcpy(out8, &addr, 8);
        memcpy(out8 + 8, &cur, 4);
        memcpy(out8 + 12, &max, 4);
        n = r.simple(KERN_SUCCESS, out8, 16);
      }
      return 0;
    }
    case gen::MIG_mach_vm_page_info: {
      // XNU osfmk/vm/vm_map.c: (address, flavor, infoCnt) -> info[infoCnt]. Only
      // VM_PAGE_INFO_BASIC (1), whose count is 8, or 7 for callers of its unpadded form.
      if (kind != Kobj::kTask && kind != Kobj::kTaskInfo) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      const uint32_t cnt = rq.data_size >= 16 ? arg<uint32_t>(rq, 12) : 0;
      if (rq.data_size != 16 || arg<int32_t>(rq, 8) != 1 || (cnt != 8 && cnt != 7)) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      if (resolve_task() != ipc::current_task()) {  // as mach_vm_page_query, below
        ILOG(kMissing, "mach_vm_page_info of another task");
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      // {disposition, ref_count, object_id (u64), offset (u64), depth, pad}
      // shortcut: object_id, offset and depth are 0 (no VM objects are modeled); fill
      // them if a tool tells objects apart by them.
      int32_t info[8] = {};
      info[0] = page_disposition(arg<uint64_t>(rq, 0));
      info[1] = info[0] ? 1 : 0;
      ReplySpec sp;
      sp.u32(cnt);
      sp.append(info, cnt * 4);
      n = r.spec(sp);
      return 0;
    }
    // XNU osfmk/kern/task.c: the dyld routines. kdebug_trace_dyld succeeds without looking
    // at the task while kdebug does not trace DBG_DYLD (it never does here), after
    // KERN_INVALID_ADDRESS for no infos.
    case gen::MIG_task_register_dyld_image_infos:      // (infos[OOL], infosCnt)
    case gen::MIG_task_unregister_dyld_image_infos: {
      uint32_t count = 0;
      uint64_t addr = 0;
      if (rq.bits & MACH_MSGH_BITS_COMPLEX) memcpy(&count, rq.body, 4);
      if (count != 1 || rq.size < 24 + 4 + 16 || rq.body[4 + 11] != 1 /*MACH_MSG_OOL_DESCRIPTOR*/) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      memcpy(&addr, rq.body + 4, 8);
      n = r.simple(addr ? KERN_SUCCESS : 1 /*KERN_INVALID_ADDRESS*/);
      return 0;
    }
    case gen::MIG_task_register_dyld_shared_cache_image_info:  // (cache_img, no_cache, private_cache)
      n = r.simple(kind == Kobj::kTask && static_cast<int>(rq.kobj_data) == ipc::current_task() ? KERN_SUCCESS
                                                                                            : 16 /*KERN_INVALID_TASK*/);
      return 0;
    case gen::MIG_task_get_dyld_image_infos:
    case gen::MIG_task_register_dyld_set_dyld_state:
    case gen::MIG_task_register_dyld_get_process_state:
    // DEVELOPMENT || DEBUG only:
    case gen::MIG_task_test_sync_upcall:
    case gen::MIG_task_test_async_upcall_propagation:
    case gen::MIG_task_set_corpse_forking_behavior:
      n = r.simple(46 /*KERN_NOT_SUPPORTED*/);
      return 0;
    case gen::MIG_task_inspect: {
      // (flavor, info_outCnt) -> info_out[*:4]: CONFIG_PERVASIVE_CPI. Any task port but a name
      // port (task_inspect_t); else TASK_NULL, KERN_INVALID_ARGUMENT.
      const uint32_t flavor = rq.data_size >= 4 ? arg<uint32_t>(rq, 0) : 0;
      uint32_t cnt = rq.data_size >= 8 ? arg<uint32_t>(rq, 4) : 0;
      if (cnt > 4) cnt = 4;  // MIG bounds the reply array
      if (resolve_task() < 0 || flavor != 1 /*TASK_INSPECT_BASIC_COUNTS*/ || cnt < 4) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      // shortcut: instructions and cycles are 0 (recount reads the PMU; Android gives no
      // app its counters); read perf_event counters per thread if a profiler needs them.
      struct {
        uint32_t count;
        uint64_t instructions, cycles;
      } __attribute__((packed)) out{4, 0, 0};
      n = r.simple(KERN_SUCCESS, &out, sizeof out);
      return 0;
    }
    case gen::MIG_task_terminate:  // a BSD process ends by its signals, not by this
      n = r.simple(kind == Kobj::kTask ? 5 /*KERN_FAILURE*/ : KERN_INVALID_ARGUMENT);
      return 0;
    case gen::MIG_task_set_info:  // (flavor, ...): TASK_TRACE_MEMORY_INFO (24) is CONFIG_ATM's
      n = r.simple(kind == Kobj::kTask && arg<uint32_t>(rq, 0) == 24 ? 46 /*KERN_NOT_SUPPORTED*/ : KERN_INVALID_ARGUMENT);
      return 0;
    case gen::MIG_task_get_state:
    case gen::MIG_task_set_state: {
      // (flavor, count[, state]): osfmk/arm64/machine_task.c takes ARM_DEBUG_STATE64 (15: bvr,
      // bcr, wvr, wcr [16] and mdscr_el1) for a 64-bit task, and to set, THREAD_STATE_NONE (5)
      // to drop it. shortcut: no debug state is kept, so one that enables a breakpoint, a
      // watchpoint or single step is refused; keep it once threads can be given one (ptrace).
      constexpr uint32_t kWords = 130;
      const bool set = rq.id == gen::MIG_task_set_state;
      const uint32_t flavor = arg<uint32_t>(rq, 0), count = arg<uint32_t>(rq, 4);
      if ((set && kind != Kobj::kTask) || resolve_task() < 0) {
        n = r.simple(KERN_INVALID_ARGUMENT);
      } else if (set && flavor == 5) {
        n = r.simple(5 /*KERN_FAILURE*/);  // there is none
      } else if (flavor != 15 || count != kWords) {
        n = r.simple(KERN_INVALID_ARGUMENT);
      } else if (!set) {
        const uint32_t out[1 + kWords] = {kWords};
        n = r.simple(KERN_SUCCESS, out, sizeof out);
      } else if (rq.data_size < 8 + 4 * kWords) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
      } else {
        uint64_t st[kWords / 2];
        memcpy(st, rq.data + 8, sizeof st);
        bool enables = st[64] & 1;
        for (int i = 0; i < 16; ++i) enables |= (st[16 + i] | st[48 + i]) != 0;
        n = r.simple(enables ? 46 /*KERN_NOT_SUPPORTED*/ : KERN_SUCCESS);
      }
      return 0;
    }
    case gen::MIG_task_set_phys_footprint_limit: {  // (new_limit MB) -> old_limit
      // PRIV_VM_FOOTPRINT_LIMIT is root's.
      int32_t old = -1;
      if (proc::cred().euid != 0) {
        n = r.simple(8 /*KERN_NO_ACCESS*/);
      } else if (kind != Kobj::kTask || !proc::swap_footprint_limit(rq.kobj_pid, arg<int32_t>(rq, 0), &old)) {
        n = r.simple(KERN_INVALID_ARGUMENT);
      } else {
        n = r.simple(KERN_SUCCESS, &old, 4);
      }
      return 0;
    }
    // A task has no voucher of its own in XNU either: get answers the null one, set drops it.
    case gen::MIG_task_get_mach_voucher:
      if (resolve_task() < 0) {
        n = r.simple(16 /*KERN_INVALID_TASK*/);
      } else {
        uint32_t name = 0, disp = MACH_MSG_TYPE_MOVE_SEND;
        n = r.ports(&name, &disp, 1);
      }
      return 0;
    case gen::MIG_task_set_mach_voucher:
      n = r.simple(kind == Kobj::kTask ? KERN_SUCCESS : 16 /*KERN_INVALID_TASK*/);
      return 0;
    case gen::MIG_task_swap_mach_voucher:
      n = r.simple(46 /*KERN_NOT_SUPPORTED*/);
      return 0;
    case gen::MIG_task_get_exc_guard_behavior:
    case gen::MIG_task_set_exc_guard_behavior: {
      // task_exc_guard_behavior_t (osfmk/mach/task_info.h): the default at exec is
      // task_set_exc_guard_default's: launchd's MP_CORPSE | VM_FATAL, a platform binary's
      // _TASK_EXC_GUARD_ALL_FATAL, other code's none.
      const int task = kind == Kobj::kTask ? static_cast<int>(rq.kobj_data) : -1;
      bool set = false;
      uint8_t cur = 0;
      if (task < 0 || !ipc::task_exc_guard(task, rq.kobj_pid, &set, &cur)) {
        n = r.simple(16 /*KERN_INVALID_TASK*/);
        return 0;
      }
      if (!set) cur = rq.kobj_pid == 1 ? 0x59 : trap::platform_binary_of(rq.kobj_pid) ? 0x99 : 0;
      if (rq.id == gen::MIG_task_get_exc_guard_behavior) {
        uint32_t v = cur;
        n = r.simple(KERN_SUCCESS, &v, 4);
        return 0;
      }
      const uint32_t want = rq.data_size >= 4 ? arg<uint32_t>(rq, 0) : 0;
      int kr = 0;
      if (want & ~0xffu) kr = 18;  // KERN_INVALID_VALUE
      // A release kernel only upgrades: DELIVER and FATAL stay once set, ONCE is not added.
      else if ((cur & 0x99u) & ~(want & 0x99u)) kr = 53;  // KERN_DENIED
      else if ((want & 0x22u) & ~(cur & 0x22u)) kr = 53;
      else ipc::store_task_exc_guard(task, rq.kobj_pid, static_cast<uint8_t>(want));
      n = r.simple(kr);
      return 0;
    }
    case gen::MIG_task_purgable_info: {
      // XNU osfmk/kern/task.c: the task's volatile purgeable memory, {count, size} for
      // eight FIFO queues, the obsolete queue and eight LIFO queues. Nothing here is ever
      // made volatile (purgable_control keeps every object nonvolatile), so all are 0.
      if (kind != Kobj::kTask && kind != Kobj::kTaskInfo) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint8_t stats[17 * 16] = {};
      n = r.simple(KERN_SUCCESS, stats, sizeof stats);
      return 0;
    }
    case gen::MIG_vm_map_page_query:  // XNU vm_user.c: mach_vm_page_query by another name
    case gen::MIG_mach_vm_page_query:
    case gen::MIG_mach_vm_page_range_query: {
      // XNU osfmk/vm/vm_user.c. page_query: (offset) -> disposition, ref_count.
      // page_range_query: (address, size, dispositions, count) -> count; an int per page is
      // copied out to `dispositions`, at most count of them.
      const bool range = rq.id == gen::MIG_mach_vm_page_range_query;
      if ((rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.data_size != (range ? 32u : 8u) ||
          (kind != Kobj::kTask && kind != Kobj::kTaskInfo)) {
        n = r.simple(kind == Kobj::kTask || kind == Kobj::kTaskInfo ? -304 /*MIG_BAD_ARGUMENTS*/
                                                                     : KERN_INVALID_ARGUMENT);
        return 0;
      }
      // shortcut: another task's pages are not looked at (its memory is another host
      // process); upgrade through /proc/PID/pagemap if a tool asks.
      if (resolve_task() != ipc::current_task()) {
        ILOG(kMissing, "mach_vm_page%s_query of another task", range ? "_range" : "");
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      if (!range) {
        int32_t reply[2] = {page_disposition(arg<uint64_t>(rq, 0)), 0};
        reply[1] = reply[0] ? 1 : 0;  // ref_count: the one object holding a present page
        n = r.simple(KERN_SUCCESS, reply, sizeof reply);
        return 0;
      }
      const uint64_t address = arg<uint64_t>(rq, 0), size = arg<uint64_t>(rq, 8);
      uint64_t dst = arg<uint64_t>(rq, 16), count = arg<uint64_t>(rq, 24), want, ignored;
      const uint64_t start = vm::round_down(address), end = address + size;
      if (__builtin_mul_overflow(count, 4ull, &want) || __builtin_add_overflow(dst, want, &ignored) ||
          end < address || vm::round_up(end) < end) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      if (!size || !count) {  // nothing asked: the in-out count comes back as it was
        n = r.simple(KERN_SUCCESS, &count, sizeof count);
        return 0;
      }
      uint64_t done = 0;
      const uint64_t pages = (vm::round_up(end) - start) / vm::kPage;
      for (; done < pages && done < count; ++done) {
        const int32_t d = page_disposition(start + done * vm::kPage);
        if (!trap::copy_out(dst + done * 4, &d, sizeof d)) {
          n = r.simple(14);  // XNU returns copyout's EFAULT as the kern_return_t
          return 0;
        }
      }
      n = r.simple(KERN_SUCCESS, &done, sizeof done);
      return 0;
    }
    case gen::MIG_mach_vm_region_recurse:
    case gen::MIG_vm_region_recurse_64:  // XNU vm_user.c: the same routine on LP64
    case gen::MIG_vm_region_recurse:     // vm_region_submap_info: the 64-bit one, offset cut to 32 bits
    case gen::MIG_vm_region:             // flavor 10 is its 32-bit-offset basic info
    case gen::MIG_vm_region_64:
    case gen::MIG_mach_vm_region: {
      // (address, flavor/depth, infoCnt) -> address, size, [depth,] info, [object_name]:
      // the first mapped region at or above address from the host's map (a region here
      // is one host mapping; the PROT_NONE reservation counts as unmapped).
      uint64_t want = arg<uint64_t>(rq, 0);
      int32_t flavor = arg<int32_t>(rq, 8);
      uint32_t cnt = arg<uint32_t>(rq, 12);
      const bool recurse32 = rq.id == gen::MIG_vm_region_recurse;
      bool recurse = recurse32 || rq.id == gen::MIG_mach_vm_region_recurse || rq.id == gen::MIG_vm_region_recurse_64;
      if (recurse32 && cnt < 15) cnt = 0;  // VM_REGION_SUBMAP_INFO_COUNT
      if (recurse32 && cnt) cnt = 16;      // filled as the 64-bit info, then narrowed
      if (recurse && ((kind != Kobj::kTask && kind != Kobj::kTaskInfo) || rq.data_size < 16 || cnt < 12)) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      int target_task = resolve_task();
      bool self_task = (target_task == ipc::current_task() && target_task >= 0);
      const bool top = !recurse && flavor == 12;  // VM_REGION_TOP_INFO
      if (top && (rq.data_size < 16 || cnt < 5)) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      if ((!recurse && (kind != Kobj::kTask || !self_task || (!top && flavor != 9 && flavor != 10))) ||
          target_task < 0) {
        ILOG(kMissing, "mach_vm_region task %llu flavor %d", (unsigned long long)rq.kobj_data, flavor);
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint64_t lo = 0, hi = 0, off = 0;
      int prot = 0;
      bool shared = false;
      if (self_task) {
        memobj::Region region;
        if (!memobj::region(want, &region)) { n = r.simple(1); return 0; }  // KERN_INVALID_ADDRESS: nothing above
        lo = region.lo;
        hi = region.hi;
        off = region.offset;
        prot = region.prot;
        shared = region.shared;
      } else {
        int32_t target_pid = ipc::pid_of_task(target_task);
        if (proc::cred().euid != 0) {
          proc::Cred tc{};
          if (identity::ios() || target_pid <= 0 || !proc::cred_of_pid(target_pid, &tc) ||
              tc.euid != proc::cred().euid) {
            n = r.simple(KERN_INVALID_ARGUMENT);
            return 0;
          }
        }
        int hp = proc::host_pid_of(target_pid);
        if (hp <= 0) { n = r.simple(KERN_INVALID_ARGUMENT); return 0; }
        char maps_path[64];
        path::format_proc_pid(maps_path, sizeof maps_path, hp, "/maps");
        int fd = open(maps_path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
          memobj::Region region{};
          if (memobj::region_from_maps_fd(fd, want, &region)) {
            lo = region.lo;
            hi = region.hi;
            off = region.offset;
            prot = region.prot;
            shared = region.shared;
          }
          close(fd);
        }
        if (!hi) { n = r.simple(1); return 0; }  // KERN_INVALID_ADDRESS: nothing above
      }
      ReplySpec sp;
      if (recurse) {
        // Linux exposes a flat address space. Return a leaf at depth zero.
        // osfmk/mach/vm_region.h: vm_region_submap_info_64 v0 (16 words) / short (12 words),
        // packed to four-byte alignment.
        uint32_t info[16] = {};
        info[0] = prot;
        info[1] = 7;
        info[2] = 1;
        memcpy(info + 3, &off, 8);
        // Short info omits the four per-page counts.
        uint32_t words = cnt < 16 ? 12 : 16;
        if (words == 16 && self_task) info[6] = resident_pages(lo, hi, 64ull << 20);
        info[words - 5] = (shared ? 4u : 2u) << 24;  // SM_SHARED / SM_PRIVATE
        if (recurse32) {  // osfmk/mach/vm_region.h vm_region_submap_info: offset is 32 bits
          memmove(info + 4, info + 5, 11 * 4);
          words = 15;
        }
        sp.u64(lo);
        sp.u64(hi - lo);
        sp.u32(0);
        sp.u32(words);
        sp.append(info, words * 4);
        n = r.spec(sp);
        return 0;
      }
      sp.ports.push_back(0);  // object_name: always null
      sp.u64(lo);
      sp.u64(hi - lo);
      if (top) {
        // osfmk/mach/vm_region.h: vm_region_top_info. Attribute pages by
        // mapping mode, as for recurse. Linux exposes no Mach object or
        // reference count here, so leave those fields unspecified.
        uint32_t info[5] = {};
        info[shared ? 3 : 2] = resident_pages(lo, hi, UINT64_MAX);
        info[4] = shared ? 4 : 2;  // SM_SHARED / SM_PRIVATE
        sp.u32(5);
        sp.append(info, sizeof info);
        n = r.spec(sp);
        return 0;
      }
      // vm_region_basic_info_64 (packed, 36 bytes): protection, max_protection, inheritance,
      // shared, reserved, offset, behavior, user_wired_count. Flavor 10 is the 32-bit form.
      uint32_t words = flavor == 9 ? 9 : 8;
      if (cnt < words) words = cnt;
      uint8_t info[36] = {};
      int32_t v32[5] = {prot, 7, 1 /*VM_INHERIT_COPY*/, shared, 0};
      memcpy(info, v32, 20);
      if (flavor == 9) memcpy(info + 20, &off, 8);
      else { uint32_t o32 = static_cast<uint32_t>(off); memcpy(info + 20, &o32, 4); }
      sp.u32(words);
      sp.append(info, words * 4);
      n = r.spec(sp);
      return 0;
    }
    case gen::MIG_vm_copy:
    case gen::MIG_mach_vm_copy: {
      // (source_address, size, dest_address), in the caller's own address space
      uint64_t src = arg<uint64_t>(rq, 0), size = arg<uint64_t>(rq, 8), dst = arg<uint64_t>(rq, 16);
      if (static_cast<int>(rq.kobj_data) != ipc::current_task() || !vm::range_in_guest(src, size) ||
          !vm::range_in_guest(dst, size)) {
        ILOG(kMissing, "mach_vm_copy task %llu %#llx+%#llx -> %#llx: not this task's memory",
             (unsigned long long)rq.kobj_data, (unsigned long long)src, (unsigned long long)size,
             (unsigned long long)dst);
        n = r.simple(1);  // KERN_INVALID_ADDRESS
        return 0;
      }
      int kr = memobj::vm_copy(src, size, dst);
      n = r.simple(kr);
      return 0;
    }
    case gen::MIG_mach_port_destroy: {
      if ((rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.data_size != 4) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      if (kind != Kobj::kTask) {
        n = r.simple(16 /*KERN_INVALID_TASK*/);
        return 0;
      }
      n = r.simple(ipc::port_destroy(static_cast<int>(rq.kobj_data), arg<uint32_t>(rq, 0), rq.kobj_pid));
      return 0;
    }
    case gen::MIG_mach_port_get_refs: {
      if (kind != Kobj::kTask) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint32_t refs = 0;
      int kr = ipc::port_get_refs(static_cast<int>(rq.kobj_data), arg<uint32_t>(rq, 0),
                                  arg<uint32_t>(rq, 4), &refs);
      n = kr ? r.simple(kr) : r.simple(KERN_SUCCESS, &refs, sizeof refs);
      return 0;
    }
    case gen::MIG_task_map_kcdata_object_64: {
      if (kind != Kobj::kTask || static_cast<int>(rq.kobj_data) != ipc::current_task() || rq.nports != 1) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint64_t slot = 0;
      if (ipc::kobject_of(rq.ports[0], &slot) != Kobj::kKcdata) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint64_t addr = 0, size = 0;
      int kr = kcdata::map_into_self(slot, &addr, &size);
      if (kr) {
        n = r.simple(kr);
        return 0;
      }
      struct {
        uint64_t addr;
        uint64_t size;
      } out_v{addr, size};
      n = r.simple(KERN_SUCCESS, &out_v, sizeof out_v);
      return 0;
    }
    case gen::MIG_mach_port_extract_right: {
      // (name, msgt_name) -> the right, taken from the caller's space as a message would
      // (MOVE_RECEIVE, MAKE_SEND, COPY_SEND, ...) and handed back in the reply.
      // Another task's: the right comes into this space first (Firefox's IPC broker takes its
      // content processes' ports this way, ipc_channel_posix.cc BrokerExtractSendRight).
      // A task name port's or a thread's: KERN_INVALID_TASK, as XNU's space conversion fails.
      // This task's own: checked, then taken by the reply as it stands.
      uint32_t name = arg<uint32_t>(rq, 0), disp = arg<uint32_t>(rq, 4);
      if (kind != Kobj::kTask) { n = r.simple(16 /*KERN_INVALID_TASK*/); return 0; }
      if (int kr = ipc::port_extract_right(static_cast<int>(rq.kobj_data), rq.kobj_pid, name, disp,
                                           &name, &disp)) {
        n = r.simple(kr);
        return 0;
      }
      n = r.ports(&name, &disp, 1);
      return 0;
    }
    // XNU osfmk/vm/vm_user.c, vm_map.c, vm_debug.c, vm_memory_entry.c: the rest of the VM
    // routines. A vm_map_t is a task's control port; any other port is VM_MAP_NULL.
    case gen::MIG_vm_read_list:
    case gen::MIG_mach_vm_read_list: {
      // (data_list[512 words: address, size pairs], count) -> data_list: each range copied
      // into new memory of the caller's, at the same offset in its page; a range that fails
      // (or is empty) becomes {0, 0}. The last non-empty range's result is the result, and
      // MIG gives the list back only with KERN_SUCCESS.
      if (kind != Kobj::kTask || rq.data_size < 4100 || arg<uint32_t>(rq, 4096) > 256) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint64_t list[512];
      memcpy(list, rq.data, sizeof list);
      const uint32_t count = arg<uint32_t>(rq, 4096);
      const int32_t hp = proc::host_pid_of(ipc::pid_of_task(static_cast<int>(rq.kobj_data)));
      int error = KERN_SUCCESS;
      for (uint32_t i = 0; i < count; ++i) {
        const uint64_t addr = list[2 * i], size = list[2 * i + 1], off = addr & (vm::kPage - 1);
        uint64_t dst = 0, len = 0;
        if (size) {
          // Read first: the new memory may be put where the range was (copyin before copyout).
          static thread_local std::vector<uint8_t> stage;
          error = 1;  // KERN_INVALID_ADDRESS
          if (hp > 0 && !__builtin_add_overflow(size, off, &len) && len <= (1ull << 30)) {
            stage.resize(size);
            struct iovec l{stage.data(), size}, rm{reinterpret_cast<void*>(addr), size};
            if (process_vm_readv(hp, &l, 1, &rm, 1, 0) == static_cast<ssize_t>(size) &&
                (error = vm::map_anon(&dst, len, 0, 1 /*VM_FLAGS_ANYWHERE*/, PROT_READ | PROT_WRITE)) == 0) {
              memcpy(reinterpret_cast<void*>(dst + off), stage.data(), size);
              list[2 * i] = dst + off;
              continue;
            }
          }
        }
        list[2 * i] = list[2 * i + 1] = 0;
      }
      n = error ? r.simple(error) : r.simple(KERN_SUCCESS, list, sizeof list);
      return 0;
    }
    case gen::MIG_vm_write:
    case gen::MIG_mach_vm_write: {
      // (address, data[OOL], dataCnt): the bytes written over the task's memory, which must
      // be mapped (KERN_INVALID_ADDRESS) and writable (KERN_PROTECTION_FAILURE).
      uint64_t src = 0;
      uint32_t count = 0, len = 0;
      if (rq.bits & MACH_MSGH_BITS_COMPLEX) memcpy(&count, rq.body, 4);
      if (count != 1 || rq.size < 24 + 4 + 16 || rq.body[4 + 11] != 1 /*MACH_MSG_OOL_DESCRIPTOR*/ ||
          rq.data_size < 12) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      memcpy(&src, rq.body + 4, 8);
      memcpy(&len, rq.body + 4 + 12, 4);
      if (kind != Kobj::kTask) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      const uint64_t addr = arg<uint64_t>(rq, 0);
      const int32_t hp = proc::host_pid_of(ipc::pid_of_task(static_cast<int>(rq.kobj_data)));
      int kr = KERN_SUCCESS;
      if (len) {
        struct iovec l{reinterpret_cast<void*>(src), len}, rm{reinterpret_cast<void*>(addr), len};
        if (hp <= 0 || !vm::range_in_guest(src, len)) {
          kr = 1;
        } else if (process_vm_writev(hp, &l, 1, &rm, 1, 0) != static_cast<ssize_t>(len)) {
          // shortcut: only this task's map tells a read-only page from a hole; another
          // task's failure is KERN_INVALID_ADDRESS. Upgrade through /proc/PID/maps if needed.
          memobj::Region reg{};
          kr = resolve_task() == ipc::current_task() && memobj::region(addr, &reg) && reg.lo <= addr ? 2 : 1;
        }
      }
      n = r.simple(kr);
      return 0;
    }
    case gen::MIG_vm_msync:
    case gen::MIG_mach_vm_msync: {
      // (address, size, sync_flags): ASYNCHRONOUS with SYNCHRONOUS is invalid; a hole is
      // KERN_INVALID_ADDRESS only with VM_SYNC_CONTIGUOUS, and skipped otherwise.
      const uint64_t addr = arg<uint64_t>(rq, 0), size = arg<uint64_t>(rq, 8);
      const int32_t flags = arg<int32_t>(rq, 16);
      uint64_t end = 0;
      int kr = KERN_SUCCESS;
      if ((flags & 3) == 3)
        kr = KERN_INVALID_ARGUMENT;
      else if (kind != Kobj::kTask)
        kr = 16;  // KERN_INVALID_TASK
      else if (size && (__builtin_add_overflow(addr, size, &end) || vm::round_up(end) < end))
        kr = KERN_INVALID_ARGUMENT;
      if (!kr && size && resolve_task() == ipc::current_task()) {
        const uint64_t lo = vm::round_down(addr), hi = vm::round_up(end);
        bool hole = !vm::range_in_guest(lo, hi - lo);
        for (uint64_t at = lo; !hole && at < hi; at += vm::kPage) hole = vm::is_free(at, vm::kPage);
        if (hole && (flags & 0x20 /*VM_SYNC_CONTIGUOUS*/)) {
          kr = 1;  // KERN_INVALID_ADDRESS
        } else if (!hole) {
          // shortcut: KILLPAGES, DEACTIVATE and REUSABLEPAGES are hints left untaken.
          int how = (flags & 1) ? MS_ASYNC : MS_SYNC;
          if (flags & 4 /*VM_SYNC_INVALIDATE*/) how |= MS_INVALIDATE;
          ::msync(reinterpret_cast<void*>(lo), hi - lo, how);
        }
      }
      n = r.simple(kr);
      return 0;
    }
    case gen::MIG_vm_machine_attribute:
    case gen::MIG_mach_vm_machine_attribute: {
      // (address, size, attribute, value) -> value: only MATTR_CACHE; the range must be
      // mapped throughout (KERN_FAILURE); the caches are kept coherent.
      if (kind != Kobj::kTask) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      const uint64_t addr = arg<uint64_t>(rq, 0), size = arg<uint64_t>(rq, 8);
      const int32_t attribute = arg<int32_t>(rq, 16), value = arg<int32_t>(rq, 20);
      uint64_t end = 0;
      int kr = KERN_SUCCESS;
      if (size) {
        if (__builtin_add_overflow(addr, size, &end) || vm::round_up(end) < end) {
          kr = KERN_INVALID_ARGUMENT;
        } else if (!vm::range_in_guest(vm::round_down(addr), vm::round_up(end) - vm::round_down(addr)) ||
                   attribute != 1 /*MATTR_CACHE*/) {
          kr = 1;  // KERN_INVALID_ADDRESS
        } else if (resolve_task() == ipc::current_task()) {
          for (uint64_t at = vm::round_down(addr); !kr && at < end; at += vm::kPage)
            if (vm::is_free(at, vm::kPage)) kr = 5;  // KERN_FAILURE
          if (!kr && (value == 8 /*ICACHE_FLUSH*/ || value == 9 /*CACHE_SYNC*/))
            __builtin___clear_cache(reinterpret_cast<char*>(addr), reinterpret_cast<char*>(end));
        }
      }
      n = kr ? r.simple(kr) : r.simple(KERN_SUCCESS, &value, 4);
      return 0;
    }
    case gen::MIG_task_wire:  // (must_wire): vm_user.c no longer wires a whole map
      n = r.simple(kind == Kobj::kTask ? 46 /*KERN_NOT_SUPPORTED*/ : KERN_INVALID_ARGUMENT);
      return 0;
    case gen::MIG_mach_vm_region_info:  // vm_debug.c: no MACH_VM_DEBUG in a release kernel
    case gen::MIG_mach_vm_region_info_64:
    case gen::MIG_vm_mapped_pages_info:
      n = r.simple(5 /*KERN_FAILURE*/);
      return 0;
    case gen::MIG_vm_map_exec_lockdown: {
      if (kind != Kobj::kTask) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      if (resolve_task() == ipc::current_task())
        vm::set_exec_lockdown(true);
      else  // shortcut: another task's map is another process's; send it there if a caller asks
        ILOG(kMissing, "vm_map_exec_lockdown of another task");
      n = r.simple(KERN_SUCCESS);
      return 0;
    }
    case gen::MIG_vm_purgable_control: {
      // (address, control, state) -> state, as the mach_vm_purgable_control trap answers.
      const int32_t control = arg<int32_t>(rq, 8);
      int32_t state = arg<int32_t>(rq, 12);
      int kr = kind != Kobj::kTask ? KERN_INVALID_ARGUMENT
               : resolve_task() == ipc::current_task()
                   ? vm::purgable_control(arg<uint64_t>(rq, 0), control, &state)
                   : (control >= 0 && control <= 2 ? (state = 0, KERN_SUCCESS) : KERN_INVALID_ARGUMENT);
      n = kr ? r.simple(kr) : r.simple(KERN_SUCCESS, &state, 4);
      return 0;
    }
    case gen::MIG_mach_vm_update_pointers_with_remote_tags: {
      // (in_pointer_list[cnt], out_pointer_listCnt) -> out_pointer_list: without MTE (no
      // HAS_MTE on this SoC) every valid request is KERN_FAILURE.
      const uint32_t in = rq.data_size >= 4 ? arg<uint32_t>(rq, 0) : ~0u;
      const uint64_t outcnt_at = 4 + uint64_t{in} * 8;
      const bool bad = in > 1024 || rq.data_size < outcnt_at + 4 ||
                       arg<uint32_t>(rq, static_cast<uint32_t>(outcnt_at)) != in || kind != Kobj::kTask;
      n = r.simple(bad ? KERN_INVALID_ARGUMENT : 5 /*KERN_FAILURE*/);
      return 0;
    }
    case gen::MIG_vm_reallocate:
    case gen::MIG_mach_vm_reallocate: {
      // (src, src_size, dst, dst_size, align_mask, options, flags) -> dst: vm_map.c
      // vm_map_reallocate moves [src, src + src_size) to a range of dst_size (equal or
      // greater), its pages first, then zero fill; the source is unmapped, or with
      // VM_REALLOCATE_ZERO_FILL_SOURCE left as zero fill.
      const uint64_t src = arg<uint64_t>(rq, 0), src_size = arg<uint64_t>(rq, 8);
      uint64_t dst = arg<uint64_t>(rq, 16);
      const uint64_t dst_size = arg<uint64_t>(rq, 24), align = arg<uint64_t>(rq, 32);
      const int32_t options = arg<int32_t>(rq, 40), flags = arg<int32_t>(rq, 44);
      const bool anywhere = flags & 1, overwrite = flags & 0x4000;
      const uint64_t pmask = vm::kPage - 1;
      auto reply = [&](int kr) {  // MIG: an error is the RetCode alone, dst left to the caller
        n = kr ? r.simple(kr) : r.simple(KERN_SUCCESS, &dst, 8);
        return 0;
      };
      if (kind != Kobj::kTask) return reply(KERN_INVALID_ARGUMENT);
      uint64_t ignored;
      if ((flags & ~(1 | 0x4000 | static_cast<int32_t>(0xff000000u))) || (options & ~1) || !dst_size ||
          (dst_size & pmask) || (!anywhere && (dst & pmask)) || __builtin_add_overflow(dst, dst_size, &ignored))
        return reply(KERN_INVALID_ARGUMENT);
      if (!anywhere && (dst & align)) return reply(1 /*KERN_INVALID_ADDRESS*/);
      if ((src & pmask) || !src_size || (src_size & pmask) || __builtin_add_overflow(src, src_size, &ignored))
        return reply(KERN_INVALID_ARGUMENT);
      if (dst_size < src_size) return reply(KERN_INVALID_ARGUMENT);
      const uint64_t dmask = align | pmask;
      const bool src_aligned = !(src & dmask);
      if (!anywhere && overwrite) {
        if (dst + dst_size > src && src + src_size > dst) return reply(1 /*KERN_INVALID_ADDRESS*/);
      } else if (dst_size == src_size && src_aligned && anywhere) {
        return reply(KERN_SUCCESS);
      }
      if (resolve_task() != ipc::current_task()) {
        // shortcut: another task's map is another process's; move it there if a caller asks.
        ILOG(kMissing, "vm_reallocate of another task");
        return reply(KERN_INVALID_ARGUMENT);
      }
      // The source must be mapped throughout; its first entry's protection is the new range's.
      memobj::Region reg{};
      if (!vm::range_in_guest(src, src_size) || !memobj::region(src, &reg) || reg.lo > src)
        return reply(1 /*KERN_INVALID_ADDRESS*/);
      for (uint64_t at = src; at < src + src_size; at += vm::kPage)
        if (vm::is_free(at, vm::kPage)) return reply(1 /*KERN_INVALID_ADDRESS*/);
      const int prot = reg.prot;
      if (anywhere && src_aligned) {  // grow in place when the pages after it are free
        uint64_t tail = src + src_size;
        if (vm::map_anon(&tail, dst_size - src_size, 0, 0 /*VM_FLAGS_FIXED*/, prot) == KERN_SUCCESS)
          return reply(KERN_SUCCESS);
      }
      // shortcut: the pages are copied, not moved, so a shared source mapping is not
      // shared at the new range; move the host mappings (mremap) if a caller needs that.
      int kr = vm::map_anon(&dst, dst_size, dmask, static_cast<uint32_t>(flags & (1 | 0x4000)),
                            PROT_READ | PROT_WRITE);
      if (kr) return reply(kr == 3 /*KERN_NO_SPACE*/ ? 3 : 46 /*KERN_NOT_SUPPORTED*/);
      if (!trap::copy_out(dst, reinterpret_cast<const void*>(src), src_size)) {
        vm::deallocate(dst, dst_size);
        return reply(2 /*KERN_PROTECTION_FAILURE*/);
      }
      if (prot != (PROT_READ | PROT_WRITE)) vm::protect(dst, dst_size, prot);
      uint64_t at = src;
      if (options & 1 /*VM_REALLOCATE_ZERO_FILL_SOURCE*/)
        vm::map_anon(&at, src_size, 0, 0x4000 /*VM_FLAGS_OVERWRITE*/, prot);
      else
        vm::deallocate(src, src_size);
      return reply(KERN_SUCCESS);
    }
    // memory_entry.defs: an entry port names a VM object here, never a submap or a copy.
    case gen::MIG_mach_memory_entry_purgable_control: {
      // (control, state) -> state: an object made without MAP_MEM_PURGABLE is not
      // purgeable (VM_PURGABLE_DENY: KERN_INVALID_ARGUMENT); a purgeable one stays
      // nonvolatile, as the purgable_control trap keeps every object.
      const int32_t control = arg<int32_t>(rq, 0), state = arg<int32_t>(rq, 4);
      const bool bad = kind != Kobj::kMemEntry || (control != 0 && control != 1) ||
                       (control == 0 && (state & ~0x13773 /*VM_PURGABLE_ALL_MASKS*/)) ||
                       memobj::ledger_of(rq.kobj_data) != memobj::Ledger::kPurgeable;
      const int32_t now = 0;  // VM_PURGABLE_NONVOLATILE
      n = bad ? r.simple(KERN_INVALID_ARGUMENT) : r.simple(KERN_SUCCESS, &now, 4);
      return 0;
    }
    case gen::MIG_mach_memory_entry_access_tracking:  // VM_OBJECT_ACCESS_TRACKING: debug kernels only
      n = r.simple(kind == Kobj::kMemEntry ? 46 /*KERN_NOT_SUPPORTED*/ : KERN_INVALID_ARGUMENT);
      return 0;
    case gen::MIG_mach_memory_entry_get_page_counts: {
      uint64_t counts[3] = {};
      if (kind != Kobj::kMemEntry || !memobj::page_counts(rq.kobj_data, &counts[0], &counts[1], &counts[2])) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      n = r.simple(KERN_SUCCESS, counts, sizeof counts);
      return 0;
    }
    case gen::MIG_mach_vm_read_overwrite:
    case gen::MIG_vm_read_overwrite: {
      // (address, size, data) -> outsize: safely copy from target_task into caller's buffer.
      if (kind != Kobj::kTask || rq.data_size < 24) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint64_t addr = arg<uint64_t>(rq, 0);
      uint64_t size = arg<uint64_t>(rq, 8);
      uint64_t dst = arg<uint64_t>(rq, 16);
      int32_t pid = ipc::pid_of_task(static_cast<int>(rq.kobj_data));
      int32_t hp = proc::host_pid_of(pid);
      if (hp <= 0 || (size > 0 && (!task_range_in_guest(pid, addr, size) || !vm::range_in_guest(dst, size)))) {
        n = r.simple(1);  // KERN_INVALID_ADDRESS
        return 0;
      }
      if (size == 0) {
        uint64_t outsize = 0;
        n = r.simple(KERN_SUCCESS, &outsize, sizeof outsize);
        return 0;
      }
      if (size > (64u << 20)) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      // Stage the entire source read before touching `dst`, so a short read across an
      // unmapped page leaves `dst` unmodified and overlapping same-task ranges do not alias.
      static thread_local std::vector<uint8_t> stage;
      stage.resize(static_cast<size_t>(size));
      struct iovec l{stage.data(), static_cast<size_t>(size)};
      struct iovec rm{reinterpret_cast<void*>(addr), static_cast<size_t>(size)};
      ssize_t got = process_vm_readv(hp, &l, 1, &rm, 1, 0);
      if (got < 0 || static_cast<uint64_t>(got) != size || !trap::copy_out(dst, stage.data(), static_cast<size_t>(size))) {
        n = r.simple(1);  // KERN_INVALID_ADDRESS
        return 0;
      }
      uint64_t outsize = size;
      n = r.simple(KERN_SUCCESS, &outsize, sizeof outsize);
      return 0;
    }
    case gen::MIG_vm_read:  // XNU vm_user.c: vm_read is mach_vm_read with LP64 vm_address_t
    case gen::MIG_mach_vm_read: {
      // (address, size) -> data (out-of-line copy), dataCnt; the target task's memory
      if (kind != Kobj::kTask || rq.data_size < 16) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint64_t addr = arg<uint64_t>(rq, 0), size = arg<uint64_t>(rq, 8);
      int32_t pid = ipc::pid_of_task(static_cast<int>(rq.kobj_data));
      int32_t hp = proc::host_pid_of(pid);
      if (hp <= 0 || !size || size > (64u << 20)) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      if (!task_range_in_guest(pid, addr, size)) {
        n = r.simple(1);  // KERN_INVALID_ADDRESS
        return 0;
      }
      static thread_local std::vector<uint8_t> buf;
      buf.assign(size, 0);
      struct iovec l{buf.data(), size}, rm{reinterpret_cast<void*>(addr), size};
      if (process_vm_readv(hp, &l, 1, &rm, 1, 0) != static_cast<ssize_t>(size)) {
        n = r.simple(1);  // KERN_INVALID_ADDRESS
        return 0;
      }
      ReplySpec sp;
      sp.has_ool = true;
      sp.ool = buf.data();
      sp.ool_len = static_cast<uint32_t>(size);
      uint32_t cnt = static_cast<uint32_t>(size);
      sp.payload.assign(reinterpret_cast<uint8_t*>(&cnt), reinterpret_cast<uint8_t*>(&cnt) + 4);
      n = r.spec(sp);
      return 0;
    }
    // XNU osfmk/ipc/mach_port.c, mach_debug.c: routines on a task's port space (ipc_space_t:
    // its control port; any other is IS_NULL, KERN_INVALID_TASK).
    case gen::MIG_mach_port_allocate_name:
    case gen::MIG_mach_port_allocate_qos:
    case gen::MIG_mach_port_allocate_full: {
      // allocate_name (right, name); allocate_qos (right, qos) -> qos, name;
      // allocate_full (proto, right, qos, name) -> qos, name. qos: {name:1, prealloc:1}, len.
      const bool full = rq.id == gen::MIG_mach_port_allocate_full, qos_form = rq.id != gen::MIG_mach_port_allocate_name;
      if (rq.data_size < (qos_form ? (full ? 16u : 12u) : 8u)) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      const uint32_t right = arg<uint32_t>(rq, 0);
      uint32_t qos[2] = {1, 0}, name = 0;
      if (qos_form) memcpy(qos, rq.data + 4, 8);
      if (full) name = arg<uint32_t>(rq, 12);
      if (!qos_form) name = arg<uint32_t>(rq, 4);
      const bool named = qos[0] & 1, valid = name && name != ~0u;
      int kr = -1;
      if (!qos_form && !valid) kr = 18;                          // KERN_INVALID_VALUE
      else if (rq.id == gen::MIG_mach_port_allocate_qos && named) kr = KERN_INVALID_ARGUMENT;
      else if (kind != Kobj::kTask) kr = 16;                     // KERN_INVALID_TASK
      else if (full && rq.nports && rq.ports[0]) kr = 18;        // a proto port: KERN_INVALID_VALUE
      else if (named && !valid) kr = 18;
      else if (qos[0] & 2) {                                     // prealloc
        if (qos[1] > ~0u - 68 /*MACH_MSG_SIZE_MAX - MAX_TRAILER_SIZE*/) kr = 6;  // KERN_RESOURCE_SHORTAGE
        else if (right != 1) kr = 18;
        qos[0] &= ~2u;
      }
      if (kr < 0) {
        uint32_t made = 0;
        kr = ipc::port_allocate_full(static_cast<int>(rq.kobj_data), rq.kobj_pid, right, named ? name : 0, &made);
        name = made;
      }
      if (kr || !qos_form) {
        n = r.simple(kr);
        return 0;
      }
      struct {
        uint32_t qos[2], name;
      } out{{qos[0], qos[1]}, name};
      n = r.simple(KERN_SUCCESS, &out, sizeof out);
      return 0;
    }
    case gen::MIG_mach_port_set_mscount:
    case gen::MIG_mach_port_set_seqno:
    case gen::MIG_mach_port_get_srights:
    case gen::MIG_mach_port_dnrequest_info: {
      // set_mscount (name, mscount), set_seqno (name, seqno), get_srights (name) -> srights,
      // dnrequest_info (name) -> total, used: on a receive right. The setters check the name
      // first (KERN_INVALID_RIGHT for MACH_PORT_NULL or DEAD).
      const uint32_t name = rq.data_size >= 4 ? arg<uint32_t>(rq, 0) : 0;
      const bool setter = rq.id == gen::MIG_mach_port_set_mscount || rq.id == gen::MIG_mach_port_set_seqno;
      if (kind != Kobj::kTask) {
        n = r.simple(16 /*KERN_INVALID_TASK*/);
        return 0;
      }
      if (setter && (!name || name == ~0u)) {
        n = r.simple(17 /*KERN_INVALID_RIGHT*/);
        return 0;
      }
      const ipc::PortReceiveOp op = rq.id == gen::MIG_mach_port_set_mscount ? ipc::PortReceiveOp::kSetMscount
                                    : rq.id == gen::MIG_mach_port_set_seqno ? ipc::PortReceiveOp::kSetSeqno
                                                                            : ipc::PortReceiveOp::kGetSrights;
      uint32_t value = 0;
      int kr = ipc::port_receive_op(static_cast<int>(rq.kobj_data), rq.kobj_pid, name, op,
                                    setter && rq.data_size >= 8 ? arg<uint32_t>(rq, 4) : 0, &value);
      if (kr || setter) {
        n = r.simple(kr);
      } else if (rq.id == gen::MIG_mach_port_get_srights) {
        n = r.simple(KERN_SUCCESS, &value, 4);
      } else {
        // shortcut: the dead-name requests of a port are not counted here (a request table
        // XNU grows on demand); report one when a debugging tool needs it.
        const uint32_t counts[2] = {0, 0};
        n = r.simple(KERN_SUCCESS, counts, sizeof counts);
      }
      return 0;
    }
    case gen::MIG_task_set_port_space:  // (table_entries): the table grows on its own
      n = r.simple(kind == Kobj::kTask ? KERN_SUCCESS : 16 /*KERN_INVALID_TASK*/);
      return 0;
    case gen::MIG_mach_port_guard_with_flags:  // (name, guard u64, flags u64)
    case gen::MIG_mach_port_swap_guard: {      // (name, old_guard u64, new_guard u64)
      if (kind != Kobj::kTask) {
        n = r.simple(16 /*KERN_INVALID_TASK*/);
        return 0;
      }
      if (rq.data_size < 20) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      const bool swap = rq.id == gen::MIG_mach_port_swap_guard;
      const uint64_t a = arg<uint64_t>(rq, 4), b = arg<uint64_t>(rq, 12);
      // flags (MPG_STRICT, MPG_IMMOVABLE_RECEIVE) are not kept: see port_guard_op.
      n = r.simple(ipc::port_guard_op(static_cast<int>(rq.kobj_data), rq.kobj_pid, arg<uint32_t>(rq, 0), swap,
                                      swap ? a : 0, swap ? b : a));
      return 0;
    }
    case gen::MIG_mach_port_space_info_from_user: {
      // -> OOL table, OOL tree (none any more), ipc_info_space_t, their counts.
      const int task = resolve_task();
      static thread_local std::vector<ipc::NameInfo> table;
      if (task < 0 || !ipc::port_space_table(task, table)) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      const uint32_t count = static_cast<uint32_t>(table.size());
      ReplySpec sp;
      sp.has_ool = sp.has_ool2 = true;
      sp.ool = table.data();
      sp.ool_len = count * static_cast<uint32_t>(sizeof table[0]);
      sp.ool2 = table.data();
      sp.u32(0xff);  // iis_genno_mask: MACH_PORT_NGEN(MACH_PORT_DEAD)
      sp.u32(count);
      for (int i = 0; i < 4; ++i) sp.u32(0);
      sp.u32(count);
      sp.u32(0);
      n = r.spec(sp);
      return 0;
    }
    case gen::MIG_mach_port_get_set_status_from_user: {
      // (name) -> OOL members, count. A read port names a space too; else KERN_INVALID_ARGUMENT.
      const int task = resolve_task();
      static thread_local std::vector<uint32_t> members;
      members.clear();
      int kr = task < 0 ? KERN_INVALID_ARGUMENT
                        : ipc::port_set_members(task, kind == Kobj::kTask ? rq.kobj_pid : -1, arg<uint32_t>(rq, 0), members);
      if (kr) {
        n = r.simple(kr);
        return 0;
      }
      ReplySpec sp;
      sp.has_ool = true;
      sp.ool = members.data();
      sp.ool_len = static_cast<uint32_t>(members.size() * 4);
      sp.u32(static_cast<uint32_t>(members.size()));
      n = r.spec(sp);
      return 0;
    }
    case 3225:  // mach_port_kernel_object (32-bit object_addr)
    case gen::MIG_mach_port_kobject_from_user:
    case gen::MIG_mach_port_kobject_description_from_user: {
      // (name) -> object_type, object_addr[, description]: XNU osfmk/ipc/mach_debug.c. A release
      // kernel gives the address 0. ipc_info_object_type_t numbers: osfmk/mach_debug/ipc_info.h.
      const int task = resolve_task();
      const uint32_t name = arg<uint32_t>(rq, 0);
      int kr = task < 0 ? KERN_INVALID_ARGUMENT
                        : ipc::port_send_or_receive(task, kind == Kobj::kTask ? rq.kobj_pid : -1, name);
      if (kr) {
        n = r.simple(kr);
        return 0;
      }
      uint32_t type = ~0u;  // IPC_OTYPE_UNKNOWN: a port of no kernel object
      // shortcut: only names in the caller's own space are looked up as kernel objects (the
      // table of another task's names is not consulted); upgrade if a debugger inspects others.
      uint64_t data = 0;
      if (task == ipc::current_task()) {
        switch (ipc::kobject_of(name, &data)) {
          case Kobj::kTask: type = 2; break;
          case Kobj::kHost: type = 3; break;
          case Kobj::kHostPriv: type = 4; break;
          case Kobj::kThread: type = 1; break;
          case Kobj::kClock: type = 25; break;
          case Kobj::kSemaphore: type = 23; break;
          case Kobj::kIoMain: type = 19; break;
          case Kobj::kMemEntry: type = 28; break;
          case Kobj::kIoObject: case Kobj::kIoIterator: case Kobj::kIoSurface: type = 30; break;
          case Kobj::kIoConnect: type = 29; break;
          case Kobj::kFileport: type = 34; break;
          case Kobj::kVoucher: type = 37; break;
          case Kobj::kWorkInterval: type = 39; break;
          case Kobj::kEventlink: type = 43; break;
          case Kobj::kTaskIdentityToken: type = 50; break;
          case Kobj::kAuditSession: type = 33; break;
          case Kobj::kTaskInfo: type = 45; break;  // the task read port
          case Kobj::kProcessorSet: type = data ? 6 : 7; break;
          case Kobj::kTaskName: type = 20; break;
          case Kobj::kProcessor: type = 5; break;
          case Kobj::kThreadResume: type = 54; break;
          case Kobj::kKcdata: type = 52; break;
          default: break;
        }
      }
      struct __attribute__((packed)) {
        uint32_t type;
        uint64_t addr;
        uint32_t desc_offset, desc_count;
        char desc[4];
      } out{type, 0, 0, 1, {}};
      // shortcut: the description is empty (XNU fills it for IOKit objects, identity tokens,
      // named entries and thread resume ports); fill it when a tool shows it.
      n = r.simple(KERN_SUCCESS, &out, rq.id == 3225 ? 8 : rq.id == gen::MIG_mach_port_kobject_from_user ? 12 : sizeof out);
      return 0;
    }
    case gen::MIG_mach_port_get_service_port_info: {
      // (name) -> mach_service_port_info: CONFIG_SERVICE_PORT_INFO is in the iOS release kernel.
      const int task = resolve_task();
      const uint32_t name = arg<uint32_t>(rq, 0);
      int kr = task < 0 ? 16 : (!name || name == ~0u) ? 17 : 0;
      uint32_t unused = 0;
      if (!kr) kr = ipc::port_receive_op(task, kind == Kobj::kTask ? rq.kobj_pid : -1, name,
                                         ipc::PortReceiveOp::kGetSrights, 0, &unused);
      // shortcut: no port here carries a service or bootstrap label (launchd's
      // MPO_SERVICE_PORT is not kept), so a live receive right is KERN_INVALID_CAPABILITY.
      n = r.simple(kr ? kr : 20 /*KERN_INVALID_CAPABILITY*/);
      return 0;
    }
    case gen::MIG_mach_port_special_reply_port_reset_link:  // DEVELOPMENT || DEBUG only
      n = r.simple(46 /*KERN_NOT_SUPPORTED*/);
      return 0;
    case gen::MIG_mach_port_peek: {
      // (name, trailer_type, request_seqnop, trailer_infopCnt) -> request_seqnop, msg_sizep,
      // msg_idp, trailer_infopCnt, trailer_infop[cnt]: what a receive would get, left queued.
      // Chromium's WaitableEvent asks whether its port has a message this way.
      if ((rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.data_size != 16) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      if (kind != Kobj::kTask) {
        n = r.simple(16 /*KERN_INVALID_TASK*/);
        return 0;
      }
      struct {
        uint32_t seqno, size;
        int32_t id;
        uint32_t cnt;
        uint8_t trailer[68];
      } out{};
      out.seqno = arg<uint32_t>(rq, 8);
      out.cnt = std::min<uint32_t>(arg<uint32_t>(rq, 12), sizeof out.trailer);  // MIG's CountInOut
      int kr = ipc::port_peek(static_cast<int>(rq.kobj_data), rq.kobj_pid, arg<uint32_t>(rq, 0),
                              arg<uint32_t>(rq, 4), &out.seqno, &out.size, &out.id, out.trailer, &out.cnt);
      n = kr ? r.simple(kr) : r.simple(KERN_SUCCESS, &out, 16 + ((out.cnt + 3) & ~3u));
      return 0;
    }
    case gen::MIG_mach_port_get_context_from_user: {
      // (name) -> context (this task's own ports: another task's names are other ports here)
      if ((rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.data_size != 4) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      if (kind != Kobj::kTask) {
        n = r.simple(16 /*KERN_INVALID_TASK*/);
        return 0;
      }
      if (static_cast<int>(rq.kobj_data) != ipc::current_task()) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint64_t ctx = 0;
      int kr = ipc::port_get_context(arg<uint32_t>(rq, 0), &ctx);
      n = kr ? r.simple(kr) : r.simple(KERN_SUCCESS, &ctx, 8);
      return 0;
    }
    case gen::MIG_mach_port_set_context: {
      // (name: u32, context: u64 at offset 4 after NDR); this task's own ports, as above
      if ((rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.data_size != 12) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      if (kind != Kobj::kTask) {
        n = r.simple(16 /*KERN_INVALID_TASK*/);
        return 0;
      }
      if (static_cast<int>(rq.kobj_data) != ipc::current_task()) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      n = r.simple(ipc::port_set_context(arg<uint32_t>(rq, 0), arg<uint64_t>(rq, 4)));
      return 0;
    }
    case gen::MIG_mach_port_set_attributes: {
      // (name: u32, flavor: i32, port_infoCnt: u32, port_info[cnt]: i32[]) in the space of the
      // task the request was sent to. Another task's too: Firefox's IPC broker gives the
      // receive right it made in a content process a queue limit of 1 this way
      // (ipc_channel_posix.cc BrokerTransferSendRight), and a refusal ends every tab.
      uint32_t cnt = rq.data_size >= 12 ? arg<uint32_t>(rq, 8) : 0;
      if ((rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.data_size < 12 || cnt > 10 || rq.data_size != 12 + 4 * cnt) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      if (kind != Kobj::kTask) {
        n = r.simple(16 /*KERN_INVALID_TASK*/);
        return 0;
      }
      int32_t info[10] = {};
      if (cnt) memcpy(info, rq.data + 12, 4 * cnt);
      n = r.simple(ipc::port_set_attributes_task(static_cast<int>(rq.kobj_data), rq.kobj_pid,
                                                 arg<uint32_t>(rq, 0), arg<int32_t>(rq, 4), info, cnt));
      return 0;
    }
    case gen::MIG_host_request_notification:  // calendar changes (kernel/calendar.h)
      if (rq.nports != 1 || rq.data_size < 4) n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
      else if (kind != Kobj::kHost && kind != Kobj::kHostPriv) n = r.simple(KERN_INVALID_ARGUMENT);
      else n = r.simple(ipc::host_request_notification(arg<int32_t>(rq, 0), rq.ports[0], rq.port_disps[0]));
      return 0;
    case gen::MIG_clock_get_time: {
      struct timespec ts;
      // The service's id: 0 SYSTEM_CLOCK (uptime), 1 CALENDAR_CLOCK (time since 1970).
      clock_gettime(rq.kobj_data == 1 ? CLOCK_REALTIME : CLOCK_MONOTONIC, &ts);
      uint32_t v[2] = {static_cast<uint32_t>(ts.tv_sec), static_cast<uint32_t>(ts.tv_nsec)};
      n = r.simple(KERN_SUCCESS, v, 8);
      return 0;
    }
    // A garbage collector stopping the world (Boehm GC in Unity's IL2CPP): the thread is the
    // one the message was sent to, named by the port in the sender's space (this process's).
    case gen::MIG_thread_suspend:
      n = r.simple(kind == Kobj::kThread ? thread_suspend_port(rq.remote) : KERN_INVALID_ARGUMENT);
      return 0;
    case gen::MIG_thread_suspend2: {  // -> suspend_token
      uint32_t token = kind == Kobj::kThread ? ipc::thread_resume_token(rq.remote) : 0;
      if (!token) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      ipc::thread_tokens_gone = thread_tokens_gone;
      if (int kr = thread_suspend_token(rq.remote)) {
        ipc::port_deallocate(token);
        n = r.simple(kr);
        return 0;
      }
      uint32_t disp = MACH_MSG_TYPE_MOVE_SEND;
      n = r.ports(&token, &disp, 1);
      return 0;
    }
    case gen::MIG_thread_resume2:  // consumes the token (the last one takes the rest back too)
      n = r.simple(kind == Kobj::kThreadResume ? thread_resume_token(rq.kobj_data) : KERN_INVALID_ARGUMENT);
      if ((rq.bits & 0x1f) == 17 /*MACH_MSG_TYPE_MOVE_SEND*/) ipc::port_deallocate(rq.remote);
      return 0;
    case gen::MIG_thread_convert_thread_state: {
      // (direction, flavor, in_stateCnt, in_state[], out_stateCnt) -> out_state. XNU re-signs the
      // pointers for the other thread; states are plain here (NO_PTRAUTH), so nothing changes.
      const uint32_t count = rq.data_size >= 12 ? arg<uint32_t>(rq, 8) : 0;
      if (count > 1296 /*THREAD_STATE_MAX*/ || rq.data_size < 16 + 4ull * count) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      const int32_t direction = arg<int32_t>(rq, 0);
      if ((direction != 1 && direction != 2) || kind != Kobj::kThread) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      if (count > arg<uint32_t>(rq, 12 + 4 * count)) {
        n = r.simple(52 /*KERN_INSUFFICIENT_BUFFER_SIZE*/);
        return 0;
      }
      n = r.simple(KERN_SUCCESS, rq.data + 8, 4 * (1 + count));
      return 0;
    }
    case gen::MIG_thread_resume:
      n = r.simple(kind == Kobj::kThread ? thread_resume_port(rq.remote) : KERN_INVALID_ARGUMENT);
      return 0;
    case gen::MIG_thread_terminate: {  // how thread_create_running's threads end
      n = r.simple(kind == Kobj::kThread ? thread_terminate_port(rq.remote) : KERN_INVALID_ARGUMENT);
      // The libsystem stub moves the send right in (thread_act_consume_ref_t): XNU's copyin
      // takes it from the caller's space, whatever the answer. A stub that copies it (an
      // app's own) keeps it, a dead name once the thread has ended.
      if ((rq.bits & 0x1f) == 17 /*MACH_MSG_TYPE_MOVE_SEND*/) ipc::port_deallocate(rq.remote);
      return 0;
    }
    case gen::MIG_act_get_state_to_user:  // as thread_get_state, never on the caller's own thread
    case gen::MIG_act_set_state_from_user:
    case gen::MIG_thread_set_state_from_user: {
      // set: (flavor, new_stateCnt, new_state[...]); get: (flavor, old_stateCnt) -> state
      if (kind != Kobj::kThread || rq.data_size < 8) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      if (rq.id != gen::MIG_thread_set_state_from_user && thread_port_is_current(rq.remote)) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      const uint32_t flavor = arg<uint32_t>(rq, 0);
      uint32_t count = arg<uint32_t>(rq, 4);
      if (rq.id == gen::MIG_act_get_state_to_user) {
        uint32_t reply[1 + 132] = {};
        if (count > 132) count = 132;
        int kr = thread_get_state_port(rq.remote, flavor, reply + 1, &count);
        reply[0] = count;
        n = kr ? r.simple(kr) : r.simple(KERN_SUCCESS, reply, 4 * (1 + count));
        return 0;
      }
      if (count > 1296 /*THREAD_STATE_MAX*/ || rq.data_size < 8 + 4 * count) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      n = r.simple(thread_set_state_port(rq.remote, flavor, reinterpret_cast<const uint32_t*>(rq.data + 8), count));
      return 0;
    }
    case gen::MIG_thread_abort:
    case gen::MIG_thread_abort_safely:
      // shortcut: the thread is looked up but its wait is not interrupted (clear_wait
      // THREAD_INTERRUPTED); send it an interrupting signal when a program relies on it.
      n = r.simple(kind == Kobj::kThread && ipc::kobject_key(rq.remote, Kobj::kThread) ? KERN_SUCCESS
                                                                                   : KERN_INVALID_ARGUMENT);
      return 0;
    case gen::MIG_thread_get_special_port_from_user: {  // (which) -> special_port
      // XNU osfmk/kern/ipc_tt.c: THREAD_KERNEL_PORT 1, THREAD_INSPECT_PORT 2, THREAD_READ_PORT 3.
      const int32_t which = rq.data_size >= 4 ? arg<int32_t>(rq, 0) : 0;
      if (kind != Kobj::kThread || which < 1 || which > 3) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      // shortcut: a thread here has its control port only, so the read and inspect flavors
      // are that port too; make them ports of their own if a program compares them.
      uint32_t name = rq.remote, disp = MACH_MSG_TYPE_COPY_SEND;
      n = r.ports(&name, &disp, 1);
      return 0;
    }
    case gen::MIG_thread_set_special_port:  // (which, special_port)
      // Only THREAD_KERNEL_PORT, and only with CSR_ALLOW_KERNEL_DEBUGGER (never here).
      n = r.simple(kind != Kobj::kThread ? KERN_INVALID_ARGUMENT
                   : rq.data_size >= 4 && arg<int32_t>(rq, 0) == 1 ? 8 /*KERN_NO_ACCESS*/
                                                                    : KERN_INVALID_ARGUMENT);
      return 0;
    case gen::MIG_thread_raise_exception:
      // CONFIG_ROSETTA, macOS only (iOS's server has no such routine); no task here is
      // translated, so KERN_FAILURE.
      n = r.simple(!identity::mac() ? MIG_BAD_ID : kind == Kobj::kThread ? 5 /*KERN_FAILURE*/ : KERN_INVALID_ARGUMENT);
      return 0;
    case gen::MIG_thread_get_state_to_user: {
      // (flavor, old_stateCnt) -> old_stateCnt, old_state[old_stateCnt]
      if (kind != Kobj::kThread) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint32_t flavor = arg<uint32_t>(rq, 0), count = arg<uint32_t>(rq, 4);
      uint32_t reply[1 + 132] = {};  // flavor 17 (ARM_NEON_STATE64) answers 132 words
      if (count > 132) count = 132;
      int kr = thread_get_state_port(rq.remote, flavor, reply + 1, &count);
      reply[0] = count;
      n = kr ? r.simple(kr) : r.simple(KERN_SUCCESS, reply, 4 * (1 + count));
      return 0;
    }
    case gen::MIG_thread_info: {
      // (flavor, thread_info_outCnt) -> thread_info_outCnt, thread_info_out[...]
      if (kind != Kobj::kThread || rq.data_size < 8) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      int32_t flavor = arg<int32_t>(rq, 0);
      // Scheduling information is only available through a live send right in this task.
      if (flavor == 10 && ((rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.data_size != 8 ||
                           !ipc::kobject_key(rq.remote, kind))) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint32_t count = arg<uint32_t>(rq, 4);
      if (count > 32) count = 32;  // THREAD_INFO_MAX
      uint32_t reply[1 + 32] = {};
      int kr = thread_info_port(rq.remote, flavor, reply + 1, &count);
      reply[0] = count;
      n = kr ? r.simple(kr) : r.simple(KERN_SUCCESS, reply, 4 * (1 + count));
      return 0;
    }
    case gen::MIG_thread_get_mach_voucher: {
      // (thr_act, which) -> voucher (MOVE_SEND); `which` is unused on XNU as well.
      if ((rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.size != 36 || rq.data_size != 4) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      if (kind != Kobj::kThread) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint32_t name = 0;
      int kr = ipc::thread_get_voucher(rq.remote, &name);
      if (kr) {
        n = r.simple(kr);
        return 0;
      }
      uint32_t disp = MACH_MSG_TYPE_MOVE_SEND;
      n = r.ports(&name, &disp, 1);
      return 0;
    }
    case gen::MIG_thread_set_mach_voucher: {
      // (thr_act, voucher[port]) -> RetCode: allowed on self or an unstarted peer thread.
      uint32_t dcnt = 0;
      if (rq.size >= 28) memcpy(&dcnt, rq.body, 4);
      if (!(rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.size != 40 || dcnt != 1 || rq.nports != 1 ||
          rq.data_size != 0) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      if (kind != Kobj::kThread) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      struct SetCtx {
        ThreadHost* caller;
        uint32_t voucher;
        uint8_t disp;
        int kr;
        bool ran;
      } sctx{c.th ? c.th : self_thread(), rq.ports[0], rq.port_disps[0], KERN_INVALID_ARGUMENT, false};
      thread_with_port_key(
          rq.remote,
          [](ThreadHost* th, uint64_t key, void* ctx) {
            auto* s = static_cast<SetCtx*>(ctx);
            if (th == s->caller) {
              s->kr = ipc::thread_set_voucher(key, s->voucher, s->disp, true);
              s->ran = true;
              return;
            }
            while (__atomic_exchange_n(&th->startup_lock, 1, __ATOMIC_ACQUIRE) != 0) sched_yield();
            const bool eligible = __atomic_load_n(&th->unstarted, __ATOMIC_ACQUIRE) != 0;
            s->kr = ipc::thread_set_voucher(key, s->voucher, s->disp, eligible);
            __atomic_store_n(&th->startup_lock, 0, __ATOMIC_RELEASE);
            s->ran = true;
          },
          &sctx);
      if (!sctx.ran) sctx.kr = ipc::thread_set_voucher(0, rq.ports[0], rq.port_disps[0], false);
      n = r.simple(sctx.kr);
      return 0;
    }
    case gen::MIG_thread_swap_mach_voucher: {
      // (thr_act, new_voucher[port], old_voucher[port]) -> RetCode (KERN_NOT_SUPPORTED on XNU).
      uint32_t dcnt = 0;
      if (rq.size >= 28) memcpy(&dcnt, rq.body, 4);
      if (!(rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.size != 52 || dcnt != 2 || rq.nports != 2 ||
          rq.data_size != 0) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      n = r.simple(kind == Kobj::kThread ? KERN_NOT_SUPPORTED : KERN_INVALID_ARGUMENT);
      return 0;
    }
    case gen::MIG_thread_policy: {
      // (policy, baseCnt, base[baseCnt], set_limit) -> RetCode (used by pthread_setschedparam).
      if (kind != Kobj::kThread || (rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.data_size < 12) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      const int32_t policy = arg<int32_t>(rq, 0);
      const uint32_t count = arg<uint32_t>(rq, 4);
      if (count > qos_nice::kPolicyBaseMax || rq.data_size < 12 + 4 * count) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      int32_t base[qos_nice::kPolicyBaseMax] = {};
      if (count) memcpy(base, rq.data + 8, 4 * count);
      const auto act = qos_nice::decode_thread_policy(policy, count, base);
      if (act.kr == KERN_SUCCESS && act.op != qos_nice::PolicyOp::kNoop)
        threads::qos_nice_apply_policy(rq.remote, act);
      n = r.simple(act.kr);
      return 0;
    }
    case gen::MIG_thread_set_policy: {
      // (pset[port], policy, baseCnt, base[baseCnt], limitCnt, limit[limitCnt]) -> RetCode.
      uint32_t dcnt = 0;
      if (rq.size >= 28) memcpy(&dcnt, rq.body, 4);
      if (kind != Kobj::kThread || !(rq.bits & MACH_MSGH_BITS_COMPLEX) || dcnt != 1 ||
          rq.nports != 1 || !rq.ports[0] || rq.data_size < 12) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      const int32_t policy = arg<int32_t>(rq, 0);
      const uint32_t base_count = arg<uint32_t>(rq, 4);
      if (base_count > qos_nice::kPolicyBaseMax || rq.data_size < 12 + 4 * base_count) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      const uint32_t limit_off = 8 + 4 * base_count;
      const uint32_t limit_count = arg<uint32_t>(rq, limit_off);
      if (limit_count > qos_nice::kPolicyLimitMax ||
          rq.data_size < limit_off + 4 + 4 * limit_count) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      int32_t base[qos_nice::kPolicyBaseMax] = {};
      int32_t limit[qos_nice::kPolicyLimitMax] = {};
      if (base_count) memcpy(base, rq.data + 8, 4 * base_count);
      if (limit_count) memcpy(limit, rq.data + limit_off + 4, 4 * limit_count);
      const auto act = qos_nice::decode_thread_set_policy(policy, base_count, base, limit_count, limit);
      if (act.kr == KERN_SUCCESS && act.op != qos_nice::PolicyOp::kNoop)
        threads::qos_nice_apply_policy(rq.remote, act);
      n = r.simple(act.kr);
      return 0;
    }
    case gen::MIG_thread_policy_set: {
      // (flavor, policy_infoCnt, policy_info[policy_infoCnt]) -> RetCode.
      if (kind != Kobj::kThread || (rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.data_size < 8) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      const uint32_t flavor = arg<uint32_t>(rq, 0), count = arg<uint32_t>(rq, 4);
      if (count > qos_nice::kThreadPolicyStateMax || rq.data_size < 8 + 4 * count) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      int32_t words[qos_nice::kThreadPolicyStateMax] = {};
      if (count) memcpy(words, rq.data + 8, 4 * count);
      const auto act = qos_nice::decode_thread_policy_set(flavor, count, words);
      if (act.kr == KERN_SUCCESS && act.op != qos_nice::PolicyOp::kNoop)
        threads::qos_nice_apply_policy(rq.remote, act);
      n = r.simple(act.kr);
      return 0;
    }
    case gen::MIG_thread_policy_get: {
      // (flavor, count, get_default) -> policy_info[count], get_default. Policies set
      // are not kept (thread_policy_set is a hint here), so every thread is a timeshare
      // thread with nothing set. get_default comes back true where XNU sets it: for a
      // policy the thread does not have (CoreAudio reads "this is a real-time thread"
      // from THREAD_EXTENDED_POLICY coming back as a default).
      uint32_t flavor = arg<uint32_t>(rq, 0), want = arg<uint32_t>(rq, 4), get_default = arg<uint32_t>(rq, 8);
      uint32_t info[5] = {};
      uint32_t cnt;
      switch (flavor) {
        case 1: cnt = 1; info[0] = 1; break;  // THREAD_EXTENDED_POLICY: timeshare
        case 2: case 10:  // THREAD_TIME_CONSTRAINT(_WITH_PRIORITY)_POLICY: not real-time, the defaults
          cnt = flavor == 2 ? 4 : 5;
          get_default = 1;
          info[1] = 120000;  // half a quantum (10 ms) of computation, in timebase units
          info[2] = 240000;
          info[3] = 1;  // preemptible
          info[4] = 97;  // BASEPRI_RTQUEUES
          break;
        case 3: case 4: case 5: case 7: case 8: cnt = 1; break;  // PRECEDENCE, AFFINITY, BACKGROUND, LATENCY_QOS, THROUGHPUT_QOS
        case 9: cnt = 2; break;  // THREAD_QOS_POLICY: unspecified
        default: cnt = 0; break;
      }
      if (!cnt || (want < cnt && flavor != 1)) {
        n = r.simple(4 /*KERN_INVALID_ARGUMENT*/);
        return 0;
      }
      if (want < cnt) cnt = want;
      uint32_t reply[7] = {cnt};
      memcpy(reply + 1, info, 4 * cnt);
      reply[1 + cnt] = get_default;
      n = r.simple(KERN_SUCCESS, reply, 4 * (cnt + 2));
      return 0;
    }
    case gen::MIG_task_policy_get: {
      // (flavor, count, get_default) -> policy_info[count], get_default
      if ((rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.data_size != 12) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      uint32_t flavor = arg<uint32_t>(rq, 0), want = arg<uint32_t>(rq, 4), get_default = arg<uint32_t>(rq, 8);
      int32_t role = 0;
      if ((kind != Kobj::kTask && kind != Kobj::kTaskName) ||
          !proc::task_role_of_pid(rq.kobj_pid, &role)) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint32_t cnt = 0;
      uint32_t info[16] = {};
      switch (flavor) {
        case 1: cnt = 1; info[0] = get_default ? 0 : static_cast<uint32_t>(role); break;  // TASK_CATEGORY_POLICY
        case 3: {  // TASK_SUPPRESSION_POLICY (XNU osfmk/mach/task_policy_private.h, 16 words)
          cnt = 16;
          if (!get_default) {
            proc::TaskSuppressionPolicy sup{};
            if (!proc::task_suppression_of_pid(rq.kobj_pid, &sup)) {
              n = r.simple(KERN_INVALID_ARGUMENT);
              return 0;
            }
            // Field offsets match struct task_suppression_policy in task_policy_private.h.
            info[0] = sup.active ? 1u : 0u;
            info[1] = sup.lowpri_cpu ? 1u : 0u;
            info[2] = static_cast<uint32_t>(sup.timer_throttle);
            info[3] = sup.disk_throttle ? 1u : 0u;
            info[6] = static_cast<uint32_t>(sup.throughput_qos);
            info[7] = sup.suppressed_cpu ? 1u : 0u;
            info[8] = sup.background_sockets ? 1u : 0u;
          }
          break;
        }
        case 8: case 9: cnt = 2; break;  // TASK_BASE_QOS_POLICY, TASK_OVERRIDE_QOS_POLICY
        default: cnt = 0; break;
      }
      if (!cnt || want < cnt) {
        n = r.simple(KERN_INVALID_ARGUMENT);
        return 0;
      }
      uint32_t reply[18] = {};
      reply[0] = cnt;
      memcpy(reply + 1, info, 4 * cnt);
      reply[1 + cnt] = get_default;
      n = r.simple(KERN_SUCCESS, reply, 4 * (cnt + 2));
      return 0;
    }
    case gen::MIG_task_policy_set: {
      // (flavor, count, policy_info[count]): role and suppression policy are kept
      uint32_t cnt = rq.data_size >= 8 ? arg<uint32_t>(rq, 4) : 0;
      if ((rq.bits & MACH_MSGH_BITS_COMPLEX) || rq.data_size < 8 || cnt > 16 || rq.data_size != 8 + 4 * cnt) {
        n = r.simple(-304 /*MIG_BAD_ARGUMENTS*/);
        return 0;
      }
      const uint32_t flavor = arg<uint32_t>(rq, 0);
      if (flavor == 1 && cnt >= 1 && kind == Kobj::kTask) {  // TASK_CATEGORY_POLICY
        int32_t role = arg<int32_t>(rq, 8);
        // XNU rejects a task setting its own category outside macOS.
        if ((!identity::mac() && rq.kobj_pid == proc::self_pid()) || role < 1 || role > 7) {
          n = r.simple(KERN_INVALID_ARGUMENT);
          return 0;
        }
        if (role == 1 || role == 2 || role == 7)  // FOREGROUND, BACKGROUND, DEFAULT
          proc::set_task_role_of_pid(rq.kobj_pid, role);
      } else if (flavor == 3) {  // TASK_SUPPRESSION_POLICY
        // XNU rejects TASK_SUPPRESSION_POLICY outside macOS (embedded) or with a short count.
        if (!identity::mac() || kind != Kobj::kTask || cnt < 16) {
          n = r.simple(KERN_INVALID_ARGUMENT);
          return 0;
        }
        // LATENCY_QOS_TIER_0..5 and THROUGHPUT_QOS_TIER_0..5 (XNU osfmk/mach/task_policy.h).
        auto valid_latency_qos = [](int32_t t) {
          return t == 0 || (static_cast<uint32_t>(t) >= 0x00FF0001u &&
                            static_cast<uint32_t>(t) <= 0x00FF0006u);
        };
        auto valid_throughput_qos = [](int32_t t) {
          return t == 0 || (static_cast<uint32_t>(t) >= 0x00FE0001u &&
                            static_cast<uint32_t>(t) <= 0x00FE0006u);
        };
        const int32_t timer_throttle = arg<int32_t>(rq, 8 + 2 * 4);
        const int32_t throughput_qos = arg<int32_t>(rq, 8 + 6 * 4);
        if (!valid_latency_qos(timer_throttle) || !valid_throughput_qos(throughput_qos)) {
          n = r.simple(KERN_INVALID_ARGUMENT);
          return 0;
        }
        proc::TaskSuppressionPolicy sup{};
        sup.active = arg<int32_t>(rq, 8 + 0 * 4) ? 1 : 0;
        sup.lowpri_cpu = arg<int32_t>(rq, 8 + 1 * 4) ? 1 : 0;
        sup.timer_throttle = timer_throttle;
        sup.disk_throttle = arg<int32_t>(rq, 8 + 3 * 4) ? 1 : 0;
        sup.throughput_qos = throughput_qos;
        sup.suppressed_cpu = arg<int32_t>(rq, 8 + 7 * 4) ? 1 : 0;
        sup.background_sockets = arg<int32_t>(rq, 8 + 8 * 4) ? 1 : 0;
        if (!proc::set_task_suppression_of_pid(rq.kobj_pid, sup)) {
          n = r.simple(KERN_INVALID_ARGUMENT);
          return 0;
        }
      }
      n = r.simple(KERN_SUCCESS);
      return 0;
    }
    default:
      break;
  }
  // Routines that only need success: set-calls and policy hints.
  switch (rq.id) {
    case gen::MIG_mach_port_assert_attributes:  // launchd checks its service ports' attributes
    case gen::MIG_thread_wire:
    case gen::MIG_thread_depress_abort_from_user:
      n = r.simple(KERN_SUCCESS);
      return 0;
    default:
      break;
  }
  ILOG(kMissing, "MIG %u %s on kobject %d", rq.id, routine_name(rq.id), static_cast<int>(kind));
  n = r.simple(MIG_BAD_ID);
  (void)c;
  (void)KERN_NOT_SUPPORTED;
  return 0;
}

void before_fork() { g_cpuidle_mu.lock(); }

void after_fork(bool child) {
  if (child) {
    g_cpuidle_track.clear();
    // The parent may have forked while a thread held the memory-sample cache lock, and only the
    // child's thread survived the fork: without this the child would never take it again.
    reset_task_mem_cache();
  }
  g_cpuidle_mu.unlock();
}

}  // namespace idroid::mig
