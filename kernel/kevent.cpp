// SPDX-License-Identifier: GPL-3.0-or-later

#include "kevent.h"
#include "leases.h"
#include "bpf.h"

#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK 18
#endif

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <climits>
#include <cstring>
#include <ctime>
#include <limits>
#include <vector>

#include "commpage.h"
#include "darwin.h"
#include "ipc.h"
#include "lock.h"
#include "log.h"
#include "proc.h"
#include "shm.h"
#include "signals.h"
#include "threads.h"
#include "vm.h"

namespace idroid::kevent {
namespace {

namespace d = idroid::darwin;

enum : int16_t {
  EVFILT_READ = -1, EVFILT_WRITE = -2, EVFILT_AIO = -3, EVFILT_VNODE = -4, EVFILT_PROC = -5, EVFILT_SIGNAL = -6,
  EVFILT_TIMER = -7, EVFILT_MACHPORT = -8, EVFILT_FS = -9, EVFILT_USER = -10, EVFILT_VM = -12,
  EVFILT_SOCK = -13, EVFILT_MEMORYSTATUS = -14, EVFILT_EXCEPT = -15, EVFILT_NW_CHANNEL = -16, EVFILT_WORKLOOP = -17,
};
enum : uint16_t {
  EV_ADD = 0x1, EV_DELETE = 0x2, EV_ENABLE = 0x4, EV_DISABLE = 0x8, EV_ONESHOT = 0x10,
  EV_CLEAR = 0x20, EV_RECEIPT = 0x40, EV_DISPATCH = 0x80, EV_UDATA_SPECIFIC = 0x100,
  EV_ERROR = 0x4000, EV_EOF = 0x8000,
};
enum : uint32_t {
  KEVENT_FLAG_IMMEDIATE = 0x1, KEVENT_FLAG_ERROR_EVENTS = 0x2, KEVENT_FLAG_STACK_DATA = 0x8,
  KEVENT_FLAG_WORKQ = 0x20, KEVENT_FLAG_WORKQ_MANAGER = 0x200, KEVENT_FLAG_WORKLOOP = 0x400,
};
constexpr uint32_t NOTE_TRIGGER = 0x01000000;
// EVFILT_READ, _EXCEPT: out-of-band data counts too (XNU bsd/sys/event.h)
constexpr uint32_t NOTE_OOB = 0x2;
// EVFILT_READ, _WRITE, _EXCEPT: data is the least to wake for (XNU bsd/sys/event.h)
constexpr uint32_t NOTE_LOWAT = 0x1;
// EVFILT_FS (XNU bsd/sys/mount.h)
constexpr uint32_t VQ_MOUNT = 0x8, VQ_UNMOUNT = 0x10;

// XNU's soexcept_filtops are EVFILT_READ's own functions, for sockets alone.
constexpr bool is_read(int16_t filter) { return filter == EVFILT_READ || filter == EVFILT_EXCEPT; }
constexpr bool is_io(int16_t filter) { return is_read(filter) || filter == EVFILT_WRITE; }

// EVFILT_VNODE (XNU bsd/sys/event.h)
constexpr uint32_t NOTE_DELETE = 0x1, NOTE_WRITE = 0x2, NOTE_EXTEND = 0x4, NOTE_ATTRIB = 0x8, NOTE_LINK = 0x10,
                   NOTE_RENAME = 0x20, NOTE_REVOKE = 0x40;
constexpr int32_t kManagerQos = 0x02000000;  // _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG
bool is_manager(int32_t qos) { return qos & kManagerQos; }
constexpr uint32_t MACH_RCV_MSG = 0x2;

// kevent_qos_s, the widest form; the narrow ones convert to it.
struct Kev {
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  int32_t qos;
  uint64_t udata;
  uint32_t fflags;
  uint32_t xflags;
  int64_t data;
  uint64_t ext[4];
};
static_assert(sizeof(Kev) == 72);

struct Knote {
  bool used;
  int kq;
  Kev kev;           // as registered (ident, filter, flags, fflags, data, udata, ext)
  bool enabled;
  bool active;       // condition holds / fired and not yet delivered
  bool in_active;    // linked into g_kqs[kq].active_head
  uint8_t mem_seen;  // EVFILT_MEMORYSTATUS: last pressure level seen (NOTE_* 0x1/0x2/0x4 fit a byte, in padding)
  uint16_t active_prev, active_next;  // 1-based circular active list (0 when unlinked)
  int64_t fired;     // timers: expirations; user: pending
  uint64_t deadline; // timers (mach absolute)
  uint64_t interval; // timers, in absolute ticks (0: one-shot)
  bool in_epoll;
  bool vnode;  // a file's: p_status is its inotify watch, p_execs its links, watch_key its size, interval its last lease event
  int edge_fd = -1;
  uint64_t watch_key;  // edge token or Mach port identity, depending on filter
  uint32_t sock_state;  // EVFILT_SOCK: last observed connection and half-close flags
  bool wl_woken;     // workloop sync waiter: SYNC_WAKE arrived
  proc::ExitWatch* exit_watch;
  uint32_t p_execs, p_forks;  // EVFILT_PROC: the target's counters when last seen; _FS: mounts, unmounts
  uint32_t p_pending;         // EVFILT_PROC, _VNODE, _FS, _MEMORYSTATUS: NOTE_* bits not yet delivered
  int32_t p_status;           // its exit status
  uint32_t sig_total;           // EVFILT_SIGNAL: its last delivered count of posted signals
  bool busy;                  // being produced (g_lock may be dropped meanwhile)
  bool dying;                 // being dropped (g_lock may be dropped meanwhile)
  bool defer_delete;          // a delete was answered EINPROGRESS (the owner acknowledges)
  bool pw_listed;             // on this process's EVFILT_PROC/SIGNAL list (see pw_add)
  uint32_t wait_token;        // a SYNC_WAIT knote: its waiter's token (0 once the slot is reused)
  uint32_t delivered;         // events handed out (diagnostics)
  uint32_t activations;       // activate() calls: tells one that came while g_lock was dropped
  uint16_t pw_prev, pw_next;  // 1-based links of that list (0 = none)
  uint64_t hook_cookie;       // unique ready-hook cookie identifying this knote generation
  uint16_t kq_prev, kq_next;  // 1-based intrusive doubly-linked list on owning Kq (0 = null)
  int16_t timer_pos = -1;     // index in g_timer_knotes (-1 = not listed)
};

struct Kq {
  bool used;
  bool workq;
  bool fd_watched;   // true once poll/select/nested kevent observed this kqueue's fd
  bool fd_signaled;  // true while eventfd holds a pending readability wakeup
  int fd;  // one live descriptor for poll/select; dup shares the same eventfd
  std::atomic<uint32_t> seq;
  std::atomic<uint32_t> waiters;
  uint32_t active_refs;  // active fd_closed()/kevent() calls holding this kq index
  uint16_t knote_head;   // 1-based head of knotes attached to this Kq (0 = empty)
  uint16_t active_head;  // 1-based head of circular active knote list (0 = empty)
  uint64_t wl_id;    // workloops: the dynamic kqueue id (libdispatch's wlh)
  bool servicing;    // a workloop thread owns it
  uint32_t servicer; // that thread's port
  bool requested;    // a thread has been asked for and has not collected yet
  int32_t wl_qos;
  uint32_t owner;    // NOTE_WL_DISCOVER_OWNER: the thread holding the queue (no servicer
                     // is started for the thread request while another thread owns it)
  bool held;         // made by kqueue_workloop_ctl and not destroyed yet
  uint8_t kev_state;  // KQ_KEV32, KQ_KEV64 or KQ_KEV_QOS: the form its first kevent call used
};

constexpr int kMaxKnotes = 16384;
constexpr int kWlHash = 8192;  // power of 2, >= 2 * kMaxKqs
constexpr uint32_t NOTE_WL_THREAD_REQUEST = 0x1, NOTE_WL_SYNC_WAIT = 0x4, NOTE_WL_SYNC_WAKE = 0x8,
                   NOTE_WL_END_OWNERSHIP = 0x20, NOTE_WL_DISCOVER_OWNER = 0x80,
                   NOTE_WL_IGNORE_ESTALE = 0x100, NOTE_WL_DISCOVER_INTERMEDIATE = 0x200;

// A sparse set of unconnected streams. A dup shares the socket's serial even
// after the original descriptor is closed, including above kSockBits.
struct WaitingSocket { int fd; uint64_t serial; };

// Large per-process tables kept on a MADV_WIPEONFORK anonymous mapping rather than .bss:
// fork() neither write-protects the parent's pages (no COW TLB shootdowns in launchd) nor
// copies their PTEs to the child, and reset_after_fork() skips zeroing them on fork().
// Unused slots remain zero-filled (used == false); free_knote() callers value-initialize each
// allocated Knote (`g_knotes[i] = {}`) so edge_fd = -1 and timer_pos = -1.
struct Tables {
  std::atomic<uint32_t> wl_seq[kMaxKnotes];
  uint32_t wl_waiters[kMaxKnotes];
  Knote knotes[kMaxKnotes];
  Kq kqs[kMaxKqs];
  int32_t wl_hash[kWlHash];
  WaitingSocket waiting[kMaxKnotes];
  int16_t timer_knotes[kMaxKnotes];
};

bool g_tables_wipe_on_fork = false;
pid_t g_tables_pid = 0;

Tables* alloc_tables() {
  const size_t bytes = (sizeof(Tables) + 4095u) & ~size_t{4095};
  void* p = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) abort();
  g_tables_wipe_on_fork = (madvise(p, bytes, MADV_WIPEONFORK) == 0);
  g_tables_pid = getpid();
  return static_cast<Tables*>(p);
}

Tables* const g_t = alloc_tables();
// Per-knote sync-wait futexes so NOTE_WL_SYNC_WAKE wakes only its own waiter instead of
// thundering-herding every thread sleeping on any workloop in the process.
auto& g_wl_seq = g_t->wl_seq;
auto& g_wl_waiters = g_t->wl_waiters;
auto& g_knotes = g_t->knotes;
std::vector<int> g_replacing;  // one entry per concurrent dup2/dup3, under g_lock
// Fork-safe tracking of live edge_fd duplicates owned by knotes (closed in reset_after_fork).
// Protected by leaf lock g_edge_lock (ordered inside g_lock and acquired across fork_guest())
// so a concurrent fork() never observes an untracked duplicate or half-mutated container.
Lock g_edge_lock;
int g_edge_fds[kMaxKnotes];
int g_edge_fd_count = 0;

void track_edge_fd_locked(int fd) {
  if (g_edge_fd_count < kMaxKnotes) g_edge_fds[g_edge_fd_count++] = fd;
}

void untrack_edge_fd_locked(int fd) {
  for (int i = 0; i < g_edge_fd_count; ++i) {
    if (g_edge_fds[i] == fd) {
      g_edge_fds[i] = g_edge_fds[--g_edge_fd_count];
      return;
    }
  }
}
// One past the highest knote slot this process has used (slots are handed out lowest
// first, so the used ones sit at the bottom): what a scan of the table has to cover. The
// table is megabytes; a process has tens to hundreds of knotes.
int g_knote_end;
int g_free_knote_hint;
// This process's EVFILT_PROC and EVFILT_SIGNAL knotes, in registration order (1-based
// indices through Knote::pw_prev/pw_next, 0 = none), and how many are EVFILT_SIGNAL (g_lock
// held). The process watcher walks only these on a process event, not every slot up to
// g_knote_end, and reads nothing without them.
uint16_t g_pw_head, g_pw_tail;
int g_pw_signals;
auto& g_kqs = g_t->kqs;
int g_kq_end;
// Open-addressed map from workloop id (wl_id != 0) to kq index + 1 (0 = empty, -1 = tombstone).
auto& g_wl_hash = g_t->wl_hash;
int g_wl_tombstones;
Lock g_lock;
int g_workq_kq = -1;

// Collects futex wakes under g_lock and flushes them after g_lock is released so woken
// threads don't immediately contend on g_lock.
struct KevWakeBatch {
  static constexpr int kMax = 32;
  struct Item { std::atomic<uint32_t>* addr; bool all; };
  Item items[kMax];
  int n = 0;
  void push(std::atomic<uint32_t>* w, bool all) {
    for (int i = 0; i < n; ++i) {
      if (items[i].addr == w) {
        if (all) items[i].all = true;
        return;
      }
    }
    if (n < kMax) items[n++] = {w, all};
    else futex_call(w, FUTEX_WAKE_PRIVATE, all ? INT_MAX : 1);
  }
  void flush() {
    for (int i = 0; i < n; ++i)
      futex_call(items[i].addr, FUTEX_WAKE_PRIVATE, items[i].all ? INT_MAX : 1);
    n = 0;
  }
};
thread_local KevWakeBatch* g_kev_wakes = nullptr;

inline void queue_wake(std::atomic<uint32_t>* w, bool all) {
  if (g_kev_wakes) g_kev_wakes->push(w, all);
  else futex_call(w, FUTEX_WAKE_PRIVATE, all ? INT_MAX : 1);
}

inline void temp_unlock() {
  KevWakeBatch* b = g_kev_wakes;
  g_lock.unlock();
  if (b && b->n > 0) b->flush();
}

struct KevHold {
  KevWakeBatch batch;
  KevWakeBatch* prev;
  KevHold() : prev(g_kev_wakes) {
    g_lock.lock();
    g_kev_wakes = &batch;
  }
  ~KevHold() {
    g_kev_wakes = prev;
    g_lock.unlock();
    batch.flush();
  }
  KevHold(const KevHold&) = delete;
  KevHold& operator=(const KevHold&) = delete;
};

inline uint32_t wl_slot_hash(uint64_t id) {
  id ^= id >> 30;
  id *= 0xbf58476d1ce4e5b9ull;
  id ^= id >> 27;
  return static_cast<uint32_t>(id) & (kWlHash - 1);
}

void wl_hash_rebuild() {
  for (auto& v : g_wl_hash)
    if (v) v = 0;
  g_wl_tombstones = 0;
  for (int i = 0; i < g_kq_end; ++i) {
    if (!g_kqs[i].used || !g_kqs[i].wl_id) continue;
    uint32_t h = wl_slot_hash(g_kqs[i].wl_id);
    while (g_wl_hash[h] > 0) h = (h + 1) & (kWlHash - 1);
    g_wl_hash[h] = i + 1;
  }
}

int wl_hash_find(uint64_t id) {
  if (!id) return -1;
  uint32_t h = wl_slot_hash(id);
  for (int probe = 0; probe < kWlHash; ++probe) {
    int32_t v = g_wl_hash[h];
    if (v == 0) return -1;
    if (v > 0 && g_kqs[v - 1].used && g_kqs[v - 1].wl_id == id) return v - 1;
    h = (h + 1) & (kWlHash - 1);
  }
  return -1;
}

void wl_hash_insert(uint64_t id, int kq) {
  if (!id) return;
  if (g_wl_tombstones > kWlHash / 4) wl_hash_rebuild();
  uint32_t h = wl_slot_hash(id);
  int first_tomb = -1;
  for (int probe = 0; probe < kWlHash; ++probe) {
    int32_t v = g_wl_hash[h];
    if (v == 0) {
      if (first_tomb >= 0) { g_wl_hash[first_tomb] = kq + 1; --g_wl_tombstones; }
      else g_wl_hash[h] = kq + 1;
      return;
    }
    if (v < 0 && first_tomb < 0) first_tomb = static_cast<int>(h);
    h = (h + 1) & (kWlHash - 1);
  }
  wl_hash_rebuild();
}

int g_epoll = -1;
constexpr int kSockBits = 65536;
uint64_t g_sock_connecting[kSockBits / 64];
uint64_t g_fd_in_epoll[kSockBits / 64];        // non-edge fds currently registered in g_epoll (g_lock)
uint64_t g_fd_disarmed_epoll[kSockBits / 64];  // subset currently disarmed by EPOLLONESHOT (g_lock)
auto& g_waiting = g_t->waiting;
int g_nwaiting;
uint64_t g_next_socket;
auto& g_timer_knotes = g_t->timer_knotes;
int g_ntimer_knotes = 0;
uint64_t g_timer_next_deadline = UINT64_MAX;
uint64_t g_timer_wake_mono_ns = UINT64_MAX;
std::atomic<uint64_t> g_ever_tracked_fd[kSockBits / 64];
std::atomic<uint64_t> g_kq_fd_bits[kSockBits / 64];  // live plain kqueue fds (including dups)
std::atomic<int> g_kq_high_fds{0};
std::atomic<int> g_nwaiting_atomic{0};
std::atomic<uint32_t> g_timer_seq{0};
bool g_epoll_started, g_timer_started, g_proc_started;  // the helper threads that run (g_lock)
bool g_threads_started = false;                         // all of them
bool g_wl_watch_armed = false;  // guarded by g_lock: run wl_watchdog() while workloops are active

inline void mark_tracked_fd(int fd) {
  if (fd >= 0 && fd < kSockBits)
    g_ever_tracked_fd[fd >> 6].fetch_or(1ull << (fd & 63), std::memory_order_seq_cst);
}

inline bool ever_tracked_fd(int fd) {
  return fd >= 0 && fd < kSockBits &&
         (g_ever_tracked_fd[fd >> 6].load(std::memory_order_acquire) & (1ull << (fd & 63)));
}

inline bool fd_in_epoll(int fd) {
  return fd >= 0 && fd < kSockBits && (g_fd_in_epoll[fd >> 6] & (1ull << (fd & 63)));
}

inline void set_fd_in_epoll(int fd, bool on) {
  if (fd < 0 || fd >= kSockBits) return;
  uint64_t bit = 1ull << (fd & 63);
  if (on) g_fd_in_epoll[fd >> 6] |= bit;
  else g_fd_in_epoll[fd >> 6] &= ~bit;
}

inline bool fd_disarmed_epoll(int fd) {
  return fd >= 0 && fd < kSockBits && (g_fd_disarmed_epoll[fd >> 6] & (1ull << (fd & 63)));
}

inline void set_fd_disarmed_epoll(int fd, bool on) {
  if (fd < 0 || fd >= kSockBits) return;
  uint64_t bit = 1ull << (fd & 63);
  if (on) g_fd_disarmed_epoll[fd >> 6] |= bit;
  else g_fd_disarmed_epoll[fd >> 6] &= ~bit;
}

inline void mark_kq_fd(int fd) {
  if (fd >= 0 && fd < kSockBits)
    g_kq_fd_bits[fd >> 6].fetch_or(1ull << (fd & 63), std::memory_order_release);
  else if (fd >= kSockBits)
    g_kq_high_fds.fetch_add(1, std::memory_order_release);
}

inline void unmark_kq_fd(int fd) {
  if (fd >= 0 && fd < kSockBits)
    g_kq_fd_bits[fd >> 6].fetch_and(~(1ull << (fd & 63)), std::memory_order_release);
  else if (fd >= kSockBits)
    g_kq_high_fds.fetch_sub(1, std::memory_order_release);
}

inline bool maybe_kq_fd(int fd) {
  if (fd < 0) return false;
  if (fd < kSockBits)
    return (g_kq_fd_bits[fd >> 6].load(std::memory_order_acquire) & (1ull << (fd & 63))) != 0;
  return g_kq_high_fds.load(std::memory_order_acquire) > 0;
}

void watch_kq_fd_locked(int queue) {
  Kq& q = g_kqs[queue];
  if (q.fd_watched) return;
  q.fd_watched = true;
  if (q.fd >= 0 && q.active_head && !q.fd_signaled) {
    while (eventfd_write(q.fd, 1) < 0 && errno == EINTR) {}
    q.fd_signaled = true;
  }
}

uint64_t mono_now_ns() {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull + static_cast<uint64_t>(ts.tv_nsec);
}

uint64_t abs_to_ns(uint64_t ticks) {
  return commpage::ticks_to_ns_saturating(ticks);
}

uint64_t saturating_add(uint64_t a, uint64_t b) {
  return b > UINT64_MAX - a ? UINT64_MAX : a + b;
}

uint64_t mul_saturating(uint64_t a, uint64_t b) {
  return b && a > UINT64_MAX / b ? UINT64_MAX : a * b;
}

inline void sync_waiting_count() {
  g_nwaiting_atomic.store(g_nwaiting, std::memory_order_release);
}

void timer_list_add(int i) {
  Knote& k = g_knotes[i];
  if (k.timer_pos >= 0 || g_ntimer_knotes >= kMaxKnotes) return;
  k.timer_pos = static_cast<int16_t>(g_ntimer_knotes);
  g_timer_knotes[g_ntimer_knotes++] = static_cast<int16_t>(i);
}

void timer_list_remove(int i) {
  Knote& k = g_knotes[i];
  int pos = k.timer_pos;
  if (pos < 0) return;
  int last = --g_ntimer_knotes;
  if (pos != last) {
    int moved = g_timer_knotes[last];
    g_timer_knotes[pos] = static_cast<int16_t>(moved);
    g_knotes[moved].timer_pos = static_cast<int16_t>(pos);
  }
  k.timer_pos = -1;
}

uint64_t ns_to_abs(uint64_t ns) {
  const __uint128_t ticks =
      (static_cast<__uint128_t>(ns) * commpage::kTimebaseDenom) / commpage::kTimebaseNumer;
  return ticks > UINT64_MAX ? UINT64_MAX : static_cast<uint64_t>(ticks);
}

// Pins a queue slot while g_lock may be dropped so reclaim_workloops() /
// reclaim_closed_kqs() cannot recycle the slot mid-operation.
struct KqPin {
  int kq;
  explicit KqPin(int q) : kq(q) {
    if (kq >= 0) ++g_kqs[kq].active_refs;
  }
  ~KqPin() {
    if (kq >= 0) --g_kqs[kq].active_refs;
  }
  KqPin(const KqPin&) = delete;
  KqPin& operator=(const KqPin&) = delete;
};

void signal_kq(int kq);
void kick_timers();
int kq_from_fd(int fd);

inline void arm_wl_watchdog() {
  if (!g_wl_watch_armed) {
    g_wl_watch_armed = true;
    kick_timers();
  }
}

// Intrusive circular doubly-linked active list per Kq: contains all and only
// knotes with used && !dying && enabled && active, kept in sync under g_lock.
// Appends at the tail (before active_head) so newly active and re-enabled
// knotes queue behind existing pending work.
void active_list_add(int i) {
  Knote& k = g_knotes[i];
  if (k.in_active) return;
  uint16_t id = static_cast<uint16_t>(i + 1);
  uint16_t head = g_kqs[k.kq].active_head;
  if (!head) {
    k.active_prev = id;
    k.active_next = id;
    g_kqs[k.kq].active_head = id;
    // poll/select see the nonblocking eventfd. Only maintain its counter once
    // poll/select or a nested kqueue has actually observed this kqueue's fd.
    Kq& q = g_kqs[k.kq];
    if (q.fd >= 0 && q.fd_watched && !q.fd_signaled) {
      while (eventfd_write(q.fd, 1) < 0 && errno == EINTR) {}
      q.fd_signaled = true;
    }
  } else {
    uint16_t tail = g_knotes[head - 1].active_prev;
    k.active_prev = tail;
    k.active_next = head;
    g_knotes[tail - 1].active_next = id;
    g_knotes[head - 1].active_prev = id;
  }
  k.in_active = true;
}

void active_list_remove(int i) {
  Knote& k = g_knotes[i];
  if (!k.in_active) return;
  uint16_t id = static_cast<uint16_t>(i + 1);
  uint16_t prev = k.active_prev, next = k.active_next;
  if (next == id) {
    g_kqs[k.kq].active_head = 0;
    // The last removal and first insertion are serialized by g_lock, so
    // clearing readiness cannot eat a concurrent activation.
    Kq& q = g_kqs[k.kq];
    if (q.fd >= 0 && q.fd_signaled) {
      eventfd_t value;
      while (eventfd_read(q.fd, &value) < 0 && errno == EINTR) {}
      q.fd_signaled = false;
    }
  } else {
    g_knotes[prev - 1].active_next = next;
    g_knotes[next - 1].active_prev = prev;
    if (g_kqs[k.kq].active_head == id) g_kqs[k.kq].active_head = next;
  }
  k.active_prev = 0;
  k.active_next = 0;
  k.in_active = false;
}

inline void sync_active(int i) {
  Knote& k = g_knotes[i];
  if (k.used && !k.dying && k.enabled && k.active) active_list_add(i);
  else active_list_remove(i);
}

// Called with g_lock held when a knote's condition becomes true.
void activate(int i) {
  Knote& k = g_knotes[i];
  if (!k.used || k.dying) return;
  k.active = true;
  k.activations++;
  if (!k.enabled) return;
  active_list_add(i);
  Kq& q = g_kqs[k.kq];
  if (q.wl_id) {
    arm_wl_watchdog();
    if (!q.servicing && !q.requested && !q.owner) {
      q.requested = true;
      threads::workloop_request(q.wl_id, q.wl_qos);
    }
  } else if (q.workq) {
    // An in-flight Mach lookup owns this knote. The collector checks for
    // remaining work after clearing busy, including this activation.
    if (!k.busy) threads::kevent_request(is_manager(k.kev.qos));
  } else {
    signal_kq(k.kq);
  }
}

void signal_kq(int kq) {
  Kq& q = g_kqs[kq];
  if (q.workq) return;  // activate() asks for the right kind of workqueue thread
  q.seq.fetch_add(1, std::memory_order_release);
  if (q.waiters.load(std::memory_order_relaxed) > 0) queue_wake(&q.seq, true);
}

uint32_t g_hook_gen = 0;

uint64_t make_hook_cookie(int i) {
  uint32_t gen = ++g_hook_gen ? g_hook_gen : ++g_hook_gen;
  return (static_cast<uint64_t>(gen) << 32) | static_cast<uint32_t>(i);
}

void port_ready_locked(uint64_t cookie) {
  int i = static_cast<int>(cookie & 0xffffffffu);
  if (i < 0 || i >= kMaxKnotes) return;
  Knote& k = g_knotes[i];
  if (!k.used || k.dying || k.hook_cookie != cookie) return;
  if (log_on(Log::kTrap)) {
    Kq& q = g_kqs[k.kq];
    logf("  port ready: knote %d used %d ident %#llx filter %d enabled %d flags %#x kq %d wl %#llx servicing %d (port %#x) requested %d owner %#x",
         i, k.used, (unsigned long long)k.kev.ident, k.kev.filter, k.enabled, k.kev.flags, k.kq,
         (unsigned long long)q.wl_id, q.servicing, q.servicer, q.requested, q.owner);
  }
  activate(i);
}

void port_ready(uint64_t cookie) {
  // From the IPC watcher thread: do not call back into the IPC layer here.
  KevHold h;
  port_ready_locked(cookie);
}

void ports_ready(const uint64_t* cookies, int n) {
  // From the IPC watcher thread: do not call back into the IPC layer here.
  KevHold h;
  for (int idx = 0; idx < n; ++idx) port_ready_locked(cookies[idx]);
}

void set_sock_connecting(int fd, bool v) {
  if (fd < 0 || fd >= kSockBits) return;
  uint64_t bit = 1ull << (fd & 63);
  if (v) g_sock_connecting[fd >> 6] |= bit;
  else g_sock_connecting[fd >> 6] &= ~bit;
}

uint64_t waiting_socket(int fd) {
  for (int i = 0; i < g_nwaiting; ++i)
    if (g_waiting[i].fd == fd) return g_waiting[i].serial;
  return 0;
}

void forget_socket(int fd) {
  for (int i = 0; i < g_nwaiting; ++i) {
    if (g_waiting[i].fd != fd) continue;
    g_waiting[i] = g_waiting[--g_nwaiting];
    sync_waiting_count();
    return;
  }
}

bool connect_started(int fd) {
  return fd >= 0 && fd < kSockBits && (g_sock_connecting[fd >> 6] & (1ull << (fd & 63)));
}

bool is_sock_connecting(int fd) {
  if (fd < 0) return false;
  if (connect_started(fd)) return true;
  // An accepted or inherited socket can already be connected without a local connect.
  if (waiting_socket(fd)) return false;
  // A TCP socket duplicated or inherited while in non-blocking connect() is in
  // TCP_SYN_SENT, where getpeername() still returns ENOTCONN. Query TCP_INFO directly
  // so EVFILT_SOCK arms on it too, while keeping closed and listening TCP sockets quiet.
  struct tcp_info ti{};
  socklen_t tilen = sizeof ti;
  if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &tilen) == 0 && tilen >= 1) {
    if (ti.tcpi_state != TCP_CLOSE && ti.tcpi_state != TCP_LISTEN) {
      mark_tracked_fd(fd);
      set_sock_connecting(fd, true);
      return true;
    }
    return false;
  }
  sockaddr_storage ss{};
  socklen_t len = sizeof ss;
  return getpeername(fd, reinterpret_cast<sockaddr*>(&ss), &len) == 0;
}

// XNU bsd/sys/event_private.h, EVFILT_SOCK. A peer FIN closes only the read side.
constexpr uint32_t kReadClosed = 0x2, kWriteClosed = 0x4, kConnected = 0x800, kDisconnected = 0x1000;

// Once an accepted socket has reported a connection, getpeername can already
// fail on reset. Re-arm to collect the terminal event even in that case.
bool sock_can_arm(const Knote& k) {
  return (k.sock_state & kConnected) || is_sock_connecting(static_cast<int>(k.kev.ident));
}

uint32_t epoll_events(const Knote& k) {
  if (k.vnode) return 0;  // epoll takes no files
  if (is_read(k.kev.filter)) return EPOLLIN | EPOLLRDHUP | ((k.kev.fflags & NOTE_OOB) ? EPOLLPRI : 0);
  if (k.kev.filter == EVFILT_WRITE) return EPOLLOUT;
  if (k.kev.filter == EVFILT_SOCK) {
    if (k.sock_state & kDisconnected) return 0;
    uint32_t events = (k.sock_state & kConnected) ? 0u : static_cast<uint32_t>(EPOLLOUT);
    if (k.kev.fflags & ~k.sock_state & kReadClosed) events |= EPOLLRDHUP;
    if (events) return events;
    // RDHUP stays set after FIN. Still watch for a full close without spinning.
    return (k.kev.fflags & (kDisconnected | kWriteClosed)) ? static_cast<uint32_t>(EPOLLHUP) : 0u;
  }
  return 0;
}

void set_epoll_events(int fd, uint32_t events) {
  if (!events) {
    if (fd < 0 || fd >= kSockBits || fd_in_epoll(fd)) {
      epoll_ctl(g_epoll, EPOLL_CTL_DEL, fd, nullptr);
      set_fd_in_epoll(fd, false);
      set_fd_disarmed_epoll(fd, false);
    }
    return;
  }
  epoll_event ev{};
  ev.data.fd = fd;
  ev.events = events | EPOLLONESHOT;
  set_fd_disarmed_epoll(fd, false);
  if (fd_in_epoll(fd)) {
    if (epoll_ctl(g_epoll, EPOLL_CTL_MOD, fd, &ev) == 0) return;
    if (epoll_ctl(g_epoll, EPOLL_CTL_ADD, fd, &ev) == 0) return;
    set_fd_in_epoll(fd, false);
  } else {
    if (epoll_ctl(g_epoll, EPOLL_CTL_ADD, fd, &ev) == 0 ||
        (errno == EEXIST && epoll_ctl(g_epoll, EPOLL_CTL_MOD, fd, &ev) == 0)) {
      set_fd_in_epoll(fd, true);
    }
  }
}

// epoll has one registration per fd. Network.framework watches the same socket
// for incoming data and completion of a nonblocking connect at the same time.
void update_epoll(int fd) {
  if (g_epoll < 0) return;
  uint32_t events = 0;
  for (int i = 0; i < g_knote_end; ++i) {
    auto& k = g_knotes[i];
    if (!k.used || k.dying || !k.in_epoll || k.kev.ident != uint64_t(fd)) continue;
    events |= epoll_events(k);
  }
  set_epoll_events(fd, events);
}

// A stream socket's read and write filters stay quiet until the connect, connectx or listen
// that releases its waiting entry, so Linux's hangup on a socket with no peer never reaches
// the guest (epoll_arm). Deciding that from the entry alone left a socket that arrives
// already connected -- sent over SCM_RIGHTS, or connected through a descriptor another
// process holds -- waiting for a call that never comes here, and the guest waited with it.
// Ask the socket instead: while the entry is there, defer only while the socket is not
// listening and has no peer.
//
// Only a stream socket has a connect or a listen to read that way. The PF_SYSTEM control
// socket is a datagram pair whose host ends are connected from the moment they exist
// (bsd_net), waiting for the guest's connect; taking its peer for the guest's would arm
// EVFILT_WRITE early, and an EV_CLEAR consumer would miss the edge the connect makes.
bool still_waiting_for_connect(int fd) {
  if (!waiting_socket(fd)) return false;
  int type = 0;
  socklen_t type_len = sizeof type;
  getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_len);
  if (type != SOCK_STREAM) return true;
  int listening = 0;
  socklen_t listening_len = sizeof listening;
  getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &listening_len);
  if (listening) return false;
  sockaddr_storage peer{};
  socklen_t peer_len = sizeof peer;
  return getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &peer_len) != 0;
}

// EPOLL_CTL_MOD polls again, so sharing the one-shot registration with
// EV_CLEAR would replay writable events every time the read side is armed.
bool persistent_edge(uint16_t flags) {
  return (flags & (EV_CLEAR | EV_ONESHOT | EV_DISPATCH)) == EV_CLEAR;
}

// The bytes a read or write note waits for: 1 or less is any (libdispatch asks for 1 always).
int64_t low_water(const Kev& c) { return (c.fflags & NOTE_LOWAT) && c.data > 1 ? c.data : 1; }

// A read note below its mark is on a descriptor that stays readable, so it takes a private
// duplicate that tells of each arrival, whatever its flags. Only pipes and sockets look at the mark
// (XNU sys_pipe.c, uipc_socket.c; tty.c does not).
bool wants_arrivals(const Kev& c, mode_t mode) {
  return is_read(c.filter) && low_water(c) > 1 && (S_ISSOCK(mode) || S_ISFIFO(mode));
}

constexpr int kEdgeFdMin = 900;
uint64_t edge_generation;
int arm_edge(int i, int fd, int op) {
  Knote& k = g_knotes[i];
  epoll_event ev{};
  ev.events = epoll_events(k) | EPOLLET;
  ev.data.u64 = (1ull << 63) | (++edge_generation << 16) | i;
  if (epoll_ctl(g_epoll, op, fd, &ev) < 0) return d::err(errno);
  k.edge_fd = fd;
  k.watch_key = ev.data.u64;
  return 0;
}

int register_edge(int i, int fd) {
  Knote& k = g_knotes[i];
  mark_tracked_fd(fd);
  mark_tracked_fd(static_cast<int>(k.kev.ident));
  // Reserve the private duplicate at EV_ADD, so any allocation error reaches
  // the caller. Defer EPOLL_CTL_ADD itself until connect or listen.
  if (still_waiting_for_connect(static_cast<int>(k.kev.ident))) {
    k.edge_fd = fd;
    k.watch_key = 0;
    return 0;
  }
  // A connect or listen for this socket arms the same knote through arm_waiting(), and a
  // second EPOLL_CTL_ADD on that descriptor fails with EEXIST.
  if (k.watch_key && k.edge_fd == fd) return 0;
  return arm_edge(i, fd, EPOLL_CTL_ADD);
}

int watch_edge(int i, int replace_fd = -1) {
  Hold eh(g_edge_lock);
  int fd = fcntl(static_cast<int>(g_knotes[i].kev.ident), F_DUPFD_CLOEXEC, kEdgeFdMin);
  if (fd < 0) return d::err(errno);
  int err = register_edge(i, fd);
  if (err) {
    close(fd);
    return err;
  }
  track_edge_fd_locked(fd);
  if (replace_fd >= 0) {
    epoll_ctl(g_epoll, EPOLL_CTL_DEL, replace_fd, nullptr);
    untrack_edge_fd_locked(replace_fd);
  }
  return 0;
}

void unwatch_edge(Knote& k) {
  Hold eh(g_edge_lock);
  const int fd = k.edge_fd;
  epoll_ctl(g_epoll, EPOLL_CTL_DEL, fd, nullptr);
  close(fd);
  untrack_edge_fd_locked(fd);
  k.edge_fd = -1;
  k.watch_key = 0;
}

// Whether epoll's `events` say that the knote's file is at its end. An error alone is one for a
// pipe without a reader, not for a datagram socket: a port found closed is only a pending error
// there (XNU's filt_soread_common, "temporary udp error"). The socket stays connected, and the
// next datagram arrives as ever.
bool at_end(const Knote& k, uint32_t events) {
  if (events & (k.kev.filter == EVFILT_WRITE ? EPOLLHUP : EPOLLHUP | EPOLLRDHUP)) return true;
  if (!(events & EPOLLERR)) return false;
  int type = 0;
  socklen_t len = sizeof type;
  return getsockopt(static_cast<int>(k.kev.ident), SOL_SOCKET, SO_TYPE, &type, &len) != 0 ||
         type == SOCK_STREAM || type == SOCK_SEQPACKET;
}

// Ordinary registration data is a nonnegative fd. Edge registrations set bit 63.
constexpr uint64_t kNetworkEvent = 1ull << 62, kVnodeEvent = 1ull << 61;

// Files. XNU's file calls post what they did to the notes on the vnode (post_event_if_success).
// Here inotify tells it, for every process: ikernel keeps modes, owners, flags and extended
// attributes on the host file, so they show there too. One instance a process, made for its
// first note, as Android allows each user 128.
// shortcut: a file replaced by a rename reports NOTE_LINK beside NOTE_DELETE, a truncation
// NOTE_WRITE beside NOTE_ATTRIB, a write through mmap nothing, and changes merged before they are
// read count once; post from the file calls through shared memory if a program minds.
int g_vnode_fd = -1;
std::atomic<int> g_vnode_notes{0};

// Whether fd is a vnode's: a pipe, a socket and an eventfd have no path.
bool is_vnode(int fd) {
  char name[32], first;
  snprintf(name, sizeof name, "/proc/self/fd/%d", fd);
  return readlink(name, &first, 1) == 1 && first == '/';
}

// XNU vnode_readable_data_count: how far the descriptor is from the end of its file.
int64_t file_left(int fd) {
  struct stat st;
  const off_t at = lseek(fd, 0, SEEK_CUR);
  return at < 0 || fstat(fd, &st) ? 0 : st.st_size - at;
}

// XNU filt_vnode_common. Called with g_lock held.
void vnode_post(int i, uint32_t hint) {
  Knote& k = g_knotes[i];
  if (k.kev.filter == EVFILT_VNODE) {
    if (k.kev.fflags & hint) k.p_pending |= hint;  // all of the hint, not only what was asked for
    if (k.p_pending) activate(i);
  } else if (k.kev.filter == EVFILT_WRITE || file_left(static_cast<int>(k.kev.ident))) {
    activate(i);
  }
}

// `mask` happened to note i's file, or, `named`, to an entry of its directory.
void vnode_changed(int i, uint32_t mask, bool named) {
  Knote& k = g_knotes[i];
  struct stat st;
  if (fstat(static_cast<int>(k.kev.ident), &st)) return;
  if (const uint32_t hint = leases::events(st, &k.interval)) vnode_post(i, hint);
  if (!(mask &= ~static_cast<uint32_t>(IN_CLOSE))) return;
  const uint32_t links = static_cast<uint32_t>(st.st_nlink), had = k.p_execs;
  const uint64_t size = static_cast<uint64_t>(st.st_size), was = k.watch_key;
  k.p_execs = links;
  k.watch_key = size;
  if (named) {
    if (!(mask & (IN_CREATE | IN_DELETE | IN_MOVE))) return;
    // A directory made or removed changes this one's links; one moved only between parents.
    const bool linked = (mask & IN_ISDIR) && (links != had || (mask & (IN_CREATE | IN_DELETE)));
    vnode_post(i, NOTE_WRITE | (linked ? NOTE_LINK : 0));
    return;
  }
  if (mask & IN_MODIFY) {
    if (size > was) vnode_post(i, NOTE_EXTEND);
    if (size < was) vnode_post(i, NOTE_ATTRIB);
    vnode_post(i, NOTE_WRITE);
  }
  if (mask & IN_ATTRIB) vnode_post(i, links < had ? NOTE_DELETE | NOTE_LINK : links > had ? NOTE_LINK : NOTE_ATTRIB);
  if (mask & IN_MOVE_SELF) vnode_post(i, NOTE_RENAME);
}

// Takes in what inotify has, which is everything done before this call. g_lock held.
void vnode_drain() {
  if (g_vnode_fd < 0) return;
  alignas(inotify_event) char buf[4096];
  ssize_t n;
  while ((n = read(g_vnode_fd, buf, sizeof buf)) > 0)
    for (ssize_t at = 0; at < n;) {
      const auto* e = reinterpret_cast<const inotify_event*>(buf + at);
      at += static_cast<ssize_t>(sizeof *e + e->len);
      const bool lost = e->mask & IN_Q_OVERFLOW;  // events dropped: anything may have changed
      for (int i = 0; i < g_knote_end; ++i) {
        const Knote& k = g_knotes[i];
        if (k.used && !k.dying && k.vnode && (lost || k.p_status == e->wd))
          vnode_changed(i, lost ? IN_MODIFY | IN_ATTRIB : e->mask, e->len > 0);
      }
    }
}

// Gives the inotify instance `from` a number of ikernel's own, which g_vnode_fd is from now on.
void place_vnode_fd(int from) {
  epoll_ctl(g_epoll, EPOLL_CTL_DEL, from, nullptr);
  g_vnode_fd = fcntl(from, F_DUPFD_CLOEXEC, kEdgeFdMin);
  epoll_event ev{};
  ev.events = EPOLLIN;
  ev.data.u64 = kVnodeEvent;
  if (g_vnode_fd >= 0) epoll_ctl(g_epoll, EPOLL_CTL_ADD, g_vnode_fd, &ev);
}

// Starts note i's watch of its file, whose state is st.
void vnode_watch(int i, const struct stat& st) {
  Knote& k = g_knotes[i];
  const int fd = static_cast<int>(k.kev.ident);
  if (g_vnode_fd < 0) {
    if (const int in = inotify_init1(IN_NONBLOCK | IN_CLOEXEC); in >= 0) {
      place_vnode_fd(in);
      close(in);
    }
  }
  vnode_drain();  // what came before is not this note's
  k.vnode = true;
  k.p_execs = static_cast<uint32_t>(st.st_nlink);
  k.watch_key = static_cast<uint64_t>(st.st_size);
  leases::events(st, &k.interval);
  g_vnode_notes.fetch_add(1, std::memory_order_relaxed);
  char name[32];
  snprintf(name, sizeof name, "/proc/self/fd/%d", fd);
  // A lease's end is told with a close (leases.cpp). Added to the mask of the file's other notes.
  const uint32_t lease = k.kev.filter == EVFILT_VNODE && (k.kev.fflags & (leases::kDowngrade | leases::kRelease));
  const int wd = inotify_add_watch(g_vnode_fd, name, IN_MASK_ADD | (lease ? IN_CLOSE : 0) | IN_ATTRIB | IN_MOVE_SELF |
                                   (S_ISDIR(st.st_mode) ? IN_CREATE | IN_DELETE | IN_MOVE : IN_MODIFY));
  if (wd < 0) ILOG(kMissing, "kevent: no watch of file %d: errno %d", fd, errno);
  else k.p_status = wd;
}

// Ends it. The notes on one file share a watch, which goes with the last.
void vnode_unwatch(int i) {
  Knote& k = g_knotes[i];
  k.vnode = false;
  g_vnode_notes.fetch_sub(1, std::memory_order_relaxed);
  if (!k.p_status) return;
  for (int j = 0; j < g_knote_end; ++j)
    if (g_knotes[j].used && g_knotes[j].vnode && g_knotes[j].p_status == k.p_status) return;
  inotify_rm_watch(g_vnode_fd, k.p_status);
}

// A pipe's buffer in XNU (sys_pipe.c choose_pipespace): 16 KB, and 64 KB once that is too small.
constexpr int kPipeSize = 16384;

// EVFILT_WRITE's data in XNU: the room left in the send buffer. Writers size their next
// write by it (CFNetwork's socket streams, libdispatch's write sources), and 0 reads as a
// full buffer although the descriptor is writable. Linux's SO_SNDBUF is twice what it
// queues (the rest is bookkeeping); SIOCOUTQ is what is queued and not yet acknowledged.
// One at least: epoll said there is room. Neither a socket nor a pipe: 0.
int send_space(int fd) {
  int buf = 0, queued = 0;
  socklen_t len = sizeof buf;
  if (getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, &len) == 0) {
    buf /= 2;
    if (ioctl(fd, TIOCOUTQ, &queued) != 0) queued = 0;
  } else {
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISFIFO(st.st_mode) || ioctl(fd, FIONREAD, &queued) != 0) return 0;
    buf = queued <= kPipeSize ? kPipeSize : 4 * kPipeSize;
  }
  return std::max(buf - queued, 1);
}

// The bytes a read of the socket gives where FIONREAD says 0: Linux's ends at the out-of-band mark
// even when the reader is there, and stays so after a recv(MSG_OOB). A pending error is the
// program's, and any recv would take it: not asked then, nor of a datagram socket.
int peek_size(int fd) {
  struct pollfd pf{fd, 0, 0};
  int type = 0;
  socklen_t len = sizeof type;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) != 0 || type != SOCK_STREAM || poll(&pf, 1, 0) != 0) return 0;
  const ssize_t n = recv(fd, nullptr, INT_MAX, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT);
  return n > 0 ? static_cast<int>(n) : 0;
}

// Whether a ready read or write note must still wait for its low water mark: filt_piperead_common,
// filt_pipewrite_common, filt_soread_common, filt_sowrite_common. An end of file, an error,
// out-of-band data and a connection to accept do not wait.
// shortcut: a datagram socket's reader is woken by any datagram, as Linux tells the size of the first
// alone; and a mark is held to a quarter of the host's receive buffer (half of XNU's, 8 KB for a
// local socket), as the host's own bookkeeping may fill the rest and stop the sender below the mark.
bool below_mark(const Knote& k) {
  int64_t mark = low_water(k.kev);
  if (mark <= 1 || k.vnode || !is_io(k.kev.filter)) return false;
  const int fd = static_cast<int>(k.kev.ident);
  const bool reading = is_read(k.kev.filter);
  struct pollfd pf{fd, static_cast<short>(reading ? (POLLIN | POLLRDHUP | ((k.kev.fflags & NOTE_OOB) ? POLLPRI : 0)) : POLLOUT), 0};
  if (poll(&pf, 1, 0) < 0 || (pf.revents & ~(POLLIN | POLLOUT))) return false;
  int type = 0, domain = 0, buf = 0, there = 0;
  socklen_t len = sizeof type;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) == 0) {
    if (reading && type != SOCK_STREAM) return false;
    len = sizeof domain;
    getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &len);
    len = sizeof buf;
    if (getsockopt(fd, SOL_SOCKET, reading ? SO_RCVBUF : SO_SNDBUF, &buf, &len) != 0) return false;
    mark = std::min<int64_t>(mark, reading ? buf / 4 : buf / 2);
    if (domain == AF_UNIX) mark = std::min<int64_t>(mark, 8192);  // net.local.stream.recvspace
  } else {
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISFIFO(st.st_mode)) return false;
    mark = std::min<int64_t>(mark, kPipeSize);
  }
  if (!reading) return !(pf.revents & POLLOUT) || send_space(fd) < mark;
  if (ioctl(fd, FIONREAD, &there) != 0) return false;  // a listening socket
  if (there == 0 && buf) there = peek_size(fd);
  return there < mark;
}

void start_timer(uint64_t deadline);

// Linux does not tell of more room on a descriptor that is writable already.
// shortcut: looked at again every 20 ms while a write note is below its mark.
uint64_t next_look() { return commpage::absolute_time() + ns_to_abs(20000000); }

// Activates a ready read or write note, or leaves it to wait for its mark. g_lock held.
void activate_io(int i) {
  Knote& k = g_knotes[i];
  if (!below_mark(k)) {
    activate(i);
  } else if (k.kev.filter == EVFILT_WRITE) {
    k.deadline = next_look();
    timer_list_add(i);
    start_timer(k.deadline);
  }
}

void* epoll_main(void*) {
  epoll_event evs[64];
  while (true) {
    int n = epoll_wait(g_epoll, evs, 64, -1);
    if (n < 0) continue;
    KevHold h;
    for (int i = 0; i < n; ++i) {
      if (evs[i].data.u64 == kNetworkEvent) {
        // The registration path takes the network lock before the kevent lock.
        temp_unlock();
        trap::necp_route_event();
        g_lock.lock();
        continue;
      }
      if (evs[i].data.u64 == kVnodeEvent) {
        vnode_drain();
        continue;
      }
      int fd = evs[i].data.fd;
      uint32_t events = evs[i].events;
      if (evs[i].data.u64 >> 63) {
        int j = fd & 0xffff;
        Knote& k = g_knotes[j];
        if (k.edge_fd < 0 || k.watch_key != evs[i].data.u64) continue;
        if (at_end(k, events)) k.kev.flags |= EV_EOF;
        activate_io(j);
        continue;
      }
      // With g_lock held, only the current knote changes its interest. Collect
      // the surviving mask here instead of scanning the table again for this fd.
      uint32_t remaining = 0;
      for (int j = 0; j < g_knote_end; ++j) {
        auto& k = g_knotes[j];
        if (!k.used || k.dying || !k.in_epoll || k.kev.ident != uint64_t(fd)) continue;
        uint32_t ready = epoll_events(k);
        if (!(events & (ready | EPOLLERR | EPOLLHUP))) {
          remaining |= ready;
          continue;
        }
        k.in_epoll = false;
        if (k.kev.filter == EVFILT_SOCK) {
          // A server may send the response and FIN together. Network.framework still
          // needs to drain the response and may write to the other half. Never read
          // SO_ERROR here: the pending error belongs to the guest.
          uint32_t previous = k.sock_state;
          if (at_end(k, events & (EPOLLERR | EPOLLHUP))) {
            k.sock_state = kDisconnected | kReadClosed | kWriteClosed;
          } else {
            k.sock_state |= kConnected;
            if (events & EPOLLRDHUP) k.sock_state |= kReadClosed;
          }
          // A newly asserted flag triggers delivery of all requested current levels.
          if (!(k.sock_state & ~previous & k.kev.fflags)) {
            // epoll repeats a datagram socket's error until the guest takes it: not armed again
            // until the guest changes the filter.
            uint32_t next = (events & EPOLLERR) ? 0 : epoll_events(k);
            k.in_epoll = next != 0;
            remaining |= next;
            continue;
          }
        } else if (at_end(k, events)) {
          k.kev.flags |= EV_EOF;
        }
        activate_io(j);
      }
      // EPOLLONESHOT already disarmed fd; keep bitmap-tracked registrations so the next
      // re-arm only needs EPOLL_CTL_MOD. Delete high fds immediately so none survive exec.
      if (remaining) set_epoll_events(fd, remaining);
      else if (fd >= 0 && fd < kSockBits) set_fd_disarmed_epoll(fd, true);
      else set_epoll_events(fd, 0);
    }
  }
  return nullptr;
}

// A free knote slot, or -1. The caller attaches it via attach_knote().
int free_knote() {
  for (int j = g_free_knote_hint; j < kMaxKnotes; ++j)
    if (!g_knotes[j].used) {
      if (j >= g_knote_end) g_knote_end = j + 1;
      g_free_knote_hint = j + 1;
      return j;
    }
  for (int j = 0; j < g_free_knote_hint; ++j)
    if (!g_knotes[j].used) {
      g_free_knote_hint = j + 1;
      return j;
    }
  return -1;
}

void attach_knote(int i, int kq) {
  Knote& k = g_knotes[i];
  k.used = true;
  k.kq = kq;
  uint16_t head = g_kqs[kq].knote_head;
  k.kq_prev = 0;
  k.kq_next = head;
  if (head) g_knotes[head - 1].kq_prev = static_cast<uint16_t>(i + 1);
  g_kqs[kq].knote_head = static_cast<uint16_t>(i + 1);
}

// Lists a process, signal, file system or memory pressure knote for proc_scan.
void pw_add(int i) {
  Knote& k = g_knotes[i];
  if (k.pw_listed) return;
  k.pw_listed = true;
  k.pw_next = 0;
  k.pw_prev = g_pw_tail;
  if (g_pw_tail) g_knotes[g_pw_tail - 1].pw_next = static_cast<uint16_t>(i + 1);
  else g_pw_head = static_cast<uint16_t>(i + 1);
  g_pw_tail = static_cast<uint16_t>(i + 1);
  if (k.kev.filter == EVFILT_SIGNAL) ++g_pw_signals;
}

void pw_remove(int i) {
  Knote& k = g_knotes[i];
  if (!k.pw_listed) return;
  uint16_t prev = k.pw_prev, next = k.pw_next;
  if (prev) g_knotes[prev - 1].pw_next = next;
  else g_pw_head = next;
  if (next) g_knotes[next - 1].pw_prev = prev;
  else g_pw_tail = prev;
  k.pw_prev = k.pw_next = 0;
  k.pw_listed = false;
  if (k.kev.filter == EVFILT_SIGNAL) {
    --g_pw_signals;
    return;
  }
  if (k.kev.filter != EVFILT_PROC) return;
  // The last EVFILT_PROC knote of this process on its pid: the target's events stop waking
  // this process's watcher (proc::watch_proc subscribed it at registration). The pid is the
  // ident's low 32 bits, as XNU's filt_procattach takes it ((int)kn_id), so idents that differ
  // only above them are separate knotes on one process, and one subscription.
  const int32_t pid = static_cast<int32_t>(k.kev.ident);
  for (uint16_t cur = g_pw_head; cur; cur = g_knotes[cur - 1].pw_next) {
    const Knote& o = g_knotes[cur - 1];
    if (o.kev.filter == EVFILT_PROC && static_cast<int32_t>(o.kev.ident) == pid) return;
  }
  proc::unwatch_proc(pid);
}

void detach_knote(int i) {
  Knote& k = g_knotes[i];
  if (!k.used) return;
  pw_remove(i);
  if (k.vnode) vnode_unwatch(i);
  if (k.exit_watch) proc::unwatch_exit(k.exit_watch);
  active_list_remove(i);
  timer_list_remove(i);
  uint16_t prev = k.kq_prev, next = k.kq_next;
  if (prev) g_knotes[prev - 1].kq_next = next;
  else g_kqs[k.kq].knote_head = next;
  if (next) g_knotes[next - 1].kq_prev = prev;
  k.kq_prev = 0;
  k.kq_next = 0;
  k.used = false;
  if (i < g_free_knote_hint) g_free_knote_hint = i;
}

// The thread holding a workloop's drain lock right now (0: free), read from the dispatch
// queue state its thread request names (low 32 bits: owner port | DLOCK bits).
uint32_t wl_lock_owner(int kq) {
  for (uint16_t cur = g_kqs[kq].knote_head; cur; cur = g_knotes[cur - 1].kq_next) {
    Knote& k = g_knotes[cur - 1];
    if (k.kev.filter == EVFILT_WORKLOOP && (k.kev.fflags & NOTE_WL_THREAD_REQUEST) && k.kev.ext[1]) {
      uint64_t cur_v = 0;
      if (!trap::copy_in(&cur_v, k.kev.ext[1], 8)) continue;
      uint32_t o = static_cast<uint32_t>(cur_v) & ~3u;
      return o ? (o | 3u) : 0;
    }
  }
  return 0;
}

// Watchdog for lost workloop wakeups: a workloop with deliverable events, no thread asked
// for and no servicer, for two passes in a row, gets a thread (and its state is logged:
// each such case is a kernel bug to find). Called with g_lock held; returns whether any
// workloop is still active or pending so timer_main can sleep indefinitely once idle.
uint8_t g_wl_stall[kMaxKqs];
bool wl_watchdog_locked() {
  bool any_active = false;
  for (int q = 0; q < g_kq_end; ++q) {
    Kq& k = g_kqs[q];
    if (!k.used || !k.wl_id) { g_wl_stall[q] = 0; continue; }
    int ready = -1;
    if (uint16_t head = k.active_head) {
      uint16_t cur = head;
      do {
        int i = cur - 1;
        if (g_knotes[i].enabled && g_knotes[i].active && !g_knotes[i].busy) {
          ready = i;
          break;
        }
        cur = g_knotes[i].active_next;
      } while (cur != head);
    }
    if (ready >= 0 || k.requested || k.servicing || k.owner || g_wl_stall[q] > 0) any_active = true;
    bool stalled = ready >= 0 && !k.requested && !k.servicing && !k.owner && !wl_lock_owner(q);
    if (!stalled) { g_wl_stall[q] = 0; continue; }
    if (++g_wl_stall[q] < 2) continue;
    g_wl_stall[q] = 0;
    Knote& n = g_knotes[ready];
    logf("ikernel: workloop %#llx stalled (pid %d): knote %d ident %#llx filter %d, owner %#x: thread requested",
         (unsigned long long)k.wl_id, proc::self_pid(), ready, (unsigned long long)n.kev.ident, n.kev.filter, k.owner);
    k.requested = true;
    threads::workloop_request(k.wl_id, k.wl_qos);
  }
  return any_active;
}

// Advance a due periodic timer from its old deadline, preserving the phase.
void advance_periods(Knote& k, uint64_t now) {
  uint64_t missed = (now - k.deadline) / k.interval + 1;
  k.fired += static_cast<int64_t>(missed);
  k.deadline += missed * k.interval;
}

void* timer_main(void*) {
  uint64_t watchdog_at = 0;
  uint64_t network_at = 0;
  while (true) {
    uint32_t seq = g_timer_seq.load(std::memory_order_acquire);
    uint64_t next = UINT64_MAX;
    bool has_guest_timer = false;
    bool run_necp = false;
    {
      KevHold h;
      uint64_t now = commpage::absolute_time();
      const uint64_t sec = ns_to_abs(1000000000ull);
      for (int t = 0; t < g_ntimer_knotes; ++t) {
        int i = g_timer_knotes[t];
        Knote& k = g_knotes[i];
        if (!k.used || !k.deadline) continue;
        if (k.kev.filter == EVFILT_WRITE) {  // activate_io: waits for its low water mark
          if (k.deadline <= now) {
            // A disabled note is looked at when it is enabled.
            k.deadline = k.enabled && !k.active && below_mark(k) ? next_look() : 0;
            if (!k.deadline && k.enabled && !k.active) activate(i);
          }
          if (k.deadline && k.deadline < next) next = k.deadline;
          continue;
        }
        if (k.kev.filter != EVFILT_TIMER) continue;
        // Keep the first expiration pending even while disabled, but don't
        // wake for further periods until EV_ENABLE can deliver them.
        if (!k.enabled && k.fired) continue;
        if (k.deadline <= now) {
          if (k.interval) {
            advance_periods(k, now);
          } else {
            k.fired += 1;
            k.deadline = 0;
          }
          activate(i);
          if (!k.enabled) continue;
        }
        if (k.deadline) {
          has_guest_timer = true;
          if (k.deadline < next) next = k.deadline;
        }
      }
      if (g_wl_watch_armed) {
        if (watchdog_at == 0) {
          watchdog_at = now + sec;
        } else if (now >= watchdog_at) {
          if (wl_watchdog_locked()) watchdog_at = commpage::absolute_time() + sec;
          else {
            g_wl_watch_armed = false;
            watchdog_at = 0;
          }
        }
        if (g_wl_watch_armed && watchdog_at < next) next = watchdog_at;
      } else {
        watchdog_at = 0;
      }
      if (trap::necp_has_route_watch()) {
        if (network_at == 0) {
          network_at = now + 3 * sec;
        } else if (now >= network_at) {
          run_necp = true;
          network_at = now + 3 * sec;
        }
        if (network_at < next) next = network_at;
      } else {
        network_at = 0;
      }
      g_timer_next_deadline = next;
      // Record the host CLOCK_MONOTONIC wake bound inside g_lock so timer_set()
      // catches suspend drift where CNTVCT_EL0 outruns CLOCK_MONOTONIC. Keep the 1 s cap
      // while a guest timer is pending so long timers fire promptly after suspend/resume.
      if (next == UINT64_MAX) {
        g_timer_wake_mono_ns = UINT64_MAX;
      } else {
        uint64_t wait_ns = next > now ? abs_to_ns(next - now) : 0;
        if (has_guest_timer && wait_ns > 1000000000ull) wait_ns = 1000000000ull;
        g_timer_wake_mono_ns = saturating_add(mono_now_ns(), wait_ns);
      }
    }
    if (run_necp) {
      trap::necp_route_tick();
      continue;
    }
    struct timespec ts, *tp = nullptr;
    if (next != UINT64_MAX) {
      uint64_t now = commpage::absolute_time();
      uint64_t ns = next > now ? abs_to_ns(next - now) : 0;
      if (has_guest_timer && ns > 1000000000ull) ns = 1000000000ull;
      ts = {static_cast<time_t>(ns / 1000000000), static_cast<long>(ns % 1000000000)};
      tp = &ts;
    }
    futex_call(&g_timer_seq, FUTEX_WAIT_PRIVATE, static_cast<int>(seq), tp);
  }
  return nullptr;
}

constexpr uint32_t NOTE_EXIT = 0x80000000u, NOTE_FORK = 0x40000000u, NOTE_EXEC = 0x20000000u,
                   NOTE_EXITSTATUS = 0x04000000u;

// Whether this process still has an EVFILT_SIGNAL watch of itself (g_lock held).
bool signal_watch_left() { return g_pw_signals > 0; }

// Updates EVFILT_PROC knote i from its target's state (`st`, read under the process table
// lock); activates it if a note it asked for happened. Called with g_lock held.
void proc_apply(int i, const proc::EventState& st) {
  Knote& k = g_knotes[i];
  k.exit_watch = st.watch;
  bool exited = st.exited;
  uint32_t notes = 0;
  if (st.found) {
    if (st.execs != k.p_execs) { notes |= NOTE_EXEC; k.p_execs = st.execs; }
    if (st.forks != k.p_forks) { notes |= NOTE_FORK; k.p_forks = st.forks; }
  } else {
    exited = true;  // reaped meanwhile
  }
  if (exited && !(k.p_pending & NOTE_EXIT) && !(k.kev.flags & EV_EOF)) { notes |= NOTE_EXIT; k.p_status = st.status; }
  notes &= (k.kev.fflags | NOTE_EXIT);  // exit is always reported
  if (!notes) return;
  k.p_pending |= notes;
  activate(i);
}

// Picks up signals posted to this process since the note's last delivery (`posts`, by
// signal number) and activates the note. Called with g_lock held.
void sig_apply(int i, const uint32_t (&posts)[32]) {
  Knote& k = g_knotes[i];
  int32_t sig = static_cast<int32_t>(k.kev.ident);
  uint32_t total = sig >= 1 && sig < 32 ? posts[sig] : 0;
  if (total == k.sig_total) return;
  activate(i);
}

// XNU (kern_memorystatus_notify.c) tells each process with a pressure note of a change of the
// level it asked for; the pending level goes out as the note's fflags. Called with g_lock held.
void mem_check(int i) {
  Knote& k = g_knotes[i];
  const uint32_t now = proc::memorystatus_pressure();
  if (now == k.mem_seen) return;
  k.mem_seen = now;
  if (!(k.kev.fflags & now)) return;
  k.p_pending = now;
  activate(i);
}

// XNU filt_fsevent, for each kind of change since the note last looked. g_lock held.
void fs_check(int i) {
  Knote& k = g_knotes[i];
  uint32_t mounts, unmounts;
  proc::fs_changes(&mounts, &unmounts);
  for (uint32_t hint : {mounts != k.p_execs ? VQ_MOUNT : 0, unmounts != k.p_forks ? VQ_UNMOUNT : 0})
    if (!k.kev.fflags || (k.kev.fflags & hint)) k.p_pending |= hint;
  k.p_execs = mounts;
  k.p_forks = unmounts;
  if (k.p_pending) activate(i);
}

// Brings this process's process, signal, file system and memory pressure knotes up to date after an
// event. It walks only those knotes (g_pw_head), not the whole knote table, and reads the
// shared process table in one lock hold per batch of them (none without them), not one a
// knote. Called with g_lock held; activate() does not drop it, so the indices stay valid.
void proc_scan() {
  if (!g_pw_head) return;
  constexpr int kBatch = 64;
  int idx[kBatch];
  proc::EventState st[kBatch];
  int n = 0;
  auto flush = [&] {
    proc::event_states(st, n);
    for (int j = 0; j < n; ++j) proc_apply(idx[j], st[j]);
    n = 0;
  };
  uint32_t posts[32];
  bool have_posts = false;
  for (uint16_t cur = g_pw_head; cur; cur = g_knotes[cur - 1].pw_next) {
    const int i = cur - 1;
    const Knote& k = g_knotes[i];
    if (!k.used) continue;
    if (k.kev.filter == EVFILT_PROC) {
      idx[n] = i;
      st[n] = {};
      st[n].pid = static_cast<int32_t>(k.kev.ident);
      st[n].watch = k.exit_watch;
      st[n].status = k.p_status;
      if (++n == kBatch) flush();
    } else if (k.kev.filter == EVFILT_SIGNAL) {
      if (!have_posts) {
        proc::signal_posts_all(proc::self_pid(), posts);
        have_posts = true;
      }
      sig_apply(i, posts);
    } else if (k.kev.filter == EVFILT_MEMORYSTATUS) {
      mem_check(i);
    } else if (k.kev.filter == EVFILT_FS) {
      fs_check(i);
    }
  }
  if (n) flush();
}

// Process-private and sticky: a fork inherits the parent's value but gets a different
// guest pid. Exec keeps the pid and may still have children to look after.
std::atomic<int32_t> g_proc_watch_pid{0};

void* proc_main(void*) {
  // Until the first child or EVFILT_PROC there is nothing to scan on another
  // process's exec, fork or exit. Pid 1 watches from startup.
  const int32_t pid = proc::self_pid();
  if (pid > 1) {
    int32_t seen;
    while ((seen = g_proc_watch_pid.load(std::memory_order_acquire)) != pid)
      futex_call(&g_proc_watch_pid, FUTEX_WAIT_PRIVATE, seen);
  }
  std::atomic<uint32_t>* w = proc::events_word();
  if (!w) return nullptr;
  while (true) {
    uint32_t seq = w->load();
    // The parent's observer publishes confirmed exits to the word of each process that
    // watches the child (and to pid 1's).
    {
      KevHold h;
      proc_scan();
    }
    shm::wait(w, seq, -1);
  }
  return nullptr;
}

bool start_helper(bool& started, const char* name, void* (*main)(void*)) {
  if (started) return true;
  pthread_t t;
  if (int err = create_host_thread(&t, nullptr, main, nullptr)) {
    logf("ikernel: kevent: no %s thread: %s", name, strerror(err));
    return false;
  }
  return started = true;
}

// The epoll instance and the threads behind the filters. False if the host lacks room for one
// (kqueue_create tells its `epoll_error`): without it knotes would register and never fire, so
// the call that needs them fails with ENOMEM before it changes anything, and the next one makes
// those still missing. (libdispatch waits a second and calls again, but ends the process if it
// was its first call.)
bool start_threads(int* epoll_error = nullptr) {
  if (g_threads_started) return true;
  if (g_epoll < 0 && (g_epoll = epoll_create1(EPOLL_CLOEXEC)) < 0) {
    const int err = errno;
    logf("ikernel: kevent: no epoll instance: %s", strerror(err));
    if (epoll_error) *epoll_error = err;
  }
  // Each on its own: watch_network makes do with those there are.
  const bool epoll = g_epoll >= 0 && start_helper(g_epoll_started, "epoll", epoll_main);
  const bool timer = start_helper(g_timer_started, "timer", timer_main);
  const bool proc = start_helper(g_proc_started, "process watcher", proc_main);
  return g_threads_started = epoll && timer && proc;
}

void kick_timers() {
  g_timer_seq.fetch_add(1, std::memory_order_release);
  queue_wake(&g_timer_seq, false);
}

void epoll_arm(int i) {
  Knote& k = g_knotes[i];
  if (k.edge_fd >= 0) {
    // One that is level triggered, but for its mark (wants_arrivals): polled again.
    if (!persistent_edge(k.kev.flags) && k.watch_key) arm_edge(i, k.edge_fd, EPOLL_CTL_MOD);
    return;
  }
  if (k.in_epoll || !epoll_events(k)) return;
  // Linux polls a stream socket that was never connected as hung up (and writable). XNU's
  // read and write filters report nothing there (bsd/kern/uipc_socket.c, filt_soread_common and
  // filt_sowrite_common): Network.framework adds its filters before it connects, and an EV_EOF
  // then fails the connection at once (ENETDOWN, "The Internet connection appears to be
  // offline"). Armed once the socket connects or listens (socket_ready).
  if (is_io(k.kev.filter) && still_waiting_for_connect(static_cast<int>(k.kev.ident)))
    return;
  k.in_epoll = true;
  update_epoll(static_cast<int>(k.kev.ident));
}

// Has timer_main look at the timers by `deadline`.
void start_timer(uint64_t deadline) {
  const uint64_t now_abs = commpage::absolute_time();
  const uint64_t now_mono = mono_now_ns();
  uint64_t want_ns = deadline > now_abs ? abs_to_ns(deadline - now_abs) : 0;
  if (want_ns > 1000000000ull) want_ns = 1000000000ull;
  const uint64_t want_mono = saturating_add(now_mono, want_ns);
  if (!g_threads_started || deadline < g_timer_next_deadline ||
      g_timer_next_deadline <= now_abs || want_mono < g_timer_wake_mono_ns ||
      g_timer_wake_mono_ns <= now_mono) {
    g_timer_next_deadline = deadline;
    g_timer_wake_mono_ns = want_mono;
    kick_timers();
  }
}

void timer_set(int i) {
  Knote& k = g_knotes[i];
  uint32_t f = k.kev.fflags;
  // A nonpositive delay or a date before the epoch is already due.
  // Converting a negative value to unsigned first could defer it for years.
  int64_t v = k.kev.data > 0 ? k.kev.data : 0;
  k.kev.flags |= EV_CLEAR;
  if (f & 0x8) k.kev.flags |= EV_ONESHOT;  // NOTE_ABSOLUTE has no interval
  uint64_t ticks;
  const uint64_t uv = static_cast<uint64_t>(v);
  if (f & 0x100) ticks = uv;                                               // NOTE_MACHTIME
  else if (f & 0x4) ticks = ns_to_abs(uv);                                 // NOTE_NSECONDS
  else if (f & 0x2) ticks = ns_to_abs(mul_saturating(uv, 1000ull));        // NOTE_USECONDS
  else if (f & 0x1) ticks = ns_to_abs(mul_saturating(uv, 1000000000ull));  // NOTE_SECONDS
  else ticks = ns_to_abs(mul_saturating(uv, 1000000ull));                  // milliseconds
  if (f & 0x8) {  // NOTE_ABSOLUTE
    if (f & 0x100) k.deadline = ticks ? ticks : 1;
    else {
      // absolute in wall-clock units: convert from now
      struct timespec ts;
      clock_gettime(CLOCK_REALTIME, &ts);
      uint64_t now_ns = static_cast<uint64_t>(ts.tv_sec) * 1000000000ull + static_cast<uint64_t>(ts.tv_nsec);
      uint64_t target = (f & 0x4) ? uv
                      : (f & 0x2) ? mul_saturating(uv, 1000ull)
                      : (f & 0x1) ? mul_saturating(uv, 1000000000ull)
                                  : mul_saturating(uv, 1000000ull);
      k.deadline = saturating_add(commpage::absolute_time(),
                                  target > now_ns ? ns_to_abs(target - now_ns) : 0);
    }
    k.interval = 0;
  } else {
    k.deadline = saturating_add(commpage::absolute_time(), ticks);
    k.interval = (k.kev.flags & EV_ONESHOT) ? 0 : ticks;
  }
  k.fired = 0;
  k.active = false;  // Discard an uncollected expiry of the previous timer.
  active_list_remove(i);
  if (k.deadline) start_timer(k.deadline);
}

int find(int kq, uint64_t ident, int16_t filter, uint64_t udata, bool udata_specific) {
  for (uint16_t cur = g_kqs[kq].knote_head; cur; cur = g_knotes[cur - 1].kq_next) {
    int i = cur - 1;
    Knote& k = g_knotes[i];
    if (!k.dying && k.kev.ident == ident && k.kev.filter == filter &&
        (!udata_specific || k.kev.udata == udata))
      return i;
  }
  return -1;
}

void drop(int i) {
  Knote& k = g_knotes[i];
  if (k.edge_fd >= 0) unwatch_edge(k);
  // Out of service before g_lock is dropped below: no collector may produce it then.
  k.enabled = false;
  k.active = false;
  k.dying = true;
  active_list_remove(i);
  if (k.kev.filter == EVFILT_MACHPORT) {
    uint32_t port = static_cast<uint32_t>(k.kev.ident);
    uint64_t cookie = k.hook_cookie;
    temp_unlock();
    ipc::clear_ready_hook(port, cookie);
    g_lock.lock();
  }
  const int efd = static_cast<int>(k.kev.ident);
  if (k.in_epoll) {
    k.in_epoll = false;
    update_epoll(efd);
  } else if ((k.kev.filter == EVFILT_READ || k.kev.filter == EVFILT_WRITE ||
              k.kev.filter == EVFILT_EXCEPT || k.kev.filter == EVFILT_SOCK) &&
             k.edge_fd < 0 && fd_disarmed_epoll(efd)) {
    // Disarmed means no other knote on efd is armed in epoll; delete directly without scanning.
    set_epoll_events(efd, 0);
  }
  detach_knote(i);
  // A posted signal wakes this process's watcher only while it has a signal watch.
  if (k.kev.filter == EVFILT_SIGNAL && !signal_watch_left()) proc::set_signal_watched(false);
}

// Flight recorder: the last events delivered and changes applied in this process.
struct Rec { char what; int kq; uint64_t ident; int16_t filter; uint16_t flags; uint32_t fflags; uint64_t udata; int err; };
constexpr int kRecs = 160;
Rec g_recs[kRecs];
std::atomic<uint32_t> g_busy_seq{0};
uint32_t g_busy_waiters = 0;
std::atomic<uint32_t> g_rec_next{0};
void record(char what, int kq, const Kev& k, int err = 0) {
  uint32_t i = g_rec_next.fetch_add(1) % kRecs;
  g_recs[i] = {what, kq, k.ident, k.filter, k.flags, k.fflags, k.udata, err};
}

// Called with g_lock held and a waiter counted. Revalidate the slot on return.
void wait_busy_change() {
  uint32_t seq = g_busy_seq.load(std::memory_order_acquire);
  temp_unlock();
  {
    threads::BlockingGuard bg;
    futex_call(&g_busy_seq, FUTEX_WAIT_PRIVATE, static_cast<int>(seq));
  }
  g_lock.lock();
}

// Applies one change; returns 0 or a Darwin errno.
int apply(int kq, const Kev& c) {
  ILOG(kTrap, "  kev change kq %d ident %#llx filter %d flags %#x fflags %#x qos %#x data %lld ext %#llx/%#llx",
       kq, (unsigned long long)c.ident, c.filter, c.flags, c.fflags, c.qos, (long long)c.data,
       (unsigned long long)c.ext[0], (unsigned long long)c.ext[1]);
  // The old host fd is still open between fd_closed and dup2. A private
  // edge duplicate taken there would keep watching the old file indefinitely.
  if ((c.flags & EV_ADD) &&
      (is_io(c.filter) || c.filter == EVFILT_SOCK)) {
    for (int fd : g_replacing)
      if (c.ident == static_cast<uint64_t>(fd)) return d::EBADF_;
  }
  // XNU kern_event.c kevent_register: a filter past EVFILT_SYSCOUNT (18) is none.
  if (c.filter >= 0 || c.filter < -18) return d::EINVAL_;
  bool udata_specific = c.flags & EV_UDATA_SPECIFIC;
  int i = find(kq, c.ident, c.filter, c.udata, udata_specific);
  record((c.flags & EV_DELETE) ? (i < 0 ? 'd' : 'D') : 'C', kq, c, i < 0 && (c.flags & EV_DELETE) ? 2 : 0);
  if (c.flags & EV_DELETE) {
    if (i < 0) return d::ENOENT_;
    // A knote being produced by another thread is deleted once that event is out.
    if (g_knotes[i].busy) {
      const uint64_t cookie = g_knotes[i].hook_cookie;
      ++g_busy_waiters;
      while (i >= 0 && g_knotes[i].busy) {
        wait_busy_change();
        if (c.filter == EVFILT_MACHPORT) {
          // A new watch for this port may now be first, or reuse the one-shot slot.
          const Knote& k = g_knotes[i];
          if (!k.used || k.dying || k.hook_cookie != cookie ||
              (udata_specific && k.kev.udata != c.udata)) i = -1;
        } else {
          i = find(kq, c.ident, c.filter, c.udata, udata_specific);
        }
      }
      --g_busy_waiters;
    }
    if (i < 0) return 0;  // dropped meanwhile (one-shot delivery)
    // XNU (KN_DEFERDELETE): a dispatch knote that is disabled has an event out with its
    // owner; the delete is deferred until the owner acknowledges it (EV_DELETE|EV_ENABLE).
    constexpr uint16_t kDispatch2 = EV_DISPATCH | EV_UDATA_SPECIFIC;
    if ((c.flags & kDispatch2) == kDispatch2 && !(c.flags & EV_ENABLE) && !g_knotes[i].enabled &&
        c.filter != EVFILT_WORKLOOP) {
      g_knotes[i].defer_delete = true;
      return d::EINPROGRESS_;
    }
    drop(i);
    return 0;
  }
  // EV_ENABLE keeps the original receiver. An explicit add may instead name
  // a replacement. Never retarget a queued activation: retire the old knote
  // and let the normal add install a fresh cookie and sample any queued message.
  while (i >= 0 && c.filter == EVFILT_MACHPORT && (c.flags & EV_ADD)) {
    // Deleting the last knote during any unlock below can leave a workloop
    // unheld and empty. Keep this index reserved through the repeated find.
    struct Pin {
      Kq& q;
      explicit Pin(Kq& queue) : q(queue) { ++q.active_refs; }
      ~Pin() { --q.active_refs; }
    } pin(g_kqs[kq]);
    const uint64_t cookie = g_knotes[i].hook_cookie;
    temp_unlock();
    const uint64_t current = ipc::ready_hook_key(static_cast<uint32_t>(c.ident));
    g_lock.lock();
    if (g_kqs[kq].fd == -2) return d::EBADF_;
    const Knote& old = g_knotes[i];
    if (old.used && !old.dying && old.hook_cookie == cookie &&
        (!udata_specific || old.kev.udata == c.udata)) {
      if (!current || current == old.watch_key) break;
      if (old.busy) {
        ++g_busy_waiters;
        wait_busy_change();
        --g_busy_waiters;
      } else {
        drop(i);
      }
      if (g_kqs[kq].fd == -2) return d::EBADF_;
    }
    // Both drop and the identity check can let a competing add win.
    i = find(kq, c.ident, c.filter, c.udata, udata_specific);
  }
  if (c.filter == EVFILT_TIMER && (c.flags & EV_ADD)) {
    // Darwin sys/event.h: seconds, microseconds, nanoseconds and Mach
    // ticks are mutually exclusive. Validate before changing a live timer.
    uint32_t units = c.fflags & (0x1 | 0x2 | 0x4 | 0x100);
    if (units & (units - 1)) return d::EINVAL_;
  }
  if (c.filter == EVFILT_AIO && (i >= 0 || (c.flags & EV_ADD)))
    return i < 0 ? d::EPERM_ : d::ENOTSUP_;  // only the kernel adds these, and nobody changes them
  if (i < 0) {
    if (!(c.flags & EV_ADD)) return d::ENOENT_;
    // XNU's bad_filtops: the unused -11, EVFILT_VM, and EVFILT_EXCLAVES_NOTIFICATION without any.
    if (c.filter == -11 || c.filter == EVFILT_VM || c.filter == -18) return d::ENOTSUP_;
    i = free_knote();
    if (i < 0) return d::ENOMEM_;
    Knote& k = g_knotes[i];
    k = {};
    attach_knote(i, kq);
    k.kev = c;
    k.enabled = !(c.flags & EV_DISABLE);
    switch (c.filter) {
      case EVFILT_MACHPORT: {
        k.hook_cookie = make_hook_cookie(i);
        k.busy = true;
        uint64_t cookie = k.hook_cookie;
        uint32_t port = static_cast<uint32_t>(c.ident);
        temp_unlock();
        ipc::set_ready_batch_hook(ports_ready);
        uint64_t key = ipc::set_ready_hook(port, port_ready, cookie);
        g_lock.lock();
        // The unlocked installation must not bind a slot reused in the meantime.
        if (!k.used || k.hook_cookie != cookie) {
          temp_unlock();
          ipc::clear_ready_hook(port, cookie);
          g_lock.lock();
          return d::EBADF_;
        }
        k.watch_key = key;
        g_knotes[i].busy = false;
        if (g_busy_waiters > 0) {
          g_busy_seq.fetch_add(1, std::memory_order_release);
          queue_wake(&g_busy_seq, true);
        }
        if (g_knotes[i].used && (g_knotes[i].dying || g_kqs[kq].fd == -2)) {
          drop(i);
          return g_kqs[kq].fd == -2 ? d::EBADF_ : 0;
        }
        if (!key) {
          // The name may have lost its receive right while g_lock was released.
          // No hook was installed. Leave no registration for EV_ENABLE to find.
          detach_knote(i);
          return d::ENOENT_;
        }
        if (g_knotes[i].used && g_knotes[i].enabled && g_knotes[i].active) activate(i);
        break;
      }
      case EVFILT_TIMER:
        timer_list_add(i);
        timer_set(i);
        break;
      case EVFILT_READ:
      case EVFILT_WRITE:
      case EVFILT_EXCEPT:
      case EVFILT_VNODE: {
        mark_tracked_fd(static_cast<int>(c.ident));
        struct stat st;
        if (fstat(static_cast<int>(c.ident), &st)) { detach_knote(i); return d::EBADF_; }
        if (int nested = kq_from_fd(static_cast<int>(c.ident)); nested >= 0)
          watch_kq_fd_locked(nested);
        // XNU vn_kqfilter: a file or a directory; only a file can be read or written.
        if (c.filter == EVFILT_VNODE ? !is_vnode(static_cast<int>(c.ident)) : S_ISDIR(st.st_mode)) {
          detach_knote(i);
          return d::EINVAL_;
        }
        if (c.filter == EVFILT_EXCEPT && !S_ISSOCK(st.st_mode)) {  // only soo_kqfilter knows it
          detach_knote(i);
          return d::EINVAL_;
        }
        if (const int minor = S_ISSOCK(st.st_mode) ? bpf::minor_of(static_cast<int>(c.ident)) : -1; minor >= 0) {
          if (c.filter != EVFILT_READ || bpf::readable(minor) < 0) {  // bpfkqfilter
            detach_knote(i);
            return c.filter != EVFILT_READ ? d::EINVAL_ : d::ENXIO_;
          }
        }
        if (c.filter == EVFILT_VNODE || S_ISREG(st.st_mode)) {
          vnode_watch(i, st);
          if (c.filter != EVFILT_VNODE) vnode_post(i, 0);
          break;
        }
        if (persistent_edge(c.flags) || wants_arrivals(c, st.st_mode)) {
          int err = watch_edge(i);
          if (err) detach_knote(i);
          return err;
        }
        epoll_arm(i);
        break;
      }
      case EVFILT_SOCK:
        mark_tracked_fd(static_cast<int>(c.ident));
        if (fcntl(static_cast<int>(c.ident), F_GETFD) < 0) { detach_knote(i); return d::EBADF_; }
        if (is_sock_connecting(static_cast<int>(c.ident))) epoll_arm(i);
        break;
      case EVFILT_SIGNAL:
        // XNU (filt_sigattach): the ident is the signal number, EV_CLEAR is set by the kernel
        // and the registration's data is ignored. The count lives in the shared process entry
        // (proc::post_signal), so a signal that is masked, ignored or handled still fires it.
        k.kev.flags |= EV_CLEAR;
        k.kev.data = 0;
        // A watch starts from the posts that already happened, so it does not replay them. The
        // count and the watch are taken under one lock, so a child's exit cannot slip between
        // the two steps with its SIGCHLD dropped.
        k.sig_total = proc::watch_signal(static_cast<int32_t>(c.ident));
        pw_add(i);
        watch_processes();  // this process's watcher consumes the counts under g_lock
        break;
      case EVFILT_USER:
        if (c.fflags & NOTE_TRIGGER) activate(i);
        break;
      case EVFILT_PROC: {
        uint32_t execs, forks;
        bool exited;
        int32_t status;
        // Reads its state and subscribes this process's watcher to it in one step.
        if (!proc::watch_proc(static_cast<int32_t>(c.ident), &execs, &forks, &exited, &status, &k.exit_watch)) {
          detach_knote(i);
          return d::ESRCH_;
        }
        k.p_execs = execs;
        k.p_forks = forks;
        k.p_status = status;
        pw_add(i);
        watch_processes();
        if (exited) {
          k.p_pending = NOTE_EXIT;
          activate(i);
        }
        break;
      }
      case EVFILT_MEMORYSTATUS:
        // As XNU's attach (memorystatus_knote_register): the note hears of the next change of
        // level, not of the level at the time.
        k.mem_seen = proc::memorystatus_pressure();
        pw_add(i);
        watch_processes();
        break;
      case EVFILT_FS:  // filt_fsattach: only what happens from now on
        k.kev.flags |= EV_CLEAR;
        proc::fs_changes(&k.p_execs, &k.p_forks);
        pw_add(i);
        watch_processes();
        break;
      case EVFILT_NW_CHANNEL:  // a Skywalk channel's, and no descriptor here is one
        detach_knote(i);
        return fcntl(static_cast<int>(c.ident), F_GETFD) < 0 ? d::EBADF_ : d::EINVAL_;
      default:
        ILOG(kMissing, "kevent filter %d ident %llu: registered, never fires", c.filter,
             (unsigned long long)c.ident);
        break;
    }
    return 0;
  }
  // Modify an existing knote.
  Knote& k = g_knotes[i];
  bool remarked = false;  // another low water mark
  // f_touch: what is asked for is the change's, whatever it is for; what already happened stays.
  if (is_io(c.filter) || c.filter == EVFILT_VNODE || c.filter == EVFILT_FS) {
    const bool moved = k.in_epoll && k.kev.fflags != c.fflags;
    remarked = is_io(c.filter) && low_water(k.kev) != low_water(c);
    if (k.vnode) vnode_drain();  // what came before is judged by what was asked for then
    k.kev.fflags = c.fflags;
    if (is_io(c.filter)) k.kev.data = c.data;
    struct stat st;
    if (remarked && k.edge_fd < 0 && !k.vnode && !fstat(static_cast<int>(c.ident), &st) &&
        wants_arrivals(c, st.st_mode)) {
      const bool armed = k.in_epoll;
      k.in_epoll = false;
      if (armed) update_epoll(static_cast<int>(c.ident));
      if (int err = watch_edge(i)) return err;
    } else if (moved) {
      update_epoll(static_cast<int>(c.ident));
    }
  }
  // XNU samples readiness again on an explicit enable or re-add, even
  // after EV_CLEAR consumed the last edge. Re-poll only this filter's
  // duplicate and retire any event already in flight under the old token.
  bool recheck = remarked || (c.flags & EV_ENABLE) || (k.enabled && (c.flags & EV_ADD));
  if (recheck && !(c.flags & EV_DISABLE) && k.edge_fd >= 0 && k.watch_key && !k.active) {
    if (int err = arm_edge(i, k.edge_fd, EPOLL_CTL_MOD)) return err;
  }
  if (!(k.kev.flags & EV_UDATA_SPECIFIC)) k.kev.udata = c.udata;
  if (c.flags & EV_ADD) {
    // XNU keeps the original delivery mode on a descriptor re-add (kqrearm).
    // Keep its epoll registration too, including an EV_CLEAR private duplicate.
    uint16_t keep = c.filter == EVFILT_USER ? EV_CLEAR : 0;
    if (is_io(c.filter) || c.filter == EVFILT_VNODE || c.filter == EVFILT_FS)
      keep = EV_CLEAR | EV_ONESHOT | EV_DISPATCH;
    k.kev.flags = static_cast<uint16_t>((k.kev.flags & (EV_EOF | keep)) | (c.flags & ~keep));
    if (c.filter == EVFILT_SOCK && k.kev.fflags != c.fflags) {
      // Re-enabling the same watch does not replay a FIN. Subscribing anew to
      // an already asserted level does, even if epoll has no new edge for it.
      uint32_t added = c.fflags & ~k.kev.fflags;
      k.kev.fflags = c.fflags;
      if (!(k.sock_state & c.fflags)) k.active = false;
      if (added & k.sock_state) k.active = true;
      sync_active(i);
      if (k.in_epoll) {
        k.in_epoll = !k.active && epoll_events(k) != 0;
        update_epoll(static_cast<int>(c.ident));
      }
    }
    if (c.filter == EVFILT_MACHPORT) {
      k.kev.fflags = c.fflags;
      k.kev.ext[0] = c.ext[0];
      k.kev.ext[1] = c.ext[1];
    }
    if (c.filter == EVFILT_TIMER) {
      k.kev.fflags = c.fflags;
      k.kev.data = c.data;
      timer_set(i);
    }
    // A descriptor knote re-added with EV_ADD is watched again if it is still enabled
    // and inactive (epoll_arm is a no-op if already armed or edge-watched).
    if (k.enabled && !k.active && !(c.flags & EV_DISABLE) &&
        is_io(c.filter))
      epoll_arm(i);
  }
  if (c.filter == EVFILT_USER) {
    uint32_t ctrl = c.fflags & 0xc0000000u, ff = c.fflags & 0x00ffffffu;
    if (ctrl == 0x40000000u) k.kev.fflags &= ff;        // NOTE_FFAND
    else if (ctrl == 0x80000000u) k.kev.fflags |= ff;   // NOTE_FFOR
    else if (ctrl == 0xc0000000u) k.kev.fflags = ff;    // NOTE_FFCOPY
    k.kev.data = c.data;
    if (c.fflags & NOTE_TRIGGER) activate(i);
  }
  if (c.flags & EV_DISABLE) {
    k.enabled = false;
    active_list_remove(i);
  }
  if ((c.flags & EV_ENABLE) ||
      ((c.filter == EVFILT_SOCK || (c.filter == EVFILT_MACHPORT && k.enabled)) &&
       (c.flags & (EV_ADD | EV_DISABLE)) == EV_ADD)) {
    if (!k.enabled && c.filter == EVFILT_TIMER && k.interval && k.fired && k.deadline) {
      // Fold in missed periods before this call can collect the pending
      // event. Resume timing even if the next deadline is still ahead.
      uint64_t now = commpage::absolute_time();
      if (k.deadline <= now) advance_periods(k, now);
      kick_timers();
    }
    k.enabled = true;
    sync_active(i);
    if (is_io(k.kev.filter) || (k.kev.filter == EVFILT_SOCK && !k.active && sock_can_arm(k)))
      epoll_arm(i);
    if (k.kev.filter == EVFILT_MACHPORT) {
      struct Pin {
        Kq& q;
        explicit Pin(Kq& queue) : q(queue) { ++q.active_refs; }
        ~Pin() { --q.active_refs; }
      } pin(g_kqs[kq]);
      uint32_t sz;
      uint64_t cookie = k.hook_cookie;
      uint32_t port = static_cast<uint32_t>(k.kev.ident);
      const uint64_t key = k.watch_key;
      temp_unlock();
      bool ready = key && ipc::peek(port, &sz, nullptr, key);
      g_lock.lock();
      if (!g_knotes[i].used || g_knotes[i].dying || g_knotes[i].hook_cookie != cookie ||
          g_kqs[kq].fd == -2)
        return g_kqs[kq].fd == -2 ? d::EBADF_ : 0;
      if (ready) {
        g_knotes[i].active = true;
        sync_active(i);
      }
    }
    if (g_knotes[i].active) activate(i);
  }
  if (k.vnode && k.enabled && (c.flags & (EV_ADD | EV_ENABLE))) vnode_post(i, 0);  // looked at again
  return 0;
}

// Produces the event for an active knote; false if it is no longer active.
// The debounce check of workloop changes: *addr & mask must still be value.
// Returns 0 when fresh, 1 when stale, or -1 when addr is unreadable (EFAULT).
int wl_check_stale(const Kev& c) {
  uint64_t addr = c.ext[1];
  if (!addr) return 0;
  uint64_t cur = 0;
  if (!trap::copy_in(&cur, addr, 8)) return -1;
  uint64_t mask = c.ext[2];  // XNU: (value at addr & mask) != (expected & mask); 0 never stale
  return (cur & mask) != (c.ext[3] & mask) ? 1 : 0;
}

// Called with g_lock held; may drop it to receive a message.
void (*g_aio_taken)(uint64_t aiocb);  // post_aio's `taken`

bool produce(int i, Kev* out, uint64_t* data_top, uint64_t* data_bottom, bool stack_data) {
  Knote& k = g_knotes[i];
  *out = k.kev;
  out->flags = static_cast<uint16_t>(k.kev.flags & (EV_EOF | EV_ONESHOT | EV_CLEAR | EV_DISPATCH | EV_UDATA_SPECIFIC));
  out->data = 0;
  switch (k.kev.filter) {
    case EVFILT_TIMER:
      out->data = k.fired;
      k.fired = 0;
      k.active = false;
      break;
    case EVFILT_SOCK:
      out->fflags = k.sock_state & k.kev.fflags;
      // SOCKEV_CONNECTED remains set after a peer FIN (XNU get_sockev_state).
      out->data = (k.sock_state & kDisconnected) ? 2 : 1;
      if (k.sock_state & kDisconnected)
        if (int e = trap::socket_event_error(static_cast<int>(k.kev.ident), true)) {
          out->data = e;  // filt_sockev_common: so_error in place of the state
          out->flags |= EV_EOF;
        }
      k.active = false;
      break;
    case EVFILT_AIO:  // ext: the request's error and return value; the request is done with
      k.active = false;
      if (g_aio_taken) g_aio_taken(k.kev.ident);
      break;
    case EVFILT_USER:
      out->data = k.kev.data;
      if (k.kev.flags & EV_CLEAR) k.active = false;
      break;
    case EVFILT_FS:
    case EVFILT_VNODE:  // XNU's note keeps what happened unless EV_CLEAR has it start again
      out->fflags = k.p_pending;
      if (k.kev.flags & EV_CLEAR) {
        k.p_pending = 0;
        k.active = false;
      }
      break;
    case EVFILT_READ:
    case EVFILT_EXCEPT:
    case EVFILT_WRITE: {
      int fd = static_cast<int>(k.kev.ident);
      out->fflags = 0;  // kn_fflags: what happened, not what was asked for
      if (k.vnode) {
        out->data = k.kev.filter == EVFILT_WRITE ? 1 : file_left(fd);
        k.active = out->data && !(k.kev.flags & EV_CLEAR);
        if (!out->data) {
          active_list_remove(i);
          return false;
        }
        break;
      }
      // Readiness looked at again at delivery, as XNU's filters do (filt_soread): the
      // activation is from an epoll wakeup that another thread may have consumed since
      // (libinfo's shared mDNSResponder connection read by a sibling search thread, then
      // DNSServiceProcessResult blocked in read until the daemon's 30 s timeout).
      const bool reading = is_read(k.kev.filter), oob = reading && (k.kev.fflags & NOTE_OOB);
      struct pollfd pf{fd, static_cast<short>(reading ? (POLLIN | POLLRDHUP | (oob ? POLLPRI : 0)) : POLLOUT), 0};
      int polled;
      do polled = poll(&pf, 1, 0);
      while (polled < 0 && errno == EINTR);
      // Anything else that fails the poll itself (EFAULT, ENOMEM) says nothing about the fd:
      // delivered as before, on the epoll wakeup that activated it.
      if (polled == 0) {
        k.active = false;
        active_list_remove(i);
        epoll_arm(i);  // not delivered: still enabled, waits for the next readiness
        return false;
      }
      if (below_mark(k)) {  // read since, or asked for more
        k.active = false;
        active_list_remove(i);
        activate_io(i);
        return false;
      }
      int avail = 0;
      if (oob && polled > 0 && (pf.revents & POLLPRI)) {
        out->fflags = NOTE_OOB;
        // filt_soread_common: the bytes past the mark.
        // shortcut: 0 until the reader is at the mark, as Linux counts only what is before it;
        // and Linux forgets the mark with a recv(MSG_OOB), XNU once it is read past.
        out->data = at_oob_mark(fd) ? peek_size(fd) : 0;
        k.active = false;
        break;
      }
      if (polled > 0 && at_end(k, static_cast<uint32_t>(pf.revents))) {
        k.kev.flags |= EV_EOF;  // ended since the wakeup
        out->flags |= EV_EOF;
      }
      if (reading) {
        if (ioctl(fd, FIONREAD, &avail) != 0) {
          // A listening socket: the data is its queue's length in XNU, which Linux does not
          // tell. One at least, or it would not be readable.
          int listening = 0;
          socklen_t len = sizeof listening;
          avail = !getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &len) && listening ? 1 : 0;
        } else if (avail == 0 && trap::icmp_poll_err_is_readable(fd)) {
          avail = 56;
        } else if (avail == 0) {
          avail = peek_size(fd);
        }
      }
      if (k.kev.filter == EVFILT_WRITE) avail = send_space(fd);
      else if (const int minor = bpf::minor_of(fd); minor >= 0) avail = bpf::readable(minor);
      // The end of a connection tells its error (so_error).
      if (k.kev.flags & EV_EOF) out->fflags = trap::socket_event_error(fd, pf.revents & POLLERR);
      out->data = avail;
      k.active = false;
      break;
    }
    case EVFILT_MACHPORT: {
      uint32_t name = static_cast<uint32_t>(k.kev.ident);
      const uint64_t key = k.watch_key;
      if (!key) {
        k.active = false;
        return false;
      }
      uint32_t size = 0, member = name;
      // g_lock is dropped to look at the port. A message that arrives meanwhile activates
      // the knote (port_ready / ports_ready), and what is found here must not undo that:
      // the knote stays active unless nothing arrived since.
      uint32_t seen = k.activations;
      if (k.kev.fflags & MACH_RCV_MSG) {
        const uint64_t ext0 = k.kev.ext[0];
        const uint64_t ext1 = k.kev.ext[1];
        const bool use_data_out = !ext1 && data_top && data_bottom;
        uint64_t buf = ext0;
        uint32_t cap = ext1 > UINT32_MAX ? UINT32_MAX : static_cast<uint32_t>(ext1);
        uint64_t opts = k.kev.fflags | 0x4 /*LARGE*/;
        if (use_data_out) {
          const uint64_t room = *data_top > *data_bottom ? *data_top - *data_bottom : 0;
          cap = room > UINT32_MAX ? UINT32_MAX : static_cast<uint32_t>(room);
          buf = *data_bottom;  // filled from the bottom, then moved to the top if stack_data
        }
        temp_unlock();
        uint32_t got = 0;
        bool more = false;
        uint64_t r = ipc::receive_into(name, opts, buf, cap, &got, &member, &more, key);
        if (r == 0x10004003 || r == 0x10004002 || r == 0x10004009) {
          g_lock.lock();
          k.active = (r == 0x10004003) && (k.activations != seen);
          sync_active(i);
          return false;
        }
        if (r == 0 && use_data_out) {
          const uint64_t room = *data_top > *data_bottom ? *data_top - *data_bottom : 0;
          const uint64_t full = uint64_t{got} + ipc::trailer_size(opts);
          if (full > room) {
            r = 0x10004008;  // MACH_RCV_INVALID_DATA
          } else if (stack_data) {
            uint64_t dst = (*data_top - full) & ~7ull;
            if (dst < *data_bottom) dst = *data_bottom;
            if (dst == buf) {
              *data_top = dst;
            } else {
              std::vector<uint8_t> tmp(full);
              if (trap::copy_in(tmp.data(), buf, full) && trap::copy_out(dst, tmp.data(), full)) {
                buf = dst;
                *data_top = dst;
              } else {
                r = 0x10004008;  // MACH_RCV_INVALID_DATA
              }
            }
          } else {
            const uint64_t next = saturating_add(buf, full);
            const uint64_t aligned = next <= UINT64_MAX - 7ull ? ((next + 7ull) & ~7ull) : next;
            *data_bottom = aligned < *data_top ? aligned : *data_top;
          }
        }
        if (r) ILOG(kMissing, "machport knote %#x: receive %#llx (cap %u got %u, stack %d, ext %#llx/%#llx)", name,
                    (unsigned long long)r, cap, got, stack_data, (unsigned long long)ext0, (unsigned long long)ext1);
        out->fflags = static_cast<uint32_t>(r);
        out->ext[0] = r == 0 ? buf : 0;
        out->ext[1] = r == 0 || r == 0x10004004 ? got : 0;
        out->data = r == 0x10004004 ? member : 0;  // MACH_RCV_LARGE_IDENTITY
        g_lock.lock();
        k.active = more || k.activations != seen;
      } else {
        temp_unlock();
        bool ready = ipc::peek(name, &size, &member, key);
        if (!ready) {
          g_lock.lock();
          k.active = k.activations != seen;
          sync_active(i);
          return false;
        }
        // Readiness only: the name of the port with a message; fflags carries receive
        // results, none here (the registration's fflags stay in the knote).
        out->data = member;
        out->fflags = 0;
        g_lock.lock();
        k.active = true;
      }
      break;
    }
    case EVFILT_SIGNAL: {
      // XNU: the number of signals posted since the last delivery, then reset (EV_CLEAR). Read
      // here, not only from the note's pending count, so a signal posted meanwhile is not lost.
      uint32_t total = proc::signal_posts(proc::self_pid(), static_cast<int32_t>(k.kev.ident));
      uint32_t pending = total - k.sig_total;
      k.sig_total = total;
      k.active = false;
      if (!pending) {
        active_list_remove(i);
        return false;
      }
      out->data = pending;
      break;
    }
    case EVFILT_PROC: {
      uint32_t notes = k.p_pending;
      k.p_pending = 0;
      k.active = false;
      if (!notes) {
        active_list_remove(i);
        return false;
      }
      out->fflags = notes;
      if (notes & NOTE_EXIT) {
        if (k.kev.fflags & NOTE_EXITSTATUS) out->data = k.p_status;
        out->flags |= EV_EOF | EV_ONESHOT;
        k.kev.flags |= EV_EOF | EV_ONESHOT;  // gone after this event (XNU)
      }
      break;
    }
    case EVFILT_MEMORYSTATUS: {
      uint32_t level = k.p_pending;
      k.p_pending = 0;
      k.active = false;
      if (!level) return false;
      out->fflags = level;
      break;
    }
    case EVFILT_WORKLOOP:
      k.active = false;  // the thread request is being served
      // The request's debounce (queue state address, mask, value) checked again now: a
      // queue that went idle meanwhile must not get a thread (libdispatch asserts on it;
      // it pokes again when it enqueues).
      if ((k.kev.fflags & NOTE_WL_THREAD_REQUEST) && k.kev.ext[1] && wl_check_stale(k.kev) != 0) {
        active_list_remove(i);
        ILOG(kTrap, "  wl thread request %#llx stale or unreadable at delivery: parked",
             (unsigned long long)k.kev.ident);
        return false;
      }
      if ((k.kev.fflags & NOTE_WL_THREAD_REQUEST) && k.kev.ext[1]) {
        // Drain-locked by a thread (a sync owner): no servicer meanwhile, as in XNU. The
        // request stays pending and is looked at again on the workloop's next change.
        uint64_t cur = 0;
        if (!trap::copy_in(&cur, k.kev.ext[1], 8)) {
          active_list_remove(i);
          ILOG(kTrap, "  wl thread request %#llx unreadable owner at delivery: parked",
               (unsigned long long)k.kev.ident);
          return false;
        }
        uint32_t lock_owner = static_cast<uint32_t>(cur) & ~3u;
        // A preceding Mach receive can drop g_lock and let another workloop
        // collect. Only this queue's servicer can already own its drain lock.
        if (lock_owner && (lock_owner | 3u) != g_kqs[k.kq].servicer) {
          k.active = true;  // looked at again when the workloop changes (the unlock pokes it)
          sync_active(i);
          ILOG(kTrap, "  wl thread request %#llx held: queue owned by %#x", (unsigned long long)k.kev.ident,
               lock_owner | 3u);
          return false;
        }
      }
      break;
    default:
      k.active = false;
      break;
  }
  if (k.kev.filter == EVFILT_WORKLOOP) {
    sync_active(i);
    return true;
  }
  constexpr uint16_t kDispatch2 = EV_DISPATCH | EV_UDATA_SPECIFIC;
  if ((k.kev.flags & EV_ONESHOT) && (k.kev.flags & kDispatch2) != kDispatch2) {
    drop(i);
  } else if (k.kev.flags & (EV_DISPATCH | EV_ONESHOT)) {
    // XNU (EV_DISPATCH2 + ONESHOT): disabled, dropped by the owner's EV_DELETE.
    k.enabled = false;
    active_list_remove(i);
  } else {
    if (k.used && !k.dying && k.enabled && k.active) {
      // Round-robin: requeue a still-active knote at the tail so level-triggered
      // or multi-message knotes do not starve other pending events.
      // A singleton is already last. Keep its readiness asserted.
      if (k.active_next != i + 1) {
        active_list_remove(i);
        active_list_add(i);
      }
    } else {
      active_list_remove(i);
    }
    if (is_io(k.kev.filter) || (k.kev.filter == EVFILT_SOCK && sock_can_arm(k))) {
      epoll_arm(i);
    }
  }
  return true;
}

void try_reclaim_closed_kq(int kq) {
  Kq& q = g_kqs[kq];
  if (q.used && !q.workq && q.fd == -2 && !q.knote_head && q.active_refs == 0 &&
      q.waiters.load(std::memory_order_acquire) == 0) {
    q.used = false;
    q.fd_watched = false;
    q.fd_signaled = false;
  }
}

int collect(int kq, Kev* out, int max, uint64_t* data_top, uint64_t* data_bottom, bool stack_data,
            int manager = -1, bool skip_wl = false) {
  if (max <= 0) return 0;
  int cands[128];
  int nc = 0;
  int n = 0;
  // A full batch can deliver nothing: descriptors drained since they became readable (produce
  // looks again), a port found empty, a process watch with no notes, a stale workloop thread
  // request. The knotes after it may still be ready, and their wakeup is already spent, so
  // the scan goes on while a batch empties itself. A pass counts the candidates it took out
  // of the scan (no longer active, enabled or there); the next batch starts past them. One
  // that stays active undelivered (a port that a message reached meanwhile, a workloop
  // request held by a foreign drain owner) is no progress, so a batch of those alone stops
  // the loop: each further pass has taken knotes out, which only a new activation, from
  // another thread while produce dropped g_lock, puts back.
  bool again;
  do {
    nc = 0;
    if (uint16_t head = g_kqs[kq].active_head) {
      uint16_t cur = head;
      do {
        int i = cur - 1;
        Knote& k = g_knotes[i];
        cur = k.active_next;
        if (!k.enabled || !k.active || k.busy) continue;
        if (skip_wl && k.kev.filter == EVFILT_WORKLOOP) continue;
        if (manager >= 0 && is_manager(k.kev.qos) != (manager == 1)) continue;
        cands[nc++] = i;
      } while (cur != head && nc < 128);
    }
    int progress = 0;
    for (int ci = 0; ci < nc && n < max; ++ci) {
      int i = cands[ci];
      Knote& k = g_knotes[i];
      if (!k.used || k.kq != kq || !k.enabled || !k.active || k.busy) continue;
      if (skip_wl && k.kev.filter == EVFILT_WORKLOOP) continue;
      if (manager >= 0 && is_manager(k.kev.qos) != (manager == 1)) continue;
      // Busy while produced: produce may drop g_lock (to receive a message), and the knote
      // must not be delivered twice or deleted under it.
      k.busy = true;
      bool got = produce(i, &out[n], data_top, data_bottom, stack_data);
      g_knotes[i].busy = false;
      if (got) { g_knotes[i].delivered++; record('E', kq, out[n]); ++n; }
      else if (!g_knotes[i].used || g_knotes[i].dying || !g_knotes[i].enabled || !g_knotes[i].active)
        ++progress;
      if (g_knotes[i].used && g_knotes[i].dying) {
        drop(i);
        try_reclaim_closed_kq(kq);
      }
      if (g_busy_waiters > 0) {
        g_busy_seq.fetch_add(1, std::memory_order_release);
        queue_wake(&g_busy_seq, true);
      }
    }
    again = n == 0 && nc == 128 && progress > 0;
  } while (again);
  return n;
}

struct QueueFd { int fd, queue; };
std::vector<QueueFd> g_queue_fds;

int kq_from_fd(int fd) {
  for (auto entry : g_queue_fds)
    if (entry.fd == fd) return entry.queue;
  return -1;
}

// Keep the knotes until the last descriptor is gone. Only that close retires the queue.
void release_queue_fd(int fd) {
  for (auto& entry : g_queue_fds) {
    if (entry.fd != fd) continue;
    int queue = entry.queue;
    unmark_kq_fd(fd);
    entry = g_queue_fds.back();
    g_queue_fds.pop_back();
    Kq& q = g_kqs[queue];
    if (q.fd != fd) return;
    for (auto other : g_queue_fds) {
      if (other.queue != queue) continue;
      q.fd = other.fd;
      return;
    }
    // The last descriptor is gone: a later socket may reuse its number. Don't signal the
    // socket or close it in a forked child. -1 is reserved for workloops and workqueues.
    q.fd = -2;
    ++q.active_refs;
    bool dropped_any;
    do {
      dropped_any = false;
      for (uint16_t cur = q.knote_head; cur; cur = g_knotes[cur - 1].kq_next) {
        int i = cur - 1;
        Knote& k = g_knotes[i];
        if (!k.used || k.dying) continue;
        if (k.busy) {
          k.enabled = false;
          k.active = false;
          k.dying = true;
          active_list_remove(i);
          if (k.edge_fd >= 0) unwatch_edge(k);
          if (k.in_epoll) {
            k.in_epoll = false;
            update_epoll(static_cast<int>(k.kev.ident));
          }
        } else {
          drop(i);
          dropped_any = true;
          break;
        }
      }
    } while (dropped_any);
    q.seq.fetch_add(1, std::memory_order_release);
    if (q.waiters.load(std::memory_order_acquire) > 0) queue_wake(&q.seq, true);
    --q.active_refs;
    try_reclaim_closed_kq(queue);
    return;
  }
}

int workq_kq() {
  if (g_workq_kq < 0) {
    for (int i = 0; i < kMaxKqs; ++i)
      if (!g_kqs[i].used) {
        g_kqs[i].used = true;
        g_kqs[i].workq = true;
        g_kqs[i].fd = -1;
        g_kqs[i].knote_head = 0;
        g_kqs[i].active_head = 0;
        g_kqs[i].active_refs = 0;
        g_kqs[i].waiters.store(0, std::memory_order_relaxed);
        g_workq_kq = i;
        if (i >= g_kq_end) g_kq_end = i + 1;
        break;
      }
  }
  return g_workq_kq;
}

// Converts between the user forms and Kev; false where the guest memory cannot be copied.
uint32_t stride(int which) { return which == 374 ? 72 : which == 369 ? 48 : 32; }

bool load(uint64_t addr, int which, Kev* out) {
  uint8_t p[72];
  if (!trap::copy_in(p, addr, stride(which))) return false;
  Kev k{};
  if (which == 374) {
    memcpy(&k, p, 72);
  } else if (which == 369) {  // kevent64_s: ident, filter, flags, fflags, data, udata, ext[2]
    memcpy(&k.ident, p, 8);
    memcpy(&k.filter, p + 8, 2);
    memcpy(&k.flags, p + 10, 2);
    memcpy(&k.fflags, p + 12, 4);
    memcpy(&k.data, p + 16, 8);
    memcpy(&k.udata, p + 24, 8);
    memcpy(&k.ext[0], p + 32, 16);
  } else {  // struct kevent: ident, filter, flags, fflags, data, udata (32 bytes)
    memcpy(&k.ident, p, 8);
    memcpy(&k.filter, p + 8, 2);
    memcpy(&k.flags, p + 10, 2);
    memcpy(&k.fflags, p + 12, 4);
    memcpy(&k.data, p + 16, 8);
    memcpy(&k.udata, p + 24, 8);
  }
  *out = k;
  return true;
}

bool store(uint64_t addr, int which, const Kev& k) {
  uint8_t p[72];
  if (which == 374) {
    memcpy(p, &k, 72);
  } else {
    memcpy(p, &k.ident, 8);
    memcpy(p + 8, &k.filter, 2);
    memcpy(p + 10, &k.flags, 2);
    memcpy(p + 12, &k.fflags, 4);
    memcpy(p + 16, &k.data, 8);
    memcpy(p + 24, &k.udata, 8);
    if (which == 369) memcpy(p + 32, &k.ext[0], 16);
  }
  return trap::copy_out(addr, p, stride(which));
}

// A workloop is a dynamic kqueue: it exists while something refers to it (a knote, the
// thread servicing or owning it, a thread request, kqueue_workloop_ctl's creation) and a
// later kevent_id with its id makes a new one. The slots of those nothing refers to are
// taken back when a new workloop finds none free.
int reclaim_closed_kqs() {
  int freed = 0;
  for (int i = 0; i < g_kq_end; ++i) {
    Kq& q = g_kqs[i];
    if (!q.used || q.workq || q.fd != -2 || q.knote_head || q.active_refs != 0) continue;
    if (q.waiters.load(std::memory_order_acquire) == 0) {
      q.used = false;
      ++freed;
    }
  }
  return freed;
}

int reclaim_workloops() {
  int freed = reclaim_closed_kqs();
  for (int i = 0; i < g_kq_end; ++i) {
    Kq& q = g_kqs[i];
    if (!q.used || q.workq || q.fd != -1 || i == g_workq_kq) continue;  // not a workloop
    if (q.held || q.servicing || q.requested || q.owner || q.knote_head || q.active_refs) continue;
    q.used = false;
    q.wl_id = 0;
    ++freed;
  }
  if (freed > 0) wl_hash_rebuild();
  return freed;
}

int find_workloop(uint64_t id, bool create) {
  if (id) {
    int hit = wl_hash_find(id);
    if (hit >= 0) return hit;
  } else {
    for (int i = 0; i < g_kq_end; ++i)
      if (g_kqs[i].used && !g_kqs[i].workq && g_kqs[i].fd == -1 && g_kqs[i].wl_id == 0) return i;
  }
  if (!create) return -1;
  for (int pass = 0; pass < 2; ++pass) {
    if (pass == 1 && reclaim_workloops() == 0) break;
    for (int i = 0; i < kMaxKqs; ++i) {
      if (g_kqs[i].used) continue;
      Kq& q = g_kqs[i];
      q.used = true;
      q.workq = false;
      q.fd = -1;
      q.knote_head = 0;
      q.active_head = 0;
      q.active_refs = 0;
      q.waiters.store(0, std::memory_order_relaxed);
      q.wl_id = id;
      q.servicing = false;
      q.servicer = 0;
      q.requested = false;
      q.wl_qos = 0;
      q.owner = 0;
      q.held = false;
      if (i >= g_kq_end) g_kq_end = i + 1;
      wl_hash_insert(id, i);
      return i;
    }
  }
  ILOG(kMissing, "out of kqueues: %d workloops are all in use", kMaxKqs);
  return -1;
}


// EVFILT_WORKLOOP changes. Called with g_lock held; SYNC_WAIT drops it while waiting.
int apply_workloop(int kq, const Kev& c) {
  Kq& q = g_kqs[kq];
  if (log_on(Log::kTrap)) {
    uint64_t cur = 0;
    if (c.ext[1]) (void)trap::copy_in(&cur, c.ext[1], 8);
    logf("  wl %#llx change ident %#llx flags %#x fflags %#x qos %#x ext %#llx/%#llx/%#llx/%#llx cur %#llx",
         (unsigned long long)q.wl_id, (unsigned long long)c.ident, c.flags, c.fflags, c.qos,
         (unsigned long long)c.ext[0], (unsigned long long)c.ext[1], (unsigned long long)c.ext[2],
         (unsigned long long)c.ext[3], (unsigned long long)cur);
  }
  int stale_rc = wl_check_stale(c);
  if (stale_rc < 0) return d::EFAULT_;
  bool stale = stale_rc > 0;
  record(stale ? 'S' : 'W', kq, c, static_cast<int>(q.owner));
  if (c.fflags & NOTE_WL_DISCOVER_INTERMEDIATE) {
    // iOS 17+/27+ libdispatch emits fflags=0x388 (NOTE_WL_SYNC_WAKE | NOTE_WL_DISCOVER_OWNER |
    // NOTE_WL_IGNORE_ESTALE | 0x200) when waiting on a child queue targeting this workloop
    // whose intermediate owner may itself be sleeping in NOTE_WL_SYNC_WAIT on this workloop.
    // It is purely a turnstile QoS-inheritance hint (ext[1] points to the child queue's
    // dq_state, not the workloop's): we must not overwrite q.owner, create a stray knote, or
    // wake the intermediate thread prematurely.
    return 0;
  }
  if (!stale && (c.fflags & NOTE_WL_DISCOVER_OWNER) && c.ext[1]) {
    uint64_t cur = 0;
    if (!trap::copy_in(&cur, c.ext[1], 8)) return d::EFAULT_;
    uint32_t name = static_cast<uint32_t>(cur) & ~3u;
    if (name) {
      uint32_t owner = name | 3u;  // the low two bits are libdispatch's flags
      // XNU: if already tracked as servicer, don't also track as owner.
      q.owner = (q.servicing && q.servicer == owner) ? 0 : owner;
      if (q.owner) arm_wl_watchdog();
    }
  }
  if (c.fflags & NOTE_WL_END_OWNERSHIP) {
    // XNU: NOTE_WL_IGNORE_ESTALE / ESTALE does not suppress NOTE_WL_END_OWNERSHIP.
    ThreadHost* th = current_thread();
    if (th && q.owner == th->thread_port) {
      q.owner = 0;
      arm_wl_watchdog();
    }
  }
  if (q.active_head && !q.owner && !q.servicing && !q.requested && !wl_lock_owner(kq)) {
    // Ownership ended (or was never held): pending work gets a thread now.
    q.requested = true;
    threads::workloop_request(q.wl_id, q.wl_qos);
  }
  if (stale) {
    // XNU: with NOTE_WL_IGNORE_ESTALE a stale change is dropped silently (no activation).
    if (c.fflags & NOTE_WL_IGNORE_ESTALE) return 0;
    uint64_t cur = 0;
    (void)trap::copy_in(&cur, c.ext[1], 8);
    ILOG(kMissing, "workloop %#llx stale: ident %#llx fflags %#x have %#llx want %#llx mask %#llx",
         (unsigned long long)q.wl_id, (unsigned long long)c.ident, c.fflags, (unsigned long long)cur,
         (unsigned long long)c.ext[3], (unsigned long long)c.ext[2]);
    return 70;  // ESTALE
  }
  int i = find(kq, c.ident, EVFILT_WORKLOOP, 0, false);
  if (c.fflags & NOTE_WL_THREAD_REQUEST) {
    if (c.flags & EV_DELETE) {
      if (i >= 0) detach_knote(i);
      if (!(c.flags & EV_ADD)) return 0;
      return 0;  // ASYNC_LEAVE: request withdrawn
    }
    if (i < 0) {
      i = free_knote();
      if (i < 0) return d::ENOMEM_;
      g_knotes[i] = {};
      attach_knote(i, kq);
    }
    g_knotes[i].kev = c;
    g_knotes[i].enabled = true;
    if ((static_cast<uint32_t>(c.qos) >> 8) & 0x3fff) {
      q.wl_qos = c.qos;
      activate(i);
    } else {
      // No QoS: the request stays registered but drives no thread (libdispatch parks it
      // this way when a sync owner took the queue).
      g_knotes[i].active = false;
      active_list_remove(i);
      ILOG(kTrap, "  wl %#llx thread request parked (qos 0)", (unsigned long long)q.wl_id);
    }
    return 0;
  }
  if (c.fflags & NOTE_WL_SYNC_WAKE) {
    if (c.flags & EV_DELETE) {  // wake and drop: the waiter sees its knote gone and returns
      if (i < 0) return d::ENOENT_;
      detach_knote(i);
      g_wl_seq[i].fetch_add(1, std::memory_order_release);
      if (g_wl_waiters[i] > 0) queue_wake(&g_wl_seq[i], true);
      return 0;
    }
    if (i < 0) {
      i = free_knote();
      if (i < 0) return d::ENOMEM_;
      g_knotes[i] = {};
      attach_knote(i, kq);
      g_knotes[i].kev = c;
    }
    if (!(c.fflags & NOTE_WL_DISCOVER_OWNER) || c.ext[1] == 0 || true) {
      g_knotes[i].wl_woken = true;
      g_wl_seq[i].fetch_add(1, std::memory_order_release);
      if (g_wl_waiters[i] > 0) queue_wake(&g_wl_seq[i], true);
    }
    return 0;
  }
  if (c.fflags & NOTE_WL_SYNC_WAIT) {
    if (i < 0) {
      i = free_knote();
      if (i < 0) return d::ENOMEM_;
      g_knotes[i] = {};
      attach_knote(i, kq);
      g_knotes[i].kev = c;
    }
    // The waker deletes the knote (EV_DELETE) and the slot may go to a new knote before
    // this thread runs again: the token tells this wait's knote from a later tenant.
    static uint32_t next_token = 0;
    uint32_t token = ++next_token ? next_token : ++next_token;
    g_knotes[i].wait_token = token;
    auto mine = [&] { return g_knotes[i].used && g_knotes[i].wait_token == token; };
    if (mine() && !g_knotes[i].wl_woken) {
      ++g_wl_waiters[i];
      while (mine() && !g_knotes[i].wl_woken && !thread_ending()) {
        uint32_t seq = g_wl_seq[i].load(std::memory_order_acquire);
        temp_unlock();
        {
          threads::BlockingGuard bg;
          futex_call(&g_wl_seq[i], FUTEX_WAIT_PRIVATE, static_cast<int>(seq));
        }
        g_lock.lock();
      }
      --g_wl_waiters[i];
      if (thread_ending()) {
        // There may be no owner left to wake us during exec. A waker
        // could already have deleted and recycled the slot.
        if (mine()) detach_knote(i);
        return d::EINTR_;
      }
    }
    if (mine()) g_knotes[i].wl_woken = false;
    return 0;
  }
  return 0;  // DISCOVER / ownership updates
}

}  // namespace

int workloop_collect(uint64_t id, uint64_t changes, int nchanges, uint64_t list,
                     uint64_t data_buf, uint64_t data_size, uint64_t* data_left, bool returning,
                     uint32_t thread) {
  KevHold h;
  int kq = find_workloop(id, true);
  if (kq < 0) {
    *data_left = data_size;
    return 0;
  }
  KqPin pin(kq);
  // One servicer at a time: another thread finds nothing to do. Its request is spent
  // (the servicer rescans for work when it finishes), or later activations would see
  // a request outstanding forever and never ask for a thread. Its changes still apply:
  // a thread that served the queue earlier returns with the re-enables of what it handled.
  if (!returning) g_kqs[kq].requested = false;
  // Changes that fail come back to the thread as EV_ERROR events (libdispatch redrives
  // ESTALE ones), ahead of the ready events.
  Kev errs[16];
  int nerr = 0;
  for (int i = 0; i < nchanges; ++i) {
    Kev ch{};
    const uint64_t addr = changes + static_cast<uint64_t>(i) * 72;
    if (!load(addr, 374, &ch)) {
      ILOG(kMissing, "workloop %#llx change %d: EFAULT at %#llx", (unsigned long long)id, i,
           (unsigned long long)addr);
      Kev err_ev{};
      err_ev.flags = EV_ERROR;
      err_ev.data = d::EFAULT_;
      errs[nerr < 16 ? nerr++ : 15] = err_ev;
      break;
    }
    int err = ch.filter == EVFILT_WORKLOOP ? apply_workloop(kq, ch) : apply(kq, ch);
    if (err && nerr < 16) {
      ch.flags |= EV_ERROR;
      ch.data = err;
      if (ch.filter == EVFILT_WORKLOOP && ch.ext[1]) (void)trap::copy_in(&ch.ext[3], ch.ext[1], 8);
      errs[nerr++] = ch;
    }
  }
  Kq& q = g_kqs[kq];
  // A thread request fires once per poke (EV_ADD|EV_ENABLE); one still registered at
  // return does not ask for another round by itself.
  (void)returning;
  uint64_t bottom = data_buf;
  uint64_t top = data_buf + data_size;
  Kev evs[16];
  for (int i = 0; i < nerr; ++i) evs[i] = errs[i];
  // Applying a change can drop g_lock (e.g. EV_ENABLE checks a Mach port).
  // Check the current servicer now, not the one observed before the changes.
  if (q.servicing && q.servicer != thread) {
    // Only the failed changes go back; the servicer picks up what the changes enabled.
    if ((nerr && !trap::copy_out(list, evs, static_cast<size_t>(nerr) * 72)) ||
        !trap::copy_out(list - 8, &id, 8)) {
      *data_left = data_size;
      return 0;
    }
    *data_left = data_size;
    return nerr;
  }
  // The servicer is known before collecting: producing an event may drop g_lock, and a
  // second thread must not start serving the queue meanwhile.
  q.servicing = true;
  q.servicer = thread;
  // Owned by another thread: its thread request waits for the owner (XNU binds no
  // servicer then); other events still go to this thread.
  const bool skip_wl = q.owner && q.owner != thread;
  int n = nerr + collect(kq, evs + nerr, 16 - nerr, &top, &bottom, true, -1, skip_wl);
  q.servicing = n > 0;
  q.servicer = n > 0 ? thread : 0;
  if (q.servicing) arm_wl_watchdog();
  if (n == 0 && q.active_head && !q.requested && !q.owner && !wl_lock_owner(kq)) {
    // Work that arrived while it was being served gets a new thread.
    q.requested = true;
    threads::workloop_request(q.wl_id, q.wl_qos);
  }
  if ((n && !trap::copy_out(list, evs, static_cast<size_t>(n) * 72)) ||
      !trap::copy_out(list - 8, &id, 8)) {
    q.servicing = false;
    q.servicer = 0;
    if (q.active_head && !q.requested && !q.owner && !wl_lock_owner(kq)) {
      q.requested = true;
      threads::workloop_request(q.wl_id, q.wl_qos);
    }
    *data_left = top - data_buf;
    return 0;
  }
  *data_left = top - data_buf;
  if (n) ILOG(kTrap, "  wl %#llx served by port %#x", (unsigned long long)id, thread);
  {
    Kev b{};
    b.ident = id;
    b.filter = 0;
    b.flags = static_cast<uint16_t>(returning);
    b.fflags = static_cast<uint32_t>(n);
    record('B', kq, b, static_cast<int>(thread));
  }
  for (int i = 0; i < n; ++i)
    ILOG(kTrap, "  wl %#llx deliver ident %#llx filter %d fflags %#x", (unsigned long long)id,
         (unsigned long long)evs[i].ident, evs[i].filter, evs[i].fflags);
  return n;
}

void workloop_rebind_thread(uint64_t id, uint32_t old_thread, uint32_t new_thread) {
  if (!id || !old_thread || old_thread == new_thread) return;
  KevHold h;
  int kq = find_workloop(id, false);
  if (kq < 0) return;
  Kq& q = g_kqs[kq];
  if (q.servicing && q.servicer == old_thread) q.servicer = new_thread;
  if (q.owner == old_thread) q.owner = new_thread;
}

void socket_waiting(int fd) {
  mark_tracked_fd(fd);
  KevHold h;
  if (g_nwaiting < kMaxKnotes) {
    g_waiting[g_nwaiting++] = {fd, ++g_next_socket};
    sync_waiting_count();
  }
}

void fd_duplicated(int from, int to) {
  if (from < 0 || to < 0 || from == to) return;
  // A nonblocking connect has already left g_waiting, even before it has a peer.
  if (from < kSockBits && to < kSockBits && g_nwaiting_atomic.load(std::memory_order_acquire) == 0 &&
      !ever_tracked_fd(from) && !ever_tracked_fd(to))
    return;
  KevHold h;
  release_queue_fd(to);
  if (int queue = kq_from_fd(from); queue >= 0) {
    g_queue_fds.push_back({to, queue});
    mark_kq_fd(to);
    mark_tracked_fd(to);
  }
  forget_socket(to);
  bool started = connect_started(from);
  if (started) mark_tracked_fd(to);
  set_sock_connecting(to, started);
  uint64_t serial = waiting_socket(from);
  if (serial && g_nwaiting < kMaxKnotes) {
    mark_tracked_fd(to);
    g_waiting[g_nwaiting++] = {to, serial};
    sync_waiting_count();
  }
}

// A connect or listen releases the read and write filters on every descriptor
// for this socket. Only a connect also starts EVFILT_SOCK. Called with g_lock held.
static bool arm_waiting(int fd, bool connecting) {
  uint64_t serial = waiting_socket(fd);
  if (!serial) return false;
  for (int j = g_nwaiting - 1; j >= 0; --j) {
    if (g_waiting[j].serial != serial) continue;
    int alias = g_waiting[j].fd;
    g_waiting[j] = g_waiting[--g_nwaiting];
    sync_waiting_count();
    if (connecting) set_sock_connecting(alias, true);
    for (int i = 0; i < g_knote_end; ++i) {
      auto& k = g_knotes[i];
      if (!k.used || k.dying || k.kev.ident != uint64_t(alias)) continue;
      if (k.edge_fd >= 0) {
        if (int err = register_edge(i, k.edge_fd))
          ILOG(kMissing, "kevent: arming edge fd %d failed: errno %d", k.edge_fd, err);
      } else if (is_io(k.kev.filter) || (connecting && k.kev.filter == EVFILT_SOCK)) {
        epoll_arm(i);
      }
    }
  }
  return true;
}

// Android refuses SIOCATMARK to an app (EACCES); FIONREAD counts up to the mark, but for
// SO_OOBINLINE, whose mark is then not known.
bool at_oob_mark(int fd) {
  struct pollfd pf{fd, POLLPRI, 0};
  int n = 0;
  if (poll(&pf, 1, 0) <= 0 || !(pf.revents & POLLPRI)) return false;
  if (ioctl(fd, SIOCATMARK, &n) == 0) return n;
  return ioctl(fd, FIONREAD, &n) == 0 && n == 0;
}

void socket_ready(int fd) {
  if (g_nwaiting_atomic.load(std::memory_order_acquire) == 0) return;
  KevHold h;
  arm_waiting(fd, false);
}

void fd_gone(int fd) {
  if (fd < 0) return;
  if (fd < kSockBits && g_nwaiting_atomic.load(std::memory_order_acquire) == 0 && !ever_tracked_fd(fd)) return;
  KevHold h;
  release_queue_fd(fd);
  forget_socket(fd);
  set_sock_connecting(fd, false);
}

void socket_connecting(int fd) {
  mark_tracked_fd(fd);
  KevHold h;
  if (arm_waiting(fd, true)) return;
  set_sock_connecting(fd, true);
  for (int i = 0; i < g_knote_end; ++i) {
    auto& k = g_knotes[i];
    if (k.used && !k.dying && k.kev.ident == uint64_t(fd) && k.kev.filter == EVFILT_SOCK) epoll_arm(i);
  }
}

void fd_replaced(int fd) {
  if (fd < 0) return;
  KevHold h;
  forget_socket(fd);
  set_fd_in_epoll(fd, false);
  set_fd_disarmed_epoll(fd, false);
  update_epoll(fd);  // the old file's registration went with it: ADD takes the new one
  // Loopback conversion replaces every alias, including the edge duplicate.
  // Wait for that duplicate's own dup3 before registering the new socket.
  for (int i = 0; i < g_knote_end; ++i) {
    auto& k = g_knotes[i];
    if (!k.used || k.edge_fd != fd) continue;
    k.watch_key = 0;
    if (int err = register_edge(i, fd))
      ILOG(kMissing, "kevent: restoring edge fd %d failed: errno %d", fd, err);
    break;
  }
}

// Network cleanup can acquire locks ordered before g_lock. Reserve the
// number instead of holding g_lock across that cleanup or the host syscall.
FdReplacement::FdReplacement(int fd) : fd_(fd) {
  if (fd < 0) return;
  KevHold h;
  g_replacing.push_back(fd);
}

FdReplacement::~FdReplacement() {
  if (fd_ < 0) return;
  KevHold h;
  for (int& fd : g_replacing) {
    if (fd != fd_) continue;
    fd = g_replacing.back();
    g_replacing.pop_back();
    break;
  }
}

int fd_closed(int fd) {
  if (fd < 0) return 0;
  if (fd < kEdgeFdMin && fd < kSockBits && !ever_tracked_fd(fd)) return 0;
  KevHold h;
  // A guest close or dup2 can target the private duplicate. Move the watch
  // while fd is still occupied, then leave fd itself to the caller.
  if (fd >= kEdgeFdMin) {
    for (int i = 0; i < g_knote_end; ++i) {
      auto& k = g_knotes[i];
      if (!k.used || k.edge_fd != fd) continue;
      if (int err = watch_edge(i, fd)) return err;
      break;
    }
  }
  if (fd == g_vnode_fd) place_vnode_fd(fd);  // a program closing every number
  release_queue_fd(fd);
  set_sock_connecting(fd, false);
  forget_socket(fd);
  for (int i = 0; i < g_knote_end; ++i) {
    auto& k = g_knotes[i];
    if (!k.used || k.dying || k.kev.ident != uint64_t(fd)) continue;
    if (!is_io(k.kev.filter) && k.kev.filter != EVFILT_SOCK && !k.vnode) continue;
    if (k.busy) {
      k.enabled = false;
      k.active = false;
      k.dying = true;
      active_list_remove(i);
      if (k.in_epoll) {
        k.in_epoll = false;
        update_epoll(fd);
      }
    } else {
      drop(i);
    }
  }
  if (fd_in_epoll(fd)) set_epoll_events(fd, 0);
  return 0;
}

void before_fork() { g_edge_lock.lock(); }

void after_fork(bool child) {
  if (child) new (&g_edge_lock) Lock();
  else g_edge_lock.unlock();
}

static void reset_queues(bool exec) {
  for (auto& w : g_sock_connecting)
    if (w) w = 0;
  // Spawn file actions can replace inherited descriptors without fd_closed.
  g_nwaiting = 0;
  g_nwaiting_atomic.store(0, std::memory_order_relaxed);
  g_ntimer_knotes = 0;
  g_timer_next_deadline = UINT64_MAX;
  g_timer_wake_mono_ns = UINT64_MAX;
  for (auto& w : g_ever_tracked_fd)
    if (w.load(std::memory_order_relaxed)) w.store(0, std::memory_order_relaxed);
  // The host epoll instance survives exec. Detach this image's watches
  // before discarding the tables. A fork child must leave its parent's
  // watches alone and only close the inherited duplicates below (its own
  // process slot follows nothing yet: proc::reset_watch_slot).
  if (exec) {
    for (int i = 0; i < g_knote_end; ++i) {
      auto& k = g_knotes[i];
      if (!k.used) continue;
      if (k.exit_watch) proc::unwatch_exit(k.exit_watch);
      if (k.pw_listed && k.kev.filter == EVFILT_PROC) proc::unwatch_proc(static_cast<int32_t>(k.kev.ident));
      if (k.in_epoll) {
        int efd = static_cast<int>(k.kev.ident);
        epoll_ctl(g_epoll, EPOLL_CTL_DEL, efd, nullptr);
        set_fd_in_epoll(efd, false);
      }
      if (k.edge_fd >= 0) unwatch_edge(k);
    }
    for (int w = 0; w < kSockBits / 64; ++w) {
      uint64_t bits = g_fd_in_epoll[w];
      while (bits) {
        int bit = __builtin_ctzll(bits);
        epoll_ctl(g_epoll, EPOLL_CTL_DEL, (w << 6) + bit, nullptr);
        bits &= bits - 1;
      }
      g_fd_in_epoll[w] = 0;
      g_fd_disarmed_epoll[w] = 0;
    }
  } else {
    for (auto& w : g_fd_in_epoll)
      if (w) w = 0;
    for (auto& w : g_fd_disarmed_epoll)
      if (w) w = 0;
  }
  for (auto& w : g_kq_fd_bits)
    if (w.load(std::memory_order_relaxed)) w.store(0, std::memory_order_relaxed);
  g_kq_high_fds.store(0, std::memory_order_relaxed);
  for (int i = 0; i < g_edge_fd_count; ++i) close(g_edge_fds[i]);
  g_edge_fd_count = 0;
  g_pw_head = g_pw_tail = 0;
  g_pw_signals = 0;
  const pid_t pid = getpid();
  const bool forked = (pid != g_tables_pid);
  g_tables_pid = pid;
  if (forked && g_tables_wipe_on_fork) {
    // MADV_WIPEONFORK already reset g_t's tables to clean zero pages without touching the
    // parent's PTEs.
    g_knote_end = 0;
    g_free_knote_hint = 0;
    g_wl_tombstones = 0;
    g_kq_end = 0;
  } else {
    const size_t bytes = (sizeof(Tables) + 4095u) & ~size_t{4095};
    if (madvise(g_t, bytes, MADV_DONTNEED) == 0) {
      g_knote_end = 0;
      g_free_knote_hint = 0;
      g_wl_tombstones = 0;
      g_kq_end = 0;
    } else {
      // Fallback if MADV_DONTNEED fails: clear only the ranges this process used.
      for (int i = 0; i < g_knote_end; ++i) {
        if (g_knotes[i].used) g_knotes[i] = {};
        if (g_wl_waiters[i]) g_wl_waiters[i] = 0;
      }
      g_knote_end = 0;
      g_free_knote_hint = 0;
      for (int i = 0; i < g_kq_end; ++i) {
        Kq& q = g_kqs[i];
        if (!q.used) continue;
        q.used = false;
        q.workq = false;
        q.fd_watched = false;
        q.fd_signaled = false;
        q.fd = -1;
        q.knote_head = 0;
        q.active_head = 0;
        q.active_refs = 0;
        q.waiters.store(0, std::memory_order_relaxed);
        q.wl_id = 0;
        q.servicing = false;
        q.servicer = 0;
        q.requested = false;
        q.wl_qos = 0;
        q.owner = 0;
        q.held = false;
      }
      if (g_kq_end > 0) {
        for (auto& v : g_wl_hash)
          if (v) v = 0;
        g_wl_tombstones = 0;
        g_kq_end = 0;
      }
    }
  }
  for (auto entry : g_queue_fds) {
    if (trap::forget_exec_fd) trap::forget_exec_fd(entry.fd, 0);
    close(entry.fd);
  }
  g_queue_fds.clear();
  g_replacing.clear();
  g_workq_kq = -1;
  g_wl_watch_armed = false;
  if (g_vnode_fd >= 0) {
    if (exec) epoll_ctl(g_epoll, EPOLL_CTL_DEL, g_vnode_fd, nullptr);
    close(g_vnode_fd);
    g_vnode_fd = -1;
  }
  g_vnode_notes.store(0, std::memory_order_relaxed);
}

void reset_after_fork() {
  new (&g_lock) Lock();
  new (&g_edge_lock) Lock();
  g_kev_wakes = nullptr;
  g_busy_waiters = 0;
  reset_queues(false);
  if (g_epoll >= 0) close(g_epoll);
  g_epoll = -1;
  g_threads_started = g_epoll_started = g_timer_started = g_proc_started = false;
}

void reset_after_exec() {
  // Host helpers survive exec. Keep their lock, threads and epoll instance.
  // proc_main and EV_DELETE must finish accessing each watch before removal.
  struct PortHook { uint32_t name; uint64_t cookie; };
  std::vector<PortHook> hooks;
  {
    KevHold hold;
    for (int i = 0; i < g_knote_end; ++i) {
      const Knote& k = g_knotes[i];
      if (k.used && k.kev.filter == EVFILT_MACHPORT)
        hooks.push_back({static_cast<uint32_t>(k.kev.ident), k.hook_cookie});
    }
    reset_queues(true);
    kick_timers();
  }
  // The task and its port names survive exec, so nothing else ends the old image's hooks:
  // each exec would leave one more on a port the new image watches again. Cleared without
  // g_lock, as drop() does; until then the watcher finds no knote for their cookies.
  for (const PortHook& h : hooks) ipc::clear_ready_hook(h.name, h.cookie);
}

void wake_timers() { kick_timers(); }

void watch_processes() {
  const int32_t pid = proc::self_pid();
  if (pid > 1 && g_proc_watch_pid.exchange(pid, std::memory_order_release) != pid)
    futex_call(&g_proc_watch_pid, FUTEX_WAKE_PRIVATE, INT_MAX);
}

void file_event(int fd, uint32_t hint) {
  if (!g_vnode_notes.load(std::memory_order_relaxed)) return;
  struct stat st, other;
  if (fstat(fd, &st)) return;
  KevHold h;
  for (int i = 0; i < g_knote_end; ++i) {
    const Knote& k = g_knotes[i];
    if (k.used && !k.dying && k.vnode && !fstat(static_cast<int>(k.kev.ident), &other) &&
        other.st_dev == st.st_dev && other.st_ino == st.st_ino)
      vnode_post(i, hint);
  }
}

bool watch_network(int fd) {
  KevHold h;
  start_threads();  // it needs only one of them, and a later call makes those that failed
  kick_timers();
  if (fd < 0) return true;  // periodic checks only
  epoll_event ev{};
  ev.events = EPOLLIN;
  ev.data.u64 = kNetworkEvent;
  return epoll_ctl(g_epoll, EPOLL_CTL_ADD, fd, &ev) == 0;
}

int post_aio(int kqfd, uint64_t aiocb, uint64_t udata, const int64_t* result, void (*taken)(uint64_t)) {
  KevHold h;
  const int kq = kq_from_fd(kqfd);
  if (kq < 0) return d::EBADF_;
  if (find(kq, aiocb, EVFILT_AIO, 0, false) >= 0) return d::ENOTSUP_;
  if (!result) return 0;
  const int i = free_knote();
  if (i < 0) return d::ENOMEM_;
  g_aio_taken = taken;
  Knote& k = g_knotes[i];
  k = {};
  attach_knote(i, kq);
  k.kev.ident = aiocb;
  k.kev.filter = EVFILT_AIO;
  k.kev.flags = EV_ADD | EV_ENABLE | EV_CLEAR | EV_ONESHOT;
  k.kev.fflags = 1;  // the only event there is: completed or canceled
  k.kev.udata = udata;
  k.kev.ext[0] = static_cast<uint64_t>(result[0]);
  k.kev.ext[1] = static_cast<uint64_t>(result[1]);
  k.enabled = true;
  activate(i);
  return 0;
}

bool is_kqueue(int fd) {
  if (!maybe_kq_fd(fd)) return false;
  KevHold h;
  return kq_from_fd(fd) >= 0;
}

namespace {
int queue_index(bool workloop, uint64_t which) {
  if (workloop) return find_workloop(which, false);
  return static_cast<int>(which) == -1 ? g_workq_kq : kq_from_fd(static_cast<int>(which));
}

// Whether slot i is a workloop that something still refers to (reclaim_workloops takes the rest).
bool live_workloop(int i) {
  const Kq& q = g_kqs[i];
  return q.used && !q.workq && q.fd == -1 && i != g_workq_kq &&
         (q.held || q.servicing || q.requested || q.owner || q.knote_head || q.active_refs);
}
}  // namespace

bool queue_info(bool workloop, uint64_t which, QueueInfo* out) {
  KevHold h;
  const int i = queue_index(workloop, which);
  if (i < 0) return false;
  const Kq& q = g_kqs[i];
  uint32_t ready = 0;
  for (uint16_t cur = q.knote_head; cur; cur = g_knotes[cur - 1].kq_next) ready += g_knotes[cur - 1].in_active;
  const uint32_t form = q.workq || workloop ? 0x20 : q.kev_state;
  // KQ_SLEEP 0x2, KQ_WORKQ 0x40, KQ_WORKLOOP 0x80
  const uint32_t state = form | (q.waiters.load(std::memory_order_relaxed) ? 0x2 : 0) | (q.workq ? 0x40 : 0) |
                         (workloop ? 0x80 : 0);
  *out = {ready, form == 0x20 ? 72u : form == 0x10 ? 48u : 32u, state, workloop ? q.wl_id : 0,
          workloop && q.servicing ? q.servicer : 0, workloop ? q.owner : 0, workloop ? q.wl_qos : 0,
          workloop && q.requested};
  return true;
}

int queue_knotes(bool workloop, uint64_t which, uint8_t* out, int cap) {
  KevHold h;
  const int i = queue_index(workloop, which);
  if (i < 0) return -1;
  int n = 0;
  for (uint16_t cur = g_kqs[i].knote_head; cur; cur = g_knotes[cur - 1].kq_next, ++n) {
    if (n >= cap) continue;
    const Knote& k = g_knotes[cur - 1];
    Kev kev = k.kev;  // as XNU: data and the filter's own flags are told apart below
    kev.qos = __builtin_ffs((k.kev.qos >> 8) & 0x3f);  // thread_qos_t of a pthread priority
    kev.fflags = k.p_pending;
    kev.xflags = 0;
    kev.data = 0;
    // KN_ACTIVE 1, KN_QUEUED 2, KN_DISABLED 4, KN_DROPPING 8, KN_DEFERDELETE 0x80
    const int32_t status[2] = {(k.active ? 1 : 0) | (k.in_active ? 2 : 0) | (k.enabled ? 0 : 4) |
                                   (k.dying ? 8 : 0) | (k.defer_delete ? 0x80 : 0),
                               static_cast<int32_t>(k.kev.fflags)};
    uint8_t* p = out + static_cast<size_t>(n) * kExtInfoSize;
    memset(p, 0, kExtInfoSize);
    memcpy(p, &kev, sizeof kev);
    memcpy(p + 72, &k.kev.data, 8);
    memcpy(p + 80, status, sizeof status);
  }
  return n;
}

int workloop_ids(uint64_t* out, int cap) {
  KevHold h;
  int n = 0;
  for (int i = 0; i < g_kq_end; ++i) {
    if (!live_workloop(i)) continue;
    if (n < cap) out[n] = g_kqs[i].wl_id;
    ++n;
  }
  return n;
}

int user_pointers(uint64_t* out, int cap) {
  int n = 0;
  {
    KevHold h;
    for (int i = 0; i < g_knote_end; ++i) {
      if (!g_knotes[i].used) continue;
      if (n < cap) out[n] = g_knotes[i].kev.udata;
      ++n;
    }
  }
  return n + workloop_ids(out ? out + (n < cap ? n : cap) : nullptr, n < cap ? cap - n : 0);
}

void prepare_poll_fd(int fd) {
  if (!maybe_kq_fd(fd)) return;
  KevHold h;
  if (int queue = kq_from_fd(fd); queue >= 0) watch_kq_fd_locked(queue);
}

trap::Sys kqueue_create() {
  KevHold h;
  int epoll_error = 0;
  if (!start_threads(&epoll_error))
    return trap::Sys::fail(epoll_error ? d::err(epoll_error) : d::ENOMEM_);
  for (int pass = 0; pass < 2; ++pass) {
    if (pass == 1 && reclaim_closed_kqs() == 0) break;
    for (int i = 0; i < kMaxKqs; ++i) {
      if (g_kqs[i].used) continue;
      int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
      if (fd < 0) return trap::Sys::fail(d::EMFILE_);
      g_kqs[i].used = true;
      g_kqs[i].workq = false;
      g_kqs[i].fd_watched = false;
      g_kqs[i].fd_signaled = false;
      g_kqs[i].fd = fd;
      g_kqs[i].kev_state = 0;
      g_queue_fds.push_back({fd, i});
      mark_kq_fd(fd);
      g_kqs[i].knote_head = 0;
      g_kqs[i].active_head = 0;
      g_kqs[i].active_refs = 0;
      g_kqs[i].waiters.store(0, std::memory_order_relaxed);
      if (i >= g_kq_end) g_kq_end = i + 1;
      mark_tracked_fd(fd);
      return trap::Sys::ok(static_cast<uint64_t>(fd));
    }
  }
  return trap::Sys::fail(d::ENOMEM_);
}

bool is_internal_fd(int fd) {
  if (fd < 0) return false;
  KevHold h;
  if (fd == g_epoll || fd == g_vnode_fd) return true;
  if (fd >= kEdgeFdMin) {
    for (int i = 0; i < g_knote_end; ++i)
      if (g_knotes[i].used && g_knotes[i].edge_fd == fd) return true;
  }
  return false;
}

// kevent(kq, changelist, nchanges, eventlist, nevents, timeout)
// kevent64(kq, changelist, nchanges, eventlist, nevents, flags, timeout)
// kevent_qos(kq, changelist, nchanges, eventlist, nevents, data_out, data_available, flags)
// kqueue_workloop_ctl(cmd, options, params, size): KQ_WORKLOOP_CREATE (1) makes a
// workloop with scheduling parameters ahead of its first kevent_id, DESTROY (2) ends it.
// Without it libdispatch falls back to the Simulator path (a pthread root queue per such
// workloop) whose drain expects a real workloop. Scheduling parameters are not applied.
trap::Sys workloop_ctl(const uint64_t* a) {
  // struct kqueue_workloop_params { int version, flags; uint64_t id; int pri, pol, cpu_percent, refill_ms; }
  if (a[3] < 16 || !a[2]) return trap::Sys::fail(d::EINVAL_);
  uint64_t id = 0;
  if (a[2] > UINT64_MAX - 8 || !trap::copy_in(&id, a[2] + 8, 8))
    return trap::Sys::fail(d::EFAULT_);
  KevHold h;
  switch (a[0]) {
    case 1:
      if (find_workloop(id, false) >= 0) return trap::Sys::fail(d::EEXIST_);
      if (int q = find_workloop(id, true); q < 0) return trap::Sys::fail(d::ENOMEM_);
      else g_kqs[q].held = true;
      return trap::Sys::ok(0);
    case 2:
      // Its creation no longer holds it (libdispatch deletes its knotes first).
      if (int q = find_workloop(id, false); q < 0) return trap::Sys::fail(d::ENOENT_);
      else g_kqs[q].held = false;
      return trap::Sys::ok(0);
    default:
      return trap::Sys::fail(d::EINVAL_);
  }
}

trap::Sys kevent(trap::Ctx& c, int which, const uint64_t* a) {
  uint32_t flags = which == 369 ? static_cast<uint32_t>(a[5]) : which == 374 ? static_cast<uint32_t>(a[7]) : 0;
  uint64_t timeout_ptr = which == 363 ? a[5] : which == 369 ? a[6] : 0;
  int nchanges = static_cast<int>(a[2]), nevents = static_cast<int>(a[4]);
  if (which == 375) flags = static_cast<uint32_t>(a[7]);
  if (which == 375) {
    // kevent_id(id, changelist, nchanges, eventlist, nevents, data_out, data_available, flags)
    int out = 0;
    KevHold h;
    if (!start_threads()) return trap::Sys::fail(d::ENOMEM_);
    int wkq = find_workloop(a[0], true);
    if (wkq < 0) return trap::Sys::fail(d::ENOMEM_);
    KqPin pin(wkq);
    for (int i = 0; i < nchanges; ++i) {
      Kev ch;
      if (!load(a[1] + static_cast<uint64_t>(i) * 72, 374, &ch)) return trap::Sys::fail(d::EFAULT_);
      int err = ch.filter == EVFILT_WORKLOOP ? apply_workloop(wkq, ch) : apply(wkq, ch);
      if (err) {
        // As kevent: an error goes into the event list when there is room.
        if (out < nevents) {
          Kev e = ch;
          e.flags |= EV_ERROR;
          e.data = err;
          if (ch.filter == EVFILT_WORKLOOP && ch.ext[1])
            (void)trap::copy_in(&e.ext[3], ch.ext[1], 8);  // the value seen
          if (!store(a[3] + static_cast<uint64_t>(out) * 72, 374, e)) return trap::Sys::fail(d::EFAULT_);
          ++out;
        } else {
          return trap::Sys::fail(err);
        }
      }
    }
    return trap::Sys::ok(static_cast<uint64_t>(out));
  }
  int kq;
  int out = 0;
  int change_error = 0;
  bool closed = false;
  bool is_workq = false;
  bool done_now = false;
  {
    KevHold h;
    if (!start_threads()) return trap::Sys::fail(d::ENOMEM_);
    if (flags & (KEVENT_FLAG_WORKQ | KEVENT_FLAG_WORKQ_MANAGER)) kq = workq_kq();
    else kq = kq_from_fd(static_cast<int>(a[0]));
    if (kq < 0) return trap::Sys::fail(d::EBADF_);
    is_workq = g_kqs[kq].workq;
    if (!g_kqs[kq].kev_state) g_kqs[kq].kev_state = which == 363 ? 0x8 : which == 369 ? 0x10 : 0x20;
    ++g_kqs[kq].active_refs;
    for (int i = 0; i < nchanges; ++i) {
      if (!is_workq && g_kqs[kq].fd == -2) {
        closed = true;
        break;
      }
      // As XNU: each change is copied as its turn comes, so those before one that cannot be
      // read are made.
      Kev ch;
      if (!load(a[1] + static_cast<uint64_t>(i) * stride(which), which, &ch)) {
        change_error = d::EFAULT_;
        break;
      }
      int err = apply(kq, ch);
      if ((err || (ch.flags & EV_RECEIPT)) && out < nevents) {
        Kev e = ch;
        e.flags |= EV_ERROR;
        e.data = err;
        if (!store(a[3] + static_cast<uint64_t>(out) * stride(which), which, e)) {
          change_error = d::EFAULT_;
          break;
        }
        ++out;
      } else if (err) {
        // Without room for EV_ERROR, a failed registration (including a
        // reserved dup destination) must not look like a successful add.
        if (nevents == 0) {
          change_error = err;
          break;
        }
        ILOG(kMissing, "kevent change ident %llu filter %d: errno %d", (unsigned long long)ch.ident, ch.filter, err);
      }
    }
    if (!is_workq && g_kqs[kq].fd == -2) closed = true;
    done_now = change_error || closed || out || nevents <= 0 || (flags & KEVENT_FLAG_ERROR_EVENTS) || is_workq;
    if (done_now) {
      --g_kqs[kq].active_refs;
      try_reclaim_closed_kq(kq);
    }
  }
  if (done_now) {
    if (change_error) return trap::Sys::fail(change_error);
    if (closed && !out) return trap::Sys::fail(d::EBADF_);
    return trap::Sys::ok(static_cast<uint64_t>(out));
  }

  auto release_active = [&] {
    KevHold h;
    --g_kqs[kq].active_refs;
    try_reclaim_closed_kq(kq);
  };

  // Wait for events.
  constexpr int64_t kNsPerSec = 1000000000ll;
  int64_t timeout_ns = -1;
  if (flags & KEVENT_FLAG_IMMEDIATE) {
    timeout_ns = 0;
  } else if (timeout_ptr) {
    int64_t ts[2];
    if (!trap::copy_in(ts, timeout_ptr, 16)) {
      release_active();
      return trap::Sys::fail(d::EFAULT_);
    }
    if (ts[0] < 0 || ts[1] < 0 || ts[1] >= kNsPerSec) {
      release_active();
      return trap::Sys::fail(d::EINVAL_);
    }
    if (ts[0] > (INT64_MAX - ts[1]) / kNsPerSec) {
      timeout_ns = INT64_MAX;
    } else {
      timeout_ns = ts[0] * kNsPerSec + ts[1];
    }
  }
  struct timespec deadline{};
  if (timeout_ns > 0) {
    clock_gettime(CLOCK_MONOTONIC, &deadline);
    int64_t add_sec = timeout_ns / kNsPerSec;
    int64_t add_nsec = timeout_ns % kNsPerSec;
    if (deadline.tv_nsec + add_nsec >= kNsPerSec) {
      add_nsec -= kNsPerSec;
      if (add_sec < INT64_MAX) ++add_sec;
    }
    const int64_t max_sec = std::numeric_limits<time_t>::max();
    if (add_sec > max_sec - static_cast<int64_t>(deadline.tv_sec)) {
      deadline.tv_sec = std::numeric_limits<time_t>::max();
      deadline.tv_nsec = kNsPerSec - 1;
    } else {
      deadline.tv_sec += add_sec;
      deadline.tv_nsec += add_nsec;
    }
  }
  uint64_t data_top = 0, data_bottom = 0;
  if (which == 374 && a[5] && a[6]) {
    uint64_t avail = 0;
    if (!trap::copy_in(&avail, a[6], 8)) {
      release_active();
      return trap::Sys::fail(d::EFAULT_);
    }
    if (avail > UINT64_MAX - a[5]) {
      release_active();
      return trap::Sys::fail(d::EFAULT_);
    }
    data_bottom = a[5];
    data_top = a[5] + avail;
  }
  Kev evs[64];
  while (true) {
    uint32_t seq = 0;
    int n = 0;
    bool is_closed = false;
    bool will_wait = false;
    {
      KevHold h;
      if (g_kqs[kq].fd == -2) {
        is_closed = true;
      } else {
        int max = nevents < 64 ? nevents : 64;
        // The wait's sequence is taken before collecting: produce can drop g_lock (a Mach
        // lookup), and a knote activated meanwhile may be one this pass has already looked
        // at (a drained descriptor, armed again) or not taken; its activation then ends
        // the wait at once and the queue is looked at again.
        seq = g_kqs[kq].seq.load(std::memory_order_relaxed);
        vnode_drain();  // a change made just before this call is seen by it
        n = collect(kq, evs, max, data_top ? &data_top : nullptr,
                    data_top ? &data_bottom : nullptr, flags & KEVENT_FLAG_STACK_DATA);
        if (n == 0) {
          if (g_kqs[kq].fd == -2) {
            is_closed = true;
          } else if (timeout_ns != 0) {
            g_kqs[kq].waiters.fetch_add(1, std::memory_order_relaxed);
            will_wait = true;
          }
        }
      }
      if (is_closed || n > 0 || !will_wait) {
        --g_kqs[kq].active_refs;
        try_reclaim_closed_kq(kq);
      }
    }
    if (is_closed) return trap::Sys::fail(d::EBADF_);
    if (n > 0) {
      for (int i = 0; i < n; ++i) {
        if (!store(a[3] + static_cast<uint64_t>(i) * stride(which), which, evs[i]))
          return trap::Sys::fail(d::EFAULT_);
      }
      if (which == 374 && a[6]) {
        uint64_t left = data_top - data_bottom;
        if (!trap::copy_out(a[6], &left, 8)) return trap::Sys::fail(d::EFAULT_);
      }
      return trap::Sys::ok(static_cast<uint64_t>(n));
    }
    if (!will_wait) return trap::Sys::ok(0);
    struct timespec rel, *tp = nullptr;
    if (timeout_ns > 0) {
      struct timespec now;
      clock_gettime(CLOCK_MONOTONIC, &now);
      int64_t sec_diff = static_cast<int64_t>(deadline.tv_sec) - static_cast<int64_t>(now.tv_sec);
      int64_t nsec_diff = static_cast<int64_t>(deadline.tv_nsec) - static_cast<int64_t>(now.tv_nsec);
      if (nsec_diff < 0) {
        --sec_diff;
        nsec_diff += kNsPerSec;
      }
      if (sec_diff < 0 || (sec_diff == 0 && nsec_diff <= 0)) {
        g_kqs[kq].waiters.fetch_sub(1, std::memory_order_release);
        KevHold h;
        --g_kqs[kq].active_refs;
        try_reclaim_closed_kq(kq);
        return trap::Sys::ok(0);
      }
      rel = {static_cast<time_t>(sec_diff), static_cast<long>(nsec_diff)};
      tp = &rel;
    }
    // A signal the thread takes ends the wait, as in XNU, where kevent gives EINTR for it and
    // is not restarted, SA_RESTART or not. The signal's handler changes the word published in
    // location_wait (signals.cpp), so one that comes before the futex wait still ends it.
    ThreadHost* th = c.th;
    if (th) __atomic_store_n(&th->location_wait, &g_kqs[kq].seq, __ATOMIC_SEQ_CST);
    if (!th || !guest_signal_has_pending(th)) {
      threads::BlockingGuard bg;
      futex_call(&g_kqs[kq].seq, FUTEX_WAIT_PRIVATE, static_cast<int>(seq), tp);
    }
    if (th) __atomic_store_n(&th->location_wait, nullptr, __ATOMIC_RELEASE);
    g_kqs[kq].waiters.fetch_sub(1, std::memory_order_release);
    // thread_terminate or a signal has interrupted the wait: no events are taken.
    if (thread_ending() || (th && guest_signal_has_pending(th))) {
      KevHold h;
      --g_kqs[kq].active_refs;
      try_reclaim_closed_kq(kq);
      return trap::Sys::fail(d::EINTR_);
    }
  }
}

static bool workq_pending_locked(bool manager) {
  if (g_workq_kq < 0) return false;
  uint16_t head = g_kqs[g_workq_kq].active_head;
  if (!head) return false;
  uint16_t cur = head;
  do {
    Knote& k = g_knotes[cur - 1];
    // Match collect(): a second worker cannot produce a busy knote. Asking
    // for one here can chain empty requests until the first lookup returns.
    if (k.enabled && k.active && !k.busy && is_manager(k.kev.qos) == manager)
      return true;
    cur = k.active_next;
  } while (cur != head);
  return false;
}

int workq_collect(uint64_t changes, int nchanges, uint64_t list, uint64_t data_buf,
                  uint64_t data_size, uint64_t* data_left, bool manager, bool* pending) {
  KevHold h;
  int kq = workq_kq();
  Kev evs[16];
  int nerr = 0;
  for (int i = 0; i < nchanges; ++i) {
    Kev ch{};
    const uint64_t addr = changes + static_cast<uint64_t>(i) * 72;
    if (!load(addr, 374, &ch)) {
      ILOG(kMissing, "workq kevent change %d: EFAULT at %#llx", i, (unsigned long long)addr);
      Kev err_ev{};
      err_ev.flags = EV_ERROR;
      err_ev.data = d::EFAULT_;
      evs[nerr < 16 ? nerr++ : 15] = err_ev;
      break;
    }
    int err = apply(kq, ch);
    if (err) ILOG(kMissing, "workq kevent change ident %llu filter %d: errno %d", (unsigned long long)ch.ident, ch.filter, err);
  }
  uint64_t bottom = data_buf;
  uint64_t top = data_buf + data_size;
  int n = nerr + collect(kq, evs + nerr, 16 - nerr, &top, &bottom, true, manager ? 1 : 0);
  if (pending) *pending = workq_pending_locked(manager);
  if (n && !trap::copy_out(list, evs, static_cast<size_t>(n) * 72)) {
    *data_left = top - data_buf;
    return 0;
  }
  for (int i = 0; i < n; ++i)
    ILOG(kTrap, "  kev deliver ident %#llx filter %d flags %#x fflags %#x data %lld",
         (unsigned long long)evs[i].ident, evs[i].filter, evs[i].flags, evs[i].fflags, (long long)evs[i].data);
  *data_left = top - data_buf;
  return n;
}

void workq_apply(uint64_t changes, int nchanges) {
  KevHold h;
  int kq = workq_kq();
  for (int i = 0; i < nchanges; ++i) {
    Kev ch{};
    const uint64_t addr = changes + static_cast<uint64_t>(i) * 72;
    if (!load(addr, 374, &ch)) {
      ILOG(kMissing, "workq kevent change %d: EFAULT at %#llx", i, (unsigned long long)addr);
      break;
    }
    int err = apply(kq, ch);
    if (err) ILOG(kMissing, "workq kevent change ident %llu filter %d: errno %d", (unsigned long long)ch.ident, ch.filter, err);
  }
}

bool workq_pending(bool manager) {
  KevHold h;
  return workq_pending_locked(manager);
}

// Every kqueue of this process with its workloop state and its knotes (crash reports).
static void dump_state() {
  for (int q = 0; q < g_kq_end; ++q) {
    const Kq& k = g_kqs[q];
    if (!k.used) continue;
    logf("  kq %d%s wl %#llx servicing %d servicer %#x requested %d owner %#x qos %d", q, k.workq ? " (workq)" : "",
         (unsigned long long)k.wl_id, k.servicing, k.servicer, k.requested, k.owner, k.wl_qos);
    for (int i = 0; i < g_knote_end; ++i) {
      const Knote& n = g_knotes[i];
      if (!n.used || n.kq != q) continue;
      logf("    knote ident %#llx filter %d flags %#x fflags %#x udata %#llx enabled %d active %d busy %d dying %d deferred %d delivered %u",
           (unsigned long long)n.kev.ident, n.kev.filter, n.kev.flags, n.kev.fflags, (unsigned long long)n.kev.udata,
           n.enabled, n.active, n.busy, n.dying, n.defer_delete, n.delivered);
    }
  }
}





void dump_recent() {
  dump_state();
  uint32_t end = g_rec_next.load();
  uint32_t start = end > kRecs ? end - kRecs : 0;
  for (uint32_t j = start; j < end; ++j) {
    const Rec& r = g_recs[j % kRecs];
    logf("  kev %c kq %d ident %#llx filter %d flags %#x fflags %#x udata %#llx err/owner %#x%s", r.what, r.kq,
         (unsigned long long)r.ident, r.filter, r.flags, r.fflags, (unsigned long long)r.udata, r.err,
         r.what == 'd' ? " (no such knote)" : "");
  }
}

}  // namespace idroid::kevent
