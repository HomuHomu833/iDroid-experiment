// SPDX-License-Identifier: GPL-3.0-or-later

#include "leases.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

#include "darwin.h"
#include "path.h"
#include "proc.h"
#include "shm.h"
#include "threads.h"
#include "trap.h"

namespace idroid::leases {
namespace d = darwin;

std::atomic<uint32_t>* g_count;

namespace {

constexpr int kRead = 1, kUnlock = 2, kWrite = 3;
constexpr int64_t kBreakSeconds = 60;  // lease_break_timeout
constexpr int kLeases = 128, kHosts = 16, kEvents = 64;

// A lease is an open file's (XNU's fileglob, Linux's description), so a duplicate or a child's copy
// gives it back as well. Linux names no description: the lease leaves a signal number on it
// (F_SETSIG), which files, sending no SIGIO, have no other use for.
struct Lease {
  bool used;
  uint64_t dev, ino;
  int32_t holder;  // guest pid
  int type, tag;
  int64_t downgrade_at, release_at;  // when it was asked for, 0 if it was not (CLOCK_MONOTONIC, ns)
  int32_t hosts[kHosts];             // host processes with a descriptor of it
  uint64_t order;
};

struct State {
  shm::Lock lock;
  std::atomic<uint32_t> count, changed;
  uint64_t made, sent;
  Lease leases[kLeases];
  struct { uint64_t dev, ino, number; uint32_t hint; } events[kEvents];
};
State* g;
std::atomic<bool> g_mine;

int64_t now() {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

bool on(const Lease& l, const struct stat& st) { return l.used && l.dev == st.st_dev && l.ino == st.st_ino; }

void drop(Lease& l) {
  l = {};
  g->count.fetch_sub(1);
  shm::wake_all(&g->changed);
}

bool gone(int32_t host) {
  char name[48], first;
  path::format_proc_pid(name, sizeof name, host, "/exe");  // a zombie has none either
  return readlink(name, &first, 1) < 0 && (errno == ENOENT || errno == ESRCH);
}

// Drops the leases whose processes have all ended. Called with the lock held.
void prune(const struct stat& st) {
  for (auto& l : g->leases) {
    if (!on(l, st)) continue;
    bool held = false;
    for (int32_t& h : l.hosts) {
      if (h && h != getpid() && gone(h)) h = 0;
      held |= h != 0;
    }
    if (!held) drop(l);
  }
}

template <typename F>
void for_own_fds(const struct stat& st, F f) {
  DIR* dir = opendir("/proc/self/fd");
  if (!dir) return;
  while (const dirent* e = readdir(dir)) {
    struct stat s;
    const int fd = atoi(e->d_name);
    if (e->d_name[0] != '.' && !fstat(fd, &s) && s.st_dev == st.st_dev && s.st_ino == st.st_ino) f(fd);
  }
  closedir(dir);
}

// The file's open descriptions in every process and those that may write, and whether it is mapped
// for writing (XNU's v_usecount, v_writecount and ubc_is_mapped_writable).
// shortcut: a description two other processes share counts twice; one shared with this process is
// told by a flag that files ignore. Compare them with kcmp where Android lets an app call it.
struct Opens { int all = 0, writers = 0; bool mapped_writable = false; };
Opens opens(const struct stat& st) {
  Opens o;
  std::vector<int> own;
  auto count = [&](int flags) { ++o.all; o.writers += (flags & O_ACCMODE) != O_RDONLY; };
  for_own_fds(st, [&](int fd) {
    const int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || (flags & O_PATH)) return;
    for (int known : own) {
      const int was = fcntl(known, F_GETSIG), probe = was == SIGIO ? SIGIO + 1 : SIGIO;
      if (fcntl(fd, F_GETSIG) != was) continue;
      fcntl(known, F_SETSIG, probe);
      const bool same = fcntl(fd, F_GETSIG) == probe;
      fcntl(known, F_SETSIG, was);
      if (same) return;
    }
    own.push_back(fd);
    count(flags);
  });
  int32_t hosts[proc::kMaxProcs];
  const int n = proc::host_pids(hosts, proc::kMaxProcs);
  char name[96];
  bool mapped = false;
  for (int i = 0; i < n; ++i) {
    path::format_proc_pid(name, sizeof name, hosts[i], "/fd");
    DIR* dir = hosts[i] == getpid() ? nullptr : opendir(name);
    while (const dirent* e = dir ? readdir(dir) : nullptr) {
      struct stat s;
      const int fd = atoi(e->d_name);
      path::format_proc_pid_fd(name, sizeof name, hosts[i], fd);
      if (e->d_name[0] == '.' || stat(name, &s) || s.st_dev != st.st_dev || s.st_ino != st.st_ino) continue;
      snprintf(name, sizeof name, "/proc/%d/fdinfo/%d", hosts[i], fd);
      auto flags_of = [&] {
        int flags = -1;
        if (FILE* f = fopen(name, "re")) {
          char line[128];
          while (flags < 0 && fgets(line, sizeof line, f)) sscanf(line, "flags: %o", reinterpret_cast<unsigned*>(&flags));
          fclose(f);
        }
        return flags;
      };
      const int flags = flags_of();
      if (flags < 0 || (flags & O_PATH)) continue;
      bool same = false;
      for (int mine : own) {
        const int was = fcntl(mine, F_GETFL);
        if ((was ^ flags) & O_NONBLOCK) continue;
        fcntl(mine, F_SETFL, was ^ O_NONBLOCK);
        same = (flags_of() ^ flags) & O_NONBLOCK;
        fcntl(mine, F_SETFL, was);
        if (same) break;
      }
      if (!same) count(flags);
    }
    if (dir) closedir(dir);
    path::format_proc_pid(name, sizeof name, hosts[i], "/maps");
    if (FILE* f = fopen(name, "re")) {
      char line[1024], perms[5];
      unsigned major_, minor_;
      unsigned long ino;
      while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "%*x-%*x %4s %*x %x:%x %lu", perms, &major_, &minor_, &ino) != 4 || ino != st.st_ino ||
            makedev(major_, minor_) != st.st_dev)
          continue;
        mapped = true;
        o.mapped_writable |= perms[1] == 'w' && perms[3] == 's';
      }
      fclose(f);
    }
  }
  o.all += mapped;  // a mapped file is in use once more, however often it is mapped
  return o;
}

// check_for_lease_conflict
bool conflict(const struct stat& st, int type, int32_t pid) {
  for (const auto& l : g->leases)
    if (on(l, st) && l.holder != pid && (l.type == kWrite || type == kWrite)) return true;
  return false;
}

// The newest lease of the file, which XNU's list has first.
Lease* first(const struct stat& st) {
  Lease* newest = nullptr;
  for (auto& l : g->leases)
    if (on(l, st) && (!newest || l.order > newest->order)) newest = &l;
  return newest;
}

void send(const struct stat& st, uint32_t hint) {
  auto& e = g->events[g->sent % kEvents];
  e = {st.st_dev, st.st_ino, ++g->sent, hint};
}

}  // namespace

void init() {
  g = shm::make<State>();
  g_count = &g->count;
}

int set(int fd, const struct stat& st, int type, int expected) {
  const int32_t pid = proc::self_pid();
  shm::Hold flags(*trap::g_status_lock);
  const int tag = fcntl(fd, F_GETSIG);
  if (type == kUnlock) {
    shm::Hold hold(g->lock);
    for (auto& l : g->leases) {
      if (!on(l, st) || l.tag != tag) continue;
      drop(l);
      fcntl(fd, F_SETSIG, 0);
      return 0;
    }
    return d::ENOLCK_;
  }
  if (type == kWrite && !expected) expected = 1;
  if (expected < 0 || expected > 10240 /*OPEN_MAX*/) return d::EINVAL_;
  const Opens o = opens(st);
  if (type == kWrite ? o.all > expected
                     : o.mapped_writable ||
                           (o.writers > expected &&
                            !(o.writers == 1 && (fcntl(fd, F_GETFL) & O_ACCMODE) != O_RDONLY)))
    return d::EAGAIN_;
  shm::Hold hold(g->lock);
  prune(st);
  Lease *ours = nullptr, *room = nullptr;
  uint64_t tags = 0;
  for (auto& l : g->leases) {
    if (!l.used && !room) room = &l;
    if (!on(l, st)) continue;
    tags |= 1ull << (l.tag - 1);
    if (l.holder == pid || l.tag == tag) ours = &l;
    // XNU finds the other's lease in the way and yet answers 0, with none placed.
    else if (type == kWrite || l.release_at) return 0;
  }
  if (ours && ours->tag != tag)  // the lease moves to this open file
    for_own_fds(st, [&](int other) {
      if (fcntl(other, F_GETSIG) == ours->tag) fcntl(other, F_SETSIG, 0);
    });
  int fresh = 34;  // SIGRTMIN and up
  while (fresh <= 64 && (tags >> (fresh - 1) & 1)) ++fresh;
  if (!ours && (!room || fresh > 64)) return d::ENOMEM_;
  if (!ours || ours->tag != tag) {
    if (fcntl(fd, F_SETSIG, fresh)) return d::err(errno);
  }
  if (ours) {
    if (ours->tag != tag) ours->tag = fresh;
    ours->type = type;
    if (ours->release_at || ours->downgrade_at) shm::wake_all(&g->changed);
    return 0;
  }
  *room = {true, st.st_dev, st.st_ino, pid, type, fresh, 0, 0, {getpid()}, ++g->made};
  g->count.fetch_add(1);
  g_mine = true;
  return 0;
}

int open_count(const struct stat& st) {
  shm::Hold flags(*trap::g_status_lock);
  return opens(st).all;
}

int get(const struct stat& st) {
  if (!any()) return kUnlock;
  shm::Hold hold(g->lock);
  prune(st);
  const Lease* l = first(st);
  return l ? l->type : kUnlock;
}

int break_file(const char* host_path, uint32_t oflags) {
  struct stat st;
  if (!any() || stat(host_path, &st) || !(S_ISREG(st.st_mode) || S_ISDIR(st.st_mode))) return 0;
  const int type = oflags & (3u | 0x200u | 0x400u) ? kWrite : kRead;  // O_WRONLY, O_RDWR, O_CREAT, O_TRUNC
  // A reader that asks for no dataless file's contents breaks no lease either: IOPOL_TYPE_VFS_
  // MATERIALIZE_DATALESS_FILES 3, IOPOL_MATERIALIZE_DATALESS_FILES_ON 2.
  if (type == kRead && trap::process_iopolicy(3) != 2) return 0;
  const int32_t pid = proc::self_pid();
  bool told = false;
  {
    shm::Hold hold(g->lock);
    prune(st);
    if (!conflict(st, type, pid)) return 0;
    for (auto& l : g->leases) {
      if (!on(l, st) || l.release_at || (type == kRead && l.downgrade_at)) continue;
      (type == kWrite ? l.release_at : l.downgrade_at) = now();
      send(st, type == kWrite ? kRelease : kDowngrade);
      told = true;
    }
  }
  if (told) {  // the watchers' inotify wakes on any close, and they look for the event then
    int poke = open(host_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (poke < 0) poke = open(host_path, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (poke >= 0) close(poke);
  }
  if (oflags & 4 /*O_NONBLOCK*/) return d::EAGAIN_;
  threads::BlockingGuard blocking(true);
  for (;;) {
    int64_t left;
    uint32_t seen;
    {
      shm::Hold hold(g->lock);
      prune(st);
      if (!conflict(st, type, pid)) return 0;
      const Lease* l = first(st);
      if (!l->release_at && !l->downgrade_at) return 0;  // a new one, placed since
      left = std::max(l->release_at, l->downgrade_at) + kBreakSeconds * 1000000000 - now();
      if (left <= 0)
        for (auto& e : g->leases) {
          if (!on(e, st)) continue;
          if (e.downgrade_at && now() - e.downgrade_at >= kBreakSeconds * 1000000000) {
            e.downgrade_at = 0;
            e.type = kRead;
          } else if (e.release_at && now() - e.release_at >= kBreakSeconds * 1000000000) {
            drop(e);
          }
        }
      seen = g->changed.load();
    }
    if (left > 0) shm::wait(&g->changed, seen, std::min<int64_t>(left, 250000000));  // a holder may just end
  }
}

void break_parent(const char* host_path, uint32_t oflags) {
  const char* slash = strrchr(host_path, '/');
  if (!any() || !slash || slash == host_path) return;
  const std::string dir(host_path, static_cast<size_t>(slash - host_path));
  if (dir != path::root()) break_file(dir.c_str(), oflags);
}

void break_parent_of(int fd, uint32_t oflags) {
  char link[32], name[path::kMax];
  path::format_proc_self_fd(link, sizeof link, fd);
  const ssize_t n = any() ? readlink(link, name, sizeof name - 1) : -1;
  if (n <= 0 || name[0] != '/') return;
  name[n] = 0;
  break_parent(name, oflags);
}

void sync(bool exec) {
  if (!any()) return;
  shm::Hold flags(*trap::g_status_lock);
  shm::Hold hold(g->lock);
  bool have = false;
  for (auto& l : g->leases) {
    if (!l.used) continue;
    struct stat st{};
    st.st_dev = l.dev;
    st.st_ino = l.ino;
    bool found = false;
    for_own_fds(st, [&](int fd) {
      found |= fcntl(fd, F_GETSIG) == l.tag && !(exec && (fcntl(fd, F_GETFD) & FD_CLOEXEC));
    });
    int32_t* at = std::find(l.hosts, l.hosts + kHosts, getpid());
    if (found && at == l.hosts + kHosts) at = std::find(l.hosts, l.hosts + kHosts, 0);
    if (at != l.hosts + kHosts) *at = found ? getpid() : 0;
    have |= found;
    if (!found && std::all_of(l.hosts, l.hosts + kHosts, [](int32_t h) { return !h; })) drop(l);
  }
  g_mine = have;
}

bool mine() { return g_mine.load(std::memory_order_relaxed); }

uint32_t events(const struct stat& st, uint64_t* seen) {
  if (!g || !g->sent) return 0;
  shm::Hold hold(g->lock);
  uint32_t hints = 0;
  for (const auto& e : g->events)
    if (e.number > *seen && e.dev == st.st_dev && e.ino == st.st_ino) hints |= e.hint;
  *seen = g->sent;
  return hints;
}

}  // namespace idroid::leases
