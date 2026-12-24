// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of shm::Lock against a reused thread id: a lock's owner is killed holding it and
// another, live thread then gets the owner's thread id.
//   1. The new thread never takes the lock: a locker must still find the owner gone.
//   2. A locker finds the owner gone but is slow to take the lock; meanwhile the lock is
//      recovered, released and taken by the new thread: the slow locker must not take it too.
//   3. Owners that take a lock as soon as they start and hold it for longer than a locker waits
//      before it checks on them: none of them may be found gone.
//   scripts/test-host.sh
// The id is chosen by writing ns_last_pid, in a pid namespace of the test's own where it may make
// one (root, or a user who may make user namespaces), else by using up the ids before it, where
// there are few (pid_max of most phones: 32768) and for 25 s at most. Otherwise 1 and 2 are
// skipped, and the output says so.
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

// thread_alive()'s open() of /proc/<tid>/stat, so that a locker can be held between finding
// the owner gone and taking the lock.
static int owner_check_open(const char* path, int flags);
#define open owner_check_open
#include "../../kernel/shm.cpp"
#undef open

namespace idroid {
void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}
[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  abort();
}
}  // namespace idroid

using namespace idroid;

namespace {

struct Shared {
  shm::Lock lock;
  std::atomic<int> held;     // the owner to be killed has the lock
  std::atomic<int> judged;   // the slow locker found the owner gone
  std::atomic<int> go;       // and may take the lock
  std::atomic<int> again;    // it did not get it, and checks the owner once more
  std::atomic<int> inside;   // lockers in the critical section now
  std::atomic<int> most;     // the most there ever were
  std::atomic<int> entered;
  std::atomic<int> leave;    // the new thread may release the lock
};
Shared* s;
bool g_slow;  // this process is the slow locker
bool g_own_ids;  // in a pid namespace of the test's own

template <typename F>
bool until(F f, int ms) {
  for (int i = 0; i < ms; ++i) {
    if (f()) return true;
    usleep(1000);
  }
  return f();
}

pid_t child(void (*body)()) {
  const pid_t p = fork();
  if (p) return p;
  shm::reset_after_fork();
  body();
  _exit(0);
}

void critical(std::atomic<int>* leave) {
  shm::Hold h(s->lock);
  const int n = s->inside.fetch_add(1) + 1;
  for (int m = s->most.load(); m < n && !s->most.compare_exchange_weak(m, n);) {}
  s->entered.fetch_add(1);
  if (leave) until([&] { return leave->load() != 0; }, 5000);
  s->inside.fetch_sub(1);
}

time_t now() {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec;
}
time_t g_choose_until;  // no more ids are used up after this

int nothing(void*) { return 0; }

// Forks a child whose id is `tid`, free by now. 0: this machine does not let us.
pid_t child_with_tid(pid_t tid, void (*body)()) {
  for (int tries = 0; tries < 20; ++tries) {  // another process may get the id first
    char num[16];
    const int len = snprintf(num, sizeof num, "%d", tid - 1);
    // Only in a namespace of its own: elsewhere it would choose other programs' ids too.
    int fd = g_own_ids ? open("/proc/sys/kernel/ns_last_pid", O_WRONLY | O_CLOEXEC) : -1;
    const bool set = fd >= 0 && write(fd, num, len) == len;
    if (fd >= 0) close(fd);
    if (!set) {
      int max = 0;
      if (FILE* f = fopen("/proc/sys/kernel/pid_max", "re")) {
        if (fscanf(f, "%d", &max) != 1) max = 0;
        fclose(f);
      }
      if (max <= 0 || max > 65536) return 0;
      alignas(16) static char stack[16384];
      int p;
      do {
        if (now() >= g_choose_until) return 0;
        p = clone(nothing, stack + sizeof stack, CLONE_VM | CLONE_VFORK, nullptr);
        if (p < 0) return 0;
        waitpid(p, nullptr, __WCLONE);
        // Stop just below it; a few ids short is fine, the forks below use those up.
      } while (p >= tid || p < tid - 3);
    }
    for (int i = 0; i < 4; ++i) {
      int gate[2];
      if (pipe(gate)) return 0;
      const pid_t p = fork();
      if (p == 0) {
        char c;
        close(gate[1]);
        if (read(gate[0], &c, 1) != 1) _exit(0);  // not the id wanted
        close(gate[0]);
        shm::reset_after_fork();
        body();
        _exit(0);
      }
      close(gate[0]);
      const bool right = p == tid;
      if (right) (void)!write(gate[1], "x", 1);
      close(gate[1]);
      if (right) return p;
      if (p > 0) waitpid(p, nullptr, 0);
    }
  }
  return 0;
}

void end(pid_t p) {
  if (p <= 0) return;
  kill(p, SIGKILL);
  waitpid(p, nullptr, 0);
}

// The owner: killed and reaped with the lock held, so that its id is free.
pid_t dead_owner(void (*then)()) {
  const pid_t d = child([] {
    s->lock.lock();
    s->held.store(1);
    while (true) pause();
  });
  until([] { return s->held.load() != 0; }, 5000);
  if (then) then();
  end(d);
  // Ids do not come round within the 10 ms unit of a thread's start time in /proc, by which the
  // lock tells the two threads apart: choosing the id must not either.
  usleep(30000);
  return d;
}

pid_t g_slow_pid;

// 3. A thread's start in /proc and the time it saw its id are the same 10 ms unit here.
bool new_owners() {
  constexpr int kOwners = 32;
  pid_t p[2 * kOwners];
  Shared* all = shm::make<Shared>(kOwners);
  for (int i = 0; i < kOwners; ++i) {
    s = all + i;
    p[2 * i] = child([] {
      shm::Hold h(s->lock);
      s->most.store(s->inside.fetch_add(1) + 1);
      s->held.store(1);
      usleep(350000);  // three checks
      s->inside.fetch_sub(1);
    });
    p[2 * i + 1] = child([] {
      until([] { return s->held.load() != 0; }, 5000);
      critical(nullptr);
    });
  }
  int robbed = 0, in = 0;
  for (pid_t c : p) waitpid(c, nullptr, 0);
  for (int i = 0; i < kOwners; ++i) {
    robbed += all[i].most.load() != 1;
    in += all[i].entered.load();
  }
  const bool ok = !robbed && in == kOwners;
  printf("%d new owners: %d lost the lock while holding it, %d lockers got in: %s\n", kOwners, robbed, in,
         ok ? "ok" : "FAILED");
  return ok;
}

// 1. The owner's id belongs to a live thread that has nothing to do with the lock.
// -1: no thread could be given the id.
int idle_thread() {
  s = shm::make<Shared>();
  const pid_t d = dead_owner(nullptr);
  const pid_t other = child_with_tid(d, [] { while (true) pause(); });
  if (!other) return -1;
  const pid_t w = child([] { critical(nullptr); });
  const bool in = until([] { return s->entered.load() == 1; }, 3000);
  printf("owner's id %d reused by an idle thread: locker %s within 3 s: %s\n", d,
         in ? "got in" : "did not get in", in ? "ok" : "FAILED");
  end(other);
  if (!in)  // shows that nothing but the reused id kept it out
    printf("  once that thread ended: %s\n",
           until([] { return s->entered.load() == 1; }, 3000) ? "got in" : "still not in");
  end(w);
  return in;
}

// 2. The lock changes hands between the check and the taking. -1: as above.
int next_owner() {
  s = shm::make<Shared>();
  const pid_t d = dead_owner([] {
    g_slow_pid = child([] {
      g_slow = true;
      critical(nullptr);
    });
    usleep(20000);  // asleep on the owner's word
  });
  const bool judged = until([] { return s->judged.load() != 0; }, 5000);
  { shm::Hold h(s->lock); }  // recovered here, and released
  const pid_t r = child_with_tid(d, [] { critical(&s->leave); });
  if (!r) {
    end(g_slow_pid);
    return -1;
  }
  const bool taken = until([] { return s->entered.load() == 1; }, 5000);
  const pid_t w = child([] { critical(nullptr); });  // sets the waiters bit, as the slow one saw it
  const bool marked = until([] { return (s->lock.s_.load() & FUTEX_WAITERS) != 0; }, 2000);
  s->go.store(1);
  // Until it tried: it is in beside the owner, or was refused and looks at the owner again.
  const bool tried = until([] { return s->most.load() > 1 || s->again.load() != 0; }, 2000);
  const int most = s->most.load();
  s->leave.store(1);
  const bool all = until([] { return s->entered.load() == 3; }, 5000);
  const bool ok = judged && taken && marked && tried && most == 1 && all;
  printf("owner's id %d reused by the next owner: at most %d inside, %d of 3 got in%s: %s\n", d, most,
         s->entered.load(), marked && tried ? "" : ", the slow locker was not seen to try",
         ok ? "ok" : "FAILED");
  end(r);
  end(w);
  end(g_slow_pid);
  return ok;
}

int run() {
  shm::init();
  g_choose_until = now() + 25;
  bool failed = false;
  const int idle = idle_thread();
  const int next = idle < 0 ? -1 : next_owner();
  if (idle < 0) printf("skip: cannot choose a thread id here: id reused by an idle thread NOT TESTED\n");
  if (next < 0) printf("skip: cannot choose a thread id here: id reused by the next owner NOT TESTED\n");
  if (!idle || !next) failed = true;
  if (!new_owners()) failed = true;
  printf(failed ? "FAILED\n" : "done\n");
  return failed;
}

// Runs the test in a pid namespace of its own, with its own /proc. -1: may not make one.
int run_in_namespace() {
  constexpr int kCannot = 77;
  const pid_t p = fork();
  if (p == 0) {
    if (unshare(CLONE_NEWPID | CLONE_NEWNS) && unshare(CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS))
      _exit(kCannot);
    const pid_t first = fork();
    if (first == 0) {
      // Private first, or the machine's own /proc would be covered.
      if (mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) ||
          mount("proc", "/proc", "proc", 0, nullptr))
        _exit(kCannot);
      g_own_ids = true;
      _exit(run());
    }
    int st = 0;
    if (first < 0) _exit(kCannot);
    _exit(waitpid(first, &st, 0) == first && WIFEXITED(st) ? WEXITSTATUS(st) : 1);
  }
  int st = 0;
  // A system call filter may kill it for asking.
  if (p < 0 || waitpid(p, &st, 0) != p || !WIFEXITED(st) || WEXITSTATUS(st) == kCannot) return -1;
  return WEXITSTATUS(st);
}

}  // namespace

static int owner_check_open(const char* path, int flags) {
  if (g_slow && s->judged.load()) s->again.store(1);
  const int fd = open(path, flags);
  if (g_slow && fd < 0 && !s->judged.exchange(1)) {
    const int e = errno;
    until([] { return s->go.load() != 0; }, 120000);
    errno = e;
  }
  return fd;
}

int main() {
  setvbuf(stdout, nullptr, _IONBF, 0);
  const int r = run_in_namespace();
  return r >= 0 ? r : run();
}
