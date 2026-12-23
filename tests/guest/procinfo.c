// SPDX-License-Identifier: GPL-3.0-or-later

// proc_info as XNU answers it (bsd/kern/proc_info.c): the order of its checks, and the flavors
// about threads, kqueues, file ports, the port table and how a child ended. The numbers and
// layouts are those of bsd/sys/proc_info.h and proc_info_private.h, which the iOS SDK lacks.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern int __proc_info(int callnum, int pid, uint32_t flavor, uint64_t arg, void* buffer, int buffersize);
extern int syscall(int, ...);
enum { SYS_thread_selfid = 372, SYS_kqueue = 362, SYS_kevent = 363, SYS_fileport_makeport = 430,
       SYS_terminate_with_payload = 520, SYS_abort_with_payload = 521, SYS_kqueue_workloop_ctl = 530 };

struct event { uint64_t ident; int16_t filter; uint16_t flags; uint32_t fflags; int64_t data; void* udata; };
struct reason { uint32_t space; uint64_t code, flags; uint32_t size; } __attribute__((packed));

static int bad;
static void check(const char* what, int ok) {
  printf("%-62s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}
static int info(int pid, int flavor, uint64_t arg, void* buf, int size) {
  errno = 0;
  return __proc_info(2, pid, flavor, arg, buf, size);
}
static int fails(int r, int error) { return r == -1 && errno == error; }
static uint32_t u32(const void* b, int at) { uint32_t v; memcpy(&v, (const char*)b + at, 4); return v; }
static uint64_t u64(const void* b, int at) { uint64_t v; memcpy(&v, (const char*)b + at, 8); return v; }
static int has(const uint64_t* list, int n, uint64_t v) {
  for (int i = 0; i < n; ++i) if (list[i] == v) return 1;
  return 0;
}

static int ready[2], go[2];
static uint64_t other_tid;
static void* worker(void* unused) {
  (void)unused;
  static const char name[] = "a thread with a name longer than the host keeps";
  other_tid = (uint64_t)(uint32_t)syscall(SYS_thread_selfid);
  char ok = __proc_info(5, getpid(), 2, 0, (void*)name, sizeof name - 1) == 0;
  write(ready[1], &ok, 1);
  read(go[0], &ok, 1);
  return NULL;
}

static void order(void) {
  uint8_t b[4096];
  check("an unknown flavor is EINVAL", fails(info(getpid(), 99, 0, b, sizeof b), EINVAL));
  check("PROC_PID_RUSAGE is no pidinfo flavor", fails(info(getpid(), 16, 0, b, sizeof b), EINVAL));
  check("an unknown flavor comes before the process", fails(info(99999, 99, 0, b, sizeof b), EINVAL));
  check("a short buffer comes before the process", fails(info(99999, 3, 0, b, 135), ENOMEM));
  check("then the process: ESRCH", fails(info(99999, 3, 0, b, sizeof b), ESRCH));
  check("PATHINFO needs MAXPATHLEN", fails(info(getpid(), 11, 0, b, 1023), ENOMEM));
  check("and at most four of it", fails(info(getpid(), 11, 0, b, 4097), EOVERFLOW));
  check("PATHINFO", info(getpid(), 11, 0, b, 4096) == 0 && strstr((char*)b, "procinfo"));
  errno = 0;
  check("an unknown call is EINVAL", fails(__proc_info(0x55, getpid(), 0, 0, b, sizeof b), EINVAL));
  check("an unknown fd flavor is EINVAL", fails(__proc_info(3, getpid(), 99, 0, b, sizeof b), EINVAL));
  check("a short fd buffer is ENOMEM", fails(__proc_info(3, getpid(), 2, 0, b, 1199), ENOMEM));

  check("the kernel's workqueue is EINVAL", fails(info(0, 12, 0, b, sizeof b), EINVAL));
  check("the kernel's regions are EPERM", fails(info(0, 7, 0, b, sizeof b), EPERM));
  check("pid 0 is kernel_task", info(0, 13, 0, b, 64) == 64 && u32(b, 0) == 0 && !strcmp((char*)b + 16, "kernel_task"));
  if (geteuid()) check("its bsdinfo is another user's", fails(info(0, 3, 0, b, sizeof b), EPERM));
}

static void threads(void) {
  uint64_t ids[64], handles[64];
  uint8_t b[1288];
  pthread_t thread;
  char ok = 0;
  pipe(ready), pipe(go);
  pthread_create(&thread, NULL, worker, NULL);
  read(ready[0], &ok, 1);
  check("PROC_SELFSET_THREADNAME", ok);
  const uint64_t tid = (uint64_t)(uint32_t)syscall(SYS_thread_selfid);

  int n = info(getpid(), 28, 0, ids, sizeof ids);
  check("LISTTHREADIDS has both threads", n >= 16 && n % 8 == 0 && has(ids, n / 8, tid) && has(ids, n / 8, other_tid));
  int m = info(getpid(), 6, 0, handles, sizeof handles);
  check("LISTTHREADS has as many", m == n);
  check("LISTTHREADIDS cut to one", info(getpid(), 28, 0, ids, 15) == 8);
  check("LISTTHREADIDS needs room for one", fails(info(getpid(), 28, 0, ids, 7), ENOMEM));

  // It says that it is ready just before it waits.
  for (int i = 0; i < 200 && info(getpid(), 15, other_tid, b, sizeof b) == 112 && u32(b, 24) != 3; ++i) usleep(5000);
  memset(b, 0xff, sizeof b);
  check("THREADID64INFO", info(getpid(), 15, other_tid, b, sizeof b) == 112 && u32(b, 20) == 1 /*POLICY_TIMESHARE*/ &&
                              u32(b, 24) == 3 /*TH_STATE_WAITING*/);
  check("with the thread's whole name", !strcmp((char*)b + 48, "a thread with a name longer than the host keeps"));
  info(getpid(), 15, tid, b, sizeof b);
  check("a thread nobody named has none", !b[48]);
  int by_handle = 0;
  for (int i = 0; i < m / 8; ++i) by_handle += info(getpid(), 5, handles[i], b, sizeof b) == 112;
  check("THREADINFO by handle", by_handle == m / 8);
  check("THREADPATHINFO, no directory of its own", info(getpid(), 10, handles[0], b, sizeof b) == 1288 && !b[112 + 152]);
  check("no such thread is ESRCH", fails(info(getpid(), 15, 1, b, sizeof b), ESRCH));

  uint64_t counts[16] = {0};
  n = info(getpid(), 34, tid, counts, sizeof counts);
  const int levels = (int)(counts[0] & 0xffff);
  check("THREADCOUNTS", levels >= 1 && levels <= 3 && n == 8 + levels * 40 && counts[3] + counts[4] > 0);
  check("THREADCOUNTS cut to its header", info(getpid(), 34, tid, counts, 8) == 8);
  check("THREADCOUNTS of no thread is ESRCH", fails(info(getpid(), 34, 1, counts, sizeof counts), ESRCH));
  check("THREADSCHEDINFO of the caller", info(getpid(), 33, tid, counts, 8) == 8);
  check("THREADSCHEDINFO of another is EINVAL", fails(info(getpid(), 33, other_tid, counts, 8), EINVAL));

  char name[64] = {0};
  check("a thread name of 64 is ENAMETOOLONG", fails(__proc_info(5, getpid(), 2, 0, name, 64), ENAMETOOLONG));
  check("an unknown SETCONTROL is ENOTSUP", fails(__proc_info(5, getpid(), 9, 0, NULL, 0), ENOTSUP));
  write(go[1], &ok, 1);
  pthread_join(thread, NULL);
}

static void queues(void) {
  const int kq = syscall(SYS_kqueue);
  int p[2];
  pipe(p);
  struct event ev[2] = {{(uint64_t)p[0], -1 /*EVFILT_READ*/, 1 /*EV_ADD*/, 0, 0, (void*)0x1234567},
                        {7, -10 /*EVFILT_USER*/, 1 | 8 /*EV_ADD | EV_DISABLE*/, 0, 0, (void*)0x7654321}};
  check("two knotes", syscall(SYS_kevent, kq, ev, 2, NULL, 0, NULL) == 0);
  uint8_t b[208], ext[4 * 104];
  errno = 0;
  check("PIDFDKQUEUEINFO", __proc_info(3, getpid(), 7, (uint64_t)kq, b, sizeof b) == 168 && u32(b, 16) == 5 &&
                               (u32(b, 24 + 136) & 8 /*PROC_KQUEUE_32*/) && u32(b, 24 + 104) == 32);
  check("of no kqueue is EBADF", fails(__proc_info(3, getpid(), 7, (uint64_t)p[0], b, sizeof b), EBADF));
  check("KQUEUE_EXTINFO counts without a buffer", __proc_info(3, getpid(), 9, (uint64_t)kq, NULL, 0) == 2);
  int n = __proc_info(3, getpid(), 9, (uint64_t)kq, ext, sizeof ext), read_at = -1, user_at = -1;
  for (int i = 0; i < n && i < 4; ++i) {
    if (u64(ext, i * 104 + 16) == 0x1234567) read_at = i * 104;
    if (u64(ext, i * 104 + 16) == 0x7654321) user_at = i * 104;
  }
  check("KQUEUE_EXTINFO", n == 2 && read_at >= 0 && user_at >= 0 && u64(ext, read_at) == (uint64_t)p[0]);
  check("shows a disabled knote", user_at >= 0 && (u32(ext, user_at + 80) & 4 /*KN_DISABLED*/));

  uint64_t list[256], loop[2] = {0};
  struct { int version, flags; uint64_t id; int rest[4]; } params = {40, 0, 0xabcdef00, {0}};
  params.version = sizeof params;
  check("a workloop", syscall(SYS_kqueue_workloop_ctl, 1ull, 0ull, &params, sizeof params) == 0);
  int total = info(getpid(), 26, 0, NULL, 0);
  n = info(getpid(), 26, 0, list, sizeof list);
  check("LISTUPTRS", n == total && n >= 3 && n < 256 && has(list, n, 0x1234567) && has(list, n, 0x7654321) &&
                         has(list, n, 0xabcdef00));
  check("LISTUPTRS cut, the count whole", info(getpid(), 26, 0, list, 8) == total);
  n = info(getpid(), 27, 0, list, sizeof list);
  check("LISTDYNKQUEUES", n >= 1 && n < 256 && has(list, n, 0xabcdef00));
  check("LISTDYNKQUEUES with a size and no buffer", fails(info(getpid(), 27, 0, NULL, 8), EINVAL));
  check("PIDDYNKQUEUEINFO", __proc_info(0xd, getpid(), 0, 0xabcdef00, b, sizeof b) == 208 &&
                                u64(b, 8) == 0xabcdef00 && (u32(b, 136) & 0x80 /*PROC_KQUEUE_WORKLOOP*/));
  errno = 0;
  check("of no workloop is ESRCH", fails(__proc_info(0xd, getpid(), 0, 0x999, b, sizeof b), ESRCH));
  errno = 0;
  check("a short one is ENOBUFS", fails(__proc_info(0xd, getpid(), 0, 0xabcdef00, b, 143), ENOBUFS));
  syscall(SYS_kqueue_workloop_ctl, 2ull, 0ull, &params, sizeof params);
  n = info(getpid(), 27, 0, list, sizeof list);
  check("a destroyed workloop is gone", n >= 0 && !has(list, n, 0xabcdef00));
  (void)loop;
  close(kq), close(p[0]), close(p[1]);
}

static void ports(void) {
  uint8_t b[1200];
  uint32_t list[128], table[2] = {0}, port = 0;
  const int before = info(getpid(), 14, 0, list, sizeof list);
  const int fd = open("/usr/lib/dyld", O_RDONLY);
  check("a file port", fd >= 0 && syscall(SYS_fileport_makeport, fd, &port) == 0);
  const int n = info(getpid(), 14, 0, list, sizeof list);
  int type = 0;
  for (int i = 0; i < n / 8; ++i) if (list[2 * i] == port) type = (int)list[2 * i + 1];
  check("LISTFILEPORTS", before >= 0 && n == before + 8 && type == 1 /*PROX_FDTYPE_VNODE*/);
  check("LISTFILEPORTS without a buffer asks for room", info(getpid(), 14, 0, NULL, 0) == n + 20 * 8);
  errno = 0;
  check("PIDFILEPORTINFO", __proc_info(6, getpid(), 2, port, b, sizeof b) == 1200 &&
                               !strcmp((char*)b + 24 + 152, "/usr/lib/dyld") && u32(b, 0) == 1 /*FREAD*/);
  check("as the wrong kind is EBADF", fails(__proc_info(6, getpid(), 6, port, b, sizeof b), EBADF));
  check("of no file port is EINVAL", fails(__proc_info(6, getpid(), 2, mach_task_self(), b, sizeof b), EINVAL));
  check("an unknown flavor is EINVAL", fails(__proc_info(6, getpid(), 7, port, b, sizeof b), EINVAL));
  mach_port_deallocate(mach_task_self(), port);
  check("a dropped one is gone", info(getpid(), 14, 0, list, sizeof list) == before);
  check("PIDFDVNODEINFO's open flags", __proc_info(3, getpid(), 1, (uint64_t)fd, b, sizeof b) == 176 && u32(b, 0) == 1);
  close(fd);
  check("IPCTABLEINFO", info(getpid(), 32, 0, table, 8) == 8 && table[0] > table[1] && table[1] > 0);
  check("ARCHINFO", info(getpid(), 19, 0, table, 8) == 8 && table[0] == 0x0100000c);
  check("REGIONINFO", info(getpid(), 7, (uint64_t)(uintptr_t)&bad, b, 96) == 96 &&
                          u64(b, 80) <= (uint64_t)(uintptr_t)&bad && u64(b, 80) + u64(b, 88) > (uint64_t)(uintptr_t)&bad);
  check("WORKQUEUEINFO", info(getpid(), 12, 0, b, 16) == 16);
  check("VMRTFAULTINFO: no real-time faults", info(getpid(), 29, 0, b, 56) == 0 && info(getpid(), 29, 0, NULL, 0) == 0);
}

static pid_t child_that(int how) {
  const pid_t child = fork();
  if (child) return child;
  if (how == 0) _exit(3);
  if (how == 1) syscall(SYS_abort_with_payload, 9u, 0x1234ull, NULL, 0u, "abort", 0x40ull);
  for (;;) pause();
}
// Waits until the child is a zombie, leaving it one.
static int zombie(pid_t child) {
  uint8_t b[64];
  for (int i = 0; i < 500; ++i, usleep(10000))
    if (info(child, 13, 1, b, sizeof b) == 64 && u32(b, 12) == 5 /*SZOMB*/) return 1;
  return 0;
}
static uint32_t note(pid_t child) {
  uint32_t v = 0xffffffff;
  return info(child, 21, 0x04000000 | 0x02000000, &v, 4) == 4 ? v : 0xffffffff;
}

static void ends(void) {
  struct reason r;
  uint8_t b[256];
  pid_t child = child_that(0);
  check("a child that exits 3", zombie(child));
  check("NOTEEXIT has its status", note(child) == 3 << 8);
  check("and no exit reason: ENOENT", fails(info(child, 25, 0, &r, sizeof r), ENOENT));
  check("a zombie has no bsdinfo unasked", fails(info(child, 3, 0, b, sizeof b), ESRCH));
  check("nor tasks", fails(info(child, 4, 1, b, sizeof b), ESRCH));
  waitpid(child, NULL, 0);
  check("once collected it is gone", fails(info(child, 25, 0, &r, sizeof r), ESRCH));

  child = child_that(1);
  check("a child that aborts with a payload", zombie(child));
  check("EXITREASONBASICINFO", info(child, 25, 0, &r, sizeof r) == 24 && r.space == 9 && r.code == 0x1234);
  // FROM_USERSPACE, GENERATE_CRASH_REPORT, CONSISTENT_FAILURE, ABORT
  check("with its flags", r.flags == (0x4 | 0x2 | 0x40 | 0x200));
  waitpid(child, NULL, 0);

  child = child_that(2);
  check("a running child has no reason", fails(info(child, 25, 0, &r, sizeof r), ENOENT));
  check("nor a status", note(child) == 0);
  // struct proc_exitreasoninfo: the reason, then where to put its kcdata.
  struct { struct reason r; uint64_t kcd; } __attribute__((packed)) whole = {{0}, 0};
  check("terminate_with_payload", syscall(SYS_terminate_with_payload, child, 6u, 0x77ull, NULL, 0u, "end", 0x201ull) == 0 && zombie(child));
  check("its reason", info(child, 25, 0, &r, sizeof r) == 24 && r.space == 6 && r.code == 0x77 && r.flags == (0x4 | 0x1));
  check("NOTEEXIT has the signal", (note(child) & 0x7f) == SIGKILL);
  check("EXITREASONINFO without room is ENOMEM", fails(info(child, 24, 0, &whole, sizeof whole), ENOMEM));
  whole.kcd = (uint64_t)(uintptr_t)b, whole.r.size = sizeof b;
  check("EXITREASONINFO", info(child, 24, 0, &whole, sizeof whole) == 32 && whole.r.space == 6 && whole.r.code == 0x77);
  waitpid(child, NULL, 0);

  errno = 0;
  check("terminate_with_payload of no process is ESRCH", fails(syscall(SYS_terminate_with_payload, 99999, 6u, 1ull, NULL, 0u, "end", 0ull), ESRCH));
  if (!geteuid()) {
    const pid_t mobile = fork();
    if (!mobile) {
      setuid(501);
      errno = 0;
      _exit(!fails(syscall(SYS_terminate_with_payload, getppid(), 6u, 1ull, NULL, 0u, "end", 0ull), EPERM));
    }
    int status = 1;
    waitpid(mobile, &status, 0);
    check("of another user's is EPERM", status == 0);
  }

  child = child_that(2);
  uint32_t token[8] = {0};
  token[5] = (uint32_t)child, token[7] = 2;
  errno = 0;
  check("SIGNAL_AUDITTOKEN of an older process is ESRCH", fails(__proc_info(0x11, 0, SIGKILL, 0, token, 32), ESRCH));
  token[7] = 1;
  check("with a bad signal is EINVAL", fails(__proc_info(0x11, 0, 32, 0, token, 32), EINVAL));
  check("a short token is EINVAL", fails(__proc_info(0x11, 0, SIGKILL, 0, token, 31), EINVAL));
  check("DELEGATE_SIGNAL needs its entitlement", fails(__proc_info(0x13, 0, SIGKILL, 0, token, 64), EPERM));
  check("SIGNAL_AUDITTOKEN", __proc_info(0x11, 0, SIGKILL, 0, token, 32) == 0 && zombie(child));
  check("OS_REASON_SIGNAL", info(child, 25, 0, &r, sizeof r) == 24 && r.space == 2 && r.code == SIGKILL);
  waitpid(child, NULL, 0);
  child = child_that(2);
  token[5] = (uint32_t)child;
  check("TERMINATE_AUDITTOKEN tells the signal", __proc_info(0x12, 0, 0, 0, token, 32) == SIGKILL && zombie(child));
  waitpid(child, NULL, 0);
  errno = 0;
  check("no parent: EACCES or EPERM", info(getpid(), 21, 0x04000000, b, 4) == -1 && (errno == EACCES || errno == EPERM));
}

static void rest(void) {
  uint32_t reason = 0;
  uint8_t b[256];
  check("CANUSEFGHW of a program is no", __proc_info(0xc, getpid(), 0, 0, &reason, 4) == 0 && reason == 13);
  errno = 0;
  check("CANUSEFGHW of pid 0 is EINVAL", fails(__proc_info(0xc, 0, 0, 0, &reason, 4), EINVAL) && reason == 99);
  errno = 0;
  check("ORIGINATORINFO without a voucher is EINVAL", fails(__proc_info(0xa, getpid(), 1, 0, b, sizeof b), EINVAL));
  check("ORIGINATORINFO, a short buffer", fails(__proc_info(0xa, getpid(), 1, 0, b, 15), ENOMEM));
  check("TERMINATE_RSR finds none", __proc_info(0x10, 0, 0, SIGTERM, NULL, 0) == SIGTERM);
  errno = 0;
  check("TERMINATE_RSR takes two signals only", fails(__proc_info(0x10, 0, 0, SIGHUP, NULL, 0), EINVAL));
  errno = 0;
  int n = __proc_info(4, 0, 0, 0, b, sizeof b);
  check("KERNMSGBUF", geteuid() ? fails(n, EPERM) : n > 2 && !b[n - 1] && b[n - 2] == '\n');
  errno = 0;
  check("DIRTYCONTROL of no process is ESRCH", fails(__proc_info(8, 99999, 3, 0, NULL, 0), ESRCH));
  // TRACK 1, SET 2, GET 3, CLEAR 4; PROC_DIRTY_TRACK 1, _ALLOW_IDLE_EXIT 2, _IS_DIRTY 4 (GET),
  // _DEFER 4 (TRACK), _LAUNCH_IN_PROGRESS 8, _DEFER_ALWAYS 0x10.
  const int me = getpid();
#define DIRTY(flavor, arg) (errno = 0, __proc_info(8, me, flavor, arg, NULL, 0))
  check("not tracked: GET is 0", DIRTY(3, 0) == 0);
  check("not tracked: SET is EINVAL", fails(DIRTY(2, 1), EINVAL));
  check("not tracked: CLEAR is EINVAL", fails(DIRTY(4, 8), EINVAL));
  check("TRACK: idle exit needs tracking", fails(DIRTY(1, 2), EINVAL));
  check("TRACK: launching needs tracking", fails(DIRTY(1, 8), EINVAL));
  check("TRACK: one way to defer", fails(DIRTY(1, 0x17), EINVAL));
  check("TRACK: deferring needs idle exit", fails(DIRTY(1, 5), EINVAL));
  check("TRACK, launching", DIRTY(1, 1 | 8) == 0 && DIRTY(3, 0) == (1 | 8));
  check("TRACK adds up", DIRTY(1, 1 | 2) == 0 && DIRTY(3, 0) == (1 | 2 | 8));
  check("CLEAR ends launching", DIRTY(4, 8) == 0 && DIRTY(3, 0) == (1 | 2));
  check("CLEAR of nothing is EINVAL", fails(DIRTY(4, 0), EINVAL));
  check("SET clean when clean is EALREADY", fails(DIRTY(2, 0), EALREADY));
  check("SET dirty", DIRTY(2, 1) == 0 && DIRTY(3, 0) == (1 | 2 | 4));
  check("SET dirty again is EALREADY", fails(DIRTY(2, 1), EALREADY));
  check("SET clean", DIRTY(2, 0) == 0 && DIRTY(3, 0) == (1 | 2));
#undef DIRTY
}

int main(void) {
  order();
  threads();
  queues();
  ports();
  ends();
  rest();
  if (bad) return printf("%d failed\n", bad), 1;
  puts("done");
  return 0;
}
