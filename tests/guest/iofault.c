// SPDX-License-Identifier: GPL-3.0-or-later

// Memory that is not there, or cannot be written, in the calls that read or answer in place: writes
// to a control socket and the routing socket, vectors, getattrlist's answer, the signal calls, a
// signal's frame, and the body of a Mach message, to a port or to the kernel. Each answers as XNU
// does and nothing crashes. Behavior: XNU bsd/kern/kern_sig.c, bsd/dev/arm/unix_signal.c,
// bsd/vfs/vfs_attrlist.c, osfmk/ipc/ipc_kmsg.c.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mach_traps.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static uint64_t svc(int64_t n, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5,
                    uint64_t a6, uint64_t a7, int* error) {
  register uint64_t x0 asm("x0") = a0;
  register uint64_t x1 asm("x1") = a1;
  register uint64_t x2 asm("x2") = a2;
  register uint64_t x3 asm("x3") = a3;
  register uint64_t x4 asm("x4") = a4;
  register uint64_t x5 asm("x5") = a5;
  register uint64_t x6 asm("x6") = a6;
  register uint64_t x7 asm("x7") = a7;
  register int64_t x16 asm("x16") = n;
  uint64_t carry;
  asm volatile("svc #0x80\n cset %1, cs"
               : "+r"(x0), "=&r"(carry), "+r"(x1)
               : "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x6), "r"(x7), "r"(x16)
               : "cc", "memory");
  *error = (int)carry;
  return x0;
}

// The numbers are XNU bsd/kern/syscalls.master's (kernel/gen/trap_names.inc).
enum { READ = 3, WRITE = 4, SIGACTION = 46, SIGPROCMASK = 48, SIGALTSTACK = 53, CONNECT = 98, READV = 120,
       WRITEV = 121, SENDTO = 133, PREAD = 153, PWRITE = 154, SIGRETURN = 184, GETATTRLIST = 220, FGETATTRLIST = 228,
       CVBROAD = 303, CVSIGNAL = 304, GETATTRLISTAT = 476 };

// The errno of a system call, 0 if it worked.
static int sys(int n, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
  int error;
  const uint64_t r = svc(n, a, b, c, d, e, f, 0, 0, &error);
  return error ? (int)r : 0;
}
#define U(p) ((uint64_t)(uintptr_t)(p))

// What a call in a child of its own answers, or 1000 and the signal it died of.
#define CHILD(expression) ({ int status_ = 0; fflush(stdout); pid_t child_ = fork(); \
  if (!child_) _exit((int)(expression)); \
  waitpid(child_, &status_, 0) == child_ ? WIFSIGNALED(status_) ? 1000 + WTERMSIG(status_) : WEXITSTATUS(status_) : -1; })
#define GIVES(what, want, expression) do { const int got_ = CHILD(expression); \
  check(what, got_ == (want)); if (got_ != (want)) printf("  %d, not %d\n", got_, want); } while (0)

// The raw action: handler, trampoline, mask, flags (bsd/sys/signal.h, struct __sigaction).
struct action { uint64_t handler, trampoline; uint32_t mask, flags; };
struct old_action { uint64_t handler; uint32_t mask, flags; };

// XNU osfmk/mach/message.h: the 64-bit trap's registers (47, mach_msg2_trap).
static uint32_t message(uint64_t at, uint32_t bits, uint32_t size, mach_port_t to, mach_port_t reply, uint32_t id) {
  int error;
  return (uint32_t)svc(-47, at, 1 /*MACH_SEND_MSG*/ | (reply ? 2 /*MACH_RCV_MSG*/ : 0) | 1ull << 33 /*MQ_CALL*/,
                       bits | (uint64_t)size << 32, to | (uint64_t)reply << 32, (uint64_t)id << 32,
                       (uint64_t)reply << 32, reply ? 256 : 0, 0, &error);
}
// A port of this process: a child has none of its parent's.
static mach_port_t new_port(void) {
  mach_port_t port = MACH_PORT_NULL;
  mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
  return port;
}
#define INVALID_DATA 0x10000002u

static void on_signal(int s) { (void)s; _exit(77); }

// The signal's frame has nowhere to go: `sp` is the stack, the signal a fault or the alarm.
__attribute__((noreturn)) static void without_stack(char* sp, int fault) {
  struct sigaction act;
  memset(&act, 0, sizeof act);
  act.sa_handler = on_signal;
  sigaction(SIGSEGV, &act, NULL);
  sigaction(SIGBUS, &act, NULL);
  sigaction(SIGALRM, &act, NULL);
  if (!fault) alarm(1);
  asm volatile("mov sp, %0\n cbz %w1, 1f\n mov x9, #0\n str x9, [x9]\n1: b 1b" : : "r"(sp), "r"(fault) : "x9");
  __builtin_unreachable();
}

int main(void) {
  const size_t page = (size_t)getpagesize();
  char* gone = mmap(NULL, 4 * page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
  char* fixed = mmap(NULL, page, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
  char* edge = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (gone == MAP_FAILED || fixed == MAP_FAILED || edge == MAP_FAILED || mprotect(edge + page, page, PROT_NONE)) return 1;
  char* end = edge + page;
  char data[512] = "iofault";

  // Files, pipes and vectors.
  char file[64];
  snprintf(file, sizeof file, "/tmp/iofault.%d", getpid());
  const int fd = open(file, O_CREAT | O_RDWR | O_TRUNC, 0600);
  check("a file to work on", fd >= 0 && write(fd, data, 64) == 64);
  int ends[2];
  check("a pipe", pipe(ends) == 0);
  const struct iovec to_gone = {gone, 16}, half[2] = {{data, 4}, {gone, 16}};
  GIVES("write from nowhere", EFAULT, sys(WRITE, fd, U(gone), 16, 0, 0, 0));
  GIVES("  to a pipe", EFAULT, sys(WRITE, ends[1], U(gone), 16, 0, 0, 0));
  GIVES("  to standard output", EFAULT, sys(WRITE, 1, U(gone), 16, 0, 0, 0));
  GIVES("  to a closed one", EBADF, (close(1), sys(WRITE, 1, U(gone), 16, 0, 0, 0)));
  GIVES("pwrite", EFAULT, sys(PWRITE, fd, U(gone), 16, 0, 0, 0));
  GIVES("pread", EFAULT, sys(PREAD, fd, U(gone), 16, 0, 0, 0));
  GIVES("pread into read-only memory", EFAULT, sys(PREAD, fd, U(fixed), 16, 0, 0, 0));
  GIVES("writev, the vector", EFAULT, sys(WRITEV, fd, U(gone), 2, 0, 0, 0));
  GIVES("writev, its data", EFAULT, sys(WRITEV, ends[1], U(&to_gone), 1, 0, 0, 0));
  GIVES("writev, to standard output", EFAULT, sys(WRITEV, 1, U(gone), 2, 0, 0, 0));
  GIVES("readv, the vector", EFAULT, sys(READV, fd, U(gone), 2, 0, 0, 0));
  GIVES("readv, its data", EFAULT, (lseek(fd, 0, SEEK_SET), sys(READV, fd, U(&to_gone), 1, 0, 0, 0)));

  // A control socket (network statistics) and the routing socket.
  struct { uint32_t id; char name[96]; } info = {0, "com.apple.network.statistics"};
  const int ctl = socket(32 /*PF_SYSTEM*/, SOCK_DGRAM, 2 /*SYSPROTO_CONTROL*/);
  if (ctl >= 0 && !ioctl(ctl, 0xc0644e03ul /*CTLIOCGINFO*/, &info)) {
    struct { uint8_t len, family; uint16_t address; uint32_t id, unit, reserved[5]; } to = {32, 32, 2, info.id, 0, {0}};
    check("the statistics control", connect(ctl, (struct sockaddr*)&to, sizeof to) == 0);
    GIVES("  write from nowhere", EFAULT, sys(WRITE, ctl, U(gone), 64, 0, 0, 0));
    GIVES("  write that runs into it", EFAULT, sys(WRITE, ctl, U(end - 16), 64, 0, 0, 0));
    GIVES("  writev, the vector", EFAULT, sys(WRITEV, ctl, U(gone), 1, 0, 0, 0));
    GIVES("  writev, its data", EFAULT, sys(WRITEV, ctl, U(half), 2, 0, 0, 0));
  } else {
    check("the statistics control", 0);
  }
  const int route = socket(17 /*PF_ROUTE*/, SOCK_RAW, 0);
  GIVES("the routing socket: write from nowhere", EFAULT, sys(WRITE, route, U(gone), 128, 0, 0, 0));
  const int tcp = socket(AF_INET, SOCK_STREAM, 0), udp = socket(AF_INET, SOCK_DGRAM, 0);
  GIVES("connect to nowhere", EFAULT, sys(CONNECT, tcp, U(gone), 16, 0, 0, 0));
  GIVES("sendto nowhere", EFAULT, sys(SENDTO, udp, U(data), 4, 0, U(gone), 16));

  // getattrlist: names and sizes (bsd/sys/attr.h) of a file that is there.
  const struct { uint16_t count, reserved; uint32_t common, volume, dir, file, fork; } want = {5, 0, 0x80000001u, 0, 0, 2, 0};
  uint32_t answer[128];
  memset(answer, 0xee, sizeof answer);
  check("getattrlist", sys(GETATTRLIST, U(file), U(&want), U(answer), sizeof answer, 0, 0) == 0 && answer[0] > 40 &&
        answer[0] < 128 && answer[(answer[0] + 3) / 4] == 0xeeeeeeee);
  const uint32_t length = answer[0];
  GIVES("  the answer to nowhere", EFAULT, sys(GETATTRLIST, U(file), U(&want), U(gone), 512, 0, 0));
  GIVES("  to NULL", EFAULT, sys(GETATTRLIST, U(file), U(&want), 0, 512, 0, 0));
  GIVES("  to read-only memory", EFAULT, sys(GETATTRLIST, U(file), U(&want), U(fixed), 512, 0, 0));
  GIVES("  past the end of what is there", EFAULT, sys(GETATTRLIST, U(file), U(&want), U(end - 16), 512, 0, 0));
  GIVES("  only what is answered is written", 0, sys(GETATTRLIST, U(file), U(&want), U(end - ((length + 3) & ~3u)), 512, 0, 0));
  GIVES("fgetattrlist", EFAULT, sys(FGETATTRLIST, fd, U(&want), U(gone), 512, 0, 0));
  GIVES("getattrlistat", EFAULT, sys(GETATTRLISTAT, (uint64_t)-2, U(file), U(&want), U(gone), 512, 0));
  memset(answer, 0xee, sizeof answer);
  check("a short buffer gets its part", sys(GETATTRLIST, U(file), U(&want), U(answer), 28, 0, 0) == 0 && answer[0] == 28 &&
        answer[7] == 0xeeeeeeee);
  memset(answer, 0xee, sizeof answer);
  check("  and the whole size on request", sys(GETATTRLIST, U(file), U(&want), U(answer), 28, 4 /*FSOPT_REPORT_FULLSIZE*/, 0) == 0 &&
        answer[0] == length && answer[7] == 0xeeeeeeee);

  // The signal calls.
  const struct action ignore = {1 /*SIG_IGN*/, 0, 0, 0};
  struct old_action old = {9, 9, 9};
  GIVES("sigaction, the new action", EFAULT, sys(SIGACTION, SIGUSR1, U(gone), 0, 0, 0, 0));
  GIVES("sigaction, the old one", EFAULT, sys(SIGACTION, SIGUSR1, 0, U(gone), 0, 0, 0));
  check("  not written: the action stays", sys(SIGACTION, SIGUSR1, U(&ignore), U(fixed), 0, 0, 0) == EFAULT &&
        sys(SIGACTION, SIGUSR1, 0, U(&old), 0, 0, 0) == 0 && old.handler == 0);
  check("  SIGKILL has none to ask for", sys(SIGACTION, SIGKILL, 0, U(&old), 0, 0, 0) == EINVAL);
  uint32_t block = 1u << (SIGUSR1 - 1), was = 0;
  GIVES("sigprocmask, the new mask", EFAULT, sys(SIGPROCMASK, 1, U(gone), 0, 0, 0, 0));
  check("sigprocmask, the old one: ignored, the mask is taken", sys(SIGPROCMASK, 1, U(&block), U(gone), 0, 0, 0) == 0 &&
        sys(SIGPROCMASK, 2, U(&block), U(&was), 0, 0, 0) == 0 && (was & block));
  struct { uint64_t sp, size; int32_t flags, pad; } none = {0, 0, 4 /*SS_DISABLE*/, 0}, stack = {U(gone), 4 * page, 0, 0};
  GIVES("sigaltstack, the new stack", EFAULT, sys(SIGALTSTACK, U(gone), 0, 0, 0, 0, 0));
  GIVES("sigaltstack, the old one", EFAULT, sys(SIGALTSTACK, 0, U(gone), 0, 0, 0, 0));
  GIVES("  not written: the stack stays", 4, ({
    sys(SIGALTSTACK, U(&stack), U(fixed), 0, 0, 0, 0);
    sys(SIGALTSTACK, 0, U(&none), 0, 0, 0, 0);
    none.flags;
  }));
  GIVES("sigreturn from nowhere", EFAULT, sys(SIGRETURN, U(gone), 30, 0, 0, 0, 0));
  uint64_t context[16] = {0};  // ucontext64: onstack and mask, stack (3), link, mcsize, mcontext
  context[6] = U(gone);
  GIVES("sigreturn, its registers nowhere", EFAULT, sys(SIGRETURN, U(context), 30, 0, 0, 0, 0));
  GIVES("a fault with no stack for its handler", 1000 + SIGILL, (without_stack(gone + 4 * page, 1), 0));
  GIVES("a signal with no stack for its handler", 1000 + SIGILL, (without_stack(gone + 4 * page, 0), 0));

  // Condition variables that are not there: no answer to speak of, and no crash.
  GIVES("psynch_cvbroad", 0, (sys(CVBROAD, U(gone), 0, 0, 0, 0, 0), 0));
  GIVES("psynch_cvsignal", 0, (sys(CVSIGNAL, U(gone), 0, 0, 0, 0, 0), 0));

  // Mach messages.
  const mach_port_t port = new_port();
  const uint32_t simple = 20 /*MACH_MSG_TYPE_MAKE_SEND*/, complex = simple | 0x80000000u;
  GIVES("a message from nowhere", 0, message(U(gone), simple, 64, new_port(), 0, 7) != INVALID_DATA);
  GIVES("  one that runs into it", 0, message(U(end - 32), simple, 64, new_port(), 0, 7) != INVALID_DATA);
  GIVES("  its descriptors", 0, message(U(gone), complex, 64, new_port(), 0, 7) != INVALID_DATA);
  uint32_t* count = (uint32_t*)(end - 4);
  *count = 2;
  GIVES("  descriptors past the end", 0, message(U(end - 28), complex, 64, new_port(), 0, 7) != INVALID_DATA);
  *count = 0;
  GIVES("  a body after no descriptors", 0, message(U(end - 28), complex, 64, new_port(), 0, 7) != INVALID_DATA);
  check("nothing was queued, and a good one is", message(U(end - 64), simple, 64, port, 0, 7) == 0 &&
        message(U(gone), simple, 64, port, 0, 7) == INVALID_DATA);
  const mach_port_t reply = mach_reply_port(), host = mach_host_self();
  const uint32_t call = 19 /*COPY_SEND*/ | 21 /*MAKE_SEND_ONCE*/ << 8;
  GIVES("a request to the kernel from nowhere", 0, message(U(gone), call, 36, host, reply, 200) != INVALID_DATA);
  GIVES("  one that runs into it", 0, message(U(end - 32), call, 48, host, reply, 200) != INVALID_DATA);

  // _kernelrpc_host_create_mach_voucher (222) by message: size, then a recipe for the bank's (3, 610).
  uint32_t voucher[64] = {0};
  voucher[8] = 16, voucher[9] = 3, voucher[10] = 610;
  check("a voucher by message", message(U(voucher), call, 24 + 8 + 4 + 16, host, reply, 222) == 0 &&
        (voucher[0] & 0x80000000u) && voucher[5] == 322 && voucher[6] == 1 && voucher[7] != 0);

  unlink(file);
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
