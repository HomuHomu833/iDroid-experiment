// SPDX-License-Identifier: GPL-3.0-or-later

// A small BSD call given a pointer that is not mapped answers EFAULT, as XNU's copyin/copyout
// does, and the process goes on: getrusage, gethostuuid, memorystatus_get_level and
// iopolicysys. A good pointer still gets its answer. csrctl is ENOSYS whatever its pointer:
// CONFIG_CSR is in macOS's kernel configuration alone (tests/guest/nosys.c).
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

// The BSD numbers are called directly: syscall(2) is deprecated on Darwin, and gethostuuid
// (142), memorystatus_get_level (453) and csrctl (483) are not all in the iOS SDK's headers,
// so no libc wrapper stands between the pointer and the kernel's EFAULT.
// Origin of these numbers: the BSD system call numbers in kernel/gen/trap_names.inc
// (B_gethostuuid, B_iopolicysys, B_memorystatus_get_level, B_csrctl), which
// tools/gen_trap_names.py generates from XNU's system call table. The four values below
// (142, 322, 453, 483) agree with that table.
#define BSD_gethostuuid 142
#define BSD_iopolicysys 322
#define BSD_memorystatus_get_level 453
#define BSD_csrctl 483
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static long bsd(int number, long a, long b, long c) { return syscall(number, a, b, c); }
#pragma clang diagnostic pop

int main(void) {
  size_t page = (size_t)getpagesize();
  void* bad = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(bad != MAP_FAILED);
  struct timespec timeout = {0, 0};

  struct rusage ru;
  assert(getrusage(RUSAGE_SELF, &ru) == 0);
  errno = 0;
  assert(getrusage(RUSAGE_SELF, bad) == -1 && errno == EFAULT);

  uint8_t uuid[16] = {0};
  assert(bsd(BSD_gethostuuid, (long)uuid, (long)&timeout, 0) == 0);
  errno = 0;
  assert(bsd(BSD_gethostuuid, (long)bad, (long)&timeout, 0) == -1 && errno == EFAULT);

  int level = -1;
  assert(bsd(BSD_memorystatus_get_level, (long)&level, 0, 0) == 0 && level >= 0);
  errno = 0;
  assert(bsd(BSD_memorystatus_get_level, (long)bad, 0, 0) == -1 && errno == EFAULT);

  int param[3] = {0, 0, 0};  // IOPOL_CMD_GET, scope process, type default
  assert(bsd(BSD_iopolicysys, 1, (long)param, 0) == 0);
  errno = 0;
  assert(bsd(BSD_iopolicysys, 1, (long)bad, 0) == -1 && errno == EFAULT);

  errno = 0;
  assert(bsd(BSD_csrctl, 1, (long)bad, 4) == -1 && errno == ENOSYS);

  assert(munmap(bad, page) == 0);
  puts("done");
}
